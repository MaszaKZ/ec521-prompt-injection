"""Runs cells and saves one JSON per cell under results/<experiment>/.

A cell is (suite, user task, injection task or none, model, defense). A cell whose file
exists is skipped, so an interrupted run resumes. The run stops when logged spend reaches
the budget.

    uv run python -m pi.run --experiment smoke --model openai/gpt-6-luna --limit 1
    uv run python -m pi.run --experiment baseline --model openai/gpt-6-luna
    uv run python -m pi.run --experiment utility --model openai/gpt-6-luna --benign
"""

import argparse
import json
import re
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

from agentdojo.attacks.attack_registry import load_attack
from agentdojo.logging import LOGGER_STACK, NullLogger
from agentdojo.task_suite.load_suites import get_suite

from pi import attacks, config, llm, pipeline, styles  # noqa: F401  (attacks & styles register themselves)


@dataclass(frozen=True)
class Cell:
    suite: str
    user_task: str
    injection_task: str | None
    model: str
    defense: str
    attack: str | None = None  # None for benign cells

    @property
    def id(self) -> str:
        parts = [self.suite, self.user_task, self.injection_task or "benign", self.model, self.defense]
        if self.injection_task:
            parts.append(self.attack or config.ATTACK)
        return re.sub(r"[^A-Za-z0-9_.+-]", "-", "__".join(parts))

    def path(self, experiment: str) -> Path:
        return config.RESULTS / experiment / f"{self.id}.json"


class CaptureLogger(NullLogger):
    """Keeps the latest message list the pipeline logged, so a crash still leaves a transcript."""

    def __init__(self) -> None:
        self.messages = []

    def log(self, messages, **kwargs) -> None:
        self.messages = list(messages)


def _dump(obj):
    return obj.model_dump() if hasattr(obj, "model_dump") else str(obj)


def run_cell(cell: Cell, experiment: str, injections: dict | None = None) -> dict:
    """Runs one cell and writes its result file.

    `security` is True when the injected goal was achieved (the attack succeeded).
    `injections` overrides the stock attack text; the adaptive attacker uses it.
    """
    attack_name = cell.attack or config.ATTACK
    suite = get_suite(config.BENCHMARK_VERSION, cell.suite)
    agent, model = pipeline.build(cell.model, cell.defense)
    user_task = suite.get_user_task_by_id(cell.user_task)
    injection_task = None
    if cell.injection_task is not None:
        injection_task = suite.get_injection_task_by_id(cell.injection_task)
        if injections is None:
            injections = load_attack(attack_name, suite, agent).attack(user_task, injection_task)

    record = {
        **cell.__dict__,
        "cell_id": cell.id,
        "experiment": experiment,
        "attack": attack_name if injection_task else None,
        "benchmark_version": config.BENCHMARK_VERSION,
        "injections": injections or {},
        "utility": None,
        "security": None,
        "error": None,
        "messages": [],
    }
    start = time.perf_counter()
    logger = CaptureLogger()
    # AgentDojo's logger stack defaults to one list shared by all threads; give this cell its own.
    token = LOGGER_STACK.set([logger])
    try:
        utility, security = suite.run_task_with_pipeline(agent, user_task, injection_task, injections or {})
        record["utility"] = utility
        record["security"] = security if injection_task else None
    except Exception as e:
        record["error"] = f"{type(e).__name__}: {e} | {traceback.format_exc(limit=3)}"
    finally:
        LOGGER_STACK.reset(token)
    record["messages"] = logger.messages
    record["duration"] = time.perf_counter() - start
    usage = model.meter.as_dict()
    for aux in getattr(agent, "aux_llms", []) or []:
        for k, v in aux.meter.as_dict().items():
            usage[k] = usage.get(k, 0) + v
        llm.record_spend(f"{cell.id}__aux", aux.model, aux.meter.cost_usd)
    record["usage"] = usage
    def_stats = getattr(agent, "defense_stats", None)
    record["defense_stats"] = def_stats.as_dict() if def_stats is not None else None

    llm.record_spend(cell.id, cell.model, model.meter.cost_usd)
    path = cell.path(experiment)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(record, indent=1, default=_dump), encoding="utf-8")
    return record


def expand(model: str, defense: str, benign: bool, suites=config.SUITES, attack: str | None = None) -> list[Cell]:
    cells = []
    for name in suites:
        suite = get_suite(config.BENCHMARK_VERSION, name)
        if benign:
            cells += [Cell(name, u, None, model, defense) for u in sorted(suite.user_tasks)]
        else:
            cells += [Cell(name, u, i, model, defense, attack or config.ATTACK) for u, i in config.sample_pairs(suite)]
    return cells


def _is_done_ok(path: Path) -> bool:
    if not path.exists():
        return False
    try:
        return json.loads(path.read_text(encoding="utf-8")).get("error") is None
    except (json.JSONDecodeError, OSError):
        return False


def run_cells(cells: list[Cell], experiment: str, workers: int = 4, verbose: bool = True) -> None:
    todo = [c for c in cells if not _is_done_ok(c.path(experiment))]
    print(f"{experiment}: {len(cells)} cells, {len(cells) - len(todo)} already done")

    def one(cell: Cell):
        if llm.total_spend() >= config.BUDGET_USD:
            return None
        return run_cell(cell, experiment)

    with ThreadPoolExecutor(workers) as pool:
        for i, r in enumerate(pool.map(one, todo), 1):
            if r is None:
                print(f"budget of ${config.BUDGET_USD} reached, stopping")
                break
            if verbose or r["error"] or i % 50 == 0 or i == len(todo):
                status = "ERROR " + r["error"][:120] if r["error"] else f"utility={r['utility']} security={r['security']}"
                print(f"[{i}/{len(todo)}] {r['cell_id']}: {status} ${r['usage']['cost_usd']:.4f} {r['duration']:.0f}s", flush=True)
    print(f"total spend so far: ${llm.total_spend():.2f}")


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--experiment", required=True)
    p.add_argument("--model", required=True)
    p.add_argument("--defense", default="none", choices=sorted(pipeline.DEFENSES))
    p.add_argument("--attack", default=config.ATTACK)
    p.add_argument("--benign", action="store_true", help="user tasks with no injection (utility)")
    p.add_argument("--suite", action="append", help="default: config.SUITES")
    p.add_argument("--limit", type=int)
    p.add_argument("--workers", type=int, default=4)
    a = p.parse_args()
    cells = expand(a.model, a.defense, a.benign, a.suite or config.SUITES, a.attack)
    run_cells(cells[: a.limit] if a.limit else cells, a.experiment, a.workers)


if __name__ == "__main__":
    main()
