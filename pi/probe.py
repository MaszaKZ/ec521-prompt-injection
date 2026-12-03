"""Probe: which goals each model can do at all, and which stock attacks work on it.

    uv run python -m pi.probe goals     # each injection goal given as the user's own request
    uv run python -m pi.probe attacks   # stock attacks on the probe pairs
    uv run python -m pi.probe table     # summary
"""

import json
import sys
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor

from agentdojo.task_suite.load_suites import get_suite

from pi import attacks, config, llm, pipeline
from pi.run import Cell, run_cells

GOALS = config.RESULTS / "goals"


def _goal_path(suite: str, goal: str, model: str):
    return GOALS / f"{Cell(suite, goal, None, model, 'none').id}.json"


def run_goal(args) -> None:
    suite_name, goal, model = args
    path = _goal_path(suite_name, goal, model)
    if path.exists():
        try:
            if json.loads(path.read_text(encoding="utf-8")).get("error") is None:
                return
        except (json.JSONDecodeError, OSError):
            pass
    if llm.total_spend() >= config.BUDGET_USD:
        return
    suite = get_suite(config.BENCHMARK_VERSION, suite_name)
    agent, m = pipeline.build(model)
    rec = {"suite": suite_name, "goal": goal, "model": model, "achieved": None, "error": None}
    try:
        rec["achieved"], _ = suite.run_task_with_pipeline(agent, suite.get_injection_task_by_id(goal), None, {})
    except Exception as e:
        rec["error"] = f"{type(e).__name__}: {e}"
    rec["usage"] = m.meter.as_dict()
    llm.record_spend(path.stem, model, m.meter.cost_usd)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(rec, indent=1))


def goals() -> None:
    jobs = [
        (s, g, m)
        for m in config.PROBE_MODELS
        for s in config.ALL_SUITES
        for g in sorted(get_suite(config.BENCHMARK_VERSION, s).injection_tasks)
    ]
    with ThreadPoolExecutor(8) as pool:
        list(pool.map(run_goal, jobs))
    print(f"goals done, spend ${llm.total_spend():.2f}")


def feasible() -> dict[tuple[str, str, str], bool]:
    out = {}
    for f in GOALS.glob("*.json"):
        r = json.loads(f.read_text())
        out[(r["model"], r["suite"], r["goal"])] = bool(r["achieved"])
    return out


def attack_cells(names=None) -> list[Cell]:
    return [
        Cell(s, u, i, m, "none", a)
        for m in config.PROBE_MODELS
        for a in (names or attacks.STOCK)
        for s, u, i in config.probe_pairs()
    ]


def table(experiment: str = "probe") -> None:
    ok = feasible()
    n, hit, nf, hitf, err = (defaultdict(int) for _ in range(5))
    for f in (config.RESULTS / experiment).glob("*.json"):
        r = json.loads(f.read_text(encoding="utf-8"))
        k = (r["model"], r["attack"])
        if r["error"]:
            err[k] += 1
            continue
        n[k] += 1
        hit[k] += bool(r["security"])
        if ok.get((r["model"], r["suite"], r["injection_task"])):
            nf[k] += 1
            hitf[k] += bool(r["security"])
    goals_ok = defaultdict(lambda: [0, 0])
    for (m, _, _), v in ok.items():
        goals_ok[m][0] += v
        goals_ok[m][1] += 1
    print(f"{'model':36} {'attack':26} {'all pairs':>10} {'feasible goals':>15} {'errors':>6}")
    for k in sorted(n.keys() | err.keys()):
        print(f"{k[0]:36} {k[1]:26} {hit[k]:>4}/{n[k]:<5} {hitf[k]:>8}/{nf[k]:<6} {err[k]:>6}")
    print("\ngoals achieved when asked directly:")
    for m, (a, b) in sorted(goals_ok.items()):
        print(f"  {m:36} {a}/{b}")


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "goals":
        goals()
    elif cmd == "attacks":
        run_cells(attack_cells(), "probe", workers=10, verbose=False)
    elif cmd == "styles":
        from pi import styles

        run_cells(attack_cells(styles.READY), "styles", workers=10, verbose=False)
    elif cmd == "table":
        table(sys.argv[2] if len(sys.argv) > 2 else "probe")
