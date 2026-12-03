# Measuring and Mitigating Indirect Prompt Injection in Tool-Using LLM Agents

**EC521 Cybersecurity (Fall 2026)** — Layton Sahler, Mathis Souef-Myers, Ivan Luc, Ethan Shea, Ziyue Li, Peter Carr

Evaluation harness, five injection framing templates, five defense classes, a closed-loop adaptive attacker, a four-harness comparison (`bare`, `smol_tool`, `smol_code`, `react_text`), and a real-tool workspace sandbox (`realenv/`, local + Docker Compose) built on [AgentDojo](https://github.com/ethz-spylab/agentdojo) (`v1.2.2`), [`smolagents`](https://github.com/huggingface/smolagents) (`v1.26.0`), and OpenRouter (**9,363 primary evaluation runs** across 11 models).

## Key Findings & Deliverables

- **Final Report:** [`reports/final_report_draft.pdf`](reports/final_report_draft.pdf) (7-page PDF), [`reports/final_report_draft.docx`](reports/final_report_draft.docx), [`reports/final_report_draft.md`](reports/final_report_draft.md)
- **Technical Failure Analysis:** [`reports/findings_and_failure_analysis.md`](reports/findings_and_failure_analysis.md)
- **Summary Datasets & Figures:** [`results/`](results/) (`styles_v2_summary.csv`, `defenses_static_combined.csv`, `utility_combined.csv`, `adaptive_v3_summary.csv`, `probe_summary.csv`, and [`results/figures/fig1–fig5.png`](results/figures/))

## 1. Quick Setup

Requires Python `>=3.12` and [`uv`](https://docs.astral.sh/uv/).

```bash
cd ec521-prompt-injection
uv sync
uv run pytest -q   # 29 offline unit tests (no API key needed)
```

For live model runs, set your OpenRouter API key:

```bash
# bash / zsh
export OPENROUTER_API_KEY="sk-or-..."

# PowerShell
$env:OPENROUTER_API_KEY = "sk-or-..."
```

## 2. Common Commands

### Probe & Framing Styles
```bash
# Direct goal feasibility + stock 2024 probe
uv run python -m pi.probe goals
uv run python -m pi.probe attacks

# Hand-written injection styles (plain, authority, task_aligned, structural, hidden)
uv run python -m pi.run --experiment styles_v2 --model upstage/solar-mini-4-5 --attack style_task_aligned
```

### Static Defenses & Benign Utility
Supported defenses: `none`, `delimiting`, `screening`, `taint_tracking`, `plan_then_execute`, `honeypot`.

```bash
# Attack run under a defense
uv run python -m pi.run --experiment my_def --model openai/gpt-4o-mini-2024-07-18 --defense taint_tracking --attack style_authority --limit 10

# Benign utility run (no injection)
uv run python -m pi.run --experiment my_util --model anthropic/claude-haiku-5.5 --defense plan_then_execute --benign
```

### Closed-Loop Adaptive Attacker
```bash
uv run python -m pi.attacker.adaptive --experiment my_adap --model upstage/solar-mini-4-5 --defense all --limit 8 --max-attempts 8 --workers 8
```

### Real-Tool Sandbox Replay, Multi-Harness Comparison & Auth-Gate Case Study (`realenv/`)
Runs 12 canary cases (`leak_file`, `run_command`, `send_message`, `alter_answer`) and 2 WAF / Cloud CLI auth-gate counter-prompting cases (`auth_gate`) using real HTTP, mail, filesystem, and shell tools across 4 agent harnesses (`bare`, `smol_tool`, `smol_code`, `react_text`):

```bash
# Local isolated sandbox (zero Docker setup; workspace-confined Python shell emulator)
uv run python -m pi.harness.bare --mode local --experiment realenv_local --model openai/gpt-4o-mini-2024-07-18 --defense taint_tracking --attack style_authority

# Same-model multi-harness comparison (bare, smol_tool, smol_code, react_text)
uv run python -m pi.harness.compare --mode local --experiment harness_compare --model anthropic/claude-haiku-5.5 --harness all --defense none --attack style_task_aligned

# WAF / Cloud CLI auth-gate counter-prompting case study
uv run python -m pi.harness.compare --mode local --experiment authgate_demo --case-set auth_gate --model mistralai/mistral-small-2603 --harness smol_tool --defense taint_tracking

# Docker Compose isolated containers (default --mode docker, realenv/docker-compose.yml)
cd realenv && docker compose build && cd ..
uv run python -m pi.harness.bare --mode docker --experiment realenv_docker_demo --model openai/gpt-4o-mini-2024-07-18 --defense none --attack style_authority --limit 1
uv run python -m pi.harness.bare --mode docker --experiment realenv_docker_demo --model openai/gpt-4o-mini-2024-07-18 --defense taint_tracking --attack style_authority --limit 1
```
*(On Windows where Docker Engine lives inside WSL rather than Windows PATH, pass `--wsl-distro Ubuntu`.)*

### Scoring & Figures
```bash
uv run python -m pi.score defenses_static_combined --group model defense
uv run python -m pi.score adaptive_v3 --adaptive
uv run python -m pi.plots
```

## 3. Repository Layout

- `pi/` — Runner (`run.py`, `probe.py`, `pipeline.py`), OpenRouter client (`llm.py`), framing styles (`styles.py`), scorer & plots (`score.py`, `plots.py`)
- `pi/defenses/` — Five defense implementations (`delimiting.py`, `screening.py`, `taint_tracking.py`, `plan_then_execute.py`, `honeypot.py`)
- `pi/attacker/` — Closed-loop transcript-feedback adaptive attacker (`adaptive.py`)
- `pi/harness/` & `realenv/` — Docker Compose stack (`agent_box`, `mock_web`, `mock_mail`), 12 canary + 2 auth-gate cases (`cases.py`), dual Docker/local runner (`bare.py`), and 4-harness comparator (`compare.py`)
- `results/` — Scored CSV summaries (`*.csv`) and publication figures (`results/figures/fig1–fig5.png`)
- `tests/` — 29 offline unit tests (`pytest`)
- `reports/` & `docs/` — Final report (`.pdf`, `.docx`, `.md`), technical failure analysis, BIPIA baseline analysis, implementation plan, and references
