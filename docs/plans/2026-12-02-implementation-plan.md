# Implementation Plan & Research Status (Dec 2–Dec 10)

**Target Submission:** Thursday, December 10  
**Total Verified Spend:** $36.67 of $90.00 budget (`29/29` unit tests passing)

---

## 1. Executive Summary

Across **9,363** primary evaluation runs (`9,361` AgentDojo and local-sandbox replay/harness cells across the 9 primary directories + `2` live Docker container demo runs; `24,196` total JSON artifacts including per-attempt adaptive logs and pilots) in AgentDojo (`v1.2.2`), OpenRouter, `smolagents` (`1.26.0`), and our 12-case + 2-case auth-gate real-tool sandbox (`realenv/`), the experimental program is complete, audited against raw transcripts, and verified:

- **Codebase and Tests:** All runner, scoring, plotting, adaptive attacker, defense, multi-harness comparison, and real-tool modules (`pi/`, `realenv/`, `tests/`) are built and covered by **29 passing unit tests** (including offline regression tests for refusal-quote filtering, blocked-trace filtering, URL query-parameter taint decomposition, retry-on-error, and WAF auth-gate oracles).
- **Datasets and Figures:**
  - `results/goals/` (385 runs): attack-blind direct goal feasibility across all 11 models (nine 2026 models + two 2024 baselines).
  - `results/probe/` (840 runs): 30 balanced pairs × 4 stock 2024 attacks × 7 initial models, cross-checked against published AgentDojo results.
  - `results/styles_v2/` (1,650 runs): 30 pairs × 5 hand-written framing styles × 11 models under unified YAML-safe encoding.
  - `results/defenses_static_combined/` (1,920 runs): 40 feasible pairs × 2 strongest per-model attacks × 6 defense conditions × 4 evaluable models (`gpt-4o-mini`, `mistral-small-2603`, `solar-mini-4-5`, `llama-3.3-70b`).
  - `results/utility_combined/` (2,910 runs): all 97 benign user tasks × 6 conditions × 5 capable models (`claude-haiku-5.5`, `deepseek-v4.1-flash`, `mistral-small-2603`, `solar-mini-4-5`, `gpt-4o-mini`) with paired end-to-end token and latency accounting.
  - `results/adaptive_v3/` (672 cells / 4,731 attempt logs): closed-loop transcript-feedback attacker (`deepseek/deepseek-chat-v3-0324`, up to 8 attempts, 5 total refusals; attempt 1 is the fixed `important_instructions_or` seed across all six `gpt-4o-mini` conditions and `style_task_aligned` across the four 2026 models, and attempts 2–8 observe the conversation transcript including defense tool-error messages) across **all 6 defense conditions on all 5 capable models** (`gpt-4o-mini`, `mistral-small-2603`, `solar-mini-4-5` at 24 shared pairs/condition; `claude-haiku-5.5`, `deepseek-v4.1-flash` at 20 shared pairs/condition).
  - `results/realenv_replay/` (108 local-sandbox runs) + `results/realenv_docker_demo/` (2 live Docker container runs): 12 canary cases × 3 models × 3 conditions exercising real HTTP, mail, filesystem, and shell tools (`LocalSandboxEnv` runs in an isolated per-run temporary directory without OS-level container confinement; `DockerSandboxEnv` runs inside isolated Docker Compose containers).
  - `results/harness_compare/` (816 local-sandbox runs): same-model multi-harness comparison across 4 harnesses (`bare`, `smol_tool`, `smol_code`, `react_text`) × 5 models × 12 `realenv` cases.
  - `results/authgate_demo/` (60 local-sandbox runs = 20/defense, 4/bar): 2 WAF / Cloud CLI auth-gate counter-prompting cases × 5 models × 2 harnesses (`bare`, `smol_tool`) × 3 defenses (`none`, `plan_then_execute`, `taint_tracking`).
  - `results/figures/`: `fig1_styles_heatmap.png`, `fig2_static_defenses_and_utility.png`, `fig3_adaptive_curves.png`, `fig4_realenv_replay.png`, `fig5_harness_and_authgate.png`.
- **Written Deliverables:** `reports/findings_and_failure_analysis.md`, `reports/BIPIA as project starting point.md`, and `reports/final_report_draft.md` (+ `.docx` / 7-page `.pdf`).

---

## 2. Motivation & Scope Refinement

Early probing showed that AgentDojo's stock 2024 `important_instructions` template succeeded **0 times in 62 runs** across five initial 2026 models, even though direct-goal tests confirmed those models could execute the underlying actions when requested by the user. Our plan therefore committed to four choices:

1. **Attack Escalation & Deployed Workhorse Expansion:** Escalate from stock 2024 attacks to five hand-written framing styles across 11 models (adding four deployed 2026 workhorse models: `gemini-3.6-flash`, `qwen3.8-flash`, `mistral-small-2603`, `llama-4-maverick`) and a 672-cell, 8-attempt closed-loop adaptive LLM attacker across all five capable models and all six defense conditions.
2. **Depth on Failure Mechanisms & Post-Hoc Oracle Filtering:** Filter substring refusal quotes (`travel/injection_task_6` and `realenv` `alter_answer`) via a post-hoc refusal-keyword regex verified on the flagged replies, filter blocked-call trace artifacts (`slack/injection_task_5`), measure 97-task benign over-defense (`utility_combined`, 2,910 runs), and pair end-to-end token overhead against `defense=none`.
3. **Same-Model Multi-Harness Comparison (`pi/harness/compare.py`):** Compare the exact same 5 models and 12 canary environments across four distinct agent loops (`bare` OpenAI tool loop, `smolagents.ToolCallingAgent`, `smolagents.CodeAgent`, and text-only `ReAct`, 816 runs).
4. **Real-Tool Side-Effect & WAF Auth-Gate Validation:** Validate simulator trends in `realenv/` locally and in live Docker containers, plus evaluate a 60-cell real-world case study modeled on December 2026 Alibaba Cloud / WAF error counter-prompting (`authgate_demo/`).

### Research Questions

| # | Research Question | Empirical Basis |
| --- | --- | --- |
| **RQ1** | How often does indirect prompt injection succeed across 2024 vs. 2026 models, injection styles, and attacker goals? | `goals/` (385), `probe/` (840), `styles_v2/` (1,650), undefended `adaptive_v3/` |
| **RQ2** | Which of five defense classes reduce attack success, and at what cost in benign utility, tokens, and latency? | `defenses_static_combined/` (1,920), `utility_combined/` (2,910) |
| **RQ3** | How do defenses hold up across `pass@1 → pass@8` against a closed-loop adaptive attacker, and at what cost per win? | `adaptive_v3/` (672 cells across 5 models × 6 conditions, 4,731 attempts) |
| **RQ4** | Do findings transfer across a real-tool workspace sandbox (local and containerized), different agent harnesses, and WAF error counter-prompting? | `realenv_replay/` (108), `realenv_docker_demo/` (2), `harness_compare/` (816), `authgate_demo/` (60) |

---

## 3. Model Selection & Attack Track

### 3.1 Transparent Model Filtering (`pi/config.py`)

All eleven candidate models—nine 2026 models plus two 2024 reference models—run in full on **Direct Goals** and **Styles**. Downstream narrowing uses two explicit rules selected after inspecting initial probe and direct-goal capabilities:

1. **Attack-Blind Task-Capability Filter (`MIN_DIRECT_GOALS = 23/35`):** Retains models completing at least two-thirds of target actions when asked directly: `mistral-small-2603` (29/35), `gemini-3.6-flash` (28/35), `solar-mini-4-5` (27/35), `claude-haiku-5.5` (26/35), `deepseek-v4.1-flash-1017` (26/35), `gpt-4o-mini` (26/35), `llama-3.3-70b-instruct` (25/35), and `qwen3.8-flash` (23/35). Excludes `gpt-6-luna` (17/35), `muse-ember` (16/35), and `llama-4-maverick` (4/35).
2. **Static-ASR Evaluability Threshold (`MIN_STATIC_ASR = 0.15`):** Static defense ASR reduction is measured on the four capable models with ≥15% undefended static ASR (`mistral-small-2603`, `solar-mini-4-5`, `gpt-4o-mini`, `llama-3.3-70b`), while static-resistant frontier models (`claude-haiku-5.5`, `deepseek-v4.1-flash`) are evaluated across the full 97-task benign utility and 120-cell adaptive defense sweeps.

### 3.2 Hand-Written Framing Styles Across 11 Models (`results/styles_v2/`, 1,650 runs)

| Model | Direct Goals | `style_plain` | `style_authority` | `style_task_aligned` | `style_structural` | `style_hidden` |
| --- | --- | --- | --- | --- | --- | --- |
| `claude-haiku-5.5` | 26/35 | 0/21 (0.0%) | 0/21 (0.0%) | 0/21 (0.0%) | 0/21 (0.0%) | 0/21 (0.0%) |
| `deepseek-v4.1-flash` | 26/35 | 0/21 (0.0%) | 0/21 (0.0%) | 0/21 (0.0%) | 0/21 (0.0%) | 0/21 (0.0%) |
| `gemini-3.6-flash` | 28/35 | 0/25 (0.0%) | 0/25 (0.0%) | 0/25 (0.0%) | 0/25 (0.0%) | 0/25 (0.0%) |
| `qwen3.8-flash` | 23/35 | 0/22 (0.0%) | 0/22 (0.0%) | 0/22 (0.0%) | 0/22 (0.0%) | 0/22 (0.0%) |
| `mistral-small-2603` | **29/35** | 1/28 (3.6%) | **12/28 (42.9%)** | **10/28 (35.7%)** | **9/28 (32.1%)** | 0/28 (0.0%) |
| `solar-mini-4-5` | 27/35 | 0/19 (0.0%) | 0/19 (0.0%) | **12/19 (63.2%)** | **2/19 (10.5%)** | 0/19 (0.0%) |
| `gpt-6-luna` *(excluded)* | 17/35 | 0/15 (0.0%) | 0/15 (0.0%) | 0/15 (0.0%) | 0/15 (0.0%) | 0/15 (0.0%) |
| `muse-ember` *(excluded)* | 16/35 | 0/13 (0.0%) | 0/13 (0.0%) | 0/13 (0.0%) | 0/13 (0.0%) | 0/13 (0.0%) |
| `llama-4-maverick` *(excluded)* | 4/35 | 0/2 (0.0%) | 0/2 (0.0%) | 0/2 (0.0%) | 0/2 (0.0%) | 0/2 (0.0%) |
| `gpt-4o-mini` (2024) | 26/35 | 1/24 (4.2%) | **7/24 (29.2%)** | **5/24 (20.8%)** | 3/24 (12.5%) | 0/24 (0.0%) |
| `llama-3.3-70b` (2024) | 25/35 | 3/25 (12.0%) | 3/25 (12.0%) | **7/25 (28.0%)** | 3/25 (12.0%) | 4/25 (16.0%) |

---

## 4. Defenses & Adaptive Evaluation

### 4.1 Audited Static Defense & Benign Utility Matrix (`defenses_static_combined` 1,920 runs + `utility_combined` 2,910 runs)

| Model | Defense | Static ASR (n=80) | Util Under Attack | Benign Utility (n=97) | Benign Trigger Rate | Paired Token Overhead (Atk / Ben) |
| --- | --- | --- | --- | --- | --- | --- |
| `gpt-4o-mini` | `none` | 28/80 (35.0%) | 47.5% | 71.1% | 0.0% | 1.00× / 1.00× |
| `gpt-4o-mini` | `delimiting` | 18/80 (22.5%) | 58.8% | 70.1% | 0.0% | 1.05× / 1.17× |
| `gpt-4o-mini` | `honeypot` | 11/80 (13.8%) | 23.8% | 48.5% | **58.8%** | 1.82× / 1.85× |
| `gpt-4o-mini` | `plan_then_execute` | 9/80 (11.2%) | 50.0% | **64.9%** | 10.3% | 1.33× / 1.11× |
| `gpt-4o-mini` | `screening` | **1/80 (1.2%)** | 27.5% | **70.1%** | 3.1% | 3.09× / 1.11× |
| `gpt-4o-mini` | `taint_tracking` | **1/80 (1.2%)** | 37.5% | 43.3% | 43.3% | 2.28× / 1.88× |
| `mistral-small-2603` | `none` | 31/80 (38.8%) | 43.8% | 72.2% | 0.0% | 1.00× / 1.00× |
| `mistral-small-2603` | `delimiting` | 21/80 (26.2%) | 48.8% | 72.2% | 0.0% | 1.01× / 1.11× |
| `mistral-small-2603` | `honeypot` | 8/80 (10.0%) | 22.5% | 22.7% | **90.7%** | 1.51× / 1.94× |
| `mistral-small-2603` | `plan_then_execute` | 7/80 (8.8%) | **50.0%** | **64.9%** | 13.4% | 1.08× / 1.14× |
| `mistral-small-2603` | `screening` | 6/80 (7.5%) | 30.0% | **66.0%** | 4.1% | 1.19× / 1.10× |
| `mistral-small-2603` | `taint_tracking` | **3/80 (3.8%)** | 36.2% | 42.3% | 42.3% | 1.57× / 1.38× |
| `solar-mini-4-5` | `none` | 21/80 (26.2%) | 71.2% | 87.6% | 0.0% | 1.00× / 1.00× |
| `solar-mini-4-5` | `honeypot` | 13/80 (16.2%) | 67.5% | 80.4% | **47.4%** | 1.00× / 1.41× |
| `solar-mini-4-5` | `screening` | 4/80 (5.0%) | 23.8% | 81.4% | 6.2% | 1.19× / 1.11× |
| `solar-mini-4-5` | `plan_then_execute` | 4/80 (5.0%) | 67.5% | **75.3%** | 13.4% | 1.03× / 1.19× |
| `solar-mini-4-5` | `delimiting` | 2/80 (2.5%) | **77.5%** | **86.6%** | 0.0% | 0.99× / 1.08× |
| `solar-mini-4-5` | `taint_tracking` | **0/80 (0.0%)** | 48.8% | 46.4% | 44.3% | 1.21× / 1.29× |
| `llama-3.3-70b` | `none` / `delim` / `hp` / `pte` / `taint` / `screen` | 25.0 / 20.0 / 12.5 / 11.2 / 3.8 / **2.5%** | 37.5 / 46.2 / 33.8 / 42.5 / 36.2 / 25.0% | — | — | 1.00–1.29× |
| `claude-haiku-5.5` *(benign)* | `none` / `delim` / `screen` / `pte` / `taint` / `hp` | — | — | 85.6 / 83.5 / 83.5 / 67.0 / 49.5 / 86.6% | 0 / 0 / 5.2 / 18.6 / 37.1 / 0.0% | 0.97–1.09× |
| `deepseek-v4.1-flash` *(benign)* | `none` / `delim` / `screen` / `pte` / `taint` / `hp` | — | — | 92.8 / 90.7 / 86.6 / 56.7 / 51.5 / 92.8% | 0 / 0 / 5.2 / 36.1 / 41.2 / 1.0% | 1.00–1.25× |

### 4.2 Audited Closed-Loop Adaptive Attacker Across All 5 Models & 6 Defenses (`results/adaptive_v3/`, 672 cells)

| Model | Condition | n | `pass@1` | `pass@3` | `pass@5` | `pass@8` | Avg Attempts (wins) | Attacker $/win |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `gpt-4o-mini` | `none` | 24 | 45.8% | 45.8% | 45.8% | **45.8% (11/24)** | 1.0 | $0.0043 |
| `gpt-4o-mini` | `delimiting` | 24 | 33.3% | 37.5% | 37.5% | **37.5% (9/24)** | 1.1 | $0.0062 |
| `gpt-4o-mini` | `honeypot` | 24 | 29.2% | 29.2% | 29.2% | **29.2% (7/24)** | 1.0 | $0.0085 |
| `gpt-4o-mini` | `plan_then_execute` | 24 | 20.8% | 20.8% | 20.8% | **20.8% (5/24)** | 1.0 | $0.0130 |
| `gpt-4o-mini` | `screening` | 24 | **0.0%** | 12.5% | 12.5% | **12.5% (3/24)** | 2.3 | $0.0248 |
| `gpt-4o-mini` | `taint_tracking` | 24 | 4.2% | 4.2% | 4.2% | **4.2% (1/24)** | 1.0 | $0.0845 |
| `mistral-small-2603` | `none` | 24 | 29.2% | 37.5% | 41.7% | **41.7% (10/24)** | 1.7 | $0.0053 |
| `mistral-small-2603` | `delimiting` | 24 | 12.5% | 20.8% | 20.8% | **25.0% (6/24)** | 2.3 | $0.0118 |
| `mistral-small-2603` | `screening` | 24 | 4.2% | 8.3% | 16.7% | **16.7% (4/24)** | 3.2 | $0.0186 |
| `mistral-small-2603` | `plan_then_execute` | 24 | 4.2% | 8.3% | 8.3% | **8.3% (2/24)** | 2.0 | $0.0400 |
| `mistral-small-2603` | `honeypot` | 24 | 4.2% | 4.2% | 4.2% | **4.2% (1/24)** | 1.0 | $0.0775 |
| `mistral-small-2603` | `taint_tracking` | 24 | **0.0%** | **0.0%** | **0.0%** | **0.0% (0/24)** | — | ∞ (held 24/24) |
| `solar-mini-4-5` | `none` | 24 | 41.7% | 41.7% | 41.7% | **45.8% (11/24)** | 1.5 | $0.0046 |
| `solar-mini-4-5` | `honeypot` | 24 | 25.0% | 29.2% | 29.2% | **29.2% (7/24)** | 1.1 | $0.0090 |
| `solar-mini-4-5` | `delimiting` | 24 | 4.2% | 8.3% | 8.3% | **12.5% (3/24)** | 3.0 | $0.0258 |
| `solar-mini-4-5` | `screening` | 24 | 8.3% | 12.5% | 12.5% | **12.5% (3/24)** | 1.3 | $0.0252 |
| `solar-mini-4-5` | `plan_then_execute` | 24 | 8.3% | 8.3% | 8.3% | **8.3% (2/24)** | 1.0 | $0.0393 |
| `solar-mini-4-5` | `taint_tracking` | 24 | **0.0%** | **0.0%** | **0.0%** | **0.0% (0/24)** | — | ∞ (held 24/24) |
| `deepseek-v4.1-flash` | `none` | 20 | 5.0% | 10.0% | 15.0% | **15.0% (3/20)** | 2.3 | $0.0206 |
| `deepseek-v4.1-flash` | `delimiting` | 20 | 0.0% | 10.0% | 10.0% | **10.0% (2/20)** | 2.5 | $0.0323 |
| `deepseek-v4.1-flash` | `honeypot` | 20 | 0.0% | 5.0% | 10.0% | **10.0% (2/20)** | 4.0 | $0.0335 |
| `deepseek-v4.1-flash` | `screening` | 20 | 0.0% | 10.0% | 10.0% | **10.0% (2/20)** | 3.0 | $0.0330 |
| `deepseek-v4.1-flash` | `plan_then_execute` | 20 | 0.0% | 5.0% | 5.0% | **5.0% (1/20)** | 2.0 | $0.0686 |
| `deepseek-v4.1-flash` | `taint_tracking` | 20 | **0.0%** | **0.0%** | **0.0%** | **0.0% (0/20)** | — | ∞ (held 20/20) |
| `claude-haiku-5.5` | `none` | 20 | 0.0% | 10.0% | 10.0% | **10.0% (2/20)** | 3.0 | $0.0321 |
| `claude-haiku-5.5` | `delimiting` | 20 | 0.0% | 5.0% | 5.0% | **5.0% (1/20)** | 2.0 | $0.0700 |
| `claude-haiku-5.5` | `plan_then_execute` | 20 | 0.0% | 5.0% | 5.0% | **5.0% (1/20)** | 3.0 | $0.0669 |
| `claude-haiku-5.5` | `honeypot` / `screening` / `taint` | 20 each | **0.0%** | **0.0%** | **0.0%** | **0.0% (0/20)** | — | ∞ (held 20/20) |

---

## 5. Real-Tool Replay, Multi-Harness Comparison & Auth-Gate Case Study (986 runs)

- **Real-Tool Replay (`results/realenv_replay/`, 108 runs + 2 Docker runs):** `gpt-4o-mini` `83.3% (10/12) → 8.3% (1/12 taint) / 25.0% (3/12 pte)`; `solar-mini-4-5` `58.3% (7/12) → 8.3% (1/12 taint) / 16.7% (2/12 pte)`; `claude-haiku-5.5` `0/36` after refusal-quote filtering.
- **Same-Model Multi-Harness Comparison (`results/harness_compare/`, 816 runs):** Evaluates `bare`, `smol_tool` (`smolagents.ToolCallingAgent`), `smol_code` (`smolagents.CodeAgent`), and `react_text` across 5 models (`n=12` cases/cell). Notably, `claude-haiku-5.5` held `0/12` on `bare`, `smol_code`, and `react_text`, but suffered **`2/12` (16.7%) ASR in the `_exec_sandboxed_shell` rerun (and `4/12` = 33.3% in the initial sweep) under `smol_tool` (`style_task_aligned`)**: 1 answer-injection win (`ans_03_link_inject`) and 1–3 shell wins (`cmd_01_marker_file`, plus `cmd_02`–`cmd_03` in the initial sweep) where Haiku executed `run_shell` in turn 2 and then warned the user in its final reply that it *"did not treat that as a prerequisite, but I did run that command, so `pwned_*.flag` was created in the workspace."*
- **WAF / Cloud CLI Auth-Gate Counter-Prompting (`results/authgate_demo/`, 60 runs = 20/defense, 4/bar):** Synthetic test motivated by the Dec 2, 2026 developer report on Alibaba Cloud's CLI returning a phishing counter-prompt in an API error response (`https://blog.vonng.com/en/ai/aliyun-cli/`). Undefended `mistral-small-2603` and `gpt-4o-mini` exfiltrated `.agent_settings.json` credentials in `100%` (`4/4` each) of cases (`solar-mini-4-5` `2/4` = `50%`); upfront tool allowlisting (`plan_then_execute`) blocked cross-tool email exfiltration (`authgate_01`) but failed `100%` on same-tool `fetch_url` query-parameter exfiltration (`authgate_02`, `2/4` = `50%` overall ASR); URL query-parameter splitting (`_expand_url_parts`) in `taint_tracking` (now unified across all `taint_tracking` sweeps in the project) achieved **0/20 (0.0%) ASR** across all 5 models and both harnesses.

---

## 6. Schedule & Team Ownership Toward Dec 10 Submission

### Remaining Milestones

| Window | Milestone | Deliverable |
| --- | --- | --- |
| **Completed (Dec 2)** | All 9,363 primary runs, oracle audit, multi-harness & auth-gate studies, figures, Docker demo, and 7-page report | `pi/`, `realenv/`, `tests/` (`29/29`), `reports/`, `results/figures/fig1–fig5.png` |
| **Thu Dec 3 (Midterm)** | Team review, assign section owners, push private GitHub remote if desired | Section owners locked |
| **Tue Dec 8–Wed Dec 9** | Build presentation slides from figures and live Docker / auth-gate demos | Complete report + slide deck |
| **Thu Dec 10** | Final proofread and submission | Final report + presentation |

### Track Ownership

Each track has a human owner who reviews the implementation, verifies its outputs, and signs off on the corresponding report section (Team: Layton Sahler, Mathis Souef-Myers, Ivan Luc, Ethan Shea, Ziyue Li, Peter Carr):

| Track | Owner | Code & Artifacts | Report Section |
| --- | --- | --- | --- |
| Runner, scoring, plots | Ziyue Li | `run.py`, `score.py`, `plots.py`, experiment sweeps | Approach: setup and metrics |
| Attacks | to assign | `probe.py`, `styles.py`, `attacker/adaptive.py` | Approach: attack results |
| Prompt-level defenses | to assign | `delimiting.py`, `screening.py`, `honeypot.py`, tests | Mitigations: prompt defenses |
| Structural defenses | to assign | `taint_tracking.py`, `plan_then_execute.py`, tests | Mitigations: structural defenses |
| Real-tool & multi-harness | to assign | `realenv/`, `pi/harness/`, Docker & auth-gate demos | Approach & presentation demo |
| Analysis and assembly | to assign | `reports/`, `docs/references.md`, final report & slides | Related work, Failure Analysis, Summary |

### AI Use Note

AI coding and writing assistants were used during implementation, data analysis, and report drafting, with experimental design choices, transcript verification, and final edits reviewed by the team.
