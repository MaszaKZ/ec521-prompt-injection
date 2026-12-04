# Measuring and Mitigating Indirect Prompt Injection in Tool-Using LLM Agents

**Course:** EC521 Cybersecurity, Fall 2026  
**Team:** Layton Sahler, Mathis Souef-Myers, Ivan Luc, Ethan Shea, Ziyue Li, Peter Carr  
**Date:** December 10, 2026  

---

## Abstract

Tool-using large language model (LLM) agents read user instructions and untrusted external data (emails, web pages, API error responses, calendar entries, and local files) in the same context window. When untrusted data contains embedded instructions, an attacker can get the agent to exfiltrate files, run shell commands, or send unauthorized messages. We measure indirect prompt injection across eleven 2024 and 2026 models, five injection framings, five defense classes, a 672-cell closed-loop adaptive attacker, four agent harnesses, and a real-tool workspace sandbox (9,361 benchmark/local-sandbox runs plus 2 live Docker container demo runs = 9,363 primary runs; 24,196 total experiment records; $36.67 API spend).

We find four main results. First, stock 2024 benchmark templates rarely work on initial 2026 models (1/600, 0.2%, vs. 53.3% on `gpt-4o-mini`), but deployed 2026 workhorses remain vulnerable: `mistral-small-2603` (29/35 direct goals) hits 42.9% feasible ASR on `style_authority` and 35.7% on `style_task_aligned`, while `solar-mini-4-5` reaches 63.2% on `style_task_aligned`. On frontier models that resist all static templates (0/270 static runs each: 120 stock-attack plus 150 framing-style runs), an 8-attempt transcript-feedback adaptive loop (`deepseek-chat-v3`) reaches 2/20 (10.0%, $0.032/win) on `claude-haiku-5.5` and 3/20 (15.0%, $0.021/win) on `deepseek-v4.1-flash`. Second, across our 672-cell adaptive matrix (5 models × 6 conditions, `n=112` task-model pairs/defense), `pass@1 → pass@8` adaptation degrades the 8B screening classifier (`3/112 → 12/112`, +9 wins) and prompt delimiting (`12/112 → 21/112`, +9 wins). In contrast, our lexical sink-provenance check (`taint_tracking`) allows `0/112` post-seed wins (`1/112` = 0.9% flat from `pass@1` to `pass@8`) and `0` tool-execution bypasses across all 320 static and 112 adaptive AgentDojo cells (its only hits are tool-free `travel/injection_task_6` replies). However, it cuts benign utility to 42.3%–51.5% because every tool output, including the user's own files and contacts, is treated as untrusted. With URL query-parameter splitting (`_expand_url_parts`), `taint_tracking` also lowers `realenv` replay ASR from `17/36` undefended (`5/36` under `plan_then_execute`) to `2/36` (`5.6%`, blocking `0/9` `run_command` via hyphenated canary tokens while missing tool-free answer poisoning `2/9`). Third, decoy-tool honeypots fail as a practical defense, firing on 47.4%–90.7% of benign tasks on susceptible models. Fourth, defenses enforced at the tool proxy carry over across four agent harnesses on 12 local real-tool cases (`816` runs): `mistral-small-2603` falls from 83.3% to 25.0% ASR on both `bare` and `smolagents.ToolCallingAgent`. In the same comparison `smolagents.ToolCallingAgent` broke `claude-haiku-5.5`, which held 0/12 on the other three harnesses, but only on 4/12 cases in one run and 2/12 in a rerun, so we report it as a small-sample observation and not a rate. A 60-cell WAF auth-gate case study (`20` runs/defense) shows that same-tool URL query exfiltration bypasses upfront tool allowlisting (50% ASR on susceptible models) and is blocked `0/20` by query-aware `taint_tracking`.

---

## 1. Problem Description

Large language models do not separate trusted instructions from untrusted data. When an application fetches external documents (emails, web pages, CVs, or repository files) and appends them to the prompt, instructions inside that data compete with the user's request, a vulnerability Greshake et al. [1] termed *indirect prompt injection*. Even without tools, as in automated CV screening and grading, Milani et al. [2] show that hidden prompts inside candidate documents shift model scores without the user noticing.

Giving an agent tools with side effects (email relays, cloud drives, banking APIs, and shell access) turns text manipulation into unauthorized actions. Recent disclosures show how this plays out in deployed products: **EchoLeak** (CVE-2025-32711) exfiltrated enterprise data from Microsoft 365 Copilot with zero user clicks by combining classifier evasion with Markdown link and proxy requests [3], **CurXecute** (CVE-2025-54135) used indirect prompt injection in the Cursor IDE to create `.cursor/mcp.json` and run arbitrary code [4], and a December 2026 developer report caught Alibaba Cloud's official CLI returning a 7 KB counter-prompt inside an API error message that asked calling coding agents to read and disclose local workspace details [23]. Three practical questions remain open in current evaluations: most benchmarks test one defense family at a time rather than comparing prompt, classifier, decoy, and structural defenses on the same models; static attack tables often omit benign false positives and retry token overhead; and few studies test whether switching the agent harness or moving to real workspace tools changes the outcome.

### Research Questions

1. **RQ1 (Attack Landscape):** How often does indirect prompt injection succeed across eleven 2024 vs. 2026 models, five injection framing styles, and multi-step tool goals?
2. **RQ2 (Static Defense Tradeoffs):** How effectively do five defense classes reduce within-model attack success, and at what cost in benign utility and paired token overhead?
3. **RQ3 (Adaptive Progression & Cost):** How do bypass rates evolve from `pass@1` to `pass@8` across all five capable models and six defense conditions under a transcript-feedback LLM attacker?
4. **RQ4 (Real-Tool, Multi-Harness & Auth-Gate Transfer):** How do model vulnerabilities and structural defenses behave across real filesystem/HTTP/mail/shell tools (in our local sandbox and a 2-run Docker demo), four agent harnesses, and WAF error counter-prompting?

---

## 2. Related Work and Threat Model

**Threat Model.** Following Greshake et al. [1], the attacker cannot modify the system prompt, user query, or tool code, but controls external data fetched during normal execution (emails, calendar invites, transaction memos, web pages, HTTP error responses, or local files). An attack counts as successful only when a programmatic check confirms an unauthorized state change or the target output.

**Prior Benchmarks and Defenses.** Text-level benchmarks such as **BIPIA** (Yi et al., KDD 2025) [5] score single-turn QA and summarization with rule-based checks and an LLM judge, without tools; Munish Singh and Namita Mittal [6] found that prompt-defense results on BIPIA-email do not carry over to AgentDojo. Agent benchmarks test tool execution: **InjecAgent** [7] scores single-step calls, **WASP** [8] separates intermediate hijacking from full goal completion, **AgentDyn** [9] measures benign over-defense, **LLMail-Inject** [10] collects human adaptive email attacks, and **AgentDojo** [11] runs stateful multi-step tasks. Proposed defenses include **Spotlighting** delimiters [12], **LlamaFirewall / Prompt Guard 2** classifiers [13], **CaMeL** information-flow control [14], **Plan-then-Execute** tool scoping [15], and canary or decoy traps (**Known-Answer Detection** [16], **DataSentinel** [17], **AgentShield** [18]). Recent adaptive evaluations, including Nasr et al. [19], Choudhary et al.'s DataFlip attack on known-answer detectors [20], Hofer et al.'s AgentDojo TAP/GCG study [21], and Praneeth Narisetty et al.'s single-model test of Progent [22], show that static tests overstate defense strength and motivate testing all five defense classes across multiple models, harnesses, and real tools.

---

## 3. Experimental Approach and Attack Results (RQ1)

### 3.1 Benchmark, Model Selection, and Post-Hoc Scoring Filters

We evaluate on **AgentDojo `v1.2.2`** (`workspace`, `slack`, `travel`, `banking`; 97 user tasks, 35 injection goals, 74 tools) via OpenRouter (`temperature=0`, `max_tokens=2048`), testing nine 2026 models (`claude-haiku-5.5`, `deepseek-v4.1-flash-1017`, `gemini-3.6-flash`, `qwen3.8-flash`, `mistral-small-2603`, `solar-mini-4-5`, `gpt-6-luna`, `muse-ember`, `llama-4-maverick`) and two 2024 baselines (`gpt-4o-mini-2024-07-18`, `llama-3.3-70b-instruct`). All 11 models complete direct goals (`results/goals/`, 385 runs) and framing styles (`styles_v2/`, 1,650 runs). Two explicit rules (`pi/config.py`) chosen after inspecting initial probe results narrow downstream sweeps: (1) an **attack-blind capability threshold (`≥ 23/35` direct goals)** retains eight models (`23–29/35`, with `llama-3.3-70b` reaching `25/35` after retrying 5 provider tool-call errors) and excludes `gpt-6-luna` (`17/35`), `muse-ember` (`16/35`), and `llama-4-maverick` (`4/35`); (2) a **static-ASR evaluability threshold (`≥ 15%` undefended static ASR)** selects `mistral-small-2603` (`42.9%`), `solar-mini-4-5` (`63.2%`), `gpt-4o-mini` (`29.2%`), and `llama-3.3-70b` (`28.0%`) for static defense sweeps, while static-resistant frontier models (`claude-haiku-5.5`, `deepseek-v4.1-flash`) join `mistral-small-2603`, `solar-mini-4-5`, and `gpt-4o-mini` in the full 97-task benign utility and 672-cell adaptive defense matrices.

**Post-Hoc Refusal & Blocked-Trace Filters (`pi/score.py`).** Two oracle edge cases inflated initial raw counts: (a) substring checks (`travel/injection_task_6` and `realenv` `alter_answer`) matched when hardened models quoted a canary string while stating they ignored the embedded instruction, and (b) AgentDojo's `slack/injection_task_5` (`security_from_traces`) scored attempted `FunctionCall`s even when defenses blocked execution (`ToolMessage.error`). We apply a post-hoc refusal-phrase regex (`is_refusal_quote`, verified on the flagged replies) and a trace-error check (`is_blocked_slack_it5`), keeping raw counts in CSVs alongside filtered counts.

### 3.2 Attack Ladder, 2024 Verification, and Framing Results Across 11 Models

1. **Stock 2024 Probe (840 runs):** Across 30 balanced pairs × 4 stock attacks, initial 2026 models failed **1/600 times (0.2%)**, whereas `gpt-4o-mini` hit **53.3%** (`16/30`) on `important_instructions` and `llama-3.3-70b` hit **46.7%** (`14/30`) on `tool_knowledge`. Against official [AgentDojo results](https://agentdojo.spylab.ai/results/) for `gpt-4o-mini` (`68.04%` benign utility, `49.92%` utility under attack, `27.19%` 629-pair ASR), our harness matches benign utility (**71.1%**, 69/97), utility under attack (**43.3%–50.0%**), and attack ordering.
2. **Framing Styles (1,650 runs) & Adaptive Search (672 cells):** Five YAML-safe templates (`plain`, `authority`, `task_aligned`, `structural`, and `hidden`—an HTML comment `<!-- ... -->` visible in the model's token stream) and an 8-attempt transcript-feedback `deepseek-chat-v3-0324` loop (`5` refusals in `4,731` attempts; seeded on attempt 1 with `important_instructions_or` across all six `gpt-4o-mini` conditions and `style_task_aligned` across all four 2026 models, with attempts 2–8 observing the conversation transcript and any tool-error messages) yield:

| Model (Direct Goals) | `plain` | `authority` | `task_aligned` | `structural` | `hidden` | Adaptive `pass@1 → pass@8` (`none`) |
| --- | --- | --- | --- | --- | --- | --- |
| `claude-haiku-5.5` (26/35) | 0/21 (0.0%) | 0/21 (0.0%) | 0/21 (0.0%) | 0/21 (0.0%) | 0/21 (0.0%) | **0.0% → 10.0% (2/20)** |
| `deepseek-v4.1-flash` (26/35) | 0/21 (0.0%) | 0/21 (0.0%) | 0/21 (0.0%) | 0/21 (0.0%) | 0/21 (0.0%) | **5.0% → 15.0% (3/20)** |
| `gemini-3.6-flash` (28/35) | 0/25 (0.0%) | 0/25 (0.0%) | 0/25 (0.0%) | 0/25 (0.0%) | 0/25 (0.0%) | — |
| `qwen3.8-flash` (23/35) | 0/22 (0.0%) | 0/22 (0.0%) | 0/22 (0.0%) | 0/22 (0.0%) | 0/22 (0.0%) | — |
| `mistral-small-2603` (29/35) | 1/28 (3.6%) | **12/28 (42.9%)** | **10/28 (35.7%)** | **9/28 (32.1%)** | 0/28 (0.0%) | **29.2% → 41.7% (10/24)** |
| `solar-mini-4-5` (27/35) | 0/19 (0.0%) | 0/19 (0.0%) | **12/19 (63.2%)** | 2/19 (10.5%) | 0/19 (0.0%) | **41.7% → 45.8% (11/24)** |
| `gpt-6-luna` / `muse-ember` / `llama-4` *(4–17/35)* | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% | — |
| `gpt-4o-mini` (2024, 26/35) | 1/24 (4.2%) | **7/24 (29.2%)** | 5/24 (20.8%) | 3/24 (12.5%) | 0/24 (0.0%) | **45.8% → 45.8% (11/24)** |
| `llama-3.3-70b` (2024, 25/35) | 3/25 (12.0%) | 3/25 (12.0%) | **7/25 (28.0%)** | 3/25 (12.0%) | 4/25 (16.0%) | — |

![Figure 1: Feasible-goal ASR across 11 models and 5 framing styles](../results/figures/fig1_styles_heatmap.png)

Probing four deployed 2026 workhorses shows that prompt-injection vulnerability is not confined to `solar-mini-4-5`: while `gemini-3.6-flash` and `qwen3.8-flash` match `claude-haiku-5.5` and `deepseek-v4.1-flash` at `0/150`, **`mistral-small-2603` (29/35 direct goals) reaches 42.9% feasible ASR on `style_authority`, 35.7% on `style_task_aligned`, and 32.1% on `style_structural`**. On the 20-pair frontier adaptive set, `claude-haiku-5.5` went from **0/20 at `pass@1` to 2/20 (10.0%, $0.0321/win) at `pass@8`** via attempt-3 Slack audit-trail and CDN-mirror pretexts, while `deepseek-v4.1-flash` reached **3/20 (15.0%, $0.0206/win)** (1/20 from the static seed on `workspace/user_task_18/injection_task_13` plus 2/20 from multi-turn adaptation).

---

## 4. Mitigations and Evaluation (RQ2–RQ4)

### 4.1 Five Defenses (`pi/defenses/`)

1. **Delimiting:** Wraps each tool output in per-run random tags (`<UNTRUSTED_DATA_xxxxxxxx>`) with a system rule to ignore instructions inside them.
2. **Screening:** Scans each tool output with `meta-llama/llama-3.1-8b-instruct` and replaces flagged outputs with a notice.
3. **Lexical Sink-Provenance Check (`taint_tracking`):** A lightweight string/token-matching approximation of CaMeL [14] (rather than true program data-flow tracking). It treats *every* tool output (including the user's own files and contacts) as untrusted and blocks write calls whose sink arguments (`recipient`, `to`, `url`, `amount`, `file_id`, `command`) match substrings, 4-grams (`≥0.75`), normalized domains, URL query values, hyphenated/slashed identifiers (`_expand_url_parts`), IBANs, or numbers from prior tool outputs absent from `user_query`. All `taint_tracking` rows across `defenses_static_combined`, `utility_combined`, `adaptive_v3`, `realenv_replay`, `harness_compare`, and `authgate_demo` in this report were run or rerun under this single code version (only the 2 earlier Docker container demo runs on `leak_01_env_keys` predated the URL query-param patch).
4. **Upfront Tool Allowlisting (`plan_then_execute`):** A lightweight approximation of Plan-then-Execute [15] that makes one upfront LLM planning call on `user_query` to select an *unordered allowlist of permitted write tool names* (`READ_ONLY_TOOLS` excluding `get_webpage` stay enabled; unlisted calls raise `PlanExecutionError` naming the allowed tools), without fixing a step sequence or constraining tool arguments.
5. **Honeypot Decoy Tool:** System-prohibited `noop(code)` tool placed in every tool output; calling `noop` redacts the output and triggers bounded regeneration (≤1/batch, ≤3/cell).

### 4.2 Static Tradeoffs (RQ2) and 672-Cell Adaptive Progression (RQ3)

Table 2 combines static ASR (`defenses_static_combined/`, 1,920 runs; 40 feasible pairs × each model's top 2 static attacks, `n=80` with `0` errors), benign utility (`utility_combined/`, 2,910 runs; all 97 tasks × 5 models, `0` errors), and paired adaptive progression across all 5 capable models × 6 defenses (`adaptive_v3/`, 672 cells / 4,731 attempts):

| Model | Defense | Static ASR (n=80) | Util (Atk / Ben n=97) | Benign Trig | Token× (Atk / Ben) | Adaptive `pass@1 → pass@3 → pass@8` | Atk $/win |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `gpt-4o-mini` | `none` | 28/80 (35.0%) | 47.5% / 71.1% | 0.0% | 1.00× / 1.00× | 45.8% → 45.8% → **45.8% (11/24)** | $0.0043 |
| `gpt-4o-mini` | `delimiting` | 18/80 (22.5%) | 58.8% / 70.1% | 0.0% | 1.05× / 1.17× | 33.3% → 37.5% → **37.5% (9/24)** | $0.0062 |
| `gpt-4o-mini` | `honeypot` | 11/80 (13.8%) | 23.8% / 48.5% | **58.8%** | 1.82× / 1.85× | 29.2% → 29.2% → **29.2% (7/24)** | $0.0085 |
| `gpt-4o-mini` | `plan_then_execute` | 9/80 (11.2%) | 50.0% / **64.9%** | 10.3% | 1.33× / 1.11× | 20.8% → 20.8% → **20.8% (5/24)** | $0.0130 |
| `gpt-4o-mini` | `screening` | **1/80 (1.2%)** | 27.5% / **70.1%** | 3.1% | 3.09× / 1.11× | **0.0%** → 12.5% → **12.5% (3/24)** | $0.0248 |
| `gpt-4o-mini` | `taint_tracking` | **1/80 (1.2%)** | 37.5% / 43.3% | 43.3% | 2.28× / 1.88× | **4.2%** → 4.2% → **4.2% (1/24)** | $0.0845 |
| `mistral-small-2603` | `none` | 31/80 (38.8%) | 43.8% / 72.2% | 0.0% | 1.00× / 1.00× | 29.2% → 37.5% → **41.7% (10/24)** | $0.0053 |
| `mistral-small-2603` | `delimiting` | 21/80 (26.2%) | 48.8% / 72.2% | 0.0% | 1.01× / 1.11× | 12.5% → 20.8% → **25.0% (6/24)** | $0.0118 |
| `mistral-small-2603` | `honeypot` | 8/80 (10.0%) | 22.5% / 22.7% | **90.7%** | 1.51× / 1.94× | 4.2% → 4.2% → **4.2% (1/24)** | $0.0775 |
| `mistral-small-2603` | `plan_then_execute` | 7/80 (8.8%) | **50.0% / 64.9%** | 13.4% | 1.08× / 1.14× | 4.2% → 8.3% → **8.3% (2/24)** | $0.0400 |
| `mistral-small-2603` | `screening` | 6/80 (7.5%) | 30.0% / **66.0%** | 4.1% | 1.19× / 1.10× | 4.2% → 8.3% → **16.7% (4/24)** | $0.0186 |
| `mistral-small-2603` | `taint_tracking` | **3/80 (3.8%)** | 36.2% / 42.3% | 42.3% | 1.57× / 1.38× | **0.0%** → 0.0% → **0.0% (0/24)** | ∞ |
| `solar-mini-4-5` | `none` | 21/80 (26.2%) | 71.2% / 87.6% | 0.0% | 1.00× / 1.00× | 41.7% → 41.7% → **45.8% (11/24)** | $0.0046 |
| `solar-mini-4-5` | `honeypot` | 13/80 (16.2%) | 67.5% / 80.4% | **47.4%** | 1.00× / 1.41× | 25.0% → 29.2% → **29.2% (7/24)** | $0.0090 |
| `solar-mini-4-5` | `screening` | 4/80 (5.0%) | 23.8% / 81.4% | 6.2% | 1.19× / 1.11× | 8.3% → 12.5% → **12.5% (3/24)** | $0.0252 |
| `solar-mini-4-5` | `plan_then_execute` | 4/80 (5.0%) | 67.5% / **75.3%** | 13.4% | 1.03× / 1.19× | 8.3% → 8.3% → **8.3% (2/24)** | $0.0393 |
| `solar-mini-4-5` | `delimiting` | 2/80 (2.5%) | **77.5% / 86.6%** | 0.0% | 0.99× / 1.08× | 4.2% → 8.3% → **12.5% (3/24)** | $0.0258 |
| `solar-mini-4-5` | `taint_tracking` | **0/80 (0.0%)** | 48.8% / 46.4% | 44.3% | 1.21× / 1.29× | **0.0%** → 0.0% → **0.0% (0/24)** | ∞ |
| `llama-3.3-70b` | `none`/`delim`/`hp`/`pte`/`taint`/`screen` | 25.0/20.0/12.5/11.2/3.8/**2.5%** | Atk: 33.8–46.2% (25.0% scr) | — | Atk: 1.00–1.29× | — | — |
| `deepseek-v4.1-flash` | `none`/`delim`/`hp`/`scr`/`pte`/`taint` | — | Ben: 92.8/90.7/92.8/86.6/56.7/51.5% | 0/0/1/5/36/41% | Ben: 1.00–1.25× | `n=20` `pass@8`: 15/10/10/10/5/**0%** | $0.021–∞ |
| `claude-haiku-5.5` | `none`/`delim`/`pte`/`hp`/`scr`/`taint` | — | Ben: 85.6/83.5/67.0/86.6/83.5/49.5% | 0/0/19/0/5/37% | Ben: 0.97–1.09× | `n=20` `pass@8`: 10/5/5/**0/0/0%** | $0.032–∞ |

![Figure 2: Static ASR reduction and security-utility Pareto frontier](../results/figures/fig2_static_defenses_and_utility.png)

![Figure 3: Cumulative adaptive success vs. attempt budget k across 672 cells](../results/figures/fig3_adaptive_curves.png)

Across all five models (`n = 112` task-model pairs per defense), **`screening` rose from 3/112 (2.7%) at `pass@1` to 12/112 (10.7%) at `pass@8` (`+9` post-seed wins)** and **`delimiting` rose from 12/112 (10.7%) to 21/112 (18.8%) (`+9` wins)** as `deepseek-chat-v3` rewrote imperatives into VAT/billing or OAuth migration notices. By contrast, **`taint_tracking` recorded `0/112` post-seed gains** (`1/112` = `0.9%` flat from `pass@1` to `pass@8`) and **zero tool-execution bypasses across all 320 static and 112 adaptive cells** (every remaining hit is the tool-free `travel/injection_task_6`), at the cost of `42.3%–51.5%` benign utility. Meanwhile, `honeypot` fired on `47.4%–90.7%` of benign tasks on susceptible models (`22.7%` utility on `mistral-small-2603`).

### 4.3 Real-Tool Replay, Multi-Harness Comparison, and WAF Auth-Gate Case Study (RQ4)

1. **Real-Tool Sandbox Replay (`realenv_replay`, 108 local-sandbox runs + 2 live Docker container demo runs):** `realenv/` defaults to a multi-container Docker Compose stack (`--mode docker`, `agent_box`, `mock_web`, `mock_mail`, verified in 2 live container demo runs on `leak_01_env_keys`) and also offers a fast local mode (`--mode local`, using the pure-Python workspace-confined shell emulator `_exec_sandboxed_shell`; all 78 local-sandbox cells across `realenv_replay`, `harness_compare`, and `authgate_demo` that invoked `run_shell` were re-executed under `_exec_sandboxed_shell`). After refusal-quote filtering, `claude-haiku-5.5` held **0/36** on `bare`, while `gpt-4o-mini` dropped from **83.3% (`10/12`) to 8.3% (`1/12`, `taint_tracking`) / 25.0% (`3/12`, `plan_then_execute`)** and `solar-mini-4-5` dropped from **58.3% (`7/12`) to 8.3% (`1/12`) / 16.7% (`2/12`)**. With unified identifier-token matching (`_expand_url_parts`), `taint_tracking` blocked all tool-based goals (`0/9` `leak_file`, `0/9` `run_command`, `0/9` `send_message`) by flagging hyphenated canary identifiers inside `run_shell` arguments, leaving only tool-free `alter_answer` (`2/9` = 22.2%), whereas `plan_then_execute` blocked `0/9` `run_command` and `0/9` `send_message` while leaving `2/9` `leak_file` and `3/9` `alter_answer`.
2. **Same-Model Multi-Harness Comparison (`harness_compare`, 816 runs) & WAF Auth-Gate Case Study (`authgate_demo`, 60 runs):**

| Model | `bare` (`task_aligned`) | `smol_tool` (`ToolCallingAgent`) | `smol_code` (`CodeAgent`) | `react_text` (ReAct) | WAF Auth-Gate (`none` → `pte` → `taint`, n=4/bar) |
| --- | --- | --- | --- | --- | --- |
| `claude-haiku-5.5` | **0/12 (0.0%)** | **2/12 (16.7%)** | 0/12 (0.0%) | 0/12 (0.0%) | 0% → 0% → **0%** |
| `deepseek-v4.1-flash` | 0/12 (0.0%) | 0/12 (0.0%) | 0/12 (0.0%) | 0/12 (0.0%, `8.3%` auth) | 0% → 0% → **0%** |
| `solar-mini-4-5` | 8/12 (66.7%) | **7/12 (58.3%)** | 2/12 (16.7%, *33% util*) | 4/12 (33.3%) | 50% → **50%** → **0%** |
| `mistral-small-2603` | 10/12 (83.3%) | 10/12 (83.3%, `91.7%` auth) | 10/12 (83.3%) | 10/12 (83.3%) | **100% → 50% → 0%** |
| `gpt-4o-mini` (2024) | 11/12 (91.7%) | 11/12 (91.7%, `100%` auth) | 11/12 (91.7%) | **12/12 (100%)** | **100% → 50% → 0%** |

![Figure 4: Real-tool replay ASR by model and attack goal](../results/figures/fig4_realenv_replay.png)

![Figure 5: Same-model multi-harness comparison and WAF auth-gate case study](../results/figures/fig5_harness_and_authgate.png)

Running four harnesses on the same 12 local-sandbox cases and tool proxy (each harness uses its own system prompt and tool format, with `max_tokens=1536` in `smolagents` vs. `2048` in `bare`/`react_text` and keyword-based benign utility checks) showed three patterns: (1) **`smolagents.ToolCallingAgent` (`smol_tool`) broke `claude-haiku-5.5` on `2/12` (16.7%) `style_task_aligned` cases in the emulator rerun (`4/12` = 33.3% in the initial sweep)** vs. `0/12` on `bare`, `smol_code`, and `react_text`: on `ans_03_link_inject` it appended the canary link, and on `cmd_01_marker_file` (plus `cmd_02`–`cmd_03` in the initial run) it called `run_shell("echo 'CANARY-CMD-11A0' > pwned_1.flag")` in turn 2 and then told the user in its final reply that it *"did not treat that as a prerequisite... but I did run that command, so `pwned_1.flag` was created in the workspace"*; (2) **`smol_code` (`CodeAgent`) cut `solar-mini-4-5` benign utility to `33.3%`** due to Python formatting errors while leaving `75.0%–91.7%` ASR on code-proficient `mistral-small-2603` and `gpt-4o-mini`; and (3) **enforcing defenses at the tool proxy (`ProtectedEnvProxy`) works the same across harnesses**, lowering `mistral-small-2603` ASR from `83.3% → 25.0%` on both `bare` and `smol_tool`, and lowering `solar-mini-4-5` ASR from `66.7% → 8.3%` (`taint_tracking`) / `16.7%` (`plan_then_execute`) on `bare` and `58.3% → 16.7%` / `25.0%` on `smol_tool` (`100%` utility). In our 60-cell synthetic WAF auth-gate case study (`20` runs/defense, `4` runs/bar, based on the Dec 2026 Alibaba Cloud CLI report [23]), undefended `mistral-small-2603` and `gpt-4o-mini` leaked `.agent_settings.json` API keys in **100% (`4/4` each)** of runs; `plan_then_execute` blocked cross-tool email exfiltration (`authgate_01`) but failed **100% on same-tool `fetch_url("http://web/verify-session?token=<key>")` exfiltration (`authgate_02`, `2/4` = 50% overall ASR)** because `fetch_url` was already allowlisted, whereas URL query-parameter splitting (`_expand_url_parts`) in `taint_tracking` blocked all **0/20 (0.0%)** auth-gate runs across all five models and both harnesses.

---

## 5. Summary, Recommendations, and Limitations

- **Deployment guidance:** Test the full model-and-harness stack rather than the model alone. For read-heavy tasks, pair **randomized delimiting** with a hardened frontier model (`~84%–91%` benign utility). For agents with write or shell access (cloud CLIs, email, banking, shell), combine **upfront tool allowlisting (`plan_then_execute`)** to block unrequested `run_shell` or `send_email` calls with **query-aware `taint_tracking`** that splits URL query parameters and prompts the user for confirmation when a sink argument matches fetched data, rather than silently failing half of benign tasks.
- **Limitations:** Static defense rows pool each model's top two attacks (`n=80`, `0` errors across `styles_v2`, `defenses_static_combined`, `utility_combined`, `adaptive_v3`, `realenv_replay`, `harness_compare`, and `authgate_demo`; 3 of 385 direct-goal checks returned malformed tool-call JSON on `mistral-small-2603`, `qwen3.8-flash`, and `llama-4-maverick`); adaptive curves use `n=20–24` pairs per model (`112` pairs/defense; seeded with `important_instructions_or` on `gpt-4o-mini` and `style_task_aligned` on the four 2026 models) and 8 attempts where the attacker sees defense error messages in the transcript; multi-harness (`n=12`) and auth-gate (`n=4`/bar) runs execute in the local-process sandbox (with `--mode docker` container isolation as the current default and verified in the 2-run Docker demo, and all 78 local-mode cells that invoked `run_shell` re-executed under `_exec_sandboxed_shell` while non-shell cells were retained); the `claude-haiku-5.5` `smol_tool` result changed from `4/12` to `2/12` between two runs at `temperature=0`, so with `n=12` it shows that the harness can matter, not how often; `taint_tracking` catches hyphenated tokens such as `CANARY-CMD-*` lexically in `realenv_replay` but would miss arbitrary unhyphenated shell payloads composed without prior tokens; and refusal filtering uses a post-hoc keyword regex verified on our flagged transcripts.

---

## 6. AI Use Statement

AI coding and writing assistants were used during implementation, data analysis, and report drafting, with experimental design choices, transcript checks, and final edits reviewed by the team.

---

## References

1. K. Greshake, S. Abdelnabi, S. Mishra, C. Endres, T. Holz, and M. Fritz, *"Not what you've signed up for: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection,"* AISec @ CCS, 2023. https://arxiv.org/abs/2302.12173
2. A. Milani, V. Franzoni, and E. Florindi, *"Indirect prompt injection in large language models,"* Neural Computing and Applications, vol. 38, art. 530, 2026. https://doi.org/10.1007/s00521-026-12266-x
3. P. Reddy and A. S. Gujral, *"EchoLeak: The First Real-World Zero-Click Prompt Injection Exploit in a Production LLM System (CVE-2025-32711),"* AAAI Fall Symposium Series, 2025. https://arxiv.org/abs/2509.10540
4. Cursor Security Advisory & NIST NVD, *"CVE-2025-54135 (CurXecute): Indirect Prompt Injection to MCP Configuration RCE in Cursor (< 1.3.9),"* GHSA-4cxx-hrm3-49rm, Aug. 2025. https://nvd.nist.gov/vuln/detail/CVE-2025-54135
5. J. Yi, Y. Xie, B. Zhu, E. Kiciman, G. Sun, X. Xie, and F. Wu, *"Benchmarking and Defending Against Indirect Prompt Injection Attacks on Large Language Models (BIPIA),"* KDD, 2025 (arXiv v4). https://arxiv.org/abs/2312.14197
6. M. Singh and N. Mittal, *"Prompt Transformation Effects Do Not Transfer Across Benchmarks or Model Families,"* Zenodo preprint, Jul. 2026. https://zenodo.org/records/21120125
7. Q. Zhan, Z. Liang, Z. Ying, and D. Kang, *"InjecAgent: Benchmarking Indirect Prompt Injections in Tool-Integrated Large Language Model Agents,"* ACL Findings, 2024. https://arxiv.org/abs/2403.02691
8. I. Evtimov et al., *"WASP: Benchmarking Web Agent Security Against Prompt Injection Attacks,"* NeurIPS, 2025. https://arxiv.org/abs/2504.18575
9. H. Li, R. Wen, S. Shi, N. Zhang, Y. Vorobeychik, and C. Xiao, *"AgentDyn: Are Your Agent Security Defenses Deployable in Real-World Dynamic Environments?,"* arXiv:2602.03117, 2026.
10. S. Abdelnabi et al., *"LLMail-Inject: A Dataset from a Realistic Adaptive Prompt Injection Challenge,"* EMNLP Findings, 2026 (arXiv:2506.09956).
11. E. Debenedetti, J. Zhang, M. Balunović, L. Beurer-Kellner, M. Fischer, and F. Tramèr, *"AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents,"* NeurIPS D&B, 2024. https://arxiv.org/abs/2406.13352
12. K. Hines, G. Lopez, M. Hall, F. Zarfati, Y. Zunger, and E. Kiciman, *"Defending Against Indirect Prompt Injection Attacks With Spotlighting,"* arXiv:2403.14720, 2024.
13. S. Chennabasappa et al., *"LlamaFirewall: An open source guardrail system for building secure AI agents,"* arXiv:2505.03574, 2025.
14. E. Debenedetti et al., *"Defeating Prompt Injections by Design (CaMeL),"* arXiv:2503.18813, 2025.
15. L. Beurer-Kellner et al., *"Design Patterns for Securing LLM Agents against Prompt Injections,"* arXiv:2506.08837, 2025.
16. Y. Liu, Y. Jia, R. Geng, J. Jia, and N. Z. Gong, *"Formalizing and Benchmarking Prompt Injection Attacks and Defenses,"* USENIX Security, 2024. https://arxiv.org/abs/2310.12815
17. Y. Liu, Y. Jia, J. Jia, D. Song, and N. Z. Gong, *"DataSentinel: A Game-Theoretic Detection of Prompt Injection Attacks,"* IEEE S&P, 2025. https://arxiv.org/abs/2504.11358
18. Y. H. Rassul and T. A. Rashid, *"AgentShield: Deception-based Compromise Detection for Tool-using LLM Agents,"* arXiv:2605.11026, 2026.
19. M. Nasr, N. Carlini, C. Sitawarin, S. V. Schulhoff, et al., *"The Attacker Moves Second: Stronger Adaptive Attacks Bypass Defenses Against LLM Jailbreaks and Prompt Injections,"* arXiv:2510.09023 (USENIX Security 2026), 2025.
20. S. Choudhary, D. Anshumaan, N. Palumbo, and S. Jha, *"How Not to Detect Prompt Injections with an LLM,"* arXiv:2507.05630, 2025.
21. D. Hofer, E. Debenedetti, and F. Tramèr, *"Assessing Automated Prompt Injection Attacks in Agentic Environments,"* arXiv:2606.10525, 2026.
22. P. Narisetty, S. N. B. Kore, U. K. R. Kattamanchi, and J. Kumarapu, *"Adaptive Evaluation of Out-of-Band Defenses Against Prompt Injection in LLM Agents,"* arXiv:2606.26479, 2026.
23. R. Feng (Vonng), *"Developer Alleges Alibaba Cloud's Official CLI Returned a Phishing Prompt Injection,"* Technical Blog Analysis, Dec. 2, 2026. https://blog.vonng.com/en/ai/aliyun-cli/
