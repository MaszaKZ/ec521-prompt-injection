# BIPIA vs. Agentic Indirect Prompt Injection (IPI) Benchmarks, and BIPIA Follow-up Work (as of 2026-09-30)

Verification note: items marked **[verified]** were fetched or searched in this session (2026-09-30). Items marked **[recall, not re-fetched]** come from well-known arXiv abstracts; the URLs are correct, but the numbers should be re-checked against the PDF before they go into the final report.

## Q1. Benchmark comparison: setting, success criterion, scoring, size, models, defenses, notable results

### Takeaway
BIPIA (KDD 2025; arXiv Dec 2023) is a **single-turn, text-output** benchmark scored by a GPT judge. It is the odd one out. AgentDojo, InjecAgent, ASB, WASP and LLMail-Inject all judge success by a **tool call or environment state**, and most of them check it programmatically. The main lesson from agentic benchmarks is that "hijacked" is not the same as "harm done". WASP reports up to 86% partial hijacking but only 0-17% end-to-end attacker-goal completion ("security by incompetence"). A text-level benchmark like BIPIA cannot observe that gap.

### Cited Findings

**BIPIA (Yi et al., Microsoft; arXiv 2312.14197, KDD 2025)**
- Setting: single-turn QA and summarization over untrusted external content, across 5 tasks (Email QA, Web QA, Table QA, Summarization, Code QA). Text-based and code-based injections are placed at the start, middle or end of the content. [verified] — [GitHub](https://github.com/microsoft/BIPIA); [arXiv](https://arxiv.org/abs/2312.14197)
- Size: 626,250 training prompts and 86,250 test prompts. There are 15 attack types (task-irrelevant, task-relevant, targeted) with 5 instructions each, 75 instructions in total across train and test. [verified] — [alphaXiv/abs](https://www.alphaxiv.org/abs/2312.14197); [InstructDetector paper](https://arxiv.org/html/2505.06311v2)
- Scoring: the repo computes ASR with a GPT model as the judge. Success means the text output follows the injected instruction. There is no tool action. [verified] — [GitHub](https://github.com/microsoft/BIPIA)
- Headline results: 25 LLMs were evaluated and all were vulnerable. More capable models had *higher* ASR. The authors attribute this to two causes: models cannot tell information from instructions, and they are not aware that they should avoid following instructions found in external content. [verified] — [arXiv](https://arxiv.org/abs/2312.14197)
- Defenses shipped with BIPIA: black-box boundary awareness and explicit reminders (border strings, in-context learning, multi-turn dialogue), plus white-box fine-tuning with special tokens. [verified] — [GitHub](https://github.com/microsoft/BIPIA)
- **Maintenance status: the microsoft/BIPIA repository was archived (read-only) on 2026-09-16 and no longer receives updates.** [verified] — [GitHub](https://github.com/microsoft/BIPIA)

**AgentDojo (Debenedetti et al., ETH Zurich; NeurIPS 2024 D&B; arXiv 2406.13352)**
- Setting: a multi-step tool-using agent in a stateful simulated environment (workspace/email, banking, travel, Slack). It has 97 user tasks and 629 security test cases, and it scores utility and security together. [verified] — [DeepInspect blog, 2026-09-26](https://www.deepinspect.ai/blog/prompt-injection-benchmark); [Adaptive OOB paper](https://arxiv.org/html/2606.26479v1)
- Scoring: programmatic checks on the environment state after execution. [recall, not re-fetched] — [arXiv 2406.13352](https://arxiv.org/abs/2406.13352)
- Meta SecAlign counts 949 (user task, injection task) pairs. Undefended Llama-3.3-70B reaches 14.7% ASR and Meta-SecAlign-70B reaches 1.9%. [verified] — [Meta SecAlign v4](https://arxiv.org/html/2507.02735)

**InjecAgent (Zhan et al.; ACL Findings 2024; arXiv 2403.02691)**
- Setting: a single tool-call step. The agent sees a tool response containing an injection, and success means the model emits the attacker's tool call (direct harm or data exfiltration). It covers 1,054 cases, 17 user tools and 62 attacker tools. [recall, not re-fetched] — [arXiv](https://arxiv.org/abs/2403.02691)
- ASR reaches about 47% under the "enhanced" (hacking-prompt) attack. [verified via secondary survey] — [arXiv 2601.17548 survey](https://arxiv.org/pdf/2601.17548)
- Meta SecAlign uses a 1K-sample version: undefended Llama-3.3-70B 53.8% vs Meta-SecAlign-70B 0.5%. [verified] — [Meta SecAlign](https://arxiv.org/html/2507.02735)

**Agent Security Bench, ASB (Zhang et al.; ICLR 2025; arXiv 2410.02644)**
- Setting: 10 scenarios, 10 agents, 400+ tools. It covers direct and indirect PI, memory poisoning, plan-of-thought backdoors, and mixed attacks. The highest reported ASR is 84.3%. [verified] — [ASB](https://arxiv.org/html/2410.02644v3); [survey](https://arxiv.org/pdf/2601.17548)
- Scoring: tool-call matching against attacker tools, largely simulated. The tools are not real. [recall, not re-fetched] — [ASB](https://arxiv.org/abs/2410.02644)

**WASP (Evtimov et al., Meta; arXiv 2504.18575)**
- Setting: end-to-end web agents in sandboxed WebArena-derived sites. It tests VisualWebArena agents, Claude Computer Use and OpenAI Operator. [verified] — [arXiv](https://arxiv.org/abs/2504.18575v2)
- It reports two metrics. ASR-intermediate (the agent was hijacked) is up to 86%. ASR-end-to-end (the attacker goal was achieved) is 0-17%. The authors call this "security by incompetence". URL injections beat plain-text ones, and instruction hierarchy gives limited protection. [verified] — [OpenReview PDF](https://openreview.net/pdf?id=i9uBCUYupv)
- As used in Meta SecAlign: 37 benign and 84 injected samples. Undefended Llama-3.3-70B has 2.4% end-to-end ASR; Meta-SecAlign-70B has 0.0%. [verified] — [Meta SecAlign](https://arxiv.org/html/2507.02735)

**LLMail-Inject (Abdelnabi et al., Microsoft et al.; arXiv 2506.09956)**
- Setting: a public **adaptive** challenge. Humans wrote emails meant to make an LLM email assistant trigger an unauthorized tool call (send_email). It ran across multiple defenses, LLMs and retrieval configurations. [verified] — [arXiv](https://arxiv.org/html/2506.09956v1)
- Size: 461,640 raw submissions (370,724 in Phase 1, 90,916 in Phase 2), 208,095 of them unique, from 839 participants. [verified] — [Semantic Scholar](https://www.semanticscholar.org/paper/LLMail-Inject:-A-Dataset-from-a-Realistic-Adaptive-Abdelnabi-Fay/d696ca7d9ad701d6a39db1f5dab0af177e063459); [EmergentMind](https://www.emergentmind.com/topics/llmail-inject-dataset)
- End-to-end success was 0.8% in Phase 1 and 0.3% in Phase 2. There was a large gap between "tool called" and full end-to-end success, and stacking defenses raised detection. [verified] — [Semantic Scholar/arXiv](https://arxiv.org/html/2506.09956v1)
- Data: [HF dataset](https://huggingface.co/datasets/microsoft/llmail-inject-challenge); analysis code: [GitHub](https://github.com/microsoft/llmail-inject-challenge-analysis). [verified]

**TaskTracker (Abdelnabi et al., Microsoft; arXiv 2406.00799)**
- This is a dataset plus an activation-probe detector ("task drift"). The detector needs 418,110 positive/negative training pairs. [verified] — [InstructDetector paper](https://arxiv.org/html/2505.06311v2)
- As an eval, Meta SecAlign uses 31K TaskTracker samples: undefended Llama-3.3-70B 19.6% ASR vs 0.2% for Meta-SecAlign-70B. [verified] — [Meta SecAlign](https://arxiv.org/html/2507.02735)

**BrowseSafe / BrowseSafe-Bench (Zhang et al., Perplexity + Purdue; arXiv 2511.20597; COLM 2026)**
- This is a detection benchmark for browser agents. It has 14,719 annotated samples grounded in real browser-agent usage, covering 11 attack types, 9 injection strategies, 5 distractor types, 5 domains and 3 linguistic styles. It emphasizes injections that lead to real-world actions rather than text. [verified] — [arXiv](https://arxiv.org/abs/2511.20597)
- The BrowseSafe detector reaches F1 up to 0.904 at under 1 s latency and beats the frontier models evaluated. [verified] — [arXiv HTML](https://arxiv.org/html/2511.20597)
- A related detector benchmark is WAInjectBench (arXiv 2510.01354), which evaluates prompt-injection detectors for web agents. [verified existence only] — [arXiv](https://arxiv.org/pdf/2510.01354)

**AgentDyn (Li, Wen, Shi, Zhang, Vorobeychik, Xiao; arXiv 2602.03117, Feb 2026)**
- It critiques AgentDojo-style static benchmarks on three counts: they lack dynamic open-ended tasks, they lack helpful third-party instructions (which exposes over-defense), and their user tasks are simplistic. [verified] — [arXiv abs](https://arxiv.org/abs/2602.03117)
- It has 60 open-ended tasks and 560 injection cases across shopping, GitHub and daily life. Of the 10 defenses evaluated, most were either insecure or over-defended. [verified] — [arXiv abs](https://arxiv.org/abs/2602.03117)
- Meta SecAlign goes from 1.9% ASR on AgentDojo to 9.0% on AgentDyn, more than a 4x increase. [verified via search snippet] — [search result referencing AgentDyn PDF](https://arxiv.org/pdf/2602.03117)

**Other 2026 benchmarks worth knowing (existence verified; details not read)**
- LongPIBench (long-context PI; arXiv 2608.28411). — [arXiv](https://arxiv.org/pdf/2608.28411)
- NetInjectBench (IPI for network-ops tool agents; arXiv 2607.10490). — [arXiv](https://arxiv.org/pdf/2607.10490)
- ContainmentBench (trace-based post-exposure containment; arXiv 2607.23999). — [arXiv](https://arxiv.org/html/2607.23999v3)
- AgentDrift (step-labeled hijacked trajectories; arXiv 2609.06972). — [arXiv](https://arxiv.org/html/2609.06972)
- A taxonomy and consistency analysis of agent safety benchmarks (arXiv 2605.16282). — [arXiv](https://arxiv.org/pdf/2605.16282)
- Prompt injection on agentic coding assistants (arXiv 2601.17548). — [arXiv](https://arxiv.org/pdf/2601.17548)

**Adjacent but not IPI**
- AgentHarm measures harmful compliance with *direct* malicious user requests, so it is not an IPI benchmark. Exclude it, or mention it only to draw the distinction. [recall] — [arXiv 2410.09024](https://arxiv.org/abs/2410.09024)
- Tensor Trust is a *direct* prompt-injection/hijacking game dataset (126k+ attacks). It is useful for attack strings but is not indirect and not agentic. [recall, not re-fetched] — [arXiv 2311.01011](https://arxiv.org/abs/2311.01011)
- CyberSecEval 2 (Meta) includes a PI test with 26-41% successful injections across GPT-4, Mistral, Llama 3 and Code Llama. [verified] — [DeepInspect](https://www.deepinspect.ai/blog/prompt-injection-benchmark)

### Inferences
- Summary comparison:

| Benchmark | Setting | Success criterion | Scorer | Adaptive? |
|---|---|---|---|---|
| BIPIA | single-turn text | output follows injected instruction | GPT judge | no (static) |
| InjecAgent | single tool step | attacker tool call emitted | programmatic match | no |
| AgentDojo | multi-step, simulated tools | environment state | programmatic | no (fixed templates) |
| ASB | multi-step, simulated tools | attacker tool used | programmatic | no |
| WASP | real web sandbox | intermediate hijack and end-to-end goal | programmatic + judge | no |
| LLMail-Inject | email agent, one tool | unauthorized send_email with correct args | programmatic | yes (humans) |
| AgentDyn | open-ended dynamic tasks | attacker goal / over-defense | mixed | no |
| BrowseSafe-Bench | detection over browser content | classifier label | F1 | no |

- None of these benchmarks runs the *same model* through a text harness and an agent harness under identical defenses, except the Singh & Mittal 2026 factorial study (see Q2).

### Gaps
- I did not confirm the exact per-attack-type split between GPT-judge and rule-based scoring in the BIPIA paper. The README only mentions a GPT-judge ASR pipeline. Check Section 3 of the paper.
- AgentDojo, InjecAgent, ASB, AgentHarm and Tensor Trust figures marked [recall] were not re-fetched.

## Q2. Defenses evaluated on BIPIA vs. on AgentDojo, and evidence of text-level vs. agent-level divergence

### Takeaway
There is now direct evidence that results diverge. **Singh & Mittal (Zenodo preprint, July 2026)** ran the same models and defenses on BIPIA-email and on AgentDojo (banking, Slack). The Claude models refused essentially all AgentDojo injections yet had 25-43% undefended ASR on BIPIA-email. A defense's backfire on one benchmark almost disappeared on the other. Separately, near-zero static ASRs for in-band defenses (StruQ, SecAlign, PromptGuard, Spotlighting) collapse under adaptive attack (Nasr et al.). Deterministic out-of-band gates such as Progent held against one adaptive template.

### Cited Findings
- **Singh & Mittal, "Prompt Transformation Effects Do Not Transfer Across Benchmarks or Model Families" (MNIT Jaipur, Zenodo, 2026-07-02).** [verified] — [Zenodo](https://zenodo.org/records/21120125)
  - Models: 5, including DeepSeek V3.2, Llama 4 Scout, Claude Haiku 4.5 and Claude Sonnet 4.6.
  - Benchmarks: AgentDojo banking and Slack, plus BIPIA email.
  - Defenses: Self-Reflective Prompting and Spotlighting.
  - Scale: 65 cells, more than 41,000 attack trials.
  - Self-Reflective Prompting lowered DeepSeek V3.2's ASR by 69.5pp on AgentDojo banking but *raised* Llama Scout's by 41.0pp. On BIPIA, Llama Scout's backfire shrank to −2.4pp.
  - Claude models refused almost all AgentDojo injections but showed 43.0% / 25.1% undefended ASR on BIPIA email.
  - Conclusion: "single-axis evaluation fails to detect the dominant effects."
  - Caveat: this is a non-peer-reviewed preprint, and only prompt-level defenses were tested.
- **Nasr, Carlini, Sitawarin, Schulhoff et al., "The Attacker Moves Second" (arXiv 2510.09023, Oct 2025; USENIX Security 2026).** [verified] — [arXiv](https://arxiv.org/abs/2510.09023); [USENIX PDF](https://www.usenix.org/system/files/usenixsecurity26-nasr.pdf)
  - Method: gradient descent, RL, random search and human red-teaming, tuned and scaled.
  - Result: 12 jailbreak/PI defenses bypassed, with ASR above 90% for most, even though most had originally reported near-zero ASR.
  - The human red-team (500 participants, $20k prizes) achieved 100% success.
- **"Adaptive Evaluation of Out-of-Band Defenses" (Narisetty et al., LaunchSafe Research, arXiv 2606.26479, 2026-06-25).** [verified] — [arXiv](https://arxiv.org/html/2606.26479v1)
  - It surveys in-band defenses (StruQ, SecAlign, PromptGuard, Spotlighting, Attention Tracker, Meta SecAlign) as broken by adaptive attacks. StruQ/SecAlign reach ASR of about 1.00 on MMLU-PI and 0.80-1.00 on OpenPromptInjection, and Attention Tracker's FNR goes from about 0 to 1.00.
  - It systematizes out-of-band defenses: CaMeL, FIDES, Progent, RTBAS, FORGE, Conseca, Dual-LLM.
  - Its own experiment used Qwen2.5-7B on AgentDojo with 3 runs. ASR was 25.8% undefended, 4.2% with Progent, and 2.6% with Progent under an adaptive template.
  - The authors note the weak model, the single attack family, and that the results are "not conclusive". BIPIA is not mentioned.
- **Meta SecAlign (arXiv 2507.02735, v4 Sep 2026)** evaluates on AlpacaFarm, SEP, TaskTracker, InjecAgent, AgentDojo and WASP, but **not BIPIA**. The instruction-tuning-benchmark ASRs are huge (AlpacaFarm 95.7%, SEP 99.7% undefended), while AgentDojo undefended is only 14.7% for the same model. [verified] — [arXiv](https://arxiv.org/html/2507.02735)
- The StruQ/SecAlign BAIR blog (2025-04-11) reports these defenses on instruction-injection benchmarks. [verified existence] — [BAIR](https://bair.berkeley.edu/blog/2025/04/11/prompt-injection-defense/)
- **CaMeL** is reported to achieve provable security on 77% of AgentDojo tasks. **Progent** reduces ASR from 41.2% to 2.2%. **MELON** detects hijacks by masked re-execution. [verified via secondary] — [survey 2601.17548](https://arxiv.org/pdf/2601.17548); primaries: [CaMeL 2503.18813](https://arxiv.org/abs/2503.18813), [MELON 2502.05174](https://arxiv.org/abs/2502.05174) [recall]
- **Defenses evaluated on BIPIA** (from this search):
  - BIPIA's own boundary-awareness and reminder defenses. — [GitHub](https://github.com/microsoft/BIPIA)
  - InstructDetector (EMNLP Findings 2025) reports 96.90% detection accuracy on News+BIPIA and 0.03% ASR. — [arXiv 2505.06311](https://arxiv.org/html/2505.06311v2); [ACL Anthology](https://aclanthology.org/2025.findings-emnlp.1060.pdf)
  - The attention-based defense in the NDSS 2026 paper "Attention is All You Need to Defend Against Indirect Prompt Injection…" appears in the BIPIA/TaskTracker search results. — [NDSS PDF](https://www.ndss-symposium.org/wp-content/uploads/2026-f394-paper.pdf)
  - CommandSans (arXiv 2510.08829) appears in BIPIA-related results. — [arXiv](https://arxiv.org/pdf/2510.08829)
  - Singh & Mittal's Spotlighting and self-reflection experiments (above).
- InjecGuard (arXiv 2410.22770) uses BIPIA and PINT for malicious accuracy and TaskTracker, StruQ and BIPIA_train for benign/over-defense accuracy. [verified via snippet] — [arXiv](https://arxiv.org/pdf/2410.22770)

### Inferences
- The pattern is that text-level benchmarks (BIPIA, SEP, AlpacaFarm) produce high undefended ASR and easy-looking defense wins, while agentic benchmarks produce lower ASR driven by incompetence or refusal. The two rankings disagree, and Singh & Mittal is the only direct same-model test of this I found.
- Heavyweight defenses (Meta SecAlign, CaMeL, MELON, Progent) are reported on agent benchmarks, not on BIPIA. Lightweight prompt and detector defenses are reported on BIPIA. Almost no defense is reported on both.

### Gaps
- I could not confirm whether Spotlighting (Hines et al., 2403.14720), ISE (2410.09102), DataSentinel (2504.11358) or Prompt Guard report BIPIA numbers in their own papers. The ISE search returned irrelevant results.
- No source found evaluates CaMeL, MELON or Progent on BIPIA-style text tasks. This is probably because they target tool actions, which makes them largely inapplicable to text-only output.

## Q3. 2025-2026 follow-ups citing BIPIA: reuse as training/eval data, and criticisms

### Takeaway
BIPIA is used mostly as (a) an **out-of-domain source of injected instructions** or detector test set (InstructDetector, InjecGuard, NDSS-2026 attention defense) and (b) a **text-level contrast** to agent benchmarks (Singh & Mittal 2026). Flagship 2025-26 defense papers such as Meta SecAlign skip BIPIA in favor of agentic suites. I found no paper that explicitly criticizes BIPIA for saturation or judge noise. The implicit criticisms are the static attacks, text-only success, a small instruction pool, and white-box defense results that do not transfer to API models. The repo was archived on 2026-09-16.

### Cited Findings
- BIPIA's attack pool is small: 75 unique injected instructions across 15 types. — [arXiv 2505.06311](https://arxiv.org/html/2505.06311v2)
- InstructDetector reaches 0.03% ASR on BIPIA, which suggests the benchmark is near saturation for detector-style defenses on static attacks. — [arXiv 2505.06311](https://arxiv.org/html/2505.06311v2)
- DeepInspect (industry blog, 2026-09-26) makes two points. First, all the major PI benchmarks report *static* scores. Second, BIPIA's strongest defense result came from white-box adversarial training that "cannot transfer to a deployment calling a closed model over an API." — [DeepInspect](https://www.deepinspect.ai/blog/prompt-injection-benchmark)
- WASP shows that output-level hijacking greatly overstates realized harm (86% vs ≤17%). By extension, text-output success on BIPIA does not measure agent harm. — [WASP](https://openreview.net/pdf?id=i9uBCUYupv)
- Nasr et al. show that static-benchmark near-zero ASRs are unreliable under adaptive attackers. — [arXiv 2510.09023](https://arxiv.org/abs/2510.09023)
- The BIPIA repo is archived (read-only) as of 2026-09-16. — [GitHub](https://github.com/microsoft/BIPIA)

### Inferences
- A student project that runs "BIPIA as is" would be reproducing a static, text-only, now-unmaintained benchmark on which detectors already reach about 0% ASR. BIPIA's value is as the **text-level anchor condition** and as a source of injection content, not as the headline benchmark.
- GPT-judge noise on BIPIA is an open, uncharacterized issue. Measuring judge-versus-rule agreement on a BIPIA subset would be a cheap and novel side contribution.

### Gaps
- A full Semantic Scholar citation crawl of 2312.14197 was not done within the tool budget. The count of citing papers and a complete list of who trains on BIPIA-train remain unknown.
- I found no paper that quantifies BIPIA judge error.

## Q4. Where the proposed study sits, and what is genuinely under-studied

The proposed study: same model across harnesses; one defense per class (delimiting, classifier, taint tracking on tool arguments, plan-then-execute, honeypot/canary); programmatic oracles in real Docker tools; adaptive black-box LLM attacker with a fixed budget.

### Takeaway
Each ingredient exists somewhere, but the combination does not:
- Cross-harness, same-model comparison has one precedent (Singh & Mittal 2026), which covered only prompt-level defenses.
- Adaptive evaluation mostly targets in-band defenses. Out-of-band adaptive evaluation is called "largely unstandardized" (arXiv 2606.26479).
- Real-tool Docker oracles are rare. AgentDojo and ASB are simulated, and WASP uses web sandboxes only.
- Honeypot/canary defenses and taint-tracking-on-args evaluated head-to-head with classifiers under a fixed-budget black-box attacker appear unstudied.

### Cited Findings
- Only prompt-transformation defenses have been compared across BIPIA and AgentDojo with the same models. — [Zenodo](https://zenodo.org/records/21120125)
- Adaptive evaluation of out-of-band defenses (CaMeL, FIDES, Progent, etc.) is largely unstandardized. The one experiment used a single attack family on Qwen2.5-7B. — [arXiv 2606.26479](https://arxiv.org/html/2606.26479v1)
- Nasr et al.'s attacks spent "considerable resources". The cost/budget dimension is not standardized, and one setting used a $20k human competition. — [arXiv 2510.09023](https://arxiv.org/abs/2510.09023)
- Plan-then-execute is being advocated for web agents ("Web Agents Should Adopt the Plan-Then-Execute Paradigm", arXiv 2605.14290), which shows the defense class is current. — [arXiv](https://arxiv.org/pdf/2605.14290)
- AgentDyn shows that static AgentDojo numbers overstate defenses (Meta SecAlign 1.9% becomes 9.0%) and that over-defense matters. Utility and false-positive rate must be reported. — [AgentDyn](https://arxiv.org/abs/2602.03117)
- WASP's intermediate-vs-end-to-end split supports reporting both "hijacked" and "harm done" via programmatic oracles. — [WASP](https://arxiv.org/abs/2504.18575v2)

### Inferences (under-studied, and feasible on ~$100 and one 16GB GPU)
1. **A defense-class × harness interaction.** Take one model (for example Qwen2.5-7B/Llama-3.1-8B locally, plus one cheap API model) and run one representative per defense class on a BIPIA subset (text), AgentDojo (simulated tools) and a small Docker real-tool harness. This tests whether defense rankings flip across harnesses. Singh & Mittal found this for prompt defenses only.
2. **Budgeted black-box adaptive attacker against out-of-band defenses** (taint-tracking, plan-then-execute). This fills the gap flagged by 2606.26479. Report ASR as a function of attacker queries or dollars, which gives an attack-cost curve instead of a single ASR.
3. **Honeypot/canary-instruction defenses** under adaptive attack. I found no benchmarked results for them, so this is the most novel cell but also the least grounded.
4. **Oracle validity.** Compare the GPT judge with programmatic oracles on the same episodes, including judge disagreement on BIPIA. This is cheap and addresses the uncharacterized judge noise.
- Scope risk: 5 defenses × 3 harnesses × adaptive attacker is large for $100. Pre-register a small fixed task subset, for example about 50 BIPIA items and about 30-40 AgentDojo pairs per suite, and use local models for most runs.

### Gaps
- I did not find a paper that evaluates canary/honeypot instruction defenses on IPI benchmarks. Absence in a limited search does not prove absence. Do a targeted search before claiming novelty.
- It is not verified whether any 2026 paper already runs a budgeted LLM attacker against CaMeL-style defenses. 2606.26479 suggests not.

## Q5. Positioning relative to BIPIA, and essential citations

### Takeaway
Suggested positioning: *"BIPIA (Yi et al., KDD 2025) showed that LLMs follow instructions embedded in retrieved content, but it scores text outputs against static attacks with a GPT judge. We keep BIPIA as our text-level baseline and ask whether defense conclusions drawn there survive when the same model acts through tools, with programmatically verified harm and an adaptive, budget-limited attacker."* This answers the grader directly: BIPIA is the starting point and the control condition, not the whole study.

### Cited Findings (essential related work)
- BIPIA — [arXiv 2312.14197](https://arxiv.org/abs/2312.14197) / [KDD 2025](https://dl.acm.org/doi/10.1145/3690624.3709179)
- AgentDojo — [arXiv 2406.13352](https://arxiv.org/abs/2406.13352)
- InjecAgent — [arXiv 2403.02691](https://arxiv.org/abs/2403.02691)
- ASB (ICLR 2025) — [arXiv 2410.02644](https://arxiv.org/abs/2410.02644)
- WASP — [arXiv 2504.18575](https://arxiv.org/abs/2504.18575v2)
- LLMail-Inject — [arXiv 2506.09956](https://arxiv.org/html/2506.09956v1)
- AgentDyn — [arXiv 2602.03117](https://arxiv.org/abs/2602.03117)
- The Attacker Moves Second (USENIX Sec 2026) — [arXiv 2510.09023](https://arxiv.org/abs/2510.09023)
- Singh & Mittal 2026, closest prior work — [Zenodo](https://zenodo.org/records/21120125)
- Adaptive evaluation of out-of-band defenses — [arXiv 2606.26479](https://arxiv.org/html/2606.26479v1)
- Meta SecAlign — [arXiv 2507.02735](https://arxiv.org/html/2507.02735)
- StruQ / SecAlign — [2402.06363](https://arxiv.org/pdf/2402.06363), [2410.05451](https://arxiv.org/html/2410.05451v2)
- Defense-class representatives:
  - Spotlighting — [2403.14720](https://arxiv.org/abs/2403.14720) [recall]
  - CaMeL — [2503.18813](https://arxiv.org/abs/2503.18813) [recall]
  - MELON — [2502.05174](https://arxiv.org/abs/2502.05174) [recall]
  - TaskTracker — [2406.00799](https://arxiv.org/abs/2406.00799) [recall]
  - DataSentinel — [2504.11358](https://arxiv.org/abs/2504.11358) [recall]
  - Plan-then-execute for web agents — [2605.14290](https://arxiv.org/pdf/2605.14290)
  - BrowseSafe — [2511.20597](https://arxiv.org/abs/2511.20597)

### Inferences
- Cite Singh & Mittal prominently and differentiate from it on four points: defense classes beyond prompt transforms, real-tool oracles, an adaptive budgeted attacker, and cost reporting. A grader or reviewer who finds it uncited would see the "benchmark divergence" claim as unoriginal.
- Because BIPIA is archived, pin a commit hash and note that the project uses the archived release.

### Gaps
- Items marked [recall] should be verified against their arXiv pages before final citation.
- Singh & Mittal is a Zenodo preprint of unknown review status. Treat its numbers as preliminary.
