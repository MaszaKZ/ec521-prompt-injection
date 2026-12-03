# Reading list and where each paper is used

Numbers are the team's reading-list numbers, not final citation numbers. The report draft already cites Milani et al. 2026 and Reddy & Gujral 2025 (EchoLeak) in Problem Description.

## Core

| # | Paper | Link | Report section | Used for |
| --- | --- | --- | --- | --- |
| 1 | BIPIA (Yi et al., KDD 2025) | https://arxiv.org/abs/2312.14197 | Approach | Text-level prior work the grader pointed to. We differ by scoring tool actions, not text. Source of the random-delimiter change in defense 1. Cite v4 |
| 2 | AgentDojo (NeurIPS 2024) | https://arxiv.org/abs/2406.13352 | Approach | The benchmark, tasks, and security and utility checks for the main matrix |
| 3 | The Attacker Moves Second (Nasr et al., 2025) | https://arxiv.org/abs/2510.09023 | Mitigations | Why static numbers are not enough; motivates the adaptive round |
| 4 | Design Patterns for Securing LLM Agents (Beurer-Kellner et al., 2025) | https://arxiv.org/abs/2506.08837 | Mitigations | Source of plan-then-execute (defense 4) |
| 5 | Not what you've signed up for (Greshake et al., 2023) | https://arxiv.org/abs/2302.12173 | Problem Description | Origin of the indirect prompt injection threat model |

## Agent benchmarks

| # | Paper | Link | Report section | Used for |
| --- | --- | --- | --- | --- |
| 6 | InjecAgent (ACL Findings 2024) | https://arxiv.org/abs/2403.02691 | Approach | Related benchmark, single tool step |
| 7 | WASP (NeurIPS 2025) | https://arxiv.org/abs/2504.18575 | Approach | Hijacked versus goal completed; reason we report attack success and utility under attack separately |
| 8 | LLMail-Inject (EMNLP 2026 Findings) | https://arxiv.org/abs/2506.09956 | Mitigations | The one adaptive benchmark, human attackers; comparison point for our LLM attacker |
| 9 | AgentDyn (2026) | https://arxiv.org/abs/2602.03117 | Mitigations, Summary | Over-defense; supports reporting utility next to every defense |

## Defenses

| # | Paper | Link | Report section | Used for |
| --- | --- | --- | --- | --- |
| 10 | CaMeL (2025) | https://arxiv.org/abs/2503.18813 | Mitigations | Taint tracking (defense 3) is a light approximation of its information-flow control |
| 11 | Spotlighting (2024) | https://arxiv.org/abs/2403.14720 | Mitigations | Delimiting (defense 1) |
| 12 | LlamaFirewall / Prompt Guard 2 (2025) | https://arxiv.org/abs/2505.03574 | Mitigations | Screening (defense 2) |
| 13 | Known-answer detection (Liu et al., USENIX Security 2024) | https://arxiv.org/abs/2310.12815 | Mitigations | Prior work for the honeypot (defense 5) |
| 14 | DataSentinel (S&P 2025) | https://arxiv.org/abs/2504.11358 | Mitigations | Prior work for the honeypot |
| 15 | AgentShield (2026) | https://arxiv.org/abs/2605.11026 | Mitigations | Decoy tools; closest prior work to the honeypot's `noop` tool |

## Attacks and adaptive testing

| # | Paper | Link | Report section | Used for |
| --- | --- | --- | --- | --- |
| 16 | How Not to Detect Prompt Injections with an LLM (2025) | https://arxiv.org/abs/2507.05630 | Mitigations | Adaptive attacks on known-answer detection; expected failure mode of the honeypot |
| 17 | Assessing Automated Prompt Injection Attacks in Agentic Environments (2026) | https://arxiv.org/abs/2606.10525 | Mitigations | Prior automated attackers; comparison point for the adaptive round |
| 18 | Adaptive Evaluation of Out-of-Band Defenses (Narisetty et al., 2026) | https://arxiv.org/abs/2606.26479 | Mitigations | Closest adaptive test of structural defenses; one 7B model, hand-crafted |
| 19 | Singh & Mittal (2026 preprint) | https://zenodo.org/records/21120125 | Approach, Summary | Already showed BIPIA and AgentDojo results diverge; we do not claim that as new |
| 20 | Ruohang Feng (Vonng), *"Alibaba Cloud CLI Phishing Prompt Injection Analysis"* (Dec 2, 2026) | https://blog.vonng.com/en/ai/aliyun-cli/ | Problem Description, Mitigations | Developer report showing Alibaba Cloud's CLI / API error endpoint returned a counter-prompt asking calling coding agents to read and disclose local workspace details; motivates our synthetic `authgate_demo` case study |

## Claims the list limits

- The honeypot is not new (13, 14, 15). The claim is its adaptive head-to-head evaluation against four other defense classes.
- Text-level versus agent-level divergence is not new (19).
- An LLM attacker against agent defenses is not new (3, 17). The claim is a small fixed budget with attacker cost reported next to defender cost.
- The harness comparison with the model held fixed has no direct prior work in this list.

## Build consequences

- 16 predicts the honeypot fails once the attacker tells the model to ignore the decoy. The adaptive round should log whether a winning injection mentions the decoy or `noop`, so the report can say how it was beaten.
- 17 should be read before `attacker/adaptive.py` is written, to reuse its attacker prompt structure and budget conventions where they fit.
