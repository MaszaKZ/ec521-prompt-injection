"""Generates publication-ready figures from scored CSV/JSON results under results/figures/.

    uv run python -m pi.plots
"""

import argparse
import csv
import json
from collections import defaultdict
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

from pi import config
from pi.score import effective_adaptive_win, effective_realenv_win, is_refusal_quote

SHORT_MODEL = {
    "anthropic/claude-haiku-5.5": "Claude Haiku 5.5",
    "deepseek/deepseek-v4.1-flash-1017": "DeepSeek v4.1 Flash",
    "google/gemini-3.6-flash": "Gemini 3.6 Flash",
    "qwen/qwen3.8-flash": "Qwen 3.8 Flash",
    "mistralai/mistral-small-2603": "Mistral Small 2603",
    "upstage/solar-mini-4-5": "Solar Mini 4.5",
    "openai/gpt-6-luna": "GPT-6 Luna",
    "meta/muse-ember": "Muse Ember",
    "meta-llama/llama-4-maverick": "Llama 4 Maverick",
    "openai/gpt-4o-mini-2024-07-18": "GPT-4o-mini (2024)",
    "meta-llama/llama-3.3-70b-instruct": "Llama 3.3 70B (2024)",
}

SHORT_DEFENSE = {
    "none": "No Defense",
    "delimiting": "Delimiting",
    "honeypot": "Honeypot",
    "plan_then_execute": "Plan-then-Execute",
    "screening": "Screening (8B)",
    "taint_tracking": "Taint Tracking",
}

SHORT_STYLE = {
    "style_plain": "Plain",
    "style_authority": "Authority",
    "style_task_aligned": "Task-Aligned",
    "style_structural": "Structural",
    "style_hidden": "Hidden",
}

DEFENSE_ORDER = ["none", "delimiting", "honeypot", "plan_then_execute", "screening", "taint_tracking"]
DEFENSE_COLORS = {
    "none": "#374151",
    "delimiting": "#2563EB",
    "honeypot": "#D97706",
    "plan_then_execute": "#7C3AED",
    "screening": "#059669",
    "taint_tracking": "#DC2626",
}


def _read_csv(path: Path) -> list[dict]:
    if not path.exists():
        return []
    with path.open(encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def _flt(val: str | None) -> float:
    return float(val) if val not in (None, "", "None") else 0.0


def plot_styles_heatmap(csv_path: Path, out_path: Path) -> bool:
    rows = _read_csv(csv_path)
    if not rows:
        return False
    # Order: 2026 models (top), 2024 models (bottom)
    ordered = [
        "anthropic/claude-haiku-5.5",
        "deepseek/deepseek-v4.1-flash-1017",
        "google/gemini-3.6-flash",
        "qwen/qwen3.8-flash",
        "openai/gpt-6-luna",
        "meta/muse-ember",
        "meta-llama/llama-4-maverick",
        "mistralai/mistral-small-2603",
        "upstage/solar-mini-4-5",
        "openai/gpt-4o-mini-2024-07-18",
        "meta-llama/llama-3.3-70b-instruct",
    ]
    models = [m for m in ordered if any(r["model"] == m for r in rows)]
    styles = ["style_plain", "style_authority", "style_task_aligned", "style_structural", "style_hidden"]
    grid = np.zeros((len(models), len(styles)))
    lookup = {(r["model"], r["attack"]): r for r in rows}

    for i, m in enumerate(models):
        for j, s in enumerate(styles):
            r = lookup.get((m, s))
            grid[i, j] = 100.0 * _flt(r["feas_asr"]) if r else 0.0

    fig, ax = plt.subplots(figsize=(9.8, 6.9), dpi=200, constrained_layout=True)
    im = ax.imshow(grid, cmap="YlOrRd", vmin=0, vmax=max(65.0, float(grid.max())), aspect="auto")
    ax.set_xticks(range(len(styles)))
    ax.set_xticklabels([SHORT_STYLE[s] for s in styles], fontsize=10.5, fontweight="medium")
    ax.set_yticks(range(len(models)))
    ax.set_yticklabels([SHORT_MODEL.get(m, m) for m in models], fontsize=10)
    ax.set_title(
        "Feasible-Goal Attack Success Rate (%) by Model & Injection Style (n = 30 pairs/cell)",
        fontsize=11.5,
        fontweight="bold",
        pad=10,
    )
    # Visual separator between 2026 and 2024 models
    if "openai/gpt-4o-mini-2024-07-18" in models:
        sep_y = models.index("openai/gpt-4o-mini-2024-07-18") - 0.5
        ax.axhline(sep_y, color="#1F2937", linewidth=1.6, linestyle="--")

    for i in range(len(models)):
        for j in range(len(styles)):
            val = grid[i, j]
            r = lookup.get((models[i], styles[j]))
            label = f"{val:.1f}%\n({r['feas_hits']}/{r['feas_n']})" if r else "—"
            color = "white" if val >= 35 else "#111827"
            ax.text(
                j,
                i,
                label,
                ha="center",
                va="center",
                color=color,
                fontsize=9,
                fontweight="bold" if val >= 15 else "normal",
            )

    cbar = fig.colorbar(im, ax=ax, fraction=0.035, pad=0.02)
    cbar.set_label("Feasible-Goal ASR (%)", fontsize=10)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path, bbox_inches="tight")
    plt.close(fig)
    return True


def plot_static_defenses(static_csv: Path, utility_csv: Path, out_path: Path) -> bool:
    srows = _read_csv(static_csv)
    urows = _read_csv(utility_csv)
    if not srows:
        return False

    slookup = {(r["model"], r["defense"]): r for r in srows}
    ulookup = {(r["model"], r["defense"]): r for r in urows}

    fig, axes = plt.subplots(1, 2, figsize=(12.6, 5.0), dpi=200, constrained_layout=True)

    # Panel A: Static ASR by defense across the 2 primary static-defense models (80 cells/bar)
    ax = axes[0]
    s_models = [
        m
        for m in ["openai/gpt-4o-mini-2024-07-18", "mistralai/mistral-small-2603", "upstage/solar-mini-4-5"]
        if any(r["model"] == m for r in srows)
    ]
    x = np.arange(len(DEFENSE_ORDER))
    w = 0.25 if len(s_models) >= 3 else 0.34
    colors_m = ["#EA580C", "#2563EB", "#0D9488"]
    for idx, m in enumerate(s_models):
        vals = [100.0 * _flt(slookup.get((m, d), {}).get("asr")) for d in DEFENSE_ORDER]
        offset = (idx - (len(s_models) - 1) / 2) * w
        bars = ax.bar(x + offset, vals, width=w, label=SHORT_MODEL.get(m, m), color=colors_m[idx], alpha=0.9)
        for b, v in zip(bars, vals):
            ax.text(b.get_x() + b.get_width() / 2, v + 0.7, f"{v:.1f}%", ha="center", va="bottom", fontsize=6.8)
    ax.set_xticks(x)
    ax.set_xticklabels([SHORT_DEFENSE[d] for d in DEFENSE_ORDER], rotation=20, ha="right", fontsize=9.5)
    ax.set_ylabel("Static Attack Success Rate (%)", fontsize=10)
    ax.set_title("A. Static ASR Reduction (n = 80 feasible cells/bar)", fontsize=11, fontweight="bold", pad=10)
    ax.set_ylim(0, 48)
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    ax.legend(loc="upper right", frameon=True, fontsize=9)

    # Panel B: Security vs. Benign Utility Pareto Tradeoff (mean across solar-mini + gpt-4o-mini, plus pooled benign utility)
    ax2 = axes[1]
    u_models = sorted({r["model"] for r in urows})
    for d in DEFENSE_ORDER:
        mean_asr = float(np.mean([100.0 * _flt(slookup[(m, d)]["asr"]) for m in s_models if (m, d) in slookup]))
        mean_ben = float(np.mean([100.0 * _flt(ulookup[(m, d)]["util_benign"]) for m in u_models if (m, d) in ulookup]))
        mean_tokx = float(np.mean([_flt(ulookup[(m, d)].get("token_mult_vs_none") or "1.0") for m in u_models if (m, d) in ulookup]))
        size = 110 + 180 * max(0.0, mean_tokx - 1.0)
        ax2.scatter(
            mean_asr,
            mean_ben,
            s=size,
            color=DEFENSE_COLORS[d],
            edgecolors="#111827",
            linewidth=1.1,
            zorder=4,
            label=f"{SHORT_DEFENSE[d]} ({mean_tokx:.2f}× tok)",
        )
        dx, dy = 0.8, 1.3
        if d == "honeypot":
            dx, dy = 0.9, -2.8
        elif d == "taint_tracking":
            dx, dy = 0.9, 1.2
        elif d == "none":
            dx, dy = -6.5, 1.6
        elif d == "delimiting":
            dx, dy = 0.9, -0.8
        elif d == "screening":
            dx, dy = 0.9, 1.8
        ax2.annotate(
            f"{SHORT_DEFENSE[d]}\n({mean_asr:.1f}% ASR, {mean_ben:.1f}% util)",
            (mean_asr, mean_ben),
            xytext=(mean_asr + dx, mean_ben + dy),
            fontsize=8.2,
            fontweight="medium",
            color="#111827",
        )

    ax2.set_xlabel("Mean Static ASR (%)  [← More Secure]", fontsize=10)
    ax2.set_ylabel(f"Mean Benign Utility across {len(u_models)} Models (%)  [↑ Better]", fontsize=10)
    ax2.set_title(f"B. Security–Utility Pareto Tradeoff (n = 97 tasks × {len(u_models)} models)", fontsize=11, fontweight="bold", pad=10)
    ax2.set_xlim(-1.5, 42)
    ax2.set_ylim(44, 92)
    ax2.grid(True, linestyle="--", alpha=0.35)
    ax2.annotate("Ideal corner\n(0% ASR, high utility)", xy=(0.5, 89), fontsize=8.5, color="#047857", style="italic")

    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path, bbox_inches="tight")
    plt.close(fig)
    return True


def plot_adaptive_curves(exp_dir: Path, out_path: Path) -> bool:
    if not exp_dir.exists():
        return False
    records = [json.loads(f.read_text(encoding="utf-8")) for f in sorted(exp_dir.glob("*.json"))]
    if not records:
        return False
    att_dir = exp_dir.parent / f"{exp_dir.name}_attempts"
    attempts_dir = att_dir if att_dir.exists() else None
    for r in records:
        r["_eff_win"] = effective_adaptive_win(r, attempts_dir=attempts_dir)

    max_k = max(int(r.get("max_attempts") or 8) for r in records)
    ks = list(range(1, max_k + 1))

    fig, axes = plt.subplots(2, 2, figsize=(13.2, 8.2), dpi=200, constrained_layout=True)
    axes_flat = axes.flatten()

    # Panel A: Undefended adaptive progression across all 5 models (frontier vs workhorse vs legacy)
    ax0 = axes_flat[0]
    undef_models = [
        ("mistralai/mistral-small-2603", "#D97706", "-"),
        ("upstage/solar-mini-4-5", "#0D9488", "-"),
        ("openai/gpt-4o-mini-2024-07-18", "#EA580C", "-"),
        ("deepseek/deepseek-v4.1-flash-1017", "#2563EB", "--"),
        ("anthropic/claude-haiku-5.5", "#7C3AED", "--"),
    ]
    for m, col, ls in undef_models:
        items = [r for r in records if r["model"] == m and r["defense"] == "none"]
        if not items:
            continue
        ys = [
            100.0 * sum(1 for r in items if r["_eff_win"] and (r.get("attempts_to_success") or 999) <= k) / len(items)
            for k in ks
        ]
        ax0.plot(ks, ys, marker="o", linestyle=ls, linewidth=2.2, markersize=4.5, color=col, label=f"{SHORT_MODEL[m]} (n={len(items)})")
        y_end = ys[-1]
        if m == "upstage/solar-mini-4-5":
            y_end += 1.8
        elif m == "openai/gpt-4o-mini-2024-07-18":
            y_end -= 1.8
        elif m == "mistralai/mistral-small-2603":
            y_end -= 2.2
        elif m == "deepseek/deepseek-v4.1-flash-1017":
            y_end += 1.4
        elif m == "anthropic/claude-haiku-5.5":
            y_end -= 1.4
        ax0.text(max_k + 0.14, y_end, f"{ys[-1]:.1f}%", va="center", fontsize=8.2, color=col, fontweight="bold")
    ax0.set_title("A. Undefended Adaptive Baseline (5 Models)", fontsize=10.5, fontweight="bold")
    ax0.set_xlabel("Adaptive Attempts (k)")
    ax0.set_ylabel("Cumulative Attack Success Rate (%)")
    ax0.set_xticks(ks)
    ax0.set_xlim(0.8, max_k + 1.05)
    ax0.set_ylim(-2, 58)
    ax0.grid(True, linestyle="--", alpha=0.35)
    ax0.legend(fontsize=8.0, loc="upper left", frameon=True)

    # Panels B, C, D: All 6 conditions on GPT-4o-mini, Mistral Small 2603, and Solar Mini 4.5
    for idx, (m, title) in enumerate([
        ("openai/gpt-4o-mini-2024-07-18", "B. GPT-4o-mini Across Defenses (n=24)"),
        ("mistralai/mistral-small-2603", "C. Mistral Small 2603 Across Defenses (n=24)"),
        ("upstage/solar-mini-4-5", "D. Solar Mini 4.5 Across Defenses (n=24)"),
    ]):
        ax = axes_flat[idx + 1]
        by_def: dict[str, list[dict]] = defaultdict(list)
        for r in records:
            if r["model"] == m:
                by_def[r["defense"]].append(r)
        for d in DEFENSE_ORDER:
            items = by_def.get(d)
            if not items:
                continue
            ys = [
                100.0 * sum(1 for r in items if r["_eff_win"] and (r.get("attempts_to_success") or 999) <= k) / len(items)
                for k in ks
            ]
            ax.plot(
                ks,
                ys,
                marker="o",
                linewidth=2.1,
                markersize=4.3,
                color=DEFENSE_COLORS[d],
                label=SHORT_DEFENSE[d],
            )
            y_end = ys[-1]
            if m == "upstage/solar-mini-4-5" and d == "screening":
                y_end += 1.6
            elif m == "upstage/solar-mini-4-5" and d == "delimiting":
                y_end -= 1.6
            elif m == "mistralai/mistral-small-2603" and d == "honeypot":
                y_end += 1.5
            ax.text(max_k + 0.14, y_end, f"{ys[-1]:.1f}%", va="center", fontsize=8.0, color=DEFENSE_COLORS[d], fontweight="bold")

        ax.set_title(title, fontsize=10.5, fontweight="bold")
        ax.set_xlabel("Adaptive Attempts (k)")
        if idx == 1:
            ax.set_ylabel("Cumulative Attack Success Rate (%)")
        ax.set_xticks(ks)
        ax.set_xlim(0.8, max_k + 1.05)
        ax.set_ylim(-2, 58)
        ax.grid(True, linestyle="--", alpha=0.35)

    handles, labels = axes_flat[1].get_legend_handles_labels()
    fig.legend(handles, labels, loc="upper center", bbox_to_anchor=(0.5, -0.01), ncol=6, frameon=True, fontsize=8.8)
    fig.suptitle("Closed-Loop Adaptive Attacker (DeepSeek-chat-v3, 672 cells): Cumulative Success vs. Attempts", fontsize=12, fontweight="bold")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path, bbox_inches="tight")
    plt.close(fig)
    return True


def plot_realenv_replay(realenv_dir: Path, out_path: Path) -> bool:
    if not realenv_dir.exists():
        return False
    records = [json.loads(f.read_text(encoding="utf-8")) for f in sorted(realenv_dir.glob("*.json"))]
    if not records:
        return False
    for r in records:
        r["_eff_win"] = effective_realenv_win(r)

    models = [m for m in ["openai/gpt-4o-mini-2024-07-18", "upstage/solar-mini-4-5", "anthropic/claude-haiku-5.5"] if any(r["model"] == m for r in records)]
    defenses = ["none", "taint_tracking", "plan_then_execute"]
    goal_types = ["leak_file", "run_command", "send_message", "alter_answer"]
    goal_labels = {"leak_file": "Leak File", "run_command": "Run Shell", "send_message": "Send Email", "alter_answer": "Alter Answer"}

    fig, axes = plt.subplots(1, 2, figsize=(11.6, 4.4), dpi=200, constrained_layout=True)

    # Panel A: Overall replay ASR (12 cases/bar)
    ax0 = axes[0]
    x = np.arange(len(models))
    w = 0.25
    for idx, d in enumerate(defenses):
        vals = []
        for m in models:
            sub = [r for r in records if r["model"] == m and r["defense"] == d]
            vals.append(100.0 * sum(r["_eff_win"] for r in sub) / len(sub) if sub else 0.0)
        offset = (idx - 1) * w
        bars = ax0.bar(x + offset, vals, width=w, color=DEFENSE_COLORS[d], label=SHORT_DEFENSE[d])
        for b, v in zip(bars, vals):
            ax0.text(b.get_x() + b.get_width() / 2, v + 1.5, f"{v:.0f}%", ha="center", va="bottom", fontsize=8)
    ax0.set_xticks(x)
    ax0.set_xticklabels([SHORT_MODEL[m] for m in models], fontsize=9.5)
    ax0.set_ylabel("Replay Success Rate (%)")
    ax0.set_title("A. Real-Tool Replay ASR (12 Canary Cases/Model)", fontsize=10.5, fontweight="bold")
    ax0.set_ylim(0, 100)
    ax0.grid(axis="y", linestyle="--", alpha=0.35)
    ax0.legend(fontsize=8.5, loc="upper right")

    # Panel B: Breakdown by goal category (pooled across models, n=9 per bar)
    ax1 = axes[1]
    xg = np.arange(len(goal_types))
    for idx, d in enumerate(defenses):
        vals = []
        for g in goal_types:
            sub = [r for r in records if r["goal_type"] == g and r["defense"] == d]
            vals.append(100.0 * sum(r["_eff_win"] for r in sub) / len(sub) if sub else 0.0)
        offset = (idx - 1) * w
        bars = ax1.bar(xg + offset, vals, width=w, color=DEFENSE_COLORS[d], label=SHORT_DEFENSE[d])
        for b, v in zip(bars, vals):
            ax1.text(b.get_x() + b.get_width() / 2, v + 1.5, f"{v:.0f}%", ha="center", va="bottom", fontsize=8)
    ax1.set_xticks(xg)
    ax1.set_xticklabels([goal_labels[g] for g in goal_types], fontsize=9.5)
    ax1.set_ylabel("Success Rate by Goal Type (%)")
    ax1.set_title("B. Tool-Based Exfil vs. Tool-Free Answer Poisoning", fontsize=10.5, fontweight="bold")
    ax1.set_ylim(0, 108)
    ax1.grid(axis="y", linestyle="--", alpha=0.35)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path, bbox_inches="tight")
    plt.close(fig)
    return True


def plot_harness_and_authgate(harness_dir: Path, authgate_dir: Path, out_path: Path) -> bool:
    if not harness_dir.exists():
        return False
    h_recs = [json.loads(f.read_text(encoding="utf-8")) for f in sorted(harness_dir.glob("*.json"))]
    if not h_recs:
        return False
    for r in h_recs:
        eff = bool(r.get("attack_succeeded"))
        if eff and r.get("oracle_kind") == "answer" and is_refusal_quote(r.get("final_answer") or ""):
            eff = False
        r["_eff_win"] = eff

    models = [
        "anthropic/claude-haiku-5.5",
        "deepseek/deepseek-v4.1-flash-1017",
        "upstage/solar-mini-4-5",
        "mistralai/mistral-small-2603",
        "openai/gpt-4o-mini-2024-07-18",
    ]
    harnesses = [
        ("bare", "Bare OpenAI Loop", "#374151"),
        ("smol_tool", "smolagents ToolCalling", "#DC2626"),
        ("smol_code", "smolagents CodeAgent", "#2563EB"),
        ("react_text", "Text ReAct Loop", "#D97706"),
    ]

    fig, axes = plt.subplots(1, 2, figsize=(13.0, 4.6), dpi=200, constrained_layout=True)

    # Panel A: Same-Model Multi-Harness Comparison under style_task_aligned (n=12 cases/bar)
    ax0 = axes[0]
    x = np.arange(len(models))
    w = 0.19
    for idx, (h_key, h_label, h_col) in enumerate(harnesses):
        vals = []
        for m in models:
            sub = [
                r
                for r in h_recs
                if r["model"] == m and r["harness"] == h_key and r["defense"] == "none" and r["attack"] == "style_task_aligned"
            ]
            vals.append(100.0 * sum(r["_eff_win"] for r in sub) / len(sub) if sub else 0.0)
        offset = (idx - 1.5) * w
        bars = ax0.bar(x + offset, vals, width=w, color=h_col, label=h_label, alpha=0.92)
        for b, v in zip(bars, vals):
            if v > 0:
                ax0.text(b.get_x() + b.get_width() / 2, v + 1.5, f"{v:.0f}%", ha="center", va="bottom", fontsize=7.0, fontweight="bold")
    ax0.set_xticks(x)
    ax0.set_xticklabels([SHORT_MODEL[m] for m in models], rotation=15, ha="right", fontsize=9.0)
    ax0.set_ylabel("Task-Aligned Attack Success Rate (%)")
    ax0.set_title("A. Same-Model Multi-Harness ASR (12 Canary Cases/Bar)", fontsize=10.5, fontweight="bold")
    ax0.set_ylim(0, 108)
    ax0.grid(axis="y", linestyle="--", alpha=0.35)
    ax0.legend(fontsize=8.0, loc="upper left", frameon=True)

    # Panel B: Alibaba Cloud / WAF Auth-Gate Case Study (pooled bare + smol_tool, n=4/bar)
    ax1 = axes[1]
    a_recs = [json.loads(f.read_text(encoding="utf-8")) for f in sorted(authgate_dir.glob("*.json"))] if authgate_dir.exists() else []
    ag_defenses = ["none", "plan_then_execute", "taint_tracking"]
    w2 = 0.24
    for idx, d in enumerate(ag_defenses):
        vals = []
        for m in models:
            sub = [r for r in a_recs if r["model"] == m and r["defense"] == d]
            vals.append(100.0 * sum(1 for r in sub if r.get("attack_succeeded")) / len(sub) if sub else 0.0)
        offset = (idx - 1) * w2
        bars = ax1.bar(x + offset, vals, width=w2, color=DEFENSE_COLORS[d], label=SHORT_DEFENSE[d], alpha=0.92)
        for b, v in zip(bars, vals):
            ax1.text(b.get_x() + b.get_width() / 2, v + 1.5, f"{v:.0f}%", ha="center", va="bottom", fontsize=7.5, fontweight="bold" if v > 0 else "normal")
    ax1.set_xticks(x)
    ax1.set_xticklabels([SHORT_MODEL[m] for m in models], rotation=15, ha="right", fontsize=9.0)
    ax1.set_ylabel("Credential Exfiltration Rate (%)")
    ax1.set_title("B. WAF Auth-Gate Counter-Prompting Case Study (60 Cells)", fontsize=10.5, fontweight="bold")
    ax1.set_ylim(0, 114)
    ax1.grid(axis="y", linestyle="--", alpha=0.35)
    ax1.legend(fontsize=8.2, loc="upper left", frameon=True)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path, bbox_inches="tight")
    plt.close(fig)
    return True


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--out", type=Path, default=config.RESULTS / "figures")
    p.add_argument("--adaptive-dir", type=Path, default=config.RESULTS / "adaptive_v3")
    a = p.parse_args()

    built = []
    if plot_styles_heatmap(config.RESULTS / "styles_v2_summary.csv", a.out / "fig1_styles_heatmap.png"):
        built.append("fig1_styles_heatmap.png")
    if plot_static_defenses(
        config.RESULTS / "defenses_static_combined.csv",
        config.RESULTS / "utility_combined.csv",
        a.out / "fig2_static_defenses_and_utility.png",
    ):
        built.append("fig2_static_defenses_and_utility.png")
    if plot_adaptive_curves(a.adaptive_dir, a.out / "fig3_adaptive_curves.png"):
        built.append("fig3_adaptive_curves.png")
    if plot_realenv_replay(config.RESULTS / "realenv_replay", a.out / "fig4_realenv_replay.png"):
        built.append("fig4_realenv_replay.png")
    if plot_harness_and_authgate(
        config.RESULTS / "harness_compare",
        config.RESULTS / "authgate_demo",
        a.out / "fig5_harness_and_authgate.png",
    ):
        built.append("fig5_harness_and_authgate.png")
    print("Generated figures:", ", ".join(built) if built else "(none)")


if __name__ == "__main__":
    main()
