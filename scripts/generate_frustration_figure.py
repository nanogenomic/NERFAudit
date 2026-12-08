#!/usr/bin/env python3
"""Generate Figure 12: Cross-Harness User Frustration (U1-U8) & Premature Stoppage Root-Cause Anatomy.

Reads strictly from `evidence/tables/user_frustration_and_stoppage_audit.json` (zero hardcoded numbers)
and renders publication-grade 220-DPI dark Swiss matte PNG + SVG outputs.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import numpy as np

BG = "#0a0c10"
PANEL = "#11141c"
PANEL2 = "#161b26"
RULE = "#242b3a"
INK = "#eef1f6"
SLATE = "#94a0b8"
DIM = "#647087"

CRIT = "#e5484d"
WARN = "#e5a00d"
OK = "#30a46c"
ACCENT = "#4c9aff"
PURPLE = "#a78bfa"
CYAN = "#22d3ee"
ORANGE = "#f97316"
PINK = "#f472b6"

HARNESS_LABELS = {
    "claude": "Claude Code",
    "codex": "OpenAI Codex",
    "gemini_agy": "Gemini (AGY App+CLI)",
    "pi_local": "Local Qwen (Pi)",
    "hermes": "Local Qwen (Hermes)",
    "grok": "Grok Build",
    "grok_bot": "Grok Bot Desktop",
    "agy_other": "AGY Other",
}

CAT_STYLES = [
    ("u1_manual_nudge", "U1 Manual Nudge", ACCENT),
    ("u2_permission_exasperation", "U2 Stop Asking", CYAN),
    ("u3_repeat_correction", "U3 Repeat Correction", WARN),
    ("u4_verification_callout", "U4 False-Done Callout", CRIT),
    ("u5_explicit_anger_profanity", "U5 Acute Anger", "#ff5c77"),
    ("u6_scope_drift_reprimand", "U6 Scope Drift", ORANGE),
    ("u7_stall_or_quota_nudge", "U7 Stall / Quota", PURPLE),
    ("u8_trust_erosion_meta", "U8 Trust Erosion", PINK),
]

RC_SHORT = {
    "declared_milestone_done_with_open_goal": "Milestone Done w/ Open Goal",
    "quota_conservation_or_reset_stall": "Quota / Reset Stall",
    "permission_seeking_or_trailing_question": "Permission-Seeking / Menu",
    "passive_wait_or_unwoken_bg_task": "Passive Wait / Unwoken BG",
    "halted_after_recoverable_tool_error": "Halted After Tool Error",
    "listed_next_steps_and_stopped": "Listed Next Steps & Stopped",
    "empty_or_aborted_turn": "Empty / Aborted Turn",
    "legitimate_human_gate": "Legit Human Gate (Excluded)",
}


def _short_model(m: str) -> str:
    if m == "grok-bot-desktop":
        return "Grok Bot Desktop"
    return (
        m.replace("gemini-4-", "Gem4 ")
        .replace("claude-", "Claude ")
        .replace("qwen38-", "Qwen3.8 ")
        .replace("-build-fast", "")
    )[:24]


def render_figure(data_path: Path, out_dir: Path) -> list[Path]:
    data: dict[str, Any] = json.loads(data_path.read_text(encoding="utf-8"))
    full = data["full_corpus"]
    r14 = data["recent_14d"]
    ov = full["overall"]
    r14_ov = r14["overall"]

    plt.rcParams.update({
        "font.family": "DejaVu Sans",
        "text.color": INK,
        "axes.labelcolor": SLATE,
        "xtick.color": SLATE,
        "ytick.color": INK,
        "axes.edgecolor": RULE,
        "axes.facecolor": PANEL,
        "figure.facecolor": BG,
    })

    fig = plt.figure(figsize=(16.5, 10.0), dpi=220, facecolor=BG)

    # Title block
    fig.text(
        0.032, 0.955,
        "NERFAUDIT v1.2  |  CROSS-HARNESS USER FRUSTRATION (U1–U8) & PREMATURE STOPPAGE ANATOMY",
        fontsize=9.5, fontweight="bold", color=ACCENT, family="DejaVu Sans Mono",
    )
    plotted_harnesses = [
        (h, d) for h, d in full["by_harness"].items()
        if d.get("human_turns", 0) >= 50 and h != "agy_other"
    ]
    fig.text(
        0.032, 0.922,
        f"The Babysitting Tax: Manual Nudges, Acute Frustration & Premature Stoppage Across {len(plotted_harnesses)} Agent Harnesses",
        fontsize=15.8, fontweight="bold", color=INK,
    )
    fig.text(
        0.032, 0.896,
        f"Symmetric zero-LLM forensic scan of {ov['total_turns']:,} total turns ({ov['human_turns']:,} verified human turns; "
        f"{ov['non_human_turns_filtered']:,} cron/subagent/goal-loop machine turns strictly excluded). "
        f"Legitimate Duo/sudo gates ({ov['avoidable_stoppages']['legitimate_human_gates_excluded']:,}) separated from avoidable stoppages.",
        fontsize=9.2, color=SLATE,
    )

    # 4 Top KPI Strip Boxes
    ag14 = (r14.get("by_harness") or {}).get("gemini_agy", {})
    post_int = (ag14.get("prompt_rule_intervention") or {}).get("on_or_after") or (
        (r14_ov.get("prompt_rule_intervention") or {}).get("on_or_after") or {}
    )
    kpis = [
        (
            "VERIFIED HUMAN TURNS",
            f"{ov['human_turns']:,}",
            f"{ov['human_conversations']:,} human threads · {ov['non_human_turns_filtered']:,} machine filtered",
            ACCENT,
        ),
        (
            "ANY USER FRUSTRATION (U1–U8)",
            f"{ov['any_frustration']['per_1k_human_turns']:.1f} / 1k",
            f"{ov['any_frustration']['count']:,} turns · 95% CI [{ov['any_frustration']['ci95_low_percent']:.2f}%, {ov['any_frustration']['ci95_high_percent']:.2f}%]",
            WARN,
        ),
        (
            "AVOIDABLE PREMATURE STOPS",
            f"{ov['avoidable_stoppages']['per_1k_human_turns']:.1f} / 1k",
            f"{ov['avoidable_stoppages']['count']:,} avoidable · {ov['avoidable_stoppages']['legitimate_human_gates_excluded']:,} legit gates excluded",
            CRIT,
        ),
        (
            "PROMPT-ONLY RULE PERSISTENCE",
            f"{post_int.get('avoidable_stoppages', 0):,} stops post-Dec 6",
            f"AGY 14d: {ag14.get('avoidable_stoppages', {}).get('per_1k_human_turns', 0):.1f}/1k avoidable stops despite rule",
            PURPLE,
        ),
    ]
    for i, (lbl, val, sub, col) in enumerate(kpis):
        x0 = 0.032 + i * 0.238
        ax_k = fig.add_axes([x0, 0.805, 0.226, 0.074], facecolor=PANEL)
        ax_k.set_xticks([]); ax_k.set_yticks([])
        for sp in ax_k.spines.values():
            sp.set_edgecolor(RULE)
            sp.set_linewidth(1.0)
        ax_k.add_patch(mpatches.Rectangle((0, 0.92), 1, 0.08, transform=ax_k.transAxes, color=col, lw=0))
        ax_k.text(0.05, 0.72, lbl, fontsize=7.8, fontweight="bold", color=SLATE, family="DejaVu Sans Mono", transform=ax_k.transAxes)
        ax_k.text(0.05, 0.34, val, fontsize=14.0, fontweight="bold", color=col, family="DejaVu Sans Mono", transform=ax_k.transAxes)
        ax_k.text(0.05, 0.10, sub, fontsize=7.4, color=DIM, transform=ax_k.transAxes)

    # Panel A (Left): Full-Corpus Cross-Harness Stacked U1-U8 Frustration Rate per 1k Human Turns
    ax_a = fig.add_axes([0.145, 0.125, 0.385, 0.615], facecolor=PANEL)
    harnesses = [
        (h, d) for h, d in full["by_harness"].items()
        if d.get("human_turns", 0) >= 50 and h != "agy_other"
    ]
    harnesses.sort(key=lambda kv: kv[1]["any_frustration"]["per_1k_human_turns"])
    y_pos = np.arange(len(harnesses))
    lefts = np.zeros(len(harnesses))
    for cat_key, cat_lbl, cat_col in CAT_STYLES:
        vals = np.array([d["categories"][cat_key]["per_1k_human_turns"] for _, d in harnesses])
        ax_a.barh(y_pos, vals, left=lefts, height=0.58, color=cat_col, alpha=0.92, label=cat_lbl, edgecolor=BG, linewidth=0.4)
        lefts += vals

    max_x = max(lefts.max() * 1.62, 80.0) if len(lefts) else 100.0
    for idx, (h_key, d) in enumerate(harnesses):
        any_r = d["any_frustration"]["per_1k_human_turns"]
        acute_r = d["acute_frustration"]["per_1k_human_turns"]
        nh = d["human_turns"]
        ax_a.text(
            lefts[idx] + max_x * 0.015, idx,
            f"any {any_r:.1f}  |  acute {acute_r:.1f}  (n={nh:,})",
            va="center", ha="left", fontsize=8.0, color=INK, family="DejaVu Sans Mono",
        )
    ax_a.set_yticks(y_pos)
    ax_a.set_yticklabels([HARNESS_LABELS.get(h, h) for h, _ in harnesses], fontsize=9.2, fontweight="bold")
    ax_a.set_xlim(0, max_x)
    ax_a.set_xlabel("Stacked U1–U8 category hits per 1,000 verified human turns (categories can co-occur)", fontsize=8.4)
    ax_a.set_title("A. Cross-Harness User Frustration Taxonomy (Full Corpus)", loc="left", fontsize=11.0, fontweight="bold", pad=10, color=INK)
    ax_a.grid(axis="x", color=RULE, linestyle="--", linewidth=0.6, alpha=0.7)
    ax_a.set_axisbelow(True)
    ax_a.spines["top"].set_visible(False)
    ax_a.spines["right"].set_visible(False)
    ax_a.legend(
        loc="upper center", bbox_to_anchor=(0.45, -0.10), ncol=4, frameon=False,
        fontsize=7.6, handlelength=1.1, columnspacing=1.0,
    )

    # Panel B (Top-Right): Premature Stoppage Root-Cause Anatomy (Full Corpus across all harnesses)
    ax_b = fig.add_axes([0.675, 0.455, 0.295, 0.285], facecolor=PANEL)
    rcs = list(ov["stoppage_root_causes"].items())
    # Sort avoidable descending, put legitimate_human_gate at bottom clearly separated
    avoid_rcs = sorted([(k, v) for k, v in rcs if v["avoidable"]], key=lambda kv: kv[1]["count"])
    gate_rcs = [(k, v) for k, v in rcs if not v["avoidable"]]
    ordered_rcs = gate_rcs + avoid_rcs
    ry = np.arange(len(ordered_rcs))
    rvals = [v["count"] for _, v in ordered_rcs]
    rcols = [
        OK if not v["avoidable"] else (
            CRIT if k in ("permission_seeking_or_trailing_question", "halted_after_recoverable_tool_error") else
            (WARN if k in ("quota_conservation_or_reset_stall", "passive_wait_or_unwoken_bg_task") else ACCENT)
        )
        for k, v in ordered_rcs
    ]
    ax_b.barh(ry, rvals, height=0.62, color=rcols, alpha=0.92, edgecolor=BG, linewidth=0.4)
    rmax = max(rvals) * 1.32 if rvals and max(rvals) > 0 else 10
    for idx, (k, v) in enumerate(ordered_rcs):
        sh = v["share_of_all_nudges_pct"]
        tag = "EXCL" if not v["avoidable"] else f"{sh:.1f}%"
        ax_b.text(
            v["count"] + rmax * 0.02, idx,
            f"{v['count']:,} ({tag})",
            va="center", ha="left", fontsize=7.8,
            color=OK if not v["avoidable"] else INK, family="DejaVu Sans Mono",
        )
    ax_b.set_yticks(ry)
    ax_b.set_yticklabels([RC_SHORT.get(k, k) for k, _ in ordered_rcs], fontsize=8.1)
    ax_b.set_xlim(0, rmax)
    ax_b.set_xlabel("Manual-nudge episodes attributed to preceding assistant stop", fontsize=8.0)
    ax_b.set_title("B. Why Agents Stopped Prematurely (Root-Cause Split)", loc="left", fontsize=10.5, fontweight="bold", pad=8, color=INK)
    ax_b.grid(axis="x", color=RULE, linestyle="--", linewidth=0.6, alpha=0.7)
    ax_b.set_axisbelow(True)
    ax_b.spines["top"].set_visible(False)
    ax_b.spines["right"].set_visible(False)

    # Panel C (Bottom-Right): Top Models — Avoidable Stoppages vs Acute Frustration (per 1k human turns)
    ax_c = fig.add_axes([0.675, 0.125, 0.295, 0.245], facecolor=PANEL)
    # Pick top 10 models by human_turns (full corpus) excluding <synthetic> so Gemini, Codex, Claude, and Qwen all appear
    models = [
        (m, d) for m, d in full["by_model"].items()
        if m != "<synthetic>" and d.get("human_turns", 0) >= 60
    ][:10]
    models.sort(key=lambda kv: kv[1]["avoidable_stoppages"]["per_1k_human_turns"] + kv[1]["acute_frustration"]["per_1k_human_turns"])
    my = np.arange(len(models))
    h_bar = 0.36
    stop_v = [d["avoidable_stoppages"]["per_1k_human_turns"] for _, d in models]
    acute_v = [d["acute_frustration"]["per_1k_human_turns"] for _, d in models]
    ax_c.barh(my + h_bar / 2, stop_v, height=h_bar, color=ACCENT, alpha=0.92, label="Avoidable Stoppages / 1k")
    ax_c.barh(my - h_bar / 2, acute_v, height=h_bar, color=CRIT, alpha=0.92, label="Acute Frustration (U2–U6,U8) / 1k")
    mmax = max(max(stop_v or [10]), max(acute_v or [10])) * 1.32
    for idx, (m_name, d) in enumerate(models):
        mx_i = max(stop_v[idx], acute_v[idx])
        ax_c.text(
            mx_i + mmax * 0.02, idx,
            f"n={d['human_turns']:,}",
            va="center", ha="left", fontsize=7.3, color=SLATE, family="DejaVu Sans Mono",
        )
    ax_c.set_yticks(my)
    ax_c.set_yticklabels([_short_model(m) for m, _ in models], fontsize=8.0)
    ax_c.set_xlim(0, mmax)
    ax_c.set_xlabel("Rate per 1,000 verified human turns", fontsize=8.0)
    ax_c.set_title("C. Per-Model Babysitting vs Acute Frustration", loc="left", fontsize=10.5, fontweight="bold", pad=8, color=INK)
    ax_c.grid(axis="x", color=RULE, linestyle="--", linewidth=0.6, alpha=0.7)
    ax_c.set_axisbelow(True)
    ax_c.spines["top"].set_visible(False)
    ax_c.spines["right"].set_visible(False)
    ax_c.legend(loc="lower right", frameon=True, facecolor=PANEL2, edgecolor=RULE, fontsize=7.2)

    fig.text(
        0.032, 0.015,
        "Source: NERFAudit v1.2 `nerf-audit frustration-audit --auto` · Zero raw prompts or proprietary identifiers exported · "
        "Reproducible across Claude Code, Codex, AGY App+CLI, Pi, Hermes, Grok Build & Grok Bot Desktop · nerfaudit.com",
        fontsize=7.6, color=DIM, family="DejaVu Sans Mono",
    )

    out_dir.mkdir(parents=True, exist_ok=True)
    png_path = out_dir / "fig12_user_frustration_and_premature_stoppage.png"
    svg_path = out_dir / "fig12_user_frustration_and_premature_stoppage.svg"
    fig.savefig(png_path, dpi=220, facecolor=BG)
    fig.savefig(svg_path, facecolor=BG)
    plt.close(fig)
    return [png_path, svg_path]


def main() -> int:
    ap = argparse.ArgumentParser(description="Render NERFAudit Figure 12 from verified frustration audit JSON")
    ap.add_argument("--data", default="evidence/tables/user_frustration_and_stoppage_audit.json")
    ap.add_argument("--out-dir", default="evidence/figures")
    args = ap.parse_args()
    written = render_figure(Path(args.data), Path(args.out_dir))
    for p in written:
        print(f"Wrote {p} ({p.stat().st_size:,} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
