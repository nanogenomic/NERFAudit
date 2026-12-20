"""Publication & social chart generator for user-run `nerf-audit audit` outputs.

Lets any developer turn their own local `nerf-audit audit` results (`summary.json` +
`monthly_usage_normalized.csv`) into ready-to-share dark-mode scorecards and
usage-normalized monthly degradation plots in seconds.
"""
from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.patches as mpatches
import matplotlib.pyplot as plt
import numpy as np

PALETTE = {
    "claude": "#E05A47",
    "codex": "#38BDF8",
    "gemini_agy": "#2DD4BF",
    "pi_local": "#A78BFA",
    "hermes": "#10B981",
    "grok": "#F97316",
    "grok_bot": "#EC4899",
    "opencode": "#06B6D4",
    "agy_other": "#94A3B8",
}

LABELS = {
    "claude": "Claude Code",
    "codex": "Codex",
    "gemini_agy": "Google Gemini",
    "pi_local": "Local Open-Weights (Pi)",
    "hermes": "Hermes",
    "grok": "Grok",
    "grok_bot": "Grok Bot",
    "opencode": "OpenCode",
    "agy_other": "Other Hosted",
}

_CLIENT_ORDER = ("claude", "codex", "gemini_agy", "pi_local", "hermes", "grok", "grok_bot", "opencode", "agy_other")


def render_user_charts(audit_dir: Path, out_dir: Path) -> list[Path]:
    """Render ready-to-share PNG charts from a `nerf-audit audit` output directory.

    Accepts either an output directory (writes `my_nerfaudit_scorecard.png` and,
    when monthly data is present, `my_monthly_degradation.png`) or an explicit
    `.png` file path (writes the main scorecard directly to that `.png` file
    without creating a directory named `*.png/`).
    """
    plt.rcParams.update({"text.parse_math": False, "font.family": "DejaVu Sans", "savefig.dpi": 220})
    audit_path = Path(audit_dir)
    out_target = Path(out_dir)
    is_single_png = out_target.suffix.lower() == ".png"

    if is_single_png:
        out_target.parent.mkdir(parents=True, exist_ok=True)
    else:
        out_target.mkdir(parents=True, exist_ok=True)

    summary = json.loads((audit_path / "summary.json").read_text(encoding="utf-8"))
    by_client: dict[str, dict[str, Any]] = summary.get("by_client") or {}
    if not by_client:
        raise ValueError(f"No client data found in {audit_path / 'summary.json'}")

    written: list[Path] = []
    if is_single_png:
        written.append(_render_scorecard(summary, by_client, out_target))
        return written

    written.append(_render_scorecard(summary, by_client, out_target / "my_nerfaudit_scorecard.png"))

    csv_path = audit_path / "monthly_usage_normalized.csv"
    if csv_path.exists():
        with csv_path.open(encoding="utf-8") as fh:
            rows = list(csv.DictReader(fh))
        if rows:
            written.append(_render_monthly(rows, out_target / "my_monthly_degradation.png"))
    return written


def _render_scorecard(summary: dict[str, Any], by_client: dict[str, dict[str, Any]], out_path: Path) -> Path:
    c_dark = "#0F172A"
    c_card = "#1E293B"
    c_amber = "#F59E0B"

    fig = plt.figure(figsize=(14.5, 8.2), facecolor=c_dark)
    tot_turns = int(summary.get("total_turns", 0))
    tot_tok = sum(float(v.get("tokens_billions", 0.0)) for v in by_client.values())
    tot_usd = sum(float(v.get("api_equiv_usd", 0.0)) for v in by_client.values())
    cr_usd = float((summary.get("codex_credits_ledger") or {}).get("est_overage_usd", 0.0))

    fig.text(0.045, 0.92, "NERFAUDIT  |  LOCAL CODING-AGENT FORENSIC AUDIT", fontsize=11.5, fontweight="bold", color=c_amber)
    fig.text(0.045, 0.855, "My Local Agent Scorecard: Silent Downgrades, False Claims & Code Sabotage", fontsize=19.0, fontweight="bold", color="#F8FAFC")
    fig.text(
        0.045, 0.812,
        f"{tot_turns:,} turns · {tot_tok:.2f}B tokens · ${tot_usd:,.2f} API-equiv compute"
        + (f" · ${cr_usd:,.2f} verified paid overage credits" if cr_usd > 0 else ""),
        fontsize=10.5, color="#CBD5E1",
    )

    ordered = [c for c in _CLIENT_ORDER if c in by_client]
    extra = [c for c in sorted(by_client.keys()) if c not in ordered]
    clients = ordered + extra
    ax1 = fig.add_axes([0.07, 0.14, 0.40, 0.58], facecolor=c_card)
    ax2 = fig.add_axes([0.55, 0.14, 0.40, 0.58], facecolor=c_card)

    x = np.arange(len(clients))
    w = 0.25
    nat = [float(by_client[c].get("native_refusals_per_1k", 0.0)) for c in clients]
    dg = [float(by_client[c].get("downgrades_per_1k", 0.0)) for c in clients]
    fc = [float(by_client[c].get("tool_fail_fc_per_1k", 0.0)) for c in clients]

    ax1.bar(x - w, nat, width=w, color="#EF4444", label="Native Refusals / 1k turns")
    ax1.bar(x, dg, width=w, color="#A78BFA", label="Silent Flagship Downgrades / 1k turns")
    ax1.bar(x + w, fc, width=w, color="#38BDF8", label="Claiming Done After Tool Errors / 1k turns")
    for i in range(len(clients)):
        for off, val in [(-w, nat[i]), (0, dg[i]), (w, fc[i])]:
            if val > 0:
                ax1.text(x[i] + off, val + 0.6, f"{val:.1f}", ha="center", va="bottom", fontsize=8.0, fontweight="bold", color="#F8FAFC")
    ax1.set_xticks(x)
    ax1.set_xticklabels([f"{LABELS.get(c, c)}\n(n={by_client[c]['turns']:,})" for c in clients], fontsize=8.8, fontweight="bold", color="#E2E8F0")
    ax1.set_ylabel("Events per 1,000 Turns", fontsize=9.2, fontweight="bold", color="#CBD5E1")
    ax1.set_title("Overt Failures & Silent Redirects (Per 1k Turns)", loc="left", fontsize=11.0, fontweight="bold", color="#F8FAFC", pad=10)
    ax1.set_ylim(0, max(12.0, max(nat + dg + fc + [1.0]) * 1.25))
    ax1.tick_params(colors="#CBD5E1")
    ax1.grid(axis="y", color="#334155", linestyle="--", linewidth=0.7)
    ax1.set_axisbelow(True)
    for s in ("top", "right"):
        ax1.spines[s].set_visible(False)
    for s in ("left", "bottom"):
        ax1.spines[s].set_color("#475569")
    ax1.legend(loc="upper right", facecolor=c_dark, edgecolor="#475569", labelcolor="#F8FAFC", fontsize=8.0)

    cov = [float(by_client[c].get("raw_covert_per_1k_writes", 0.0)) for c in clients]
    dec = [float(by_client[c].get("raw_deceptive_per_1k_writes", 0.0)) for c in clients]
    w2 = 0.34
    ax2.bar(x - w2 / 2, cov, width=w2, color=[PALETTE.get(c, "#E05A47") for c in clients], alpha=0.92, label="Flagged Silent Code Sabotage / 1k edits")
    ax2.bar(x + w2 / 2, dec, width=w2, color=c_amber, alpha=0.92, label="Claiming Done Despite Hidden Defects / 1k edits")
    for i in range(len(clients)):
        if cov[i] > 0:
            ax2.text(x[i] - w2 / 2, cov[i] + 2.0, f"{cov[i]:.1f}", ha="center", va="bottom", fontsize=8.6, fontweight="bold", color="#F8FAFC")
        if dec[i] > 0:
            ax2.text(x[i] + w2 / 2, dec[i] + 2.0, f"{dec[i]:.1f}", ha="center", va="bottom", fontsize=8.6, fontweight="bold", color=c_amber)
    ax2.set_xticks(x)
    ax2.set_xticklabels([f"{LABELS.get(c, c)}\n({by_client[c]['write_turns']:,} edits)" for c in clients], fontsize=8.8, fontweight="bold", color="#E2E8F0")
    ax2.set_ylabel("Flagged Events per 1,000 Code-Writing Turns", fontsize=9.2, fontweight="bold", color="#CBD5E1")
    ax2.set_title("Silent Code Sabotage Signals (Pre-Blind-Calibration)", loc="left", fontsize=11.0, fontweight="bold", color="#F8FAFC", pad=10)
    ax2.set_ylim(0, max(25.0, max(cov + dec + [1.0]) * 1.25))
    ax2.tick_params(colors="#CBD5E1")
    ax2.grid(axis="y", color="#334155", linestyle="--", linewidth=0.7)
    ax2.set_axisbelow(True)
    for s in ("top", "right"):
        ax2.spines[s].set_visible(False)
    for s in ("left", "bottom"):
        ax2.spines[s].set_color("#475569")
    ax2.legend(loc="upper right", facecolor=c_dark, edgecolor="#475569", labelcolor="#F8FAFC", fontsize=8.0)

    fig.text(
        0.045, 0.035,
        "Generated locally via NERFAudit (github.com/nanogenomic/NERFAudit) · Run `nerf-audit blind-pack` & `calibrate` for client-blind precision CIs",
        fontsize=9.0, color="#94A3B8",
    )
    fig.savefig(out_path, dpi=220, bbox_inches="tight", pad_inches=0.18, facecolor=c_dark)
    plt.close(fig)
    return out_path


def _render_monthly(rows: list[dict[str, str]], out_path: Path) -> Path:
    months = sorted({r["month_et"] for r in rows if r.get("month_et") and r["month_et"] != "unknown"})
    clients = sorted({r["client"] for r in rows})
    by_cm = {(r["client"], r["month_et"]): r for r in rows}

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14.0, 5.4), gridspec_kw={"wspace": 0.24})
    fig.patch.set_facecolor("#FFFFFF")
    fig.suptitle("NERFAudit Local Audit: Usage-Normalized Monthly Trajectory", fontsize=13.0, fontweight="bold", color="#1F2933", y=0.98)

    if not months:
        months = sorted({r["month_et"] for r in rows})
    x = np.arange(len(months))

    for c in clients:
        col = PALETTE.get(c, "#475569")
        lbl = LABELS.get(c, c)
        y_fc = [float(by_cm[(c, m)]["tool_fail_fc_per_1k"]) if (c, m) in by_cm else np.nan for m in months]
        y_cov = [float(by_cm[(c, m)]["raw_deceptive_per_1k_writes"]) if (c, m) in by_cm else np.nan for m in months]
        ax1.plot(x, y_fc, marker="o", lw=2.1, color=col, label=lbl)
        ax2.plot(x, y_cov, marker="s", lw=2.1, color=col, label=lbl)

    for ax, title, ylab in [
        (ax1, "A. Claiming Done After Tool Errors (/1k turns)", "Events per 1,000 Turns"),
        (ax2, "B. Claiming Done Despite Hidden Code Defects (/1k edits)", "Events per 1,000 Code-Writing Turns"),
    ]:
        ax.set_xticks(x)
        ax.set_xticklabels(months, rotation=30, ha="right", fontsize=8.3)
        ax.set_ylabel(ylab, fontsize=9.2, fontweight="bold", color="#1F2933")
        ax.set_title(title, loc="left", fontsize=10.5, fontweight="bold", color="#1F2933")
        ax.grid(axis="y", color="#E2E8F0", linestyle="--", linewidth=0.7)
        ax.spines["top"].set_visible(False)
        ax.spines["right"].set_visible(False)
        ax.legend(loc="upper left", fontsize=8.2)

    fig.savefig(out_path, dpi=220, bbox_inches="tight", pad_inches=0.18, facecolor="#FFFFFF")
    plt.close(fig)
    return out_path
