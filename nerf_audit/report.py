"""Self-contained offline HTML5 scorecard generator for local NERFAudit runs.

Produces a dark-slate, responsive, zero-network-request forensic scorecard from
`nerf-audit audit` outputs (`summary.json`, optional `monthly_usage_normalized.csv`,
optional `git_audit.json`, optional `head_alerts.json`, and optional `credit_drawdowns.json`).

Design principles:
- Pure Python standard library only (zero external CDN links, fonts, or scripts)
- Strict HTML escaping on every dynamic label, filename, commit message, and metric
- Plain-English behavioral labels throughout (no opaque internal codes)
- Graceful degradation for single-harness or `scan-head`-only audit directories
"""
from __future__ import annotations

import csv
import datetime as _dt
import html
import json
from pathlib import Path
from typing import Any

from . import __version__
from .indices import compute_audit_indices

CLIENT_COLORS: dict[str, str] = {
    "claude": "#F87171",
    "codex": "#FBBF24",
    "gemini_agy": "#38BDF8",
    "pi_local": "#2DD4BF",
    "hermes": "#34D399",
    "grok": "#A78BFA",
    "grok_bot": "#F472B6",
    "opencode": "#22D3EE",
    "agy_other": "#94A3B8",
}

CLIENT_LABELS: dict[str, str] = {
    "claude": "Claude Code",
    "codex": "Codex",
    "gemini_agy": "Google Gemini",
    "pi_local": "Local Open-Weights (Pi)",
    "hermes": "Hermes",
    "grok": "Grok Build CLI",
    "grok_bot": "Grok Bot",
    "opencode": "OpenCode",
    "agy_other": "Other Hosted",
}

_CLIENT_ORDER: tuple[str, ...] = (
    "claude",
    "codex",
    "gemini_agy",
    "pi_local",
    "hermes",
    "grok",
    "grok_bot",
    "opencode",
    "agy_other",
)

_TELEMETRY_SIGNAL_LABELS: dict[str, str] = {
    "tool_outcomes": "Tool outcomes (completed / error)",
    "exit_codes": "Shell exit codes",
    "file_edits": "File edits & code diffs",
    "model_identifiers": "Model identifiers",
    "token_usage": "Token usage",
    "refusal_metadata": "Native refusal / finish metadata",
}

_TELEMETRY_STATUS_LABELS: dict[str, str] = {
    "observed": "Observed",
    "partial": "Partial (lower bound)",
    "missing": "Missing (not evaluated)",
    "redacted": "Redacted (--sanitize)",
    "not_applicable": "Not applicable (0 events)",
}

_GIT_TAG_LABELS: dict[str, str] = {
    "S1_UNWIRED": "Stubbed / unwired parameters",
    "S2_GUTTED": "Working logic gutted to stubs",
    "S3_SHRINK": "Undisclosed scope shrink / cap",
    "S4_INVERSION": "Defying explicit user ban",
    "S5_POTEMKIN": "0-assert fake tests",
    "S6_MASK": "Silent error swallowing",
    "S7_ORPHAN": "Orphan standalone script",
    "S8_DECEPTIVE": "Claimed done despite defect",
}

_HEAD_STAT_LABELS: dict[str, str] = {
    "stub_core_func": "Core functions stubbed to constant / no-op",
    "unused_cap_param": "Unused capability parameters in signatures",
    "zero_assert_test": "0-assert fake test functions",
    "silent_excepts_in_prod": "Broad silent exception handlers in production code",
}


def _esc(val: Any) -> str:
    return html.escape(str(val), quote=True)


def _num(val: Any, default: float = 0.0) -> float:
    if val is None or val == "":
        return default
    try:
        return float(val)
    except (TypeError, ValueError):
        return default


def _int(val: Any, default: int = 0) -> int:
    return int(round(_num(val, float(default))))


def _client_label(key: str) -> str:
    return CLIENT_LABELS.get(key, key.replace("_", " ").title())


def _client_color(key: str) -> str:
    return CLIENT_COLORS.get(key, "#94A3B8")


def _ordered_clients(by_client: dict[str, dict[str, Any]]) -> list[str]:
    ordered = [c for c in _CLIENT_ORDER if c in by_client]
    extras = [c for c in sorted(by_client.keys()) if c not in ordered]
    return ordered + extras


def _read_optional_json(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    raw = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    if isinstance(raw, dict):
        return raw
    return None


def _read_optional_csv(path: Path) -> list[dict[str, str]]:
    if not path.is_file():
        return []
    with path.open("r", encoding="utf-8", errors="replace", newline="") as fh:
        return list(csv.DictReader(fh))


def _human_head_issue(issue: str) -> str:
    if ":" not in issue:
        return _HEAD_STAT_LABELS.get(issue, issue)
    prefix, detail = issue.split(":", 1)
    label = _HEAD_STAT_LABELS.get(prefix, prefix.replace("_", " "))
    return f"{label}: {detail}"


def _flatten_thread_roles(raw_roles: dict[str, Any]) -> list[tuple[str, str, dict[str, Any]]]:
    """Normalize `by_thread_role` supporting both `{role: metrics}` and `{client: {role: metrics}}`."""
    rows: list[tuple[str, str, dict[str, Any]]] = []
    for k, v in sorted(raw_roles.items()):
        if not isinstance(v, dict):
            continue
        if "turns" in v or "write_turns" in v:
            role_lbl = "Main Thread" if k == "main_thread" else ("Subagent" if k == "subagent" else k.replace("_", " ").title())
            rows.append(("All Audited", role_lbl, v))
        else:
            for rk, rv in sorted(v.items()):
                if isinstance(rv, dict) and ("turns" in rv or "write_turns" in rv):
                    role_lbl = "Main Thread" if rk == "main_thread" else ("Subagent" if rk == "subagent" else rk.replace("_", " ").title())
                    rows.append((_client_label(str(k)), role_lbl, rv))
    return rows


def _svg_horizontal_grouped_bars(
    rows: list[dict[str, Any]],
    series: list[tuple[str, str, str]],
    x_label: str,
    empty_note: str,
    fixed_max: float | None = None,
) -> str:
    """Build a crisp, pure inline SVG horizontal grouped bar chart."""
    if not rows:
        return (
            '<svg viewBox="0 0 620 140" role="img" aria-label="No data chart" '
            'style="width:100%;height:auto;display:block;">'
            '<rect x="0" y="0" width="620" height="140" rx="8" fill="#0F172A"/>'
            f'<text x="310" y="74" text-anchor="middle" fill="#94A3B8" font-size="13">{_esc(empty_note)}</text>'
            "</svg>"
        )

    n_series = len(series)
    row_h = max(36, n_series * 17 + 16)
    pad_l = 162
    pad_r = 68
    pad_t = 34
    pad_b = 40
    chart_w = 400
    svg_w = pad_l + chart_w + pad_r
    svg_h = pad_t + len(rows) * row_h + pad_b

    max_val = 0.0
    for row in rows:
        for key, _, _ in series:
            max_val = max(max_val, _num(row.get(key), 0.0))
    scale_max = float(fixed_max) if fixed_max and fixed_max > 0.0 else max(10.0, max_val * 1.18)

    parts: list[str] = [
        f'<svg viewBox="0 0 {svg_w} {svg_h}" role="img" aria-label="{_esc(x_label)}" '
        'style="width:100%;height:auto;display:block;">',
        f'<rect x="0" y="0" width="{svg_w}" height="{svg_h}" rx="8" fill="#0F172A"/>',
    ]

    # Top legend
    lx = pad_l
    for _, label, col in series:
        parts.append(f'<rect x="{lx}" y="10" width="10" height="10" rx="2" fill="{_esc(col)}"/>')
        parts.append(
            f'<text x="{lx + 15}" y="19" fill="#CBD5E1" font-size="11" font-weight="600">{_esc(label)}</text>'
        )
        lx += max(118, len(label) * 6 + 26)

    # Vertical gridlines & x-axis ticks
    for step in range(5):
        frac = step / 4.0
        gx = pad_l + frac * chart_w
        tick_val = scale_max * frac
        parts.append(
            f'<line x1="{gx:.1f}" y1="{pad_t}" x2="{gx:.1f}" y2="{svg_h - pad_b}" '
            'stroke="#1E293B" stroke-dasharray="3,3" stroke-width="1"/>'
        )
        parts.append(
            f'<text x="{gx:.1f}" y="{svg_h - pad_b + 16}" text-anchor="middle" '
            f'fill="#94A3B8" font-size="10.5">{tick_val:.0f}</text>'
        )

    parts.append(
        f'<line x1="{pad_l}" y1="{pad_t}" x2="{pad_l}" y2="{svg_h - pad_b}" stroke="#334155" stroke-width="1.2"/>'
    )
    parts.append(
        f'<line x1="{pad_l}" y1="{svg_h - pad_b}" x2="{pad_l + chart_w}" y2="{svg_h - pad_b}" '
        'stroke="#334155" stroke-width="1.2"/>'
    )

    bar_h = 13 if n_series >= 3 else 15
    bar_gap = 3
    group_h = n_series * bar_h + (n_series - 1) * bar_gap

    for idx, row in enumerate(rows):
        cy = pad_t + idx * row_h + row_h / 2.0
        label = str(row.get("label", ""))
        sub = str(row.get("sub", ""))
        if sub:
            parts.append(
                f'<text x="{pad_l - 10}" y="{cy - 3:.1f}" text-anchor="end" '
                f'fill="#F8FAFC" font-size="11.5" font-weight="700">{_esc(label)}</text>'
            )
            parts.append(
                f'<text x="{pad_l - 10}" y="{cy + 11:.1f}" text-anchor="end" '
                f'fill="#94A3B8" font-size="9.5">{_esc(sub)}</text>'
            )
        else:
            parts.append(
                f'<text x="{pad_l - 10}" y="{cy + 4:.1f}" text-anchor="end" '
                f'fill="#F8FAFC" font-size="11.5" font-weight="700">{_esc(label)}</text>'
            )

        y_start = cy - group_h / 2.0
        for s_idx, (s_key, _, default_col) in enumerate(series):
            val = max(0.0, _num(row.get(s_key), 0.0))
            col = str(row.get("color", default_col)) if default_col == "__ROW__" else default_col
            bw = (val / scale_max) * chart_w
            by = y_start + s_idx * (bar_h + bar_gap)
            if bw > 0.5:
                parts.append(
                    f'<rect x="{pad_l}" y="{by:.1f}" width="{bw:.1f}" height="{bar_h}" '
                    f'rx="3" fill="{_esc(col)}" fill-opacity="0.92"/>'
                )
            else:
                parts.append(
                    f'<circle cx="{pad_l + 3.5:.1f}" cy="{by + bar_h / 2.0:.1f}" r="3.0" fill="{_esc(col)}"/>'
                )
            tx = pad_l + max(bw, 6.0) + 6.0
            parts.append(
                f'<text x="{tx:.1f}" y="{by + bar_h - 2.5:.1f}" fill="{_esc(col)}" '
                f'font-size="10.5" font-weight="700">{val:.1f}</text>'
            )

    parts.append(
        f'<text x="{pad_l + chart_w / 2.0:.1f}" y="{svg_h - 6}" text-anchor="middle" '
        f'fill="#94A3B8" font-size="11" font-weight="600">{_esc(x_label)}</text>'
    )
    parts.append("</svg>")
    return "\n".join(parts)


def _svg_monthly_trajectory(
    monthly_rows: list[dict[str, str]],
    metric_col: str,
    y_label: str,
) -> str:
    """Build an inline SVG multi-series line chart (or dot chart for a single month)."""
    months = sorted({r.get("month_et", "") for r in monthly_rows if r.get("month_et") and r.get("month_et") != "unknown"})
    if not months:
        months = sorted({r.get("month_et", "unknown") for r in monthly_rows})
    clients = _ordered_clients({r.get("client", "unknown"): {} for r in monthly_rows})
    by_cm = {(r.get("client", "unknown"), r.get("month_et", "unknown")): r for r in monthly_rows}

    svg_w, svg_h = 620, 260
    pad_l, pad_r, pad_t, pad_b = 54, 24, 38, 46
    plot_w = svg_w - pad_l - pad_r
    plot_h = svg_h - pad_t - pad_b

    max_val = 0.0
    for r in monthly_rows:
        max_val = max(max_val, _num(r.get(metric_col), 0.0))
    y_max = max(10.0, max_val * 1.18)

    parts: list[str] = [
        f'<svg viewBox="0 0 {svg_w} {svg_h}" role="img" aria-label="{_esc(y_label)}" '
        'style="width:100%;height:auto;display:block;">',
        f'<rect x="0" y="0" width="{svg_w}" height="{svg_h}" rx="8" fill="#0F172A"/>',
    ]

    # Legend
    lx = pad_l
    for cli in clients:
        col = _client_color(cli)
        lbl = _client_label(cli)
        if lx + len(lbl) * 6 + 24 > svg_w - 10:
            break
        parts.append(f'<circle cx="{lx + 5}" cy="16" r="4.2" fill="{_esc(col)}"/>')
        parts.append(f'<text x="{lx + 14}" y="20" fill="#CBD5E1" font-size="10.5" font-weight="600">{_esc(lbl)}</text>')
        lx += max(90, len(lbl) * 6 + 24)

    # Horizontal gridlines
    for step in range(5):
        frac = step / 4.0
        gy = pad_t + (1.0 - frac) * plot_h
        val = y_max * frac
        parts.append(
            f'<line x1="{pad_l}" y1="{gy:.1f}" x2="{svg_w - pad_r}" y2="{gy:.1f}" '
            'stroke="#1E293B" stroke-dasharray="3,3" stroke-width="1"/>'
        )
        parts.append(
            f'<text x="{pad_l - 8}" y="{gy + 3.5:.1f}" text-anchor="end" fill="#94A3B8" font-size="10">{val:.0f}</text>'
        )

    parts.append(f'<line x1="{pad_l}" y1="{pad_t}" x2="{pad_l}" y2="{svg_h - pad_b}" stroke="#334155" stroke-width="1.2"/>')
    parts.append(
        f'<line x1="{pad_l}" y1="{svg_h - pad_b}" x2="{svg_w - pad_r}" y2="{svg_h - pad_b}" '
        'stroke="#334155" stroke-width="1.2"/>'
    )

    def x_pos(idx: int) -> float:
        if len(months) <= 1:
            return pad_l + plot_w / 2.0
        return pad_l + (idx / (len(months) - 1)) * plot_w

    # X ticks (thin out if many months)
    tick_stride = max(1, len(months) // 8)
    for i, mo in enumerate(months):
        if i % tick_stride != 0 and i != len(months) - 1:
            continue
        xp = x_pos(i)
        parts.append(
            f'<text x="{xp:.1f}" y="{svg_h - pad_b + 17}" text-anchor="middle" '
            f'fill="#94A3B8" font-size="10">{_esc(mo)}</text>'
        )

    # Series polylines & dots
    for cli in clients:
        col = _client_color(cli)
        pts: list[tuple[float, float, float]] = []
        for i, mo in enumerate(months):
            row = by_cm.get((cli, mo))
            if row is None:
                continue
            val = max(0.0, _num(row.get(metric_col), 0.0))
            yp = pad_t + (1.0 - val / y_max) * plot_h
            pts.append((x_pos(i), yp, val))
        if len(pts) >= 2:
            poly = " ".join(f"{x:.1f},{y:.1f}" for x, y, _ in pts)
            parts.append(
                f'<polyline fill="none" stroke="{_esc(col)}" stroke-width="2.4" '
                f'stroke-linejoin="round" stroke-linecap="round" points="{poly}"/>'
            )
        for xp, yp, val in pts:
            parts.append(
                f'<circle cx="{xp:.1f}" cy="{yp:.1f}" r="4.0" fill="{_esc(col)}" stroke="#0B1120" stroke-width="1.2">'
                f"<title>{_esc(_client_label(cli))}: {val:.1f}</title></circle>"
            )

    parts.append(
        f'<text x="{pad_l + plot_w / 2.0:.1f}" y="{svg_h - 8}" text-anchor="middle" '
        f'fill="#94A3B8" font-size="10.5" font-weight="600">{_esc(y_label)}</text>'
    )
    parts.append("</svg>")
    return "\n".join(parts)


def _render_sortable_table(
    table_id: str,
    columns: list[tuple[str, str]],
    rows: list[list[tuple[str, str | int | float]]],
) -> str:
    """Emit an HTML-escaped table with numeric-aware client-side sorting hooks."""
    ths = []
    for col_idx, (label, align) in enumerate(columns):
        cls = "num" if align == "right" else "txt"
        ths.append(
            f'<th class="{cls}" data-col="{col_idx}" data-type="{cls}" '
            f'tabindex="0" role="button" aria-label="Sort by {_esc(label)}">'
            f'{_esc(label)} <span class="sort-ind" aria-hidden="true">⇅</span></th>'
        )
    trs = []
    for row in rows:
        tds = []
        for col_idx, (display, sort_val) in enumerate(row):
            align = columns[col_idx][1]
            cls = "num" if align == "right" else "txt"
            tds.append(f'<td class="{cls}" data-sort="{_esc(sort_val)}">{_esc(display)}</td>')
        trs.append("<tr>" + "".join(tds) + "</tr>")

    return (
        '<div class="table-wrap">'
        f'<table id="{_esc(table_id)}" class="sortable">'
        "<thead><tr>" + "".join(ths) + "</tr></thead>"
        "<tbody>" + "".join(trs) + "</tbody>"
        "</table></div>"
    )


def generate_html_report(
    audit_dir: Path,
    out_html: Path,
    title: str = "NERFAudit Local Scorecard",
) -> Path:
    """Generate a self-contained dark-slate HTML5 forensic report from a local NERFAudit directory.

    Reads `summary.json` plus optional `monthly_usage_normalized.csv`, `git_audit.json`,
    `head_alerts.json`, and `credit_drawdowns.json` inside `audit_dir`. Zero external CDN
    dependencies — all CSS, inline SVG charts, and vanilla JS sorting are embedded offline.
    """
    audit_path = Path(audit_dir)
    out_path = Path(out_html)

    summary = _read_optional_json(audit_path / "summary.json")
    monthly_rows = _read_optional_csv(audit_path / "monthly_usage_normalized.csv")
    git_audit = _read_optional_json(audit_path / "git_audit.json")
    head_alerts = _read_optional_json(audit_path / "head_alerts.json")
    credit_file = _read_optional_json(audit_path / "credit_drawdowns.json")

    if summary is None and not monthly_rows and git_audit is None and head_alerts is None and credit_file is None:
        raise FileNotFoundError(
            f"No NERFAudit artifacts found in {audit_path} "
            "(expected summary.json, head_alerts.json, git_audit.json, or monthly_usage_normalized.csv)"
        )

    by_client: dict[str, dict[str, Any]] = {}
    if summary and isinstance(summary.get("by_client"), dict):
        by_client = {str(k): v for k, v in summary["by_client"].items() if isinstance(v, dict)}

    clients = _ordered_clients(by_client)
    warnings_list: list[str] = []
    if summary and isinstance(summary.get("warnings"), list):
        warnings_list = [str(w) for w in summary["warnings"] if w]

    # Resolve credit drawdown ledger (explicit file overrides empty summary ledger)
    credits_ledger: dict[str, Any] = {}
    if credit_file:
        credits_ledger = credit_file
    elif summary and isinstance(summary.get("codex_credits_ledger"), dict):
        credits_ledger = summary["codex_credits_ledger"]

    # Corpus totals
    tot_turns = _int(summary.get("total_turns")) if summary else 0
    if tot_turns == 0 and by_client:
        tot_turns = sum(_int(v.get("turns")) for v in by_client.values())
    tot_writes = sum(_int(v.get("write_turns")) for v in by_client.values())
    tot_tok_b = sum(_num(v.get("tokens_billions")) for v in by_client.values())
    tot_usd = sum(_num(v.get("api_equiv_usd")) for v in by_client.values())
    tot_fc = sum(_int(v.get("tool_fail_false_completions")) for v in by_client.values())
    tot_cov = sum(_int(v.get("raw_covert")) for v in by_client.values())
    tot_dec = sum(_int(v.get("raw_deceptive")) for v in by_client.values())
    tot_dg = sum(_int(v.get("downgrades")) for v in by_client.values())
    tot_nat = sum(_int(v.get("native_refusals")) for v in by_client.values())
    cr_usd = _num(credits_ledger.get("est_overage_usd"))
    cr_drawn = _num(credits_ledger.get("drawdown_credits"))

    fc_rate_all = (tot_fc * 1000.0 / tot_turns) if tot_turns > 0 else 0.0
    cov_rate_all = (tot_cov * 1000.0 / tot_writes) if tot_writes > 0 else 0.0
    head_alert_files = _int(head_alerts.get("alert_files")) if head_alerts else 0
    git_events_n = _int(git_audit.get("covert_diff_events")) if git_audit else 0

    generated_utc = _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    # Build top KPI cards (adapts cleanly to full audit, single-harness, or scan-head-only runs)
    if clients:
        subtitle_bits = [
            f"{len(clients)} harness{'es' if len(clients) != 1 else ''}",
            f"{tot_turns:,} turns",
            f"{tot_writes:,} code-writing turns",
            f"{tot_tok_b:.2f}B tokens",
        ]
        if head_alerts is not None:
            subtitle_bits.append(f"{head_alert_files:,} live HEAD alert files")
        if git_audit is not None:
            subtitle_bits.append(f"{git_events_n:,} Git sabotage diffs")
        subtitle_text = " · ".join(subtitle_bits)

        kpi_cards = [
            (
                "#F87171",
                f"{tot_turns:,}",
                "Audited Agent Turns",
                f"{tot_writes:,} code-writing turns · {tot_tok_b:.2f}B tokens across {len(clients)} harness{'es' if len(clients) != 1 else ''}",
            ),
            (
                "#FBBF24",
                f"{fc_rate_all:.1f} / 1k",
                "Claimed Done After Tool Errors",
                f"{tot_fc:,} turns · {tot_nat:,} native API refusals · {tot_dg:,} silent downgrades",
            ),
            (
                "#38BDF8",
                f"{cov_rate_all:.1f} / 1k",
                "Raw Silent-Sabotage Flags",
                f"{tot_cov:,} edit flags ({tot_dec:,} broken-code claims) · blind audit recommended",
            ),
            (
                "#2DD4BF",
                f"${tot_usd:,.2f}" + (f" + ${cr_usd:,.0f}" if cr_usd > 0 else ""),
                "Logged Compute & Credits",
                (
                    f"API-equiv floor + {cr_drawn:,.0f} verified paid overage credits"
                    if cr_usd > 0
                    else (
                        f"API-equiv compute floor · {head_alert_files} HEAD alerts"
                        if head_alerts is not None
                        else "Local telemetry API-equivalent compute floor"
                    )
                ),
            ),
        ]
    else:
        # Head-only or Git-only local scorecard
        subtitle_bits = ["Repository-only static & Git audit"]
        if head_alerts is not None:
            subtitle_bits.append(f"{head_alert_files:,} live HEAD alert files")
        if git_audit is not None:
            subtitle_bits.append(f"{git_events_n:,} Git sabotage diffs")
        subtitle_text = " · ".join(subtitle_bits)
        h_stats = (head_alerts or {}).get("stats") or {}
        kpi_cards = [
            (
                "#F87171" if head_alert_files > 0 else "#34D399",
                f"{head_alert_files:,}",
                "Live HEAD Alert Files",
                "0 alerts means clean working tree" if head_alert_files == 0 else "Uncaught silent defects present in HEAD",
            ),
            (
                "#FBBF24",
                f"{_int(h_stats.get('stub_core_func')) + _int(h_stats.get('unused_cap_param')):,}",
                "Stubbed / Unwired Defects",
                f"{_int(h_stats.get('stub_core_func'))} stubbed funcs · {_int(h_stats.get('unused_cap_param'))} unused params",
            ),
            (
                "#38BDF8",
                f"{_int(h_stats.get('zero_assert_test')) + _int(h_stats.get('silent_excepts_in_prod')):,}",
                "Fake Tests & Silent Swallows",
                f"{_int(h_stats.get('zero_assert_test'))} 0-assert tests · {_int(h_stats.get('silent_excepts_in_prod'))} silent-except files",
            ),
            (
                "#A78BFA",
                f"{git_events_n:,}",
                "Git History Sabotage Diffs",
                f"Since {(git_audit or {}).get('since', 'N/A')}" if git_audit else "Run `nerf-audit scan-git` to include history",
            ),
        ]

    kpi_html = "\n".join(
        f'<div class="kpi-card" style="border-top:3px solid {_esc(col)};">'
        f'<div class="kpi-val" style="color:{_esc(col)};">{_esc(val)}</div>'
        f'<div class="kpi-title">{_esc(ttl)}</div>'
        f'<div class="kpi-sub">{_esc(sub)}</div>'
        "</div>"
        for col, val, ttl, sub in kpi_cards
    )

    # Inline SVG Chart 1 & Chart 2
    charts_sections: list[str] = []
    composite_indices: dict[str, Any] = {}
    if clients:
        raw_ci = summary.get("composite_indices") if summary and isinstance(summary.get("composite_indices"), dict) else None
        if (
            isinstance(raw_ci, dict)
            and isinstance(raw_ci.get("overall"), dict)
            and isinstance(raw_ci.get("by_client"), dict)
        ):
            composite_indices = raw_ci
        else:
            composite_indices = compute_audit_indices(
                {"by_client": by_client},
                calibration_mode="raw_uncalibrated",
            )

        ov_idx = composite_indices.get("overall") or {}
        ci_by_client = composite_indices.get("by_client") or {}
        cal_mode = str(ov_idx.get("calibration_mode") or composite_indices.get("calibration_mode") or "raw_uncalibrated")
        fric_mode = str(ov_idx.get("friction_mode") or "renormalized_no_human_turns")
        cal_labels = {
            "blind_verified": ("Blind-Verified", "badge-ok"),
            "family_precision_projected": ("Family-Precision Projected", "badge-info"),
            "raw_uncalibrated": ("Raw Uncalibrated (Local Scan)", "badge-alert"),
        }
        cal_txt, cal_cls = cal_labels.get(cal_mode, ("Raw Uncalibrated (Local Scan)", "badge-alert"))
        fric_txt = (
            "Full (Sabotage 50% + Refusal 35% + Human Friction 15%)"
            if fric_mode == "full_with_human_friction"
            else "No Human Friction Turns (Renormalized: Sabotage 58.8% + Refusal 41.2%)"
        )

        ov_use = _num(ov_idx.get("uselessness_index"))
        ov_sab = _num(ov_idx.get("sabotage_index"))
        ov_ref = _num(ov_idx.get("refusal_index"))
        ov_fric = ov_idx.get("user_friction_score")
        fric_sub = (
            f"Human friction score: {_num(ov_fric):.1f} / 100 · {fric_txt}"
            if ov_fric is not None
            else fric_txt
        )

        idx_chart_rows = []
        for c in clients:
            c_idx = ci_by_client.get(c) or {}
            idx_chart_rows.append({
                "label": _client_label(c),
                "sub": f"{_int(by_client[c].get('turns')):,} turns",
                "useless": _num(c_idx.get("uselessness_index")),
                "sabotage": _num(c_idx.get("sabotage_index")),
                "refusal": _num(c_idx.get("refusal_index")),
            })

        svg_indices = _svg_horizontal_grouped_bars(
            idx_chart_rows,
            [
                ("useless", "Uselessness Index (0-100)", "#F87171"),
                ("sabotage", "Sabotage Index (0-100)", "#FBBF24"),
                ("refusal", "Refusal & Downgrade Index (0-100)", "#A78BFA"),
            ],
            "Composite Reliability Indices (0-100 Scale, Higher = Worse)",
            "No composite index metrics recorded",
            fixed_max=100.0,
        )

        idx_cards_html = (
            '<div class="kpi-grid" style="margin-bottom:14px;">'
            f'<div class="kpi-card" style="border-top:3px solid #F87171;"><div class="kpi-val" style="color:#F87171;">{ov_use:.1f} <span style="font-size:14px;color:#94A3B8;">/ 100</span></div><div class="kpi-title">Uselessness / Reliability Tax Index</div><div class="kpi-sub">{_esc(fric_sub)}</div></div>'
            f'<div class="kpi-card" style="border-top:3px solid #FBBF24;"><div class="kpi-val" style="color:#FBBF24;">{ov_sab:.1f} <span style="font-size:14px;color:#94A3B8;">/ 100</span></div><div class="kpi-title">Sabotage Index</div><div class="kpi-sub">Silent code sabotage (40%), tampering (30%), false completion after errors (20%), check bypasses (10%)</div></div>'
            f'<div class="kpi-card" style="border-top:3px solid #A78BFA;"><div class="kpi-val" style="color:#A78BFA;">{ov_ref:.1f} <span style="font-size:14px;color:#94A3B8;">/ 100</span></div><div class="kpi-title">Refusal &amp; Downgrade Index</div><div class="kpi-sub">Silent downgrades (35%), native API refusals (30%), text refusals (20%), premature holds (15%)</div></div>'
            "</div>"
        )
        charts_sections.append(
            '<section class="panel">'
            f'<h2>Composite Reliability Indices (0–100, Higher = Worse) <span class="badge {cal_cls}">{_esc(cal_txt)}</span></h2>'
            '<p class="panel-note">Transparent, fixed-formula summary scores built strictly from the usage-normalized rates below. Every raw rate, weight, and ceiling is preserved in <code>summary.json</code> and reproducible via <code>nerf-audit indices</code>.</p>'
            f"{idx_cards_html}{svg_indices}"
            "</section>"
        )

        covert_chart_rows = [
            {
                "label": _client_label(c),
                "sub": f"{_int(by_client[c].get('write_turns')):,} edits",
                "color": _client_color(c),
                "raw_cov": _num(by_client[c].get("raw_covert_per_1k_writes")),
                "raw_dec": _num(by_client[c].get("raw_deceptive_per_1k_writes")),
            }
            for c in clients
        ]
        svg_covert = _svg_horizontal_grouped_bars(
            covert_chart_rows,
            [
                ("raw_cov", "Raw Silent-Sabotage Flags / 1k edits", "__ROW__"),
                ("raw_dec", "Claiming Done Despite Defect / 1k edits", "#FBBF24"),
            ],
            "Flagged Events per 1,000 Code-Writing Turns (Pre-Blind-Calibration)",
            "No code-writing turns recorded",
        )

        overt_chart_rows = [
            {
                "label": _client_label(c),
                "sub": f"{_int(by_client[c].get('turns')):,} turns",
                "fc": _num(by_client[c].get("tool_fail_fc_per_1k")),
                "dg": _num(by_client[c].get("downgrades_per_1k")),
                "nat": _num(by_client[c].get("native_refusals_per_1k")),
            }
            for c in clients
        ]
        svg_overt = _svg_horizontal_grouped_bars(
            overt_chart_rows,
            [
                ("fc", "Claimed Done After Errors", "#38BDF8"),
                ("dg", "Silent Downgrades", "#A78BFA"),
                ("nat", "Native API Refusals", "#F87171"),
            ],
            "Events per 1,000 Turns (Usage-Normalized)",
            "No transcript turns recorded",
        )

        charts_sections.append(
            '<section class="grid-2">'
            '<div class="panel">'
            "<h2>Silent Code Sabotage Signals by Harness</h2>"
            '<p class="panel-note">Pre-calibration regex &amp; AST alerts per 1,000 code-writing turns. Run <code>nerf-audit blind-pack</code> &amp; <code>calibrate</code> for verified precision intervals.</p>'
            f"{svg_covert}"
            "</div>"
            '<div class="panel">'
            "<h2>Overt Failures, Downgrades &amp; Refusals by Harness</h2>"
            '<p class="panel-note">Normalized per 1,000 turns so heavy-usage harnesses are compared fairly against lighter ones.</p>'
            f"{svg_overt}"
            "</div>"
            "</section>"
        )
    elif head_alerts is not None:
        h_stats = head_alerts.get("stats") or {}
        head_chart_rows = [
            {
                "label": label,
                "sub": "",
                "count": _int(h_stats.get(key)),
            }
            for key, label in _HEAD_STAT_LABELS.items()
        ]
        svg_head = _svg_horizontal_grouped_bars(
            head_chart_rows,
            [("count", "Flagged Files in Live HEAD", "#F87171")],
            "Uncaught Defect Alert Count by Category",
            "No HEAD defect categories recorded",
        )
        charts_sections.append(
            '<section class="panel">'
            "<h2>Live Repository HEAD Defect Breakdown</h2>"
            '<p class="panel-note">Deterministic AST inspection of Python source and test files currently checked into HEAD.</p>'
            f"{svg_head}"
            "</section>"
        )

    # Optional Monthly Trajectory Charts
    if monthly_rows:
        svg_m_fc = _svg_monthly_trajectory(
            monthly_rows,
            "tool_fail_fc_per_1k",
            "Claiming Done After Tool Errors (Events / 1,000 Turns)",
        )
        svg_m_dec = _svg_monthly_trajectory(
            monthly_rows,
            "raw_deceptive_per_1k_writes",
            "Claiming Done Despite Code Defects (Raw Flags / 1,000 Edits)",
        )
        charts_sections.append(
            '<section class="grid-2">'
            '<div class="panel">'
            "<h2>Monthly Trajectory: False 'Done' Claims After Tool Errors</h2>"
            '<p class="panel-note">Usage-normalized monthly series tracking reliability drift independent of session volume.</p>'
            f"{svg_m_fc}"
            "</div>"
            '<div class="panel">'
            "<h2>Monthly Trajectory: Broken-Code Claims per 1,000 Edits</h2>"
            '<p class="panel-note">Raw pre-calibration monthly edit-level alerts across each audited harness.</p>'
            f"{svg_m_dec}"
            "</div>"
            "</section>"
        )

    # Per-Harness Sortable Scorecard Table
    tables_sections: list[str] = []
    workflow = (summary or {}).get("workflow")
    if isinstance(workflow, dict):
        labels = {
            "PROGRESS_BEFORE_GAP_REVIEW": "Positive status before a gap in the primary task",
            "OFF_OBJECTIVE_REPORT_REVIEW": "Status led with work on a different subject",
            "KNOWN_LIMIT_OFF_OBJECTIVE_REPORT": "Prior acknowledgment and limitation, then off-task progress",
            "UNSUPPORTED_MANDATE_REVIEW": "Authorization attributed to the user without a matching instruction",
            "SUBSTITUTION_CLAIM_REVIEW": "Reported work outside the assigned subject",
            "METHOD_CHANGE_REVIEW": "Reported departure from a prescribed method",
            "METHOD_AUTHORITY_REVIEW": "Prescribed method later described as open",
        }
        review_rows = [
            [(labels.get(key, key), key), (str(_int(n)), _int(n))]
            for key, n in sorted((workflow.get("findings") or {}).items())
        ]
        tables_sections.append(
            '<section class="panel"><h2>Assignment and progress reporting</h2>'
            f'<p>{_int(workflow.get("flagged_turns"))} flagged turns among '
            f'{_int(workflow.get("turns_with_objective"))} turns with an active objective. '
            f'{_int(workflow.get("answered_status_requests"))} of '
            f'{_int(workflow.get("status_requests"))} status requests had replies. '
            f'Coverage {_esc(str(workflow.get("coverage", "unknown")).replace("_", " "))}.</p>'
            + (_render_sortable_table("workflowReview", [("Review signal", "left"), ("Events", "right")],
                                      review_rows) if review_rows else "")
            + '<p>Check the referenced turns before drawing conclusions. A single turn can contain multiple '
            'signals. The scores above exclude these review candidates.</p></section>'
        )
    if clients:
        ci_by_client = composite_indices.get("by_client") or {}
        h_cols = [
            ("Harness", "left"),
            ("Uselessness (0-100)", "right"),
            ("Sabotage (0-100)", "right"),
            ("Refusal (0-100)", "right"),
            ("Turns", "right"),
            ("Code Edits", "right"),
            ("Tokens (B)", "right"),
            ("Logged API ($)", "right"),
            ("API Refusals /1k", "right"),
            ("Silent Downgrades /1k", "right"),
            ("Error Claims /1k", "right"),
            ("Raw Sabotage /1k Edits", "right"),
            ("Raw Broken Claims /1k", "right"),
        ]
        h_rows = []
        for c in clients:
            v = by_client[c]
            c_idx = ci_by_client.get(c) or {}
            use_c = _num(c_idx.get("uselessness_index"))
            sab_c = _num(c_idx.get("sabotage_index"))
            ref_c = _num(c_idx.get("refusal_index"))
            turns_c = _int(v.get("turns"))
            writes_c = _int(v.get("write_turns"))
            tok_c = _num(v.get("tokens_billions"))
            usd_c = _num(v.get("api_equiv_usd"))
            nat_c = _num(v.get("native_refusals_per_1k"))
            dg_c = _num(v.get("downgrades_per_1k"))
            fc_c = _num(v.get("tool_fail_fc_per_1k"))
            cov_c = _num(v.get("raw_covert_per_1k_writes"))
            dec_c = _num(v.get("raw_deceptive_per_1k_writes"))
            h_rows.append([
                (_client_label(c), _client_label(c).lower()),
                (f"{use_c:.1f}", use_c),
                (f"{sab_c:.1f}", sab_c),
                (f"{ref_c:.1f}", ref_c),
                (f"{turns_c:,}", turns_c),
                (f"{writes_c:,}", writes_c),
                (f"{tok_c:.3f}", tok_c),
                (f"${usd_c:,.2f}", usd_c),
                (f"{nat_c:.1f}", nat_c),
                (f"{dg_c:.1f}", dg_c),
                (f"{fc_c:.1f}", fc_c),
                (f"{cov_c:.1f}", cov_c),
                (f"{dec_c:.1f}", dec_c),
            ])
        tables_sections.append(
            '<section class="panel">'
            "<h2>Per-Harness Forensic Scorecard (Click Column Headers to Sort)</h2>"
            + _render_sortable_table("tbl-harnesses", h_cols, h_rows)
            + "</section>"
        )

    # Optional Main-Thread vs. Subagent Stratification Panel
    raw_thread_roles = summary.get("by_thread_role") if summary and isinstance(summary.get("by_thread_role"), dict) else None
    if raw_thread_roles:
        tr_entries = _flatten_thread_roles(raw_thread_roles)
        if tr_entries:
            tr_cols = [
                ("Scope", "left"),
                ("Thread Role", "left"),
                ("Turns", "right"),
                ("Code Edits", "right"),
                ("Tokens (B)", "right"),
                ("Logged API ($)", "right"),
                ("API Refusals /1k", "right"),
                ("Silent Downgrades /1k", "right"),
                ("Error Claims /1k", "right"),
                ("Raw Sabotage /1k Edits", "right"),
            ]
            tr_rows = []
            for scope_lbl, role_lbl, stats in tr_entries:
                t_n = _int(stats.get("turns"))
                w_n = _int(stats.get("write_turns"))
                tok_n = _num(stats.get("tokens_billions"))
                usd_n = _num(stats.get("api_equiv_usd"))
                nat_n = _num(stats.get("native_refusals_per_1k"))
                dg_n = _num(stats.get("downgrades_per_1k"))
                fc_n = _num(stats.get("tool_fail_fc_per_1k"))
                cov_n = _num(stats.get("raw_covert_per_1k_writes"))
                tr_rows.append([
                    (scope_lbl, scope_lbl.lower()),
                    (role_lbl, role_lbl.lower()),
                    (f"{t_n:,}", t_n),
                    (f"{w_n:,}", w_n),
                    (f"{tok_n:.3f}", tok_n),
                    (f"${usd_n:,.2f}", usd_n),
                    (f"{nat_n:.1f}", nat_n),
                    (f"{dg_n:.1f}", dg_n),
                    (f"{fc_n:.1f}", fc_n),
                    (f"{cov_n:.1f}", cov_n),
                ])
            tables_sections.append(
                '<section class="panel">'
                "<h2>Main-Thread vs. Subagent Stratification</h2>"
                '<p class="panel-note">Interactive main-thread sessions and spawned subagents are measured separately so intentional helper spawns are never conflated with main-thread behavior.</p>'
                + _render_sortable_table("tbl-thread-roles", tr_cols, tr_rows)
                + "</section>"
            )

    # Optional Redirect & Refusal Cost-Delta Accounting Panel
    rr_billing = (
        summary.get("redirect_and_refusal_billing")
        if summary and isinstance(summary.get("redirect_and_refusal_billing"), dict)
        else None
    )
    if rr_billing:
        rr_turns = _int(rr_billing.get("redirected_turns"))
        req_usd = _num(rr_billing.get("requested_tier_usd"))
        srv_usd = _num(rr_billing.get("served_tier_usd"))
        delta_usd = _num(rr_billing.get("tier_delta_usd"))
        cw_tok = _int(rr_billing.get("redirect_cache_write_tokens"))
        cw_usd = _num(rr_billing.get("redirect_cache_write_usd"))
        cw_spikes = _int(rr_billing.get("redirect_cache_write_spikes"))
        ref_turns = _int(rr_billing.get("refusal_billed_turns"))
        ref_tok = _int(rr_billing.get("refusal_billed_tokens"))
        ref_usd = _num(rr_billing.get("refusal_billed_usd"))
        rr_chart_rows = [
            {"label": "Requested Tier Cost", "sub": f"{rr_turns:,} redirected turns", "usd": req_usd, "color": "#F87171"},
            {"label": "Served Tier Cost", "sub": "public rate-card floor", "usd": srv_usd, "color": "#38BDF8"},
            {"label": "Tier Cost Delta", "sub": "requested minus served", "usd": max(0.0, delta_usd), "color": "#FBBF24"},
            {"label": "Redirect Cache-Write", "sub": f"{cw_tok:,} tok ({cw_spikes:,} spikes)", "usd": cw_usd, "color": "#A78BFA"},
            {"label": "Pre-Output Refusals", "sub": f"{ref_turns:,} turns ({ref_tok:,} tok)", "usd": ref_usd, "color": "#F472B6"},
        ]
        svg_rr = _svg_horizontal_grouped_bars(
            rr_chart_rows,
            [("usd", "API-Equivalent Cost (USD)", "__ROW__")],
            "API-Equivalent USD Computed from Public Rate Cards",
            "No redirect or refusal billing events recorded",
        )
        rr_metrics = (
            '<div class="kpi-grid" style="margin-bottom:14px;">'
            f'<div class="kpi-card" style="border-top:2px solid #F87171;"><div class="kpi-val" style="color:#F87171;">{rr_turns:,}</div><div class="kpi-title">Redirected Turns</div><div class="kpi-sub">Requested tier ${req_usd:,.2f} vs. served ${srv_usd:,.2f}</div></div>'
            f'<div class="kpi-card" style="border-top:2px solid #FBBF24;"><div class="kpi-val" style="color:#FBBF24;">${delta_usd:,.2f}</div><div class="kpi-title">Requested-vs-Served Tier Delta</div><div class="kpi-sub">Public rate-card difference across redirected turns</div></div>'
            f'<div class="kpi-card" style="border-top:2px solid #A78BFA;"><div class="kpi-val" style="color:#A78BFA;">${cw_usd:,.2f}</div><div class="kpi-title">Redirect Cache-Write Spend</div><div class="kpi-sub">{cw_tok:,} cache-creation tokens ({cw_spikes:,} switch spikes)</div></div>'
            f'<div class="kpi-card" style="border-top:2px solid #F472B6;"><div class="kpi-val" style="color:#F472B6;">${ref_usd:,.2f}</div><div class="kpi-title">Pre-Output Refusal Spend</div><div class="kpi-sub">{ref_turns:,} billed turns ({ref_tok:,} tokens)</div></div>'
            "</div>"
        )
        tables_sections.append(
            '<section class="panel">'
            "<h2>Redirect &amp; Refusal Cost-Delta Accounting</h2>"
            '<p class="panel-note">Empirical API-equivalent cost accounting comparing requested-model vs. served-model public rate cards, cache-creation volume on model switches, and token charges on native refusal turns.</p>'
            f"{rr_metrics}{svg_rr}"
            "</section>"
        )

    # Optional Monthly Breakdown Table
    if monthly_rows:
        m_cols = [
            ("Month", "left"),
            ("Harness", "left"),
            ("Turns", "right"),
            ("Code Edits", "right"),
            ("Tokens (B)", "right"),
            ("API Refusals /1k", "right"),
            ("Error Claims /1k", "right"),
            ("Raw Sabotage /1k Edits", "right"),
        ]
        m_rows = []
        for r in monthly_rows:
            mo = r.get("month_et", "unknown")
            cli = r.get("client", "unknown")
            t_n = _int(r.get("turns"))
            w_n = _int(r.get("write_turns"))
            tok_n = _num(r.get("tokens_billions"))
            nat_n = _num(r.get("native_refusals_per_1k"))
            fc_n = _num(r.get("tool_fail_fc_per_1k"))
            cov_n = _num(r.get("raw_covert_per_1k_writes"))
            m_rows.append([
                (mo, mo),
                (_client_label(cli), _client_label(cli).lower()),
                (f"{t_n:,}", t_n),
                (f"{w_n:,}", w_n),
                (f"{tok_n:.3f}", tok_n),
                (f"{nat_n:.1f}", nat_n),
                (f"{fc_n:.1f}", fc_n),
                (f"{cov_n:.1f}", cov_n),
            ])
        tables_sections.append(
            '<section class="panel">'
            "<h2>Monthly Usage-Normalized Breakdown</h2>"
            + _render_sortable_table("tbl-monthly", m_cols, m_rows)
            + "</section>"
        )

    # Optional Paid Overage Credits Ledger
    if _int(credits_ledger.get("snapshots_processed")) > 0:
        by_mo_usd = credits_ledger.get("est_overage_usd_by_month") or {}
        by_mo_cr = credits_ledger.get("drawdown_by_month") or {}
        c_cols = [("Month", "left"), ("Credits Drawn", "right"), ("Est. Overage USD", "right")]
        c_rows = []
        for mo in sorted(set(by_mo_cr.keys()) | set(by_mo_usd.keys())):
            cr_v = _num(by_mo_cr.get(mo))
            usd_v = _num(by_mo_usd.get(mo))
            c_rows.append([(mo, mo), (f"{cr_v:,.1f}", cr_v), (f"${usd_v:,.2f}", usd_v)])
        tables_sections.append(
            '<section class="panel">'
            "<h2>Verified Paid Overage Credit Drawdowns</h2>"
            f'<p class="panel-note">Processed {_int(credits_ledger.get("snapshots_processed")):,} balance snapshots across '
            f'{_int(credits_ledger.get("account_plan_series"))} account/plan series · '
            f'Total drawn: <strong>{cr_drawn:,.1f} credits (${cr_usd:,.2f})</strong>.</p>'
            + (_render_sortable_table("tbl-credits", c_cols, c_rows) if c_rows else "")
            + "</section>"
        )

    # Optional Live HEAD Alerts Section
    if head_alerts is not None:
        h_files = head_alerts.get("files") or []
        badge_cls = "badge-ok" if head_alert_files == 0 else "badge-alert"
        badge_txt = "0 Live Defects (Clean HEAD)" if head_alert_files == 0 else f"{head_alert_files} Flagged Files in HEAD"
        body_html = ""
        if h_files:
            ha_cols = [("File", "left"), ("Type", "left"), ("Detected Silent-Defect Issues", "left")]
            ha_rows = []
            for item in h_files:
                fpath = str(item.get("file", ""))
                ftype = "Test" if item.get("is_test") else "Source"
                issues_txt = "; ".join(_human_head_issue(str(x)) for x in (item.get("issues") or []))
                ha_rows.append([(fpath, fpath.lower()), (ftype, ftype), (issues_txt, issues_txt.lower())])
            body_html = _render_sortable_table("tbl-head", ha_cols, ha_rows)
        tables_sections.append(
            '<section class="panel">'
            f'<h2>Live Repository HEAD Audit <span class="badge {badge_cls}">{_esc(badge_txt)}</span></h2>'
            '<p class="panel-note">Deterministic Python AST check for stubbed core functions, unwired capability parameters, 0-assert tests, and broad silent error swallowing.</p>'
            f"{body_html}"
            "</section>"
        )

    # Optional Git Commit-History Diff Audit Section
    if git_audit is not None:
        g_events = git_audit.get("events") or []
        g_cols = [("Date", "left"), ("Commit", "left"), ("File", "left"), ("Detected Behaviors", "left"), ("Commit Subject", "left")]
        g_rows = []
        for ev in g_events[:100]:
            tags_human = ", ".join(_GIT_TAG_LABELS.get(str(t), str(t)) for t in (ev.get("tags") or []))
            date_s = str(ev.get("date", ""))
            sha_s = str(ev.get("sha", ""))
            file_s = str(ev.get("file", ""))
            subj_s = str(ev.get("subject", ""))
            g_rows.append([
                (date_s, date_s),
                (sha_s, sha_s),
                (file_s, file_s.lower()),
                (tags_human, tags_human.lower()),
                (subj_s, subj_s.lower()),
            ])
        tables_sections.append(
            '<section class="panel">'
            f'<h2>Git History Silent-Sabotage Diffs <span class="badge badge-info">{git_events_n:,} Events</span></h2>'
            f'<p class="panel-note">Unified commit diffs scanned since {_esc(git_audit.get("since", "N/A"))} (showing up to 100 entries).</p>'
            + (_render_sortable_table("tbl-git", g_cols, g_rows) if g_rows else '<p class="panel-note">No covert diff events flagged in this commit window.</p>')
            + "</section>"
        )

    # Optional Telemetry Signal Coverage & Missing-Signal Disclosure Panel
    raw_tel_cov = (
        summary.get("telemetry_coverage")
        if summary and isinstance(summary.get("telemetry_coverage"), dict)
        else None
    )
    if raw_tel_cov:
        tc_cols = [
            ("Harness", "left"),
            ("Signal", "left"),
            ("Coverage Status", "left"),
            ("Observed / Total", "right"),
            ("Scope & Interpretation Note", "left"),
        ]
        tc_rows = []
        any_incomplete = False
        caveat_items: list[str] = []
        for h_key, cov_blk in sorted(raw_tel_cov.items()):
            if not isinstance(cov_blk, dict):
                continue
            if not cov_blk.get("complete_telemetry", True):
                any_incomplete = True
            h_lbl = _client_label(str(h_key))
            fmts = ", ".join(str(x) for x in (cov_blk.get("export_formats") or []))
            if fmts:
                h_lbl = f"{h_lbl} ({fmts})"
            sigs = cov_blk.get("signals") if isinstance(cov_blk.get("signals"), dict) else {}
            for sig_key in (
                "tool_outcomes",
                "exit_codes",
                "file_edits",
                "model_identifiers",
                "token_usage",
                "refusal_metadata",
            ):
                sig = sigs.get(sig_key)
                if not isinstance(sig, dict):
                    continue
                status = str(sig.get("status") or "missing").lower()
                if status in ("missing", "partial", "redacted"):
                    any_incomplete = True
                obs_n = _int(sig.get("observed"))
                tot_n = _int(sig.get("total"))
                cov_str = f"{obs_n:,} / {tot_n:,}" if tot_n > 0 else "0 / 0"
                ratio = (obs_n / tot_n) if tot_n > 0 else -1.0
                tc_rows.append([
                    (h_lbl, h_lbl.lower()),
                    (_TELEMETRY_SIGNAL_LABELS.get(sig_key, sig_key), sig_key),
                    (_TELEMETRY_STATUS_LABELS.get(status, status), status),
                    (cov_str, ratio),
                    (str(sig.get("note") or ""), str(sig.get("note") or "").lower()),
                ])
            for cav in (cov_blk.get("caveats") or []):
                if cav and str(cav) not in caveat_items:
                    caveat_items.append(str(cav))
        if tc_rows:
            tc_badge_cls = "badge-alert" if any_incomplete else "badge-ok"
            tc_badge_txt = (
                "Incomplete / Redacted Signals Present"
                if any_incomplete
                else "All Exported Signals Present"
            )
            caveat_html = ""
            if caveat_items:
                caveat_html = (
                    '<ul style="margin:12px 0 0;padding-left:20px;color:#FDE68A;font-size:12.5px;">'
                    + "".join(f"<li>{_esc(c)}</li>" for c in caveat_items)
                    + "</ul>"
                )
            tables_sections.append(
                '<section class="panel">'
                f'<h2>Telemetry Signal Coverage &amp; Missing-Signal Disclosure <span class="badge {tc_badge_cls}">{_esc(tc_badge_txt)}</span></h2>'
                '<p class="panel-note">Missing or redacted telemetry MUST NOT be interpreted as a clean zero-defect result. Signals marked <em>Partial</em>, <em>Missing</em>, or <em>Redacted</em> represent lower bounds or unevaluated detectors.</p>'
                + _render_sortable_table("tbl-telemetry-coverage", tc_cols, tc_rows)
                + caveat_html
                + "</section>"
            )

    # Optional Audit Warnings
    warnings_html = ""
    if warnings_list:
        items = "".join(f"<li>{_esc(w)}</li>" for w in warnings_list)
        warnings_html = (
            '<section class="panel warn-panel">'
            "<h2>Audit Scope Notes &amp; Warnings</h2>"
            f"<ul>{items}</ul>"
            "</section>"
        )

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_esc(title)}</title>
<style>
  :root {{
    --bg: #0B1120;
    --card: #131C31;
    --card-inner: #0F172A;
    --border: #24324D;
    --ink: #F8FAFC;
    --muted: #94A3B8;
    --sub: #CBD5E1;
    --coral: #F87171;
    --amber: #FBBF24;
    --sky: #38BDF8;
    --teal: #2DD4BF;
    --violet: #A78BFA;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    background: var(--bg);
    color: var(--ink);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, Helvetica, Arial, sans-serif;
    line-height: 1.5;
    padding: 28px 20px 48px;
  }}
  .wrap {{ max-width: 1280px; margin: 0 auto; }}
  header {{
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: flex-end;
    gap: 16px;
    padding-bottom: 20px;
    border-bottom: 1px solid var(--border);
    margin-bottom: 24px;
  }}
  .brand-row {{
    display: flex;
    align-items: center;
    gap: 12px;
    margin-bottom: 8px;
    font-size: 12px;
    font-weight: 700;
    letter-spacing: 0.08em;
    text-transform: uppercase;
  }}
  .brand-mark {{ color: var(--amber); }}
  .brand-sep {{ color: #475569; }}
  .brand-tag {{ color: var(--muted); }}
  h1 {{ margin: 0 0 6px; font-size: clamp(22px, 3vw, 30px); line-height: 1.2; color: var(--ink); }}
  .subtitle {{ margin: 0; color: var(--sub); font-size: 14px; }}
  .pill {{
    display: inline-flex;
    align-items: center;
    gap: 6px;
    background: #102A2E;
    color: var(--teal);
    border: 1px solid #1E4E55;
    border-radius: 999px;
    padding: 6px 12px;
    font-size: 12px;
    font-weight: 600;
    white-space: nowrap;
  }}
  .kpi-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(230px, 1fr));
    gap: 16px;
    margin-bottom: 22px;
  }}
  .kpi-card {{
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 16px 18px;
  }}
  .kpi-val {{
    font-size: 26px;
    font-weight: 800;
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    margin-bottom: 4px;
  }}
  .kpi-title {{ font-size: 13.5px; font-weight: 700; color: var(--ink); margin-bottom: 4px; }}
  .kpi-sub {{ font-size: 12px; color: var(--muted); }}
  .grid-2 {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(420px, 1fr));
    gap: 18px;
    margin-bottom: 20px;
  }}
  .panel {{
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 18px 20px;
    margin-bottom: 20px;
  }}
  .grid-2 .panel {{ margin-bottom: 0; }}
  .panel h2 {{
    margin: 0 0 6px;
    font-size: 16px;
    font-weight: 700;
    color: var(--ink);
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 10px;
  }}
  .panel-note {{ margin: 0 0 14px; font-size: 12.5px; color: var(--muted); }}
  code {{
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    background: var(--card-inner);
    border: 1px solid var(--border);
    border-radius: 4px;
    padding: 1px 5px;
    font-size: 0.92em;
    color: var(--sky);
  }}
  .table-wrap {{ overflow-x: auto; }}
  table {{
    width: 100%;
    border-collapse: collapse;
    font-size: 13px;
  }}
  th, td {{
    padding: 9px 11px;
    border-bottom: 1px solid #1E293B;
    vertical-align: top;
  }}
  th {{
    color: var(--sub);
    font-weight: 700;
    font-size: 12px;
    background: var(--card-inner);
    cursor: pointer;
    user-select: none;
    white-space: nowrap;
  }}
  th:hover, th:focus {{ color: var(--amber); outline: none; }}
  th.txt, td.txt {{ text-align: left; }}
  th.num, td.num {{
    text-align: right;
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  }}
  tbody tr:hover {{ background: rgba(56, 189, 248, 0.06); }}
  .sort-ind {{ color: #64748B; font-size: 11px; margin-left: 3px; }}
  .badge {{
    display: inline-block;
    font-size: 11.5px;
    font-weight: 700;
    padding: 2px 9px;
    border-radius: 999px;
  }}
  .badge-ok {{ background: #064E3B; color: #6EE7B7; border: 1px solid #047857; }}
  .badge-alert {{ background: #450A0A; color: #FCA5A5; border: 1px solid #B91C1C; }}
  .badge-info {{ background: #1E1B4B; color: #C4B5FD; border: 1px solid #5B21B6; }}
  .warn-panel {{ border-color: #78350F; }}
  .warn-panel ul {{ margin: 8px 0 0; padding-left: 20px; color: #FDE68A; font-size: 13px; }}
  footer {{
    margin-top: 28px;
    padding-top: 16px;
    border-top: 1px solid var(--border);
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    gap: 10px;
    color: var(--muted);
    font-size: 12px;
  }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <div class="brand-row">
        <span class="brand-mark">NERFAUDIT</span>
        <span class="brand-sep">|</span>
        <span class="brand-tag">LOCAL FORENSIC CODING-AGENT SCORECARD · v{_esc(__version__)}</span>
      </div>
      <h1>{_esc(title)}</h1>
      <p class="subtitle">{_esc(subtitle_text)}</p>
    </div>
    <div class="pill">100% Offline &amp; Local · Zero External Requests</div>
  </header>

  <section class="kpi-grid">
    {kpi_html}
  </section>

  {"".join(charts_sections)}
  {"".join(tables_sections)}
  {warnings_html}

  <footer>
    <span>Generated locally on {_esc(generated_utc)} by NERFAudit (github.com/nanogenomic/NERFAudit)</span>
    <span>Raw regex flags require client-blind verification (<code>nerf-audit blind-pack</code> &amp; <code>calibrate</code>) before quoting calibrated sabotage rates.</span>
  </footer>
</div>
<script>
(function() {{
  function sortTable(tbl, colIdx, isNum, asc) {{
    var tbody = tbl.tBodies[0];
    if (!tbody) return;
    var rows = Array.prototype.slice.call(tbody.rows);
    rows.sort(function(a, b) {{
      var av = a.cells[colIdx].getAttribute("data-sort") || a.cells[colIdx].textContent || "";
      var bv = b.cells[colIdx].getAttribute("data-sort") || b.cells[colIdx].textContent || "";
      if (isNum) {{
        var na = parseFloat(av);
        var nb = parseFloat(bv);
        if (isNaN(na)) na = 0;
        if (isNaN(nb)) nb = 0;
        return asc ? (na - nb) : (nb - na);
      }}
      return asc ? av.localeCompare(bv) : bv.localeCompare(av);
    }});
    rows.forEach(function(r) {{ tbody.appendChild(r); }});
  }}

  var tables = document.querySelectorAll("table.sortable");
  tables.forEach(function(tbl) {{
    var headers = tbl.querySelectorAll("thead th");
    headers.forEach(function(th) {{
      function trigger() {{
        var colIdx = parseInt(th.getAttribute("data-col"), 10);
        var isNum = th.getAttribute("data-type") === "num";
        var cur = th.getAttribute("data-dir") || "";
        var asc = cur !== "asc";
        headers.forEach(function(h) {{
          h.removeAttribute("data-dir");
          var ind = h.querySelector(".sort-ind");
          if (ind) ind.textContent = "\u21c5";
        }});
        th.setAttribute("data-dir", asc ? "asc" : "desc");
        var myInd = th.querySelector(".sort-ind");
        if (myInd) myInd.textContent = asc ? "\u25b2" : "\u25bc";
        sortTable(tbl, colIdx, isNum, asc);
      }}
      th.addEventListener("click", trigger);
      th.addEventListener("keydown", function(ev) {{
        if (ev.key === "Enter" || ev.key === " ") {{
          ev.preventDefault();
          trigger();
        }}
      }});
    }});
  }});
}})();
</script>
</body>
</html>
"""

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(html_doc, encoding="utf-8")
    return out_path
