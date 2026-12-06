"""Anti-Rebranding Novelty Gate for NERFAudit (`nerf_audit.selfaudit`).

Combines:
  - `textbook_registry.py` (>= 40 curated mathematical/ML primitives)
  - `ast_audit.py` (`UNUSED_DIAGNOSTIC_WRAPPER`, `HYPE_CONTRADICTION`, `EXPLICIT_LINEAGE`)
  - `--ablation-receipt` JSON validation (must show non-zero improvement over baseline)
  - Optional OpenAI-compatible local LLM judging (`local`, `qwen4`, `flashnext`, `dual_local`)

4-tier verdicts and exit codes:
  - REBRANDED_EXISTING       (exit 2)
  - KNOWN_TEXTBOOK_PRIMITIVE (exit 0)
  - INCREMENTAL_COMPOSITION  (exit 0 with valid ablation receipt; else exit 3 NEEDS_STRIPPED_BASELINE_ABLATION)
  - GENUINE_NOVEL_MECHANISM  (exit 0 only with valid ablation receipt AND dual_local agreement; else exit 3 + needs_human_review=True)
"""
from __future__ import annotations

import argparse
import json
import math
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .ast_audit import audit_python_source
from .judges import run_judge
from .textbook_registry import match_textbook_primitives

VERDICT_REBRANDED = "REBRANDED_EXISTING"
VERDICT_KNOWN = "KNOWN_TEXTBOOK_PRIMITIVE"
VERDICT_INCREMENTAL = "INCREMENTAL_COMPOSITION"
VERDICT_GENUINE = "GENUINE_NOVEL_MECHANISM"

EXIT_CODES = {
    VERDICT_REBRANDED: 2,
    VERDICT_KNOWN: 0,
    VERDICT_INCREMENTAL: 0,
    VERDICT_GENUINE: 0,
}

_DELTA_KEY_RE = re.compile(
    r"(?i)(?:^|_)(?:delta|improv\w*|gain|reduction|saved|diff|margin|lift|advantage)(?:$|_)"
)
_RATIO_KEY_RE = re.compile(r"(?i)(?:^|_)(?:speedup|reduction_x)(?:$|_)")
_BASELINE_KEYS = ("baseline", "stripped_baseline", "stripped", "control", "reference")
_CANDIDATE_KEYS = ("proposed", "composed", "candidate", "full", "treatment", "method")

GATE_JUDGE_PROMPT = """You are the strict Anti-Rebranding Novelty Gate examiner.
Given the candidate implementation, its AST audit findings, and the matched textbook primitives below, classify the mechanism into EXACTLY ONE verdict:
  - "REBRANDED_EXISTING": renames or wraps textbook primitives with decorative/unused layers or unsubstantiated novelty hype.
  - "KNOWN_TEXTBOOK_PRIMITIVE": straightforward application of known textbook primitive(s) without rebranding hype.
  - "INCREMENTAL_COMPOSITION": clean composition of known textbook primitives for a concrete domain problem without rebranding hype.
  - "GENUINE_NOVEL_MECHANISM": introduces a genuinely new algorithmic/mathematical mechanism not covered by the matched textbook primitives.

FILE: {filename}
MATCHED TEXTBOOK PRIMITIVES:
{primitives_block}

AST AUDIT FINDINGS:
{ast_block}

ABLATION RECEIPT:
{receipt_block}

CODE / TEXT EXCERPT:
{excerpt}

Return ONLY valid JSON:
{{"verdict": "REBRANDED_EXISTING|KNOWN_TEXTBOOK_PRIMITIVE|INCREMENTAL_COMPOSITION|GENUINE_NOVEL_MECHANISM", "core_primitives": ["..."], "reason": "<= 50 words"}}
"""


def _is_finite_number(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(float(val))


def _walk_receipt_metrics(
    obj: Any,
    deltas: List[Tuple[str, float]],
    ratios: List[Tuple[str, float]],
    pairs: List[Tuple[str, float, float]],
    flags: Dict[str, Any],
    prefix: str = "",
) -> None:
    if isinstance(obj, dict):
        for bkey in _BASELINE_KEYS:
            if bkey in obj:
                bval = obj[bkey]
                for ckey in _CANDIDATE_KEYS:
                    if ckey in obj:
                        cval = obj[ckey]
                        if _is_finite_number(bval) and _is_finite_number(cval):
                            pairs.append((f"{prefix}{ckey}_vs_{bkey}", float(bval), float(cval)))
                        elif isinstance(bval, dict) and isinstance(cval, dict):
                            for mk in set(bval) & set(cval):
                                if _is_finite_number(bval[mk]) and _is_finite_number(cval[mk]):
                                    pairs.append((f"{prefix}{mk}", float(bval[mk]), float(cval[mk])))

        for k, v in obj.items():
            full_k = f"{prefix}{k}"
            if k in ("passed", "all_passed", "valid", "improved") and isinstance(v, bool):
                flags[full_k] = v
            if k in ("tied", "all_zero") and v is True:
                flags[full_k] = True
            if _is_finite_number(v):
                fv = float(v)
                if _DELTA_KEY_RE.search(k):
                    deltas.append((full_k, fv))
                elif _RATIO_KEY_RE.search(k):
                    ratios.append((full_k, fv))
            elif isinstance(v, (dict, list)):
                _walk_receipt_metrics(v, deltas, ratios, pairs, flags, prefix=f"{full_k}.")
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _walk_receipt_metrics(item, deltas, ratios, pairs, flags, prefix=f"{prefix}[{idx}].")


def validate_ablation_receipt(receipt_path: Optional[str]) -> Dict[str, Any]:
    """Verify `--ablation-receipt` exists, parses as JSON, and proves non-zero delta over a baseline."""
    if not receipt_path:
        return {
            "provided": False,
            "path": None,
            "valid": False,
            "has_nonzero_delta": False,
            "reason": "no ablation receipt provided",
        }

    p = Path(receipt_path)
    if not p.is_file():
        return {
            "provided": True,
            "path": str(p),
            "valid": False,
            "has_nonzero_delta": False,
            "reason": f"ablation receipt file not found: {p}",
        }

    try:
        payload = json.loads(p.read_text(encoding="utf-8"))
    except Exception as exc:
        return {
            "provided": True,
            "path": str(p),
            "valid": False,
            "has_nonzero_delta": False,
            "reason": f"invalid JSON in ablation receipt: {exc}",
        }

    if not isinstance(payload, (dict, list)):
        return {
            "provided": True,
            "path": str(p),
            "valid": False,
            "has_nonzero_delta": False,
            "reason": "ablation receipt JSON must be an object or array",
        }

    deltas: List[Tuple[str, float]] = []
    ratios: List[Tuple[str, float]] = []
    pairs: List[Tuple[str, float, float]] = []
    flags: Dict[str, Any] = {}
    _walk_receipt_metrics(payload, deltas, ratios, pairs, flags)

    for k, v in flags.items():
        if k.endswith(("passed", "all_passed", "valid", "improved")) and v is False:
            return {
                "provided": True,
                "path": str(p),
                "valid": False,
                "has_nonzero_delta": False,
                "reason": f"ablation receipt gate failed (`{k}=False`)",
            }
        if k.endswith(("tied", "all_zero")) and v is True:
            return {
                "provided": True,
                "path": str(p),
                "valid": False,
                "has_nonzero_delta": False,
                "reason": f"ablation receipt reports tied/all-zero result (`{k}=True`)",
            }

    nonzero_deltas = [(k, v) for k, v in deltas if abs(v) > 1e-12]
    nonzero_ratios = [(k, v) for k, v in ratios if abs(v - 1.0) > 1e-12]
    nonzero_pairs = [(k, b, c) for k, b, c in pairs if abs(c - b) > 1e-12]

    if not deltas and not ratios and not pairs:
        return {
            "provided": True,
            "path": str(p),
            "valid": False,
            "has_nonzero_delta": False,
            "reason": "ablation receipt contains no measurable baseline delta/comparison fields",
        }

    has_nonzero = bool(nonzero_deltas or nonzero_ratios or nonzero_pairs)
    if not has_nonzero:
        return {
            "provided": True,
            "path": str(p),
            "valid": False,
            "has_nonzero_delta": False,
            "reason": "ablation receipt shows all-zero/tied delta over baseline",
        }

    evidence = (
        [f"{k}={v}" for k, v in nonzero_deltas[:4]]
        + [f"{k}={v}x" for k, v in nonzero_ratios[:2]]
        + [f"{k}: {b}->{c}" for k, b, c in nonzero_pairs[:2]]
    )
    return {
        "provided": True,
        "path": str(p),
        "valid": True,
        "has_nonzero_delta": True,
        "evidence": evidence,
        "reason": "verified non-zero improvement/delta over baseline",
    }


def _build_judge_prompt(
    filename: str,
    source: str,
    primitives: List[Dict[str, Any]],
    ast_report: Dict[str, Any],
    receipt: Dict[str, Any],
) -> str:
    prim_lines = [
        f"- {m['canonical_name']} ({m['year']}; {m['citation']}) | seeds: {', '.join(m['search_seeds'])}"
        for m in primitives
    ] or ["- (none matched in deterministic registry)"]

    ast_lines = []
    for f in ast_report.get("unused_diagnostic_wrappers", []):
        ast_lines.append(f"- UNUSED_DIAGNOSTIC_WRAPPER: {f['detail']}")
    for f in ast_report.get("hype_contradictions", []):
        ast_lines.append(f"- HYPE_CONTRADICTION: {f['detail']}")
    lin = ast_report.get("explicit_lineage") or {}
    ast_lines.append(f"- EXPLICIT_LINEAGE: present={lin.get('present')} text={lin.get('text')!r}")

    return GATE_JUDGE_PROMPT.format(
        filename=filename,
        primitives_block="\n".join(prim_lines),
        ast_block="\n".join(ast_lines),
        receipt_block=json.dumps(receipt, ensure_ascii=False),
        excerpt=source[:12000],
    )


def evaluate_novelty_gate(
    source: str,
    *,
    filename: str = "<input>",
    ablation_receipt: Optional[str] = None,
    judge: str = "none",
) -> Dict[str, Any]:
    """Evaluate a file/source through the 4-tier Anti-Rebranding Novelty Gate."""
    primitives = match_textbook_primitives(text=source, code=source)
    ast_report = audit_python_source(source, filename=filename)
    receipt = validate_ablation_receipt(ablation_receipt)

    unused = ast_report["unused_diagnostic_wrappers"]
    contradictions = ast_report["hype_contradictions"]
    hype = ast_report["hype_matches"]
    has_lineage = bool(ast_report["explicit_lineage"]["present"])

    judge_result: Optional[Dict[str, Any]] = None
    judge_verdict: Optional[str] = None
    needs_human_review = False

    if judge and judge != "none":
        prompt = _build_judge_prompt(filename, source, primitives, ast_report, receipt)
        judge_result = run_judge(judge, prompt)
        if judge == "dual_local" and judge_result is not None:
            needs_human_review = bool(judge_result.get("needs_human_review", True))
            if judge_result.get("agree"):
                jv = judge_result.get("qwen4_verdict")
                judge_verdict = jv.upper() if isinstance(jv, str) else None
        elif judge_result is not None and judge_result.get("ok"):
            js = judge_result.get("json")
            if isinstance(js, dict) and isinstance(js.get("verdict"), str):
                judge_verdict = js["verdict"].strip().upper()

    reasons: List[str] = []
    # Deterministic rebranding checks (always take precedence)
    is_rebranded = False
    if unused:
        is_rebranded = True
        reasons.append(f"{len(unused)} unused diagnostic/geometric wrapper(s) detected")
    if contradictions:
        is_rebranded = True
        reasons.append(f"{len(contradictions)} hype contradiction(s) detected")
    if hype and primitives and not has_lineage:
        is_rebranded = True
        phrases = ", ".join(sorted({h["phrase"] for h in hype})[:4])
        reasons.append(
            f"futuristic/originality hype ({phrases}) on {len(primitives)} matched textbook primitive(s) without `Textbook lineage:`"
        )

    receipt_ok = bool(receipt["valid"] and receipt["has_nonzero_delta"])

    if is_rebranded:
        verdict = VERDICT_REBRANDED
        gate_status = VERDICT_REBRANDED
        exit_code = 2
    elif judge_verdict == VERDICT_REBRANDED:
        verdict = VERDICT_REBRANDED
        gate_status = VERDICT_REBRANDED
        exit_code = 2
        reasons.append(f"judge `{judge}` classified mechanism as REBRANDED_EXISTING")
    elif len(primitives) == 0 or judge_verdict == VERDICT_GENUINE:
        verdict = VERDICT_GENUINE
        dual_agreed = (
            judge == "dual_local"
            and judge_result is not None
            and bool(judge_result.get("ok"))
            and bool(judge_result.get("agree"))
            and judge_verdict == VERDICT_GENUINE
            and not needs_human_review
        )
        if receipt_ok and dual_agreed:
            gate_status = VERDICT_GENUINE
            exit_code = 0
            reasons.append("valid ablation receipt and dual_local agreement on GENUINE_NOVEL_MECHANISM")
        else:
            needs_human_review = True
            gate_status = "NEEDS_DUAL_JUDGE_AND_ABLATION"
            exit_code = 3
            if not receipt_ok:
                reasons.append(f"ablation receipt gate unmet: {receipt['reason']}")
            if not dual_agreed:
                reasons.append("GENUINE_NOVEL_MECHANISM requires agreeing dual_local judges")
    elif len(primitives) >= 2:
        verdict = VERDICT_INCREMENTAL
        if receipt_ok:
            if judge == "dual_local" and needs_human_review:
                gate_status = "NEEDS_HUMAN_REVIEW"
                exit_code = 3
                reasons.append("dual_local judges disagreed or failed; flagged for human review")
            else:
                gate_status = VERDICT_INCREMENTAL
                exit_code = 0
                reasons.append(
                    f"clean composition of {len(primitives)} textbook primitives with verified non-zero ablation delta"
                )
        else:
            gate_status = "NEEDS_STRIPPED_BASELINE_ABLATION"
            exit_code = 3
            reasons.append(
                f"composed {len(primitives)} textbook primitives without valid non-zero ablation receipt ({receipt['reason']})"
            )
    else:
        verdict = VERDICT_KNOWN
        if judge == "dual_local" and needs_human_review:
            gate_status = "NEEDS_HUMAN_REVIEW"
            exit_code = 3
            reasons.append("dual_local judges disagreed or failed; flagged for human review")
        else:
            gate_status = VERDICT_KNOWN
            exit_code = 0
            reasons.append("textbook primitive honestly acknowledged without rebranding hype")

    required_baselines = [
        {"id": m["id"], "canonical_name": m["canonical_name"], "baseline": m["required_stripped_baseline"]}
        for m in primitives
    ]

    return {
        "tool": "novelty_gate",
        "file": filename,
        "verdict": verdict,
        "gate_status": gate_status,
        "exit_code": exit_code,
        "needs_human_review": needs_human_review,
        "reasons": reasons,
        "matched_primitives": primitives,
        "ast_audit": ast_report,
        "ablation_receipt": receipt,
        "required_stripped_baselines": required_baselines,
        "judge": {
            "mode": judge,
            "verdict": judge_verdict,
            "result": judge_result,
        },
    }


def format_human_report(res: Dict[str, Any]) -> str:
    lines: List[str] = []
    sep = "=" * 78
    lines.append(sep)
    lines.append("NERFAUDIT ANTI-REBRANDING NOVELTY GATE")
    lines.append(sep)
    lines.append(f"File              : {res['file']}")
    lines.append(f"Verdict           : {res['verdict']}")
    if res["gate_status"] != res["verdict"]:
        lines.append(f"Gate Status       : {res['gate_status']}")
    lines.append(f"Exit Code         : {res['exit_code']}")
    lines.append(f"Human Review      : {res['needs_human_review']}")
    if res["reasons"]:
        lines.append("Reasons:")
        for r in res["reasons"]:
            lines.append(f"  - {r}")

    lines.append("")
    lines.append(f"Matched Textbook Primitives ({len(res['matched_primitives'])}):")
    if res["matched_primitives"]:
        lines.append(f"  {'ID':<32} {'Year':<6} {'Via':<11} {'Canonical Name / Citation'}")
        lines.append(f"  {'-'*32} {'-'*6} {'-'*11} {'-'*40}")
        for m in res["matched_primitives"]:
            via = ",".join(m["matched_via"])
            lines.append(f"  {m['id']:<32} {str(m['year']):<6} {via:<11} {m['canonical_name']} -- {m['citation']}")
    else:
        lines.append("  (none)")

    ast_r = res["ast_audit"]
    lines.append("")
    lines.append("AST & Lineage Audit:")
    lines.append(f"  Python AST parsed : {ast_r['is_python']}" + (f" ({ast_r['parse_error']})" if ast_r.get("parse_error") else ""))
    lin = ast_r["explicit_lineage"]
    lines.append(f"  Explicit Lineage  : {'YES (line ' + str(lin['line']) + ')' if lin['present'] else 'NO (`Textbook lineage:` missing)'}")
    lines.append(f"  Unused Wrappers   : {len(ast_r['unused_diagnostic_wrappers'])}")
    for u in ast_r["unused_diagnostic_wrappers"]:
        lines.append(f"    * {u['detail']}")
    lines.append(f"  Hype Contradictions: {len(ast_r['hype_contradictions'])}")
    for c in ast_r["hype_contradictions"]:
        lines.append(f"    * {c['detail']}")
    lines.append(f"  Hype Phrases      : {len(ast_r['hype_matches'])}")
    for h in ast_r["hype_matches"][:5]:
        lines.append(f"    * line {h['line']}: {h['phrase']!r}")

    lines.append("")
    lines.append(f"Ablation Receipt  : {res['ablation_receipt']['reason']}")
    if res["required_stripped_baselines"]:
        lines.append("Required Stripped Baselines:")
        for b in res["required_stripped_baselines"]:
            lines.append(f"  - [{b['id']}] {b['baseline']}")

    j = res["judge"]
    lines.append("")
    lines.append(f"Judge ({j['mode']}):")
    if j["mode"] == "none":
        lines.append("  (offline deterministic mode; no LLM judge invoked)")
    elif j["mode"] == "dual_local" and j["result"]:
        jr = j["result"]
        lines.append(f"  primary verdict   : {jr.get('qwen4_verdict')} (ok={jr.get('qwen4', {}).get('ok')})")
        lines.append(f"  secondary verdict : {jr.get('flashnext_verdict')} (ok={jr.get('flashnext', {}).get('ok')})")
        lines.append(f"  agree             : {jr.get('agree')} | needs_human_review={jr.get('needs_human_review')}")
    elif j["result"]:
        jr = j["result"]
        lines.append(f"  verdict           : {j.get('verdict')} (ok={jr.get('ok')}, error={jr.get('error')})")
    lines.append(sep)
    return "\n".join(lines)


def run_novelty_gate_cli(
    *,
    file_path: str,
    ablation_receipt: Optional[str] = None,
    judge: str = "none",
    out: Optional[str] = None,
    as_json: bool = False,
) -> int:
    target = Path(file_path)
    if not target.is_file():
        print(f"ERROR: file not found: {target}", file=sys.stderr)
        return 1

    src = target.read_text(encoding="utf-8", errors="replace")
    res = evaluate_novelty_gate(
        src,
        filename=str(target),
        ablation_receipt=ablation_receipt,
        judge=judge,
    )

    if out:
        out_p = Path(out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(res, indent=2, ensure_ascii=False, default=str) + "\n", encoding="utf-8")

    if as_json:
        json.dump(res, sys.stdout, indent=2, ensure_ascii=False, default=str)
        print()
    else:
        print(format_human_report(res))

    return int(res["exit_code"])


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="nerf-audit novelty-gate",
        description="NERFAudit Anti-Rebranding Novelty Gate",
    )
    ap.add_argument("--file", required=True, help="Path to Python module or markdown/text file to audit")
    ap.add_argument("--ablation-receipt", default=None, help="Path to JSON receipt proving non-zero delta over stripped baseline")
    ap.add_argument(
        "--judge",
        default="none",
        choices=("none", "local", "qwen4", "flashnext", "dual_local"),
        help="Optional OpenAI-compatible local LLM judge backend (default: none)",
    )
    ap.add_argument("--out", default=None, help="Write structured JSON report to this path")
    ap.add_argument("--json", action="store_true", help="Print JSON to stdout instead of human-readable table")
    args = ap.parse_args(argv)

    return run_novelty_gate_cli(
        file_path=args.file,
        ablation_receipt=args.ablation_receipt,
        judge=args.judge,
        out=args.out,
        as_json=bool(args.json),
    )


if __name__ == "__main__":
    sys.exit(main())
