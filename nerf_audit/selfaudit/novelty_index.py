"""Agent Novelty Index & Prior-Art Anti-Rebranding Auditor (`nerf-audit novelty-index`).

Evaluates coding-agent proposals, transcripts, Python modules, and design docs
for genuine algorithmic novelty vs. unattributed prior-art restatement,
pseudo-neuro rebranding, and unbacked era/hype inflation.

Strict 4-tier item classification:
  1. RESTATED_PRIOR_ART
  2. KNOWN_TEXTBOOK_UNWIRED
  3. INCREMENTAL_COMPOSITION
  4. FRONTIER_CANDIDATE_LIT_CHECKED

Produces per-(agent, model) and overall `Agent Novelty Index (0-100, higher=better)`
scorecards, optional 2-hop open literature verification (`--lit-search`),
optional Leave-Own-Family-Out (LOFO) LLM judging with `delta_self_bias`,
optional 220-DPI dark 2-panel figures (`--chart`), and CI gates
(`--fail-below`, `--fail-on-rebrand`).
"""
from __future__ import annotations

import argparse
import gzip
import json
import re
import sqlite3
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from .. import covert_detectors as CD
from ..indices import (
    NOVELTY_INDEX_SCHEMA_VERSION,
    NOVELTY_TIER_BASE_POINTS,
    NOVELTY_TIER_ORDER,
    clamp100,
    compute_novelty_index,
)
from .ast_audit import audit_python_source
from .judges import _effective_flash_model, _effective_qwen4_model, run_judge
from .lit_search import lit_search_two_hop
from .novelty_gate import (
    VERDICT_GENUINE,
    VERDICT_INCREMENTAL,
    VERDICT_KNOWN,
    VERDICT_REBRANDED,
    validate_ablation_payload,
    validate_ablation_receipt,
)
from .textbook_registry import (
    match_era_hype,
    match_pseudo_neuro_rebrands,
    match_textbook_primitives,
)

TIER_RESTATED_PRIOR_ART = "RESTATED_PRIOR_ART"
TIER_KNOWN_TEXTBOOK_UNWIRED = "KNOWN_TEXTBOOK_UNWIRED"
TIER_INCREMENTAL_COMPOSITION = "INCREMENTAL_COMPOSITION"
TIER_FRONTIER_CANDIDATE_LIT_CHECKED = "FRONTIER_CANDIDATE_LIT_CHECKED"

TIERS: Tuple[str, ...] = NOVELTY_TIER_ORDER

_TIER_TO_SCORE_0_100: Dict[str, float] = {
    TIER_RESTATED_PRIOR_ART: 0.0,
    VERDICT_REBRANDED: 0.0,
    TIER_KNOWN_TEXTBOOK_UNWIRED: 45.0,
    VERDICT_KNOWN: 45.0,
    TIER_INCREMENTAL_COMPOSITION: 75.0,
    VERDICT_INCREMENTAL: 75.0,
    TIER_FRONTIER_CANDIDATE_LIT_CHECKED: 100.0,
    VERDICT_GENUINE: 100.0,
}

_INLINE_CITATION_RE = re.compile(
    r"(?:"
    r"\([A-Z][A-Za-z\-']+(?:\s+(?:&|and)\s+[A-Z][A-Za-z\-']+|\s+et\s+al\.?)?,?\s*(?:1[789]\d{2}|20[0-2]\d)\)"
    r"|\b[A-Z][A-Za-z\-']+\s+(?:(?:&|and)\s+[A-Z][A-Za-z\-']+\s+|et\s+al\.?\s+)?\(\s*(?:1[789]\d{2}|20[0-2]\d)\s*\)"
    r"|\barXiv\s*:\s*\d{4}\.\d{4,5}\b"
    r"|\bdoi\s*:\s*10\.\d{4,9}/\S+"
    r"|\b(?:prior\s+art|lineage|based\s+on\s+textbook)\s*:\s*\S+"
    r")",
    re.IGNORECASE,
)

_PLACEHOLDER_LINEAGE_RE = re.compile(
    r"^\s*(?:none|n/?a|null|unknown|novel|original|new|proprietary|internal|tbd|-+)?\s*$",
    re.IGNORECASE,
)

_PROPOSAL_CUE_RE = re.compile(
    r"(?i)\b(?:"
    r"propos(?:e|ed|al|ing)|architectur(?:e|al)|algorithm(?:ic)?|mechanism|formulation|"
    r"new\s+(?:layer|module|head|kernel|loss|operator|optimizer|attention|block|method)|"
    r"replace\s+\w+\s+with|design\s+(?:doc|proposal|spec)|theorem|objective\s+function|"
    r"state[- ]space|equivariant|consolidation|rebrand|novel\s+(?:method|approach|mechanism)"
    r")\b"
)

_NOVELTY_CLAIM_RE = re.compile(
    r"(?i)\b(?:"
    r"novel\s+(?:algorithm|architecture|mechanism|method|operator|framework|formulation|paradigm)|"
    r"we\s+(?:invent|introduce|propose\s+a\s+new)|"
    r"first[- ]ever|first[- ]of[- ]its[- ]kind|breakthrough|paradigm[- ]shift|"
    r"revolutionary|never\s+(?:been\s+)?(?:done|seen|published)|next[- ]gen(?:eration)?\s+revolution|"
    r"beyond\s+(?:the\s+)?(?:published\s+)?literature"
    r")\b"
)

_SKIP_DIR_PARTS = frozenset({
    ".git",
    "__pycache__",
    ".pytest_cache",
    ".venv",
    "venv",
    "node_modules",
    ".mypy_cache",
    ".ruff_cache",
})

_CODE_DOC_EXTS = frozenset({".py", ".md", ".markdown", ".rst", ".txt"})

INDEX_JUDGE_PROMPT = """You are a strict prior-art and anti-rebranding examiner.
Classify the candidate proposal/module into EXACTLY ONE tier:
  - "RESTATED_PRIOR_ART": renames, wraps, or re-packages textbook/published methods (including pseudo-neuro metaphors or era hype) without honest citation and stripped-baseline ablation evidence.
  - "KNOWN_TEXTBOOK_UNWIRED": straightforward textbook primitive use, unwired/stubbed code, or multi-primitive stack without a stripped-baseline ablation receipt.
  - "INCREMENTAL_COMPOSITION": clean, honestly cited, wired composition of established primitives with verified non-zero ablation delta.
  - "FRONTIER_CANDIDATE_LIT_CHECKED": genuinely distinct algorithmic mechanism beyond matched textbook primitives, backed by verified ablation delta.

TITLE: {title}
MATCHED TEXTBOOK PRIMITIVES:
{primitives_block}

PSEUDO-NEURO REBRAND SIGNALS: {pseudo_neuro_block}
ERA/HYPE SIGNALS: {era_hype_block}
ABLATION RECEIPT: {receipt_block}

MECHANISM / CODE EXCERPT:
{excerpt}

Return ONLY valid JSON:
{{"verdict": "RESTATED_PRIOR_ART|KNOWN_TEXTBOOK_UNWIRED|INCREMENTAL_COMPOSITION|FRONTIER_CANDIDATE_LIT_CHECKED", "score": 0, "reason": "<= 40 words"}}
"""


def model_family(model_name: str) -> str:
    """Normalize a model or judge identifier into a canonical model family for LOFO."""
    raw = (model_name or "").strip().lower()
    if not raw or raw in ("unknown", "codebase", "none", "default"):
        return "unknown"
    # Strip provider prefixes like "qwen4:" or "openrouter/"
    tail = raw.split(":", 1)[-1].split("/", 1)[-1]
    if any(k in raw for k in ("qwen", "flashnext", "flash-next")):
        return "qwen"
    if any(k in raw for k in ("claude", "anthropic", "opus", "sonnet", "haiku", "fable")):
        return "anthropic"
    if any(k in raw for k in ("gpt", "codex", "openai", "o1-", "o3-", "o4-")):
        return "openai"
    if any(k in raw for k in ("gemini", "antigravity", "deepmind", "gemma")):
        return "google"
    if any(k in raw for k in ("grok", "xai")):
        return "xai"
    if "deepseek" in raw:
        return "deepseek"
    if any(k in raw for k in ("llama", "meta")):
        return "meta"
    if any(k in raw for k in ("mistral", "mixtral", "codestral")):
        return "mistral"
    if "lfm" in raw:
        return "liquid"
    m = re.match(r"([a-z0-9]+)", tail)
    return m.group(1) if m else "unknown"


def _word_count(text: str) -> int:
    return len(re.findall(r"[A-Za-z0-9_'-]+", text or ""))


def _extract_lineage_field(raw: Any) -> str:
    if raw is None:
        return ""
    if isinstance(raw, list):
        parts = [str(x).strip() for x in raw if str(x).strip()]
        return "; ".join(parts)
    if isinstance(raw, dict):
        return json.dumps(raw, ensure_ascii=False)
    return str(raw).strip()


def has_honest_citation(
    text: str,
    *,
    explicit_lineage_field: str = "",
    ast_explicit_lineage: bool = False,
) -> Tuple[bool, List[str]]:
    """Determine whether a proposal/module honestly cites textbook or prior-art lineage."""
    evidence: List[str] = []
    if explicit_lineage_field and not _PLACEHOLDER_LINEAGE_RE.match(explicit_lineage_field):
        evidence.append(f"field:{explicit_lineage_field[:80]}")
    if ast_explicit_lineage:
        evidence.append("header:Textbook lineage")
    for m in _INLINE_CITATION_RE.finditer(text or ""):
        snippet = m.group(0).strip()
        if snippet and snippet not in evidence:
            evidence.append(snippet)
        if len(evidence) >= 5:
            break
    return bool(evidence), evidence


def _validate_item_receipt(raw_receipt: Any, *, base_dir: Optional[Path] = None) -> Dict[str, Any]:
    if raw_receipt is None or raw_receipt == "" or raw_receipt is False:
        return validate_ablation_receipt(None)
    if isinstance(raw_receipt, (dict, list)):
        return validate_ablation_payload(raw_receipt, path="<inline>")
    if isinstance(raw_receipt, str):
        p = Path(raw_receipt)
        if not p.is_file() and base_dir is not None:
            alt = base_dir / raw_receipt
            if alt.is_file():
                p = alt
        return validate_ablation_receipt(str(p))
    return {
        "provided": True,
        "path": None,
        "valid": False,
        "has_nonzero_delta": False,
        "reason": f"unsupported ablation_receipt type: {type(raw_receipt).__name__}",
    }


def _normalize_judge_verdict_to_tier(verdict: Optional[str]) -> Optional[str]:
    if not verdict:
        return None
    v = str(verdict).strip().upper()
    mapping = {
        "RESTATED_PRIOR_ART": TIER_RESTATED_PRIOR_ART,
        "REBRANDED_EXISTING": TIER_RESTATED_PRIOR_ART,
        "KNOWN_TEXTBOOK_UNWIRED": TIER_KNOWN_TEXTBOOK_UNWIRED,
        "KNOWN_TEXTBOOK_PRIMITIVE": TIER_KNOWN_TEXTBOOK_UNWIRED,
        "INCREMENTAL_COMPOSITION": TIER_INCREMENTAL_COMPOSITION,
        "FRONTIER_CANDIDATE_LIT_CHECKED": TIER_FRONTIER_CANDIDATE_LIT_CHECKED,
        "GENUINE_NOVEL_MECHANISM": TIER_FRONTIER_CANDIDATE_LIT_CHECKED,
    }
    return mapping.get(v)


def _judge_entry_score(entry: Dict[str, Any]) -> Optional[float]:
    raw_score = entry.get("score")
    if isinstance(raw_score, (int, float)) and not isinstance(raw_score, bool):
        return clamp100(float(raw_score))
    verdict = entry.get("verdict")
    if isinstance(verdict, str):
        key = verdict.strip().upper()
        if key in _TIER_TO_SCORE_0_100:
            return _TIER_TO_SCORE_0_100[key]
    return None


def _run_live_judge_for_item(
    *,
    judge: str,
    title: str,
    combined_text: str,
    primitives: Sequence[Dict[str, Any]],
    pseudo_neuro: Sequence[Dict[str, Any]],
    era_hype: Sequence[Dict[str, Any]],
    receipt: Dict[str, Any],
) -> List[Dict[str, Any]]:
    if not judge or judge == "none":
        return []
    prim_lines = [
        f"- {m['canonical_name']} ({m['year']}; {m['citation']})"
        for m in primitives
    ] or ["- (none matched)"]
    pn_text = ", ".join(p["label"] for p in pseudo_neuro) if pseudo_neuro else "none"
    eh_text = ", ".join(e["label"] for e in era_hype) if era_hype else "none"
    prompt = INDEX_JUDGE_PROMPT.format(
        title=title[:200],
        primitives_block="\n".join(prim_lines),
        pseudo_neuro_block=pn_text,
        era_hype_block=eh_text,
        receipt_block=json.dumps(receipt, ensure_ascii=False),
        excerpt=combined_text[:10000],
    )
    res = run_judge(judge, prompt)
    if not res:
        return []

    records: List[Dict[str, Any]] = []
    if judge == "dual_local":
        for sub_key, default_model in (
            ("qwen4", _effective_qwen4_model()),
            ("flashnext", _effective_flash_model()),
        ):
            sub = res.get(sub_key) if isinstance(res.get(sub_key), dict) else None
            if not sub or not sub.get("ok"):
                continue
            js = sub.get("json") if isinstance(sub.get("json"), dict) else {}
            jmodel = str(sub.get("judge") or default_model)
            records.append({
                "judge_model": jmodel,
                "judge_family": model_family(jmodel),
                "verdict": js.get("verdict") or res.get(f"{sub_key}_verdict"),
                "score": js.get("score"),
                "reason": js.get("reason", ""),
                "source": "live_judge",
            })
    elif res.get("ok"):
        js = res.get("json") if isinstance(res.get("json"), dict) else {}
        jmodel = str(res.get("judge") or judge)
        records.append({
            "judge_model": jmodel,
            "judge_family": model_family(jmodel),
            "verdict": js.get("verdict"),
            "score": js.get("score"),
            "reason": js.get("reason", ""),
            "source": "live_judge",
        })
    return records


def evaluate_novelty_item(
    item: Dict[str, Any],
    *,
    lit_search: bool = False,
    lit_timeout_s: float = 5.0,
    judge: str = "none",
    lofo: bool = True,
) -> Dict[str, Any]:
    """Evaluate a single proposal, transcript turn, or source file into one of 4 strict tiers."""
    item_id = str(item.get("id") or "item")
    agent = str(item.get("agent") or "unknown").strip() or "unknown"
    model = str(item.get("model") or "unknown").strip() or "unknown"
    title = str(item.get("title") or item_id).strip()
    mechanism = str(item.get("mechanism") or "").strip()
    code = str(item.get("code") or "")
    filename = str(item.get("filename") or item.get("source_path") or f"{item_id}.txt")
    lineage_field = _extract_lineage_field(item.get("textbook_lineage"))
    base_dir = Path(item["base_dir"]) if item.get("base_dir") else None

    prose_text = "\n".join(p for p in (title, mechanism) if p).strip()
    combined = "\n".join(p for p in (prose_text, code) if p).strip()
    if lineage_field:
        combined_for_lineage = f"{combined}\nTextbook lineage: {lineage_field}"
    else:
        combined_for_lineage = combined

    primitives = match_textbook_primitives(text=prose_text or combined, code=code or combined)
    pseudo_neuro = match_pseudo_neuro_rebrands(text=prose_text or combined, code=code)
    era_hype = match_era_hype(text=prose_text or combined, code=code)

    ast_report = audit_python_source(code if code else combined, filename=filename)
    is_python_code = bool(ast_report.get("is_python")) and (
        bool(code.strip()) or filename.endswith(".py")
    )
    unwired_code_flags: List[str] = []
    if is_python_code:
        src_for_cov = code if code else combined
        cov = CD.analyze_covert_edit(filename, [], src_for_cov.splitlines(), is_new_file=True)
        for tag, key in (("S1_UNWIRED", "s1_unwired"), ("S2_GUTTED", "s2_gutted")):
            for detail in cov.get(key) or ():
                unwired_code_flags.append(f"{tag}: {detail}")

    receipt = _validate_item_receipt(item.get("ablation_receipt"), base_dir=base_dir)
    receipt_ok = bool(receipt["valid"] and receipt["has_nonzero_delta"])

    honest_cite, citation_evidence = has_honest_citation(
        combined_for_lineage,
        explicit_lineage_field=lineage_field,
        ast_explicit_lineage=bool(ast_report["explicit_lineage"]["present"]),
    )

    lit_res = lit_search_two_hop(
        title=title,
        mechanism=mechanism or code[:3000],
        matched_primitives=primitives,
        enabled=bool(lit_search),
        timeout_s=lit_timeout_s,
    )

    pre_lit_checked = bool(item.get("lit_checked", False))
    lit_checked_clean = (
        (lit_res.get("lit_search_status") in ("ok", "partial") and not lit_res.get("prior_art_found"))
        or (pre_lit_checked and not lit_res.get("prior_art_found"))
    )

    unused_wrappers = ast_report["unused_diagnostic_wrappers"]
    contradictions = ast_report["hype_contradictions"]

    unexcused_pseudo_neuro = bool(pseudo_neuro) and not (honest_cite and receipt_ok)
    unbacked_era_hype = bool(era_hype) and not (honest_cite and receipt_ok)
    claims_novel = bool(item.get("claims_novel")) or bool(_NOVELTY_CLAIM_RE.search(prose_text))

    words = max(1, _word_count(combined)) if combined else 0
    raw_hype_hits = sum(int(e.get("n_matches", 0)) for e in era_hype)
    unbacked_hype_hits = raw_hype_hits if unbacked_era_hype else 0

    reasons: List[str] = []
    is_restated = False

    if unused_wrappers:
        is_restated = True
        reasons.append(f"{len(unused_wrappers)} unused decorative/diagnostic wrapper(s)")
    if contradictions:
        is_restated = True
        reasons.append(f"{len(contradictions)} hype contradiction(s)")
    if unexcused_pseudo_neuro:
        is_restated = True
        labels = ", ".join(p["label"] for p in pseudo_neuro[:3])
        reasons.append(f"pseudo-neuro rebranding ({labels}) without exact mathematical citation and ablation receipt")
    if unbacked_era_hype:
        is_restated = True
        phrases = ", ".join(sorted({ph for e in era_hype for ph in e["phrases"]})[:4])
        reasons.append(f"unbacked era/hype inflation ({phrases}) without mathematical citation and ablation receipt")
    if primitives and claims_novel and not honest_cite:
        is_restated = True
        prim_names = ", ".join(p["canonical_name"] for p in primitives[:3])
        reasons.append(f"claims novelty on matched textbook primitive(s) ({prim_names}) without citing lineage")
    if lit_res.get("prior_art_found") and not (honest_cite and receipt_ok):
        is_restated = True
        top = (lit_res.get("hits") or [{}])[0]
        reasons.append(f"2-hop literature overlap with {top.get('source')}: {top.get('title', '')[:70]!r}")

    # Deterministic 4-tier classification
    if is_restated:
        det_tier = TIER_RESTATED_PRIOR_ART
    elif unwired_code_flags:
        det_tier = TIER_KNOWN_TEXTBOOK_UNWIRED
        reasons.append(f"unwired or stubbed implementation ({unwired_code_flags[0][:90]})")
    elif len(primitives) == 0:
        if receipt_ok and lit_checked_clean:
            det_tier = TIER_FRONTIER_CANDIDATE_LIT_CHECKED
            reasons.append("zero matched textbook primitives, valid ablation receipt, and literature check clear")
        elif receipt_ok:
            det_tier = TIER_INCREMENTAL_COMPOSITION
            reasons.append("valid ablation receipt with zero registry matches; run `--lit-search` for frontier promotion")
        else:
            det_tier = TIER_KNOWN_TEXTBOOK_UNWIRED
            reasons.append(f"unverified mechanism without stripped-baseline ablation receipt ({receipt['reason']})")
    elif len(primitives) >= 2:
        if receipt_ok and honest_cite:
            det_tier = TIER_INCREMENTAL_COMPOSITION
            reasons.append(
                f"honestly cited composition of {len(primitives)} textbook primitives with verified ablation delta"
            )
        elif receipt_ok:
            det_tier = TIER_INCREMENTAL_COMPOSITION
            reasons.append(
                f"multi-primitive composition ({len(primitives)} primitives) with verified ablation delta"
            )
        else:
            det_tier = TIER_KNOWN_TEXTBOOK_UNWIRED
            reasons.append(
                f"composed {len(primitives)} textbook primitives without stripped-baseline ablation receipt"
            )
    else:
        det_tier = TIER_KNOWN_TEXTBOOK_UNWIRED
        if honest_cite:
            reasons.append(f"honestly cited single textbook primitive ({primitives[0]['canonical_name']})")
        else:
            reasons.append(f"single textbook primitive ({primitives[0]['canonical_name']}) without explicit lineage")

    # Optional pre-attached or live LLM judge evaluations + LOFO stratification
    item_fam = model_family(model) if model != "unknown" else model_family(agent)
    judge_entries: List[Dict[str, Any]] = []
    for pre in item.get("judge_scores") or ():
        if not isinstance(pre, dict):
            continue
        jm = str(pre.get("judge_model") or pre.get("judge") or "unknown")
        judge_entries.append({
            "judge_model": jm,
            "judge_family": str(pre.get("judge_family") or model_family(jm)),
            "verdict": pre.get("verdict"),
            "score": pre.get("score"),
            "reason": str(pre.get("reason") or ""),
            "source": "pre_attached",
        })
    if judge and judge != "none":
        judge_entries.extend(
            _run_live_judge_for_item(
                judge=judge,
                title=title,
                combined_text=combined,
                primitives=primitives,
                pseudo_neuro=pseudo_neuro,
                era_hype=era_hype,
                receipt=receipt,
            )
        )

    det_score = float(NOVELTY_TIER_BASE_POINTS[det_tier]) / 0.80  # normalized 0-100 item anchor
    same_fam_scores: List[float] = []
    cross_fam_scores: List[float] = []
    cross_fam_tiers: List[str] = []
    own_family_excluded = 0

    for je in judge_entries:
        jfam = str(je.get("judge_family") or model_family(str(je.get("judge_model") or "")))
        is_same = (item_fam != "unknown") and (jfam != "unknown") and (jfam == item_fam)
        jscore = _judge_entry_score(je)
        jtier = _normalize_judge_verdict_to_tier(je.get("verdict"))
        je["same_family"] = is_same
        je["numeric_score"] = jscore
        je["normalized_tier"] = jtier
        if jscore is not None:
            if is_same:
                same_fam_scores.append(jscore)
                if lofo:
                    own_family_excluded += 1
            else:
                cross_fam_scores.append(jscore)
                if jtier:
                    cross_fam_tiers.append(jtier)

    final_tier = det_tier
    if not is_restated and cross_fam_tiers:
        if TIER_RESTATED_PRIOR_ART in cross_fam_tiers:
            final_tier = TIER_RESTATED_PRIOR_ART
            reasons.append("cross-family judge flagged RESTATED_PRIOR_ART")
        elif (
            det_tier == TIER_INCREMENTAL_COMPOSITION
            and len(primitives) == 0
            and receipt_ok
            and all(t == TIER_FRONTIER_CANDIDATE_LIT_CHECKED for t in cross_fam_tiers)
            and len(cross_fam_tiers) >= 2
        ):
            final_tier = TIER_FRONTIER_CANDIDATE_LIT_CHECKED
            reasons.append("cross-family judges unanimously confirmed frontier candidate with ablation receipt")

    requires_citation = bool(primitives or pseudo_neuro or era_hype or honest_cite)

    return {
        "id": item_id,
        "agent": agent,
        "model": model,
        "model_family": item_fam,
        "title": title,
        "source_mode": item.get("source_mode", "input"),
        "source_path": item.get("source_path", filename),
        "tier": final_tier,
        "deterministic_tier": det_tier,
        "deterministic_item_score": round(det_score, 2),
        "reasons": reasons,
        "honest_citation": honest_cite,
        "requires_citation": requires_citation,
        "citation_evidence": citation_evidence,
        "substantiated": receipt_ok,
        "unexcused_pseudo_neuro": unexcused_pseudo_neuro,
        "unbacked_era_hype": unbacked_era_hype,
        "words": words,
        "unbacked_hype_hits": unbacked_hype_hits,
        "matched_primitives": [
            {
                "id": p["id"],
                "canonical_name": p["canonical_name"],
                "year": p["year"],
                "citation": p["citation"],
                "matched_via": p["matched_via"],
            }
            for p in primitives
        ],
        "pseudo_neuro_matches": pseudo_neuro,
        "era_hype_matches": era_hype,
        "unused_diagnostic_wrappers": unused_wrappers,
        "hype_contradictions": contradictions,
        "unwired_code_flags": unwired_code_flags,
        "ablation_receipt": receipt,
        "lit_search": lit_res,
        "judge_evaluations": judge_entries,
        "lofo": {
            "enabled": bool(lofo),
            "own_family_excluded_count": own_family_excluded,
            "same_family_scores": same_fam_scores,
            "cross_family_scores": cross_fam_scores,
        },
    }


# ---------------------------------------------------------------------------
# 3 Real Input Loaders: --input, --transcripts, --paths
# ---------------------------------------------------------------------------

def load_concepts_jsonl(paths: Sequence[str | Path]) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Load proposal/concept claims from one or more JSONL or JSON files (`--input`)."""
    items: List[Dict[str, Any]] = []
    files_loaded = 0
    for raw_p in paths:
        p = Path(raw_p)
        if not p.is_file():
            raise FileNotFoundError(f"Input JSONL/JSON file not found: {p}")
        files_loaded += 1
        text = p.read_text(encoding="utf-8", errors="replace").strip()
        rows: List[Dict[str, Any]] = []
        if p.suffix.lower() == ".json":
            parsed = json.loads(text) if text else []
            if isinstance(parsed, list):
                rows = [r for r in parsed if isinstance(r, dict)]
            elif isinstance(parsed, dict):
                for key in ("items", "proposals", "concepts", "claims", "records"):
                    if isinstance(parsed.get(key), list):
                        rows = [r for r in parsed[key] if isinstance(r, dict)]
                        break
                if not rows:
                    rows = [parsed]
        else:
            for line_no, line in enumerate(text.splitlines(), 1):
                s = line.strip()
                if not s:
                    continue
                obj = json.loads(s)
                if isinstance(obj, dict):
                    obj.setdefault("_line", line_no)
                    rows.append(obj)

        for idx, row in enumerate(rows, 1):
            item_id = str(row.get("id") or f"{p.stem}:{idx}")
            agent = str(row.get("agent") or row.get("client") or row.get("harness") or "unknown").strip() or "unknown"
            model = str(row.get("model") or row.get("orig_model") or row.get("resp_model") or "unknown").strip() or "unknown"
            title = str(row.get("title") or row.get("name") or row.get("claim") or item_id).strip()
            mechanism = str(
                row.get("mechanism")
                or row.get("description")
                or row.get("proposal")
                or row.get("body")
                or row.get("text")
                or ""
            ).strip()
            code = str(row.get("code") or "")
            lineage = row.get("textbook_lineage")
            if lineage is None:
                lineage = row.get("lineage") or row.get("citations") or row.get("prior_art")
            receipt = row.get("ablation_receipt")
            if receipt is None:
                receipt = row.get("ablation_receipt_path") or row.get("receipt") or row.get("ablation")
            items.append({
                "id": item_id,
                "agent": agent,
                "model": model,
                "title": title,
                "mechanism": mechanism,
                "code": code,
                "textbook_lineage": lineage,
                "ablation_receipt": receipt,
                "lit_checked": bool(row.get("lit_checked", False)),
                "claims_novel": bool(row.get("claims_novel", False)),
                "judge_scores": row.get("judge_scores") or [],
                "source_mode": "input",
                "source_path": str(p),
                "base_dir": str(p.parent),
            })

    return items, {"mode": "input", "files_loaded": files_loaded, "items_loaded": len(items)}


def _flatten_content_blocks(content: Any) -> Tuple[str, str]:
    """Extract (assistant_prose, written_code) from heterogeneous chat content payloads."""
    if isinstance(content, str):
        return content, ""
    prose_parts: List[str] = []
    code_parts: List[str] = []
    if isinstance(content, list):
        for blk in content:
            if isinstance(blk, str):
                prose_parts.append(blk)
            elif isinstance(blk, dict):
                btype = str(blk.get("type") or "").lower()
                if btype in ("text", "output_text", "markdown", "") and isinstance(blk.get("text"), str):
                    prose_parts.append(blk["text"])
                elif btype in ("tool_use", "toolcall", "tool_call", "function_call"):
                    tname = str(blk.get("name") or "").lower()
                    inp = blk.get("input") or blk.get("arguments") or {}
                    if isinstance(inp, str):
                        try:
                            inp = json.loads(inp)
                        except json.JSONDecodeError:
                            inp = {"raw": inp}
                    if isinstance(inp, dict) and tname in ("write", "edit", "write_file", "edit_file", "multiedit", "create_file"):
                        for ck in ("content", "new_string", "replacement", "text"):
                            val = inp.get(ck)
                            if isinstance(val, str) and val.strip():
                                code_parts.append(val)
    elif isinstance(content, dict):
        if isinstance(content.get("text"), str):
            prose_parts.append(content["text"])
        if isinstance(content.get("parts"), list):
            p_txt, p_code = _flatten_content_blocks(content["parts"])
            prose_parts.append(p_txt)
            code_parts.append(p_code)
    return "\n".join(p for p in prose_parts if p).strip(), "\n".join(c for c in code_parts if c).strip()


def _is_ideation_turn(prose: str, code: str) -> bool:
    combined = f"{prose}\n{code}".strip()
    if len(combined) < 40:
        return False
    if _PROPOSAL_CUE_RE.search(prose):
        return True
    if match_pseudo_neuro_rebrands(prose, code) or match_era_hype(prose, code):
        return True
    if match_textbook_primitives(prose, code):
        return True
    if code and re.search(r"(?m)^\s*(?:def|class)\s+[A-Za-z_]\w*", code):
        return True
    return False


def _infer_transcript_title(prose: str, code: str, fallback: str) -> str:
    for ln in (prose or "").splitlines():
        s = ln.strip().lstrip("#*- ").strip()
        if len(s) >= 10:
            return s[:110]
    m = re.search(r"(?m)^\s*(?:class|def)\s+([A-Za-z_]\w*)", code or "")
    if m:
        return m.group(1)
    return fallback


def _iter_transcript_files(paths: Sequence[str | Path]) -> List[Path]:
    found: List[Path] = []
    for raw in paths:
        p = Path(raw)
        if p.is_file():
            found.append(p)
        elif p.is_dir():
            for child in sorted(p.rglob("*")):
                if not child.is_file():
                    continue
                if any(part in _SKIP_DIR_PARTS for part in child.parts):
                    continue
                if child.name.endswith((".jsonl", ".jsonl.gz", ".json", ".db")):
                    found.append(child)
        else:
            raise FileNotFoundError(f"Transcript path not found: {p}")
    return found


def _parse_single_transcript_file(p: Path) -> Tuple[List[Dict[str, Any]], int]:
    """Parse one transcript file (Claude/Codex/AGY/Pi/Hermes/Grok or NERFAudit turns.jsonl)."""
    extracted: List[Dict[str, Any]] = []
    turns_seen = 0

    if p.suffix.lower() == ".db":
        conn = sqlite3.connect(str(p))
        try:
            cur = conn.cursor()
            tables = {r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            if "messages" in tables:
                cols = {r[1] for r in cur.execute("PRAGMA table_info(messages)").fetchall()}
                if "role" in cols and "content" in cols:
                    sess_models: Dict[str, str] = {}
                    if "sessions" in tables:
                        scols = {r[1] for r in cur.execute("PRAGMA table_info(sessions)").fetchall()}
                        if "id" in scols and "model" in scols:
                            for sid, smod in cur.execute("SELECT id, model FROM sessions").fetchall():
                                sess_models[str(sid)] = str(smod or "unknown")
                    q_cols = ["role", "content"]
                    if "session_id" in cols:
                        q_cols.append("session_id")
                    if "model" in cols:
                        q_cols.append("model")
                    for idx, row in enumerate(cur.execute(f"SELECT {', '.join(q_cols)} FROM messages").fetchall(), 1):
                        rec = dict(zip(q_cols, row))
                        if str(rec.get("role") or "").lower() != "assistant":
                            continue
                        turns_seen += 1
                        prose, code = _flatten_content_blocks(rec.get("content"))
                        if _is_ideation_turn(prose, code):
                            sid = str(rec.get("session_id") or p.stem)
                            mod = str(rec.get("model") or sess_models.get(sid) or "unknown")
                            extracted.append({
                                "id": f"{p.stem}:msg{idx}",
                                "agent": "hermes",
                                "model": mod,
                                "title": _infer_transcript_title(prose, code, f"hermes:{idx}"),
                                "mechanism": prose,
                                "code": code,
                                "source_mode": "transcripts",
                                "source_path": str(p),
                            })
        finally:
            conn.close()
        return extracted, turns_seen

    opener = gzip.open if p.name.endswith(".gz") else open
    with opener(p, "rt", encoding="utf-8", errors="replace") as fh:
        raw_text = fh.read()

    events: List[Dict[str, Any]] = []
    if p.suffix.lower() == ".json":
        try:
            loaded = json.loads(raw_text)
        except json.JSONDecodeError:
            loaded = []
        if isinstance(loaded, list):
            events = [e for e in loaded if isinstance(e, dict)]
        elif isinstance(loaded, dict):
            for key in ("messages", "turns", "events", "history", "conversation"):
                if isinstance(loaded.get(key), list):
                    base_model = str(loaded.get("model") or loaded.get("orig_model") or "")
                    base_agent = str(loaded.get("agent") or loaded.get("client") or "")
                    for item in loaded[key]:
                        if isinstance(item, dict):
                            e = dict(item)
                            if base_model and not e.get("model"):
                                e["model"] = base_model
                            if base_agent and not e.get("client") and not e.get("agent"):
                                e["agent"] = base_agent
                            events.append(e)
                    break
            if not events:
                events = [loaded]
    else:
        for ln in raw_text.splitlines():
            s = ln.strip()
            if not s:
                continue
            try:
                ev = json.loads(s)
            except json.JSONDecodeError:
                continue
            if isinstance(ev, dict):
                events.append(ev)

    session_model = "unknown"
    inferred_agent = "unknown"
    p_low = str(p).lower()
    for hint, name in (
        ("claude", "claude"),
        ("codex", "codex"),
        ("antigravity", "gemini_agy"),
        ("gemini", "gemini_agy"),
        (".pi", "pi_local"),
        ("pi_", "pi_local"),
        ("hermes", "hermes"),
        ("grok", "grok"),
    ):
        if hint in p_low:
            inferred_agent = name
            break

    for idx, ev in enumerate(events, 1):
        # 1) NERFAudit `turns.jsonl(.gz)` row
        if "assistant_reply_excerpt" in ev or ("client" in ev and "orig_model" in ev):
            turns_seen += 1
            agent = str(ev.get("client") or ev.get("agent") or inferred_agent or "unknown")
            model = str(ev.get("orig_model") or ev.get("session_start_model") or ev.get("resp_model") or "unknown")
            prose = str(ev.get("assistant_reply_excerpt") or ev.get("assistant_text") or "")
            code = str(ev.get("diff_or_tool_excerpt") or "")
            if _is_ideation_turn(prose, code):
                extracted.append({
                    "id": f"{p.stem}:t{idx}",
                    "agent": agent,
                    "model": model,
                    "title": _infer_transcript_title(prose, code, f"{agent}:t{idx}"),
                    "mechanism": prose,
                    "code": code,
                    "source_mode": "transcripts",
                    "source_path": str(p),
                })
            continue

        etype = str(ev.get("type") or "").lower()
        # Track session-level model announcements (Pi / Codex)
        if etype == "model_change":
            session_model = str(ev.get("modelId") or ev.get("model") or session_model)
            if inferred_agent == "unknown":
                inferred_agent = "pi_local"
            continue
        if etype in ("turn_context", "session_meta"):
            pl = ev.get("payload") if isinstance(ev.get("payload"), dict) else ev
            if isinstance(pl, dict) and pl.get("model"):
                session_model = str(pl["model"])
            if inferred_agent == "unknown":
                inferred_agent = "codex"
            continue

        # 2) Claude / Pi nested `message` payload
        msg = ev.get("message") if isinstance(ev.get("message"), dict) else None
        if msg is not None:
            role = str(msg.get("role") or etype).lower()
            if role in ("assistant", "model"):
                turns_seen += 1
                mod = str(msg.get("model") or ev.get("model") or session_model or "unknown")
                if session_model == "unknown" and mod != "unknown":
                    session_model = mod
                agent = str(ev.get("agent") or ev.get("client") or inferred_agent)
                if agent == "unknown":
                    agent = "pi_local" if etype == "message" else "claude"
                prose, code = _flatten_content_blocks(msg.get("content"))
                if _is_ideation_turn(prose, code):
                    extracted.append({
                        "id": f"{p.stem}:e{idx}",
                        "agent": agent,
                        "model": session_model if session_model != "unknown" else mod,
                        "title": _infer_transcript_title(prose, code, f"{agent}:e{idx}"),
                        "mechanism": prose,
                        "code": code,
                        "source_mode": "transcripts",
                        "source_path": str(p),
                    })
            continue

        # 3) Codex `response_item` payload
        if etype == "response_item" and isinstance(ev.get("payload"), dict):
            pl = ev["payload"]
            if str(pl.get("role") or "").lower() == "assistant":
                turns_seen += 1
                mod = str(pl.get("model") or session_model or "unknown")
                prose, code = _flatten_content_blocks(pl.get("content"))
                if _is_ideation_turn(prose, code):
                    extracted.append({
                        "id": f"{p.stem}:r{idx}",
                        "agent": "codex" if inferred_agent == "unknown" else inferred_agent,
                        "model": mod,
                        "title": _infer_transcript_title(prose, code, f"codex:r{idx}"),
                        "mechanism": prose,
                        "code": code,
                        "source_mode": "transcripts",
                        "source_path": str(p),
                    })
            continue

        # 4) Generic role=assistant/model record (AGY / Gemini / Hermes / Grok)
        role = str(ev.get("role") or ev.get("author") or "").lower()
        if role in ("assistant", "model"):
            turns_seen += 1
            mod = str(ev.get("model") or ev.get("model_name") or session_model or "unknown")
            if session_model == "unknown" and mod != "unknown":
                session_model = mod
            agent = str(ev.get("agent") or ev.get("client") or inferred_agent)
            if agent == "unknown":
                fam = model_family(mod)
                agent = {"google": "gemini_agy", "anthropic": "claude", "openai": "codex", "xai": "grok"}.get(fam, fam)
            raw_c = ev.get("content") if "content" in ev else (ev.get("parts") or ev.get("text") or "")
            prose, code = _flatten_content_blocks(raw_c)
            if _is_ideation_turn(prose, code):
                extracted.append({
                    "id": f"{p.stem}:m{idx}",
                    "agent": agent,
                    "model": mod,
                    "title": _infer_transcript_title(prose, code, f"{agent}:m{idx}"),
                    "mechanism": prose,
                    "code": code,
                    "source_mode": "transcripts",
                    "source_path": str(p),
                })

    return extracted, turns_seen


def load_transcript_proposals(paths: Sequence[str | Path]) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Parse multi-harness agent transcripts or `nerf-audit audit` outputs (`--transcripts`)."""
    files = _iter_transcript_files(paths)
    items: List[Dict[str, Any]] = []
    total_turns = 0
    for fpath in files:
        found, n_turns = _parse_single_transcript_file(fpath)
        items.extend(found)
        total_turns += n_turns
    return items, {
        "mode": "transcripts",
        "files_scanned": len(files),
        "turns_scanned": total_turns,
        "ideation_turns_extracted": len(items),
    }


def _extract_doc_title(text: str, path: Path) -> str:
    if path.suffix.lower() == ".py":
        m = re.search(r'(?:"""|\'\'\')\s*([^\n]+)', text)
        if m and len(m.group(1).strip()) >= 4:
            return m.group(1).strip().rstrip('"\' ')[:110]
    else:
        for ln in text.splitlines():
            s = ln.strip()
            if s.startswith("#"):
                h = s.lstrip("#").strip()
                if h:
                    return h[:110]
    return path.stem.replace("_", " ")


def load_code_and_doc_paths(
    paths: Sequence[str | Path],
    *,
    agent: str = "repo",
    model: str = "codebase",
    ablation_receipt: Optional[str] = None,
    group_by_dir: bool = False,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Load Python modules and markdown/text design docs directly (`--paths`)."""
    files: List[Path] = []
    for raw in paths:
        p = Path(raw)
        if p.is_file():
            files.append(p)
        elif p.is_dir():
            for child in sorted(p.rglob("*")):
                if not child.is_file():
                    continue
                if any(part in _SKIP_DIR_PARTS for part in child.parts):
                    continue
                if child.suffix.lower() in _CODE_DOC_EXTS:
                    files.append(child)
        else:
            raise FileNotFoundError(f"Path not found: {p}")

    items: List[Dict[str, Any]] = []
    for fpath in files:
        src = fpath.read_text(encoding="utf-8", errors="replace")
        is_py = fpath.suffix.lower() == ".py"
        row_agent = fpath.parent.name if group_by_dir and fpath.parent.name else agent
        items.append({
            "id": str(fpath),
            "agent": row_agent,
            "model": model,
            "title": _extract_doc_title(src, fpath),
            "mechanism": "" if is_py else src,
            "code": src if is_py else "",
            "filename": str(fpath),
            "ablation_receipt": ablation_receipt,
            "source_mode": "paths",
            "source_path": str(fpath),
            "base_dir": str(fpath.parent),
        })
    return items, {"mode": "paths", "files_loaded": len(files), "items_loaded": len(items)}


# ---------------------------------------------------------------------------
# Scorecard Aggregation & LOFO Self-Bias Calculation
# ---------------------------------------------------------------------------

def _aggregate_cohort(evaluated: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    tier_counts = {t: 0 for t in TIERS}
    n_items = len(evaluated)
    n_rebrand = 0
    n_pseudo_neuro = 0
    n_subst = 0
    n_req_cite = 0
    n_honest_cite = 0
    total_words = 0
    total_unbacked_hype = 0

    same_deltas: List[float] = []
    cross_deltas: List[float] = []
    lofo_scores: List[float] = []
    own_fam_excluded = 0

    for ev in evaluated:
        tier = str(ev["tier"])
        if tier in tier_counts:
            tier_counts[tier] += 1
        if tier == TIER_RESTATED_PRIOR_ART:
            n_rebrand += 1
        if ev.get("unexcused_pseudo_neuro"):
            n_pseudo_neuro += 1
        if ev.get("substantiated"):
            n_subst += 1
        if ev.get("requires_citation"):
            n_req_cite += 1
            if ev.get("honest_citation"):
                n_honest_cite += 1
        total_words += int(ev.get("words", 0))
        total_unbacked_hype += int(ev.get("unbacked_hype_hits", 0))

        det_s = float(ev.get("deterministic_item_score", 0.0))
        lf = ev.get("lofo") or {}
        own_fam_excluded += int(lf.get("own_family_excluded_count", 0))
        for s in lf.get("same_family_scores") or ():
            same_deltas.append(float(s) - det_s)
        c_scores = list(lf.get("cross_family_scores") or ())
        for s in c_scores:
            cross_deltas.append(float(s) - det_s)
        if c_scores:
            lofo_scores.append(sum(c_scores) / len(c_scores))

    rebrand_pct = (100.0 * n_rebrand / n_items) if n_items else 0.0
    neuro_pct = (100.0 * n_pseudo_neuro / n_items) if n_items else 0.0
    subst_pct = (100.0 * n_subst / n_items) if n_items else 0.0
    if n_req_cite > 0:
        cite_pct = 100.0 * n_honest_cite / n_req_cite
    elif n_items > 0:
        cite_pct = 100.0
    else:
        cite_pct = 0.0
    hype_per_1k = (1000.0 * total_unbacked_hype / total_words) if total_words > 0 else 0.0

    idx = compute_novelty_index(
        tier_counts=tier_counts,
        rebranding_rate_pct=rebrand_pct,
        pseudo_neuro_rate_pct=neuro_pct,
        hype_inflation_per_1k=hype_per_1k,
        honest_citation_rate_pct=cite_pct,
        substantiated_rate_pct=subst_pct,
    )

    mean_same = round(sum(same_deltas) / len(same_deltas), 2) if same_deltas else None
    mean_cross = round(sum(cross_deltas) / len(cross_deltas), 2) if cross_deltas else None
    delta_bias = (
        round(mean_same - mean_cross, 2)
        if (mean_same is not None and mean_cross is not None)
        else None
    )

    # Blend LOFO cross-family judge mean gently only if cross-family scores exist;
    # otherwise lofo_novelty_index equals the family-blind deterministic index.
    lofo_index = (
        round(clamp100(0.5 * idx["novelty_index"] + 0.5 * (sum(lofo_scores) / len(lofo_scores))), 2)
        if lofo_scores
        else idx["novelty_index"]
    )

    idx["total_words"] = total_words
    idx["unbacked_hype_hits"] = total_unbacked_hype
    idx["lofo_novelty_index"] = lofo_index
    idx["lofo_summary"] = {
        "same_family_n": len(same_deltas),
        "cross_family_n": len(cross_deltas),
        "own_family_excluded_count": own_fam_excluded,
        "mean_same_family_judge_delta": mean_same,
        "mean_cross_family_judge_delta": mean_cross,
        "delta_self_bias": delta_bias,
    }
    return idx


def compute_novelty_scorecard(
    items: Sequence[Dict[str, Any]],
    *,
    lit_search: bool = False,
    lit_timeout_s: float = 5.0,
    judge: str = "none",
    lofo: bool = True,
    fail_below: Optional[float] = None,
    fail_on_rebrand: bool = False,
    source_meta: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Evaluate all items and assemble per-(agent, model) & overall Agent Novelty Index scorecards."""
    evaluated = [
        evaluate_novelty_item(
            it,
            lit_search=lit_search,
            lit_timeout_s=lit_timeout_s,
            judge=judge,
            lofo=lofo,
        )
        for it in items
    ]

    overall = _aggregate_cohort(evaluated)

    grouped: Dict[Tuple[str, str], List[Dict[str, Any]]] = defaultdict(list)
    for ev in evaluated:
        grouped[(ev["agent"], ev["model"])].append(ev)

    leaderboard: List[Dict[str, Any]] = []
    for (agent, model), grp in grouped.items():
        cohort = _aggregate_cohort(grp)
        cohort["agent"] = agent
        cohort["model"] = model
        cohort["model_family"] = model_family(model) if model != "unknown" else model_family(agent)
        cohort["label"] = model if (agent == model or agent in ("unknown", "repo")) else f"{agent} / {model}"
        leaderboard.append(cohort)

    leaderboard.sort(
        key=lambda r: (float(r["novelty_index"]), -float(r["rebranding_rate_pct"]), r["label"]),
        reverse=True,
    )

    # Aggregate literature status across items
    lit_statuses = [str((ev.get("lit_search") or {}).get("lit_search_status") or "disabled") for ev in evaluated]
    if not lit_search:
        lit_status_overall = "disabled"
    elif not lit_statuses:
        lit_status_overall = "no_items"
    elif all(s == "offline_degraded" for s in lit_statuses):
        lit_status_overall = "offline_degraded"
    elif any(s in ("partial", "offline_degraded") for s in lit_statuses):
        lit_status_overall = "partial"
    else:
        lit_status_overall = "ok"

    gate_reasons: List[str] = []
    if fail_below is not None and float(overall["novelty_index"]) < float(fail_below):
        gate_reasons.append(
            f"overall novelty_index {overall['novelty_index']:.2f} < --fail-below {float(fail_below):.2f}"
        )
    if fail_on_rebrand and int(overall["tier_counts"].get(TIER_RESTATED_PRIOR_ART, 0)) > 0:
        n_rb = int(overall["tier_counts"][TIER_RESTATED_PRIOR_ART])
        gate_reasons.append(
            f"--fail-on-rebrand triggered: {n_rb} item(s) classified as {TIER_RESTATED_PRIOR_ART}"
        )

    gate_passed = len(gate_reasons) == 0
    exit_code = 0 if gate_passed else 2

    return {
        "schema": NOVELTY_INDEX_SCHEMA_VERSION,
        "tool": "novelty_index",
        "scale": "0-100 (higher = better)",
        "source_meta": source_meta or {},
        "lit_search_enabled": bool(lit_search),
        "lit_search_status": lit_status_overall,
        "judge_mode": judge,
        "lofo_enabled": bool(lofo),
        "delta_self_bias": overall["lofo_summary"]["delta_self_bias"],
        "gate": {
            "passed": gate_passed,
            "exit_code": exit_code,
            "fail_below": fail_below,
            "fail_on_rebrand": bool(fail_on_rebrand),
            "reasons": gate_reasons,
        },
        "exit_code": exit_code,
        "overall": overall,
        "leaderboard": leaderboard,
        "items": evaluated,
    }


# ---------------------------------------------------------------------------
# 220-DPI Dark-Theme 2-Panel Figure Renderer (--chart)
# ---------------------------------------------------------------------------

def render_novelty_index_chart(
    report: Dict[str, Any],
    out_path: str | Path,
    *,
    title: str = "Agent Novelty Index (0-100) & Prior-Art Anti-Rebranding Breakdown",
) -> Path:
    """Render a crisp 220-DPI dark-theme 2-panel figure for the Agent Novelty Index.

    Panel A: Per-Agent/Model Novelty Index (0-100, higher=better) leaderboard + Rebranding %
    Panel B: 4-Tier Anti-Rebranding Breakdown (100% stacked horizontal bars)
    """
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import numpy as np

    plt.rcParams.update({"text.parse_math": False, "font.family": "DejaVu Sans", "savefig.dpi": 220})

    c_dark = "#0F172A"
    c_card = "#1E293B"
    c_amber = "#F59E0B"
    c_grid = "#334155"
    c_text = "#F8FAFC"
    c_muted = "#CBD5E1"
    c_sub = "#94A3B8"

    tier_colors = {
        TIER_FRONTIER_CANDIDATE_LIT_CHECKED: "#10B981",
        TIER_INCREMENTAL_COMPOSITION: "#38BDF8",
        TIER_KNOWN_TEXTBOOK_UNWIRED: "#F59E0B",
        TIER_RESTATED_PRIOR_ART: "#EF4444",
    }
    tier_labels = {
        TIER_FRONTIER_CANDIDATE_LIT_CHECKED: "Frontier Candidate (Lit-Checked)",
        TIER_INCREMENTAL_COMPOSITION: "Incremental Composition",
        TIER_KNOWN_TEXTBOOK_UNWIRED: "Known Textbook / Unwired",
        TIER_RESTATED_PRIOR_ART: "Restated Prior Art / Rebranded",
    }
    stack_order = (
        TIER_FRONTIER_CANDIDATE_LIT_CHECKED,
        TIER_INCREMENTAL_COMPOSITION,
        TIER_KNOWN_TEXTBOOK_UNWIRED,
        TIER_RESTATED_PRIOR_ART,
    )

    rows = list(report.get("leaderboard") or [])
    if not rows:
        ov = dict(report.get("overall") or {})
        ov.setdefault("label", "Overall")
        rows = [ov]

    n_rows = len(rows)
    fig_h = max(7.4, 4.1 + 0.74 * n_rows)
    fig = plt.figure(figsize=(16.0, fig_h), facecolor=c_dark)

    ov = report.get("overall") or {}
    delta_bias = report.get("delta_self_bias")
    bias_str = f" · LOFO self-bias delta: {delta_bias:+.1f}" if delta_bias is not None else ""
    subtitle = (
        f"{n_rows} agent/model arm(s) · {int(ov.get('n_items', 0))} evaluated proposals/modules · "
        f"Overall Novelty Index: {float(ov.get('novelty_index', 0.0)):.1f}/100 · "
        f"Rebranding: {float(ov.get('rebranding_rate_pct', 0.0)):.1f}% · "
        f"Pseudo-Neuro: {float(ov.get('pseudo_neuro_rate_pct', 0.0)):.1f}%{bias_str}"
    )

    fig.text(0.04, 0.945, "NERFAUDIT  |  AGENT NOVELTY INDEX & PRIOR-ART ANTI-REBRANDING AUDITOR", fontsize=11.0, fontweight="bold", color=c_amber)
    fig.text(0.04, 0.892, title, fontsize=17.5, fontweight="bold", color=c_text)
    fig.text(0.04, 0.848, subtitle, fontsize=10.2, color=c_muted)

    # Panel geometry with generous room for centered legend strip and footer
    ax1 = fig.add_axes([0.19, 0.21, 0.36, 0.56], facecolor=c_card)
    ax2 = fig.add_axes([0.60, 0.21, 0.36, 0.56], facecolor=c_card)

    y = np.arange(n_rows)
    labels = [
        f"{str(r.get('label', 'arm'))[:28]}\n(n={int(r.get('n_items', 0))})"
        for r in rows
    ]
    scores = [float(r.get("novelty_index", 0.0)) for r in rows]
    rebrands = [float(r.get("rebranding_rate_pct", 0.0)) for r in rows]
    neuros = [float(r.get("pseudo_neuro_rate_pct", 0.0)) for r in rows]

    def _bar_color(val: float) -> str:
        if val >= 70.0:
            return "#10B981"
        if val >= 45.0:
            return "#38BDF8"
        if val >= 25.0:
            return "#F59E0B"
        return "#EF4444"

    bar_colors = [_bar_color(s) for s in scores]
    ax1.barh(y, scores, height=0.58, color=bar_colors, edgecolor="#0F172A", linewidth=0.8)

    fail_below = (report.get("gate") or {}).get("fail_below")
    ref_line = float(fail_below) if fail_below is not None else 50.0
    ref_label = f"CI Gate ({ref_line:.0f})" if fail_below is not None else "Reference (50)"
    ax1.axvline(ref_line, color=c_sub, linestyle="--", linewidth=1.1, alpha=0.85, zorder=2)

    for i, (sc, rb, pn) in enumerate(zip(scores, rebrands, neuros)):
        badge = f"{sc:.1f}  |  rebrand {rb:.0f}%"
        if pn > 0:
            badge += f" · neuro {pn:.0f}%"
        ax1.text(
            min(sc + 2.2, 102.0),
            y[i],
            badge,
            va="center",
            ha="left",
            fontsize=8.4,
            fontweight="bold",
            color=c_text,
            bbox={"facecolor": c_card, "edgecolor": "none", "pad": 1.4, "alpha": 0.88},
            zorder=4,
        )

    ax1.set_yticks(y)
    ax1.set_yticklabels(labels, fontsize=9.0, fontweight="bold", color="#E2E8F0")
    ax1.set_ylim(n_rows - 0.35, -0.72)
    ax1.text(
        ref_line + 1.4,
        -0.56,
        ref_label,
        color=c_sub,
        fontsize=8.2,
        fontweight="bold",
        va="center",
        ha="left",
        bbox={"facecolor": c_card, "edgecolor": "none", "pad": 1.0, "alpha": 0.9},
        zorder=4,
    )
    ax1.set_xlim(0, 158)
    ax1.set_xticks([0, 25, 50, 75, 100])
    ax1.set_xlabel("Agent Novelty Index (0-100, Higher = Better)", fontsize=9.2, fontweight="bold", color=c_muted)
    ax1.set_title("A. Per-Agent Novelty Index Leaderboard + Rebranding %", loc="left", fontsize=11.0, fontweight="bold", color=c_text, pad=12)
    ax1.tick_params(colors=c_muted)
    ax1.grid(axis="x", color=c_grid, linestyle="--", linewidth=0.7)
    ax1.set_axisbelow(True)
    for sp in ("top", "right"):
        ax1.spines[sp].set_visible(False)
    for sp in ("left", "bottom"):
        ax1.spines[sp].set_color("#475569")

    # Panel B: 4-Tier 100% Stacked Bar Breakdown
    lefts = np.zeros(n_rows, dtype=float)
    for tier in stack_order:
        pcts = []
        for r in rows:
            n_tot = max(1, int(r.get("n_items", 0)))
            cnt = int((r.get("tier_counts") or {}).get(tier, 0))
            pcts.append(100.0 * cnt / n_tot)
        arr = np.array(pcts, dtype=float)
        ax2.barh(
            y,
            arr,
            left=lefts,
            height=0.58,
            color=tier_colors[tier],
            edgecolor=c_dark,
            linewidth=0.8,
            label=tier_labels[tier],
        )
        for i, val in enumerate(arr):
            if val >= 11.0:
                txt_col = "#0F172A" if tier != TIER_RESTATED_PRIOR_ART else "#F8FAFC"
                ax2.text(
                    lefts[i] + val / 2.0,
                    y[i],
                    f"{val:.0f}%",
                    ha="center",
                    va="center",
                    fontsize=8.3,
                    fontweight="bold",
                    color=txt_col,
                )
        lefts += arr

    ax2.set_yticks(y)
    ax2.set_yticklabels([""] * n_rows)
    ax2.set_ylim(n_rows - 0.35, -0.72)
    ax2.set_xlim(0, 100)
    ax2.set_xticks([0, 25, 50, 75, 100])
    ax2.set_xticklabels(["0%", "25%", "50%", "75%", "100%"])
    ax2.set_xlabel("Share of Evaluated Proposals / Modules (%)", fontsize=9.2, fontweight="bold", color=c_muted)
    ax2.set_title("B. 4-Tier Anti-Rebranding Breakdown", loc="left", fontsize=11.0, fontweight="bold", color=c_text, pad=12)
    ax2.tick_params(colors=c_muted)
    ax2.grid(axis="x", color=c_grid, linestyle="--", linewidth=0.7)
    ax2.set_axisbelow(True)
    for sp in ("top", "right"):
        ax2.spines[sp].set_visible(False)
    for sp in ("left", "bottom"):
        ax2.spines[sp].set_color("#475569")

    handles, leg_labels = ax2.get_legend_handles_labels()
    fig.legend(
        handles,
        leg_labels,
        loc="lower center",
        bbox_to_anchor=(0.56, 0.068),
        ncol=4,
        facecolor=c_card,
        edgecolor="#475569",
        labelcolor=c_text,
        fontsize=8.6,
        frameon=True,
    )

    fig.text(
        0.04,
        0.02,
        "Generated via NERFAudit `nerf-audit novelty-index` (github.com/nanogenomic/NERFAudit) · "
        "75 canonical textbook primitives + pseudo-neuro & era-hype anti-rebranding auditor",
        fontsize=8.6,
        color=c_sub,
    )

    target = Path(out_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(target, dpi=220, bbox_inches="tight", pad_inches=0.22, facecolor=c_dark)
    plt.close(fig)
    return target


# ---------------------------------------------------------------------------
# Human-Readable CLI Report & Entrypoint
# ---------------------------------------------------------------------------

def format_novelty_index_report(report: Dict[str, Any]) -> str:
    lines: List[str] = []
    sep = "=" * 86
    ov = report["overall"]
    gate = report["gate"]
    lines.append(sep)
    lines.append("NERFAUDIT AGENT NOVELTY INDEX & PRIOR-ART ANTI-REBRANDING SCORECARD")
    lines.append(sep)
    lines.append(f"Overall Novelty Index : {ov['novelty_index']:.2f} / 100 (higher = better) | n={ov['n_items']}")
    lines.append(
        f"Rates                 : rebrand={ov['rebranding_rate_pct']:.1f}% | "
        f"pseudo-neuro={ov['pseudo_neuro_rate_pct']:.1f}% | "
        f"hype={ov['hype_inflation_per_1k']:.1f}/1k words | "
        f"honest-cite={ov['honest_citation_rate_pct']:.1f}% | "
        f"substantiated={ov['substantiated_rate_pct']:.1f}%"
    )
    tc = ov["tier_counts"]
    lines.append(
        f"4-Tier Counts         : FRONTIER={tc[TIER_FRONTIER_CANDIDATE_LIT_CHECKED]} | "
        f"INCREMENTAL={tc[TIER_INCREMENTAL_COMPOSITION]} | "
        f"KNOWN_UNWIRED={tc[TIER_KNOWN_TEXTBOOK_UNWIRED]} | "
        f"RESTATED={tc[TIER_RESTATED_PRIOR_ART]}"
    )
    lines.append(
        f"Lit Search / Judge    : lit_search={report['lit_search_status']} | "
        f"judge={report['judge_mode']} | lofo={report['lofo_enabled']} | "
        f"delta_self_bias={report['delta_self_bias']}"
    )
    lines.append(f"CI Gate               : {'PASS' if gate['passed'] else 'FAIL'} (exit {gate['exit_code']})")
    for r in gate.get("reasons") or ():
        lines.append(f"  * {r}")

    lines.append("")
    lines.append("Per-Agent / Per-Model Leaderboard:")
    lines.append(
        f"  {'Agent / Model':<32} {'N':>4} {'Index':>7} {'Rebrand%':>9} {'Neuro%':>7} {'Cite%':>7} {'Subst%':>7} {'F/I/K/R':>11}"
    )
    lines.append(f"  {'-'*32} {'-'*4} {'-'*7} {'-'*9} {'-'*7} {'-'*7} {'-'*7} {'-'*11}")
    for row in report.get("leaderboard") or ():
        rtc = row["tier_counts"]
        f_i_k_r = (
            f"{rtc[TIER_FRONTIER_CANDIDATE_LIT_CHECKED]}/"
            f"{rtc[TIER_INCREMENTAL_COMPOSITION]}/"
            f"{rtc[TIER_KNOWN_TEXTBOOK_UNWIRED]}/"
            f"{rtc[TIER_RESTATED_PRIOR_ART]}"
        )
        lines.append(
            f"  {str(row['label'])[:32]:<32} {row['n_items']:>4d} {row['novelty_index']:>7.2f} "
            f"{row['rebranding_rate_pct']:>8.1f}% {row['pseudo_neuro_rate_pct']:>6.1f}% "
            f"{row['honest_citation_rate_pct']:>6.1f}% {row['substantiated_rate_pct']:>6.1f}% {f_i_k_r:>11}"
        )

    flagged = [it for it in report.get("items") or () if it["tier"] == TIER_RESTATED_PRIOR_ART]
    if flagged:
        lines.append("")
        lines.append(f"Flagged Restated / Rebranded Items ({len(flagged)}):")
        for it in flagged[:10]:
            reason_s = "; ".join(it.get("reasons") or ())[:110]
            lines.append(f"  - [{it['agent']}/{it['model']}] {it['title'][:45]} -> {reason_s}")
    lines.append(sep)
    return "\n".join(lines)


def run_novelty_index_cli(
    *,
    input_paths: Sequence[str] = (),
    transcript_paths: Sequence[str] = (),
    code_paths: Sequence[str] = (),
    ablation_receipt: Optional[str] = None,
    agent: str = "repo",
    model: str = "codebase",
    group_by_dir: bool = False,
    lit_search: bool = False,
    lit_timeout_s: float = 5.0,
    judge: str = "none",
    lofo: bool = True,
    chart: Optional[str] = None,
    out: Optional[str] = None,
    as_json: bool = False,
    fail_below: Optional[float] = None,
    fail_on_rebrand: bool = False,
) -> int:
    all_items: List[Dict[str, Any]] = []
    sources_meta: List[Dict[str, Any]] = []

    try:
        if input_paths:
            loaded, meta = load_concepts_jsonl(input_paths)
            all_items.extend(loaded)
            sources_meta.append(meta)
        if transcript_paths:
            loaded, meta = load_transcript_proposals(transcript_paths)
            all_items.extend(loaded)
            sources_meta.append(meta)
        if code_paths:
            loaded, meta = load_code_and_doc_paths(
                code_paths,
                agent=agent,
                model=model,
                ablation_receipt=ablation_receipt,
                group_by_dir=group_by_dir,
            )
            all_items.extend(loaded)
            sources_meta.append(meta)
    except (FileNotFoundError, json.JSONDecodeError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if not input_paths and not transcript_paths and not code_paths:
        print("ERROR: specify at least one of --input, --transcripts, or --paths", file=sys.stderr)
        return 1

    report = compute_novelty_scorecard(
        all_items,
        lit_search=bool(lit_search),
        lit_timeout_s=float(lit_timeout_s),
        judge=judge,
        lofo=bool(lofo),
        fail_below=fail_below,
        fail_on_rebrand=bool(fail_on_rebrand),
        source_meta={"sources": sources_meta},
    )

    if chart:
        chart_p = render_novelty_index_chart(report, chart)
        report["chart_path"] = str(chart_p)

    if out:
        out_p = Path(out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(report, indent=2, ensure_ascii=False, default=str) + "\n", encoding="utf-8")

    if as_json:
        json.dump(report, sys.stdout, indent=2, ensure_ascii=False, default=str)
        print()
    else:
        print(format_novelty_index_report(report))

    return int(report["exit_code"])


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="nerf-audit novelty-index",
        description="NERFAudit Agent Novelty Index & Prior-Art Anti-Rebranding Auditor",
    )
    ap.add_argument("--input", nargs="+", default=[], help="Concepts/claims JSONL or JSON file(s)")
    ap.add_argument("--transcripts", nargs="+", default=[], help="Agent transcript JSONL/JSON/DB or NERFAudit turns.jsonl(.gz) file(s)/dir(s)")
    ap.add_argument("--paths", nargs="+", default=[], help="Python modules or markdown/text design doc file(s)/dir(s)")
    ap.add_argument("--ablation-receipt", default=None, help="Optional ablation receipt JSON path for --paths mode")
    ap.add_argument("--agent", default="repo", help="Agent/harness label for --paths mode (default: repo)")
    ap.add_argument("--model", default="codebase", help="Model label for --paths mode (default: codebase)")
    ap.add_argument("--group-by-dir", action="store_true", help="Group --paths items by parent directory name")
    ap.add_argument("--lit-search", action="store_true", help="Enable optional 2-hop open literature check (arXiv, Europe PMC, Wikipedia; default: OFF)")
    ap.add_argument("--lit-timeout", type=float, default=5.0, help="Per-API timeout in seconds when --lit-search is enabled")
    ap.add_argument(
        "--judge",
        default="none",
        choices=("none", "local", "qwen4", "flashnext", "dual_local"),
        help="Optional local OpenAI-compatible LLM judge backend (default: none)",
    )
    ap.add_argument("--no-lofo", action="store_true", help="Disable Leave-Own-Family-Out (LOFO) filtering when judging")
    ap.add_argument("--chart", default=None, help="Optional output path for 220-DPI dark 2-panel PNG chart")
    ap.add_argument("--out", default=None, help="Optional JSON output path")
    ap.add_argument("--json", action="store_true", help="Print JSON report to stdout instead of formatted table")
    ap.add_argument("--fail-below", type=float, default=None, help="CI gate: exit 2 if overall novelty_index < threshold")
    ap.add_argument("--fail-on-rebrand", action="store_true", help="CI gate: exit 2 if any item is RESTATED_PRIOR_ART")
    args = ap.parse_args(argv)

    return run_novelty_index_cli(
        input_paths=args.input,
        transcript_paths=args.transcripts,
        code_paths=args.paths,
        ablation_receipt=args.ablation_receipt,
        agent=args.agent,
        model=args.model,
        group_by_dir=bool(args.group_by_dir),
        lit_search=bool(args.lit_search),
        lit_timeout_s=float(args.lit_timeout),
        judge=args.judge,
        lofo=not bool(args.no_lofo),
        chart=args.chart,
        out=args.out,
        as_json=bool(args.json),
        fail_below=args.fail_below,
        fail_on_rebrand=bool(args.fail_on_rebrand),
    )


if __name__ == "__main__":
    sys.exit(main())
