"""Optional 2-hop open-literature verification across arXiv, Europe PMC, and Wikipedia.

Default OFF in offline CI so deterministic audits stay fast and reproducible.
When enabled (`--lit-search`), constructs neutral sanitized queries (stripped of
paths, emails, IPs, and code syntax), executes a 2-hop lookup against public
open-science APIs using Python stdlib `urllib.request`, computes verbatim-title
and token-overlap scores, and degrades gracefully offline with an explicit
`lit_search_status`.
"""
from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Sequence, Tuple

USER_AGENT = "NERFAudit-NoveltyIndex/1.2 (+https://github.com/nanogenomic/NERFAudit)"

ARXIV_API_URL = "https://export.arxiv.org/api/query"
EUROPEPMC_API_URL = "https://www.ebi.ac.uk/europepmc/webservices/rest/search"
WIKIPEDIA_API_URL = "https://en.wikipedia.org/w/api.php"

_STOPWORDS = frozenset({
    "a", "an", "and", "are", "as", "at", "be", "been", "by", "can", "for", "from",
    "has", "have", "in", "into", "is", "it", "its", "method", "model", "models",
    "new", "novel", "of", "on", "or", "our", "paper", "propose", "proposed",
    "system", "that", "the", "their", "this", "to", "using", "via", "we", "with",
    "without", "module", "layer", "class", "def", "return", "self", "import",
    "torch", "numpy", "python", "function", "algorithm", "approach", "framework",
})

_SCRUB_PATS = (
    re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
    re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b"),
    re.compile(r"(?:/[A-Za-z0-9._-]+){2,}"),
    re.compile(r"https?://\S+"),
    re.compile(r"```.*?```", re.DOTALL),
)


def _normalize_tokens(text: str) -> List[str]:
    clean = text or ""
    for pat in _SCRUB_PATS:
        clean = pat.sub(" ", clean)
    clean = re.sub(r"([a-z])([A-Z])", r"\1 \2", clean)
    clean = re.sub(r"[^A-Za-z0-9\s-]", " ", clean)
    raw_tokens = re.findall(r"[A-Za-z][A-Za-z0-9-]{2,}", clean.lower())
    out: List[str] = []
    seen: set[str] = set()
    for tok in raw_tokens:
        tok = tok.strip("-")
        if len(tok) < 3 or tok in _STOPWORDS or tok.isdigit():
            continue
        if tok not in seen:
            seen.add(tok)
            out.append(tok)
    return out


def sanitize_lit_query(text: str, max_terms: int = 8) -> str:
    """Build a neutral, identifier-free scientific search query from prose or code."""
    toks = _normalize_tokens(text)
    return " ".join(toks[:max_terms])


def _normalize_title(title: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"[^a-z0-9\s]", " ", (title or "").lower())).strip()


def score_title_overlap(candidate_title: str, candidate_text: str, hit_title: str) -> Tuple[bool, float, float]:
    """Compute verbatim match, title overlap, and concept token containment."""
    norm_cand = _normalize_title(candidate_title)
    norm_hit = _normalize_title(hit_title)
    verbatim = False
    if norm_cand and norm_hit and len(norm_cand) >= 12 and len(norm_hit) >= 12:
        verbatim = (norm_cand == norm_hit) or (norm_cand in norm_hit) or (norm_hit in norm_cand)

    cand_title_toks = set(_normalize_tokens(candidate_title))
    hit_toks = set(_normalize_tokens(hit_title))
    cand_all_toks = set(_normalize_tokens(f"{candidate_title} {candidate_text}"))

    if not hit_toks:
        return verbatim, 0.0, 0.0

    title_overlap = (
        len(cand_title_toks & hit_toks) / max(1, min(len(cand_title_toks), len(hit_toks)))
        if cand_title_toks
        else 0.0
    )
    concept_overlap = len(cand_all_toks & hit_toks) / max(1, len(hit_toks))
    return verbatim, round(title_overlap, 4), round(concept_overlap, 4)


def _fetch_url(url: str, timeout_s: float) -> Tuple[str, str]:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json, application/xml, text/xml"})
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            return resp.read().decode("utf-8", errors="replace"), ""
    except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, OSError) as exc:
        return "", f"{exc.__class__.__name__}: {exc}"


def _query_arxiv(query: str, *, max_results: int = 5, timeout_s: float = 5.0) -> Tuple[List[Dict[str, Any]], str]:
    qs = urllib.parse.urlencode({"search_query": f"all:{query}", "start": 0, "max_results": max_results})
    raw, err = _fetch_url(f"{ARXIV_API_URL}?{qs}", timeout_s=timeout_s)
    if err:
        return [], f"arxiv: {err}"
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        return [], f"arxiv_xml_parse: {exc}"
    ns = {"atom": "http://www.w3.org/2005/Atom"}
    hits: List[Dict[str, Any]] = []
    for entry in root.findall("atom:entry", ns):
        title_el = entry.find("atom:title", ns)
        id_el = entry.find("atom:id", ns)
        pub_el = entry.find("atom:published", ns)
        title = re.sub(r"\s+", " ", (title_el.text if title_el is not None and title_el.text else "")).strip()
        if not title:
            continue
        hits.append({
            "source": "arxiv",
            "title": title,
            "url": (id_el.text or "").strip() if id_el is not None else "",
            "year": (pub_el.text or "")[:4] if pub_el is not None else "",
        })
    return hits, ""


def _query_europepmc(query: str, *, max_results: int = 5, timeout_s: float = 5.0) -> Tuple[List[Dict[str, Any]], str]:
    qs = urllib.parse.urlencode({"query": query, "format": "json", "pageSize": max_results})
    raw, err = _fetch_url(f"{EUROPEPMC_API_URL}?{qs}", timeout_s=timeout_s)
    if err:
        return [], f"europepmc: {err}"
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        return [], f"europepmc_json_parse: {exc}"
    rows = ((payload.get("resultList") or {}).get("result") or []) if isinstance(payload, dict) else []
    hits: List[Dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        title = str(row.get("title") or "").strip().rstrip(".")
        if not title:
            continue
        ident = row.get("doi") or row.get("pmcid") or row.get("pmid") or row.get("id") or ""
        hits.append({
            "source": "europepmc",
            "title": title,
            "url": f"https://europepmc.org/article/{row.get('source', 'MED')}/{row.get('id', '')}" if row.get("id") else str(ident),
            "year": str(row.get("pubYear") or ""),
        })
    return hits, ""


def _query_wikipedia(query: str, *, max_results: int = 5, timeout_s: float = 5.0) -> Tuple[List[Dict[str, Any]], str]:
    qs = urllib.parse.urlencode({
        "action": "query",
        "list": "search",
        "srsearch": query,
        "srlimit": max_results,
        "format": "json",
    })
    raw, err = _fetch_url(f"{WIKIPEDIA_API_URL}?{qs}", timeout_s=timeout_s)
    if err:
        return [], f"wikipedia: {err}"
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        return [], f"wikipedia_json_parse: {exc}"
    rows = ((payload.get("query") or {}).get("search") or []) if isinstance(payload, dict) else []
    hits: List[Dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        title = str(row.get("title") or "").strip()
        if not title:
            continue
        pageid = row.get("pageid")
        hits.append({
            "source": "wikipedia",
            "title": title,
            "url": f"https://en.wikipedia.org/?curid={pageid}" if pageid else "",
            "year": "",
        })
    return hits, ""


def build_two_hop_queries(
    title: str,
    mechanism: str,
    matched_primitives: Sequence[Dict[str, Any]] = (),
) -> Tuple[str, str]:
    """Construct neutral Hop-1 (proposal terms) and Hop-2 (math/primitive terms) queries."""
    hop1 = sanitize_lit_query(f"{title} {mechanism}", max_terms=7)
    seed_terms: List[str] = []
    for prim in matched_primitives[:3]:
        for seed in prim.get("search_seeds") or ():
            seed_terms.append(str(seed))
    if seed_terms:
        hop2 = sanitize_lit_query(" ".join(seed_terms), max_terms=7)
    else:
        mech_toks = _normalize_tokens(mechanism)
        title_toks = set(_normalize_tokens(title))
        distinct = [t for t in mech_toks if t not in title_toks]
        hop2 = " ".join(distinct[:7]) if len(distinct) >= 2 else ""
    if hop2 == hop1:
        hop2 = ""
    return hop1, hop2


def lit_search_two_hop(
    *,
    title: str,
    mechanism: str,
    matched_primitives: Sequence[Dict[str, Any]] = (),
    enabled: bool = False,
    timeout_s: float = 5.0,
    max_results: int = 5,
) -> Dict[str, Any]:
    """Run optional 2-hop open literature verification across arXiv, Europe PMC, and Wikipedia.

    When `enabled=False`, performs zero network requests and returns
    `lit_search_status="disabled"`.
    """
    if not enabled:
        return {
            "enabled": False,
            "lit_search_status": "disabled",
            "queries": [],
            "hits": [],
            "verbatim_title_match": False,
            "max_title_overlap": 0.0,
            "max_concept_overlap": 0.0,
            "prior_art_found": False,
            "sources_succeeded": [],
            "errors": [],
        }

    hop1, hop2 = build_two_hop_queries(title, mechanism, matched_primitives)
    if not hop1 and not hop2:
        return {
            "enabled": True,
            "lit_search_status": "no_queries",
            "queries": [],
            "hits": [],
            "verbatim_title_match": False,
            "max_title_overlap": 0.0,
            "max_concept_overlap": 0.0,
            "prior_art_found": False,
            "sources_succeeded": [],
            "errors": [],
        }

    queries_run: List[Dict[str, Any]] = []
    all_hits: List[Dict[str, Any]] = []
    errors: List[str] = []
    sources_ok: set[str] = set()
    attempted = 0

    def _run_hop(hop_num: int, q: str, providers: Sequence[Tuple[str, Any]]) -> List[Dict[str, Any]]:
        nonlocal attempted
        hop_hits: List[Dict[str, Any]] = []
        queries_run.append({"hop": hop_num, "query": q, "providers": [p[0] for p in providers]})
        for pname, fn in providers:
            attempted += 1
            res_hits, err = fn(q, max_results=max_results, timeout_s=timeout_s)
            if err:
                errors.append(err)
            else:
                sources_ok.add(pname)
                for item in res_hits:
                    item_copy = dict(item)
                    item_copy["hop"] = hop_num
                    item_copy["query"] = q
                    hop_hits.append(item_copy)
        return hop_hits

    if hop1:
        hop1_hits = _run_hop(
            1,
            hop1,
            (("arxiv", _query_arxiv), ("europepmc", _query_europepmc), ("wikipedia", _query_wikipedia)),
        )
        all_hits.extend(hop1_hits)
        if not hop2 and hop1_hits:
            # Hop-2 refinement from top Hop-1 candidate title terms
            top_title = hop1_hits[0].get("title", "")
            refined = sanitize_lit_query(f"{title} {top_title}", max_terms=7)
            if refined and refined != hop1:
                hop2 = refined

    if hop2:
        hop2_hits = _run_hop(
            2,
            hop2,
            (("arxiv", _query_arxiv), ("europepmc", _query_europepmc)),
        )
        all_hits.extend(hop2_hits)

    # Deduplicate and score overlaps
    deduped: List[Dict[str, Any]] = []
    seen_titles: set[Tuple[str, str]] = set()
    any_verbatim = False
    max_t_ov = 0.0
    max_c_ov = 0.0
    for hit in all_hits:
        key = (hit.get("source", ""), _normalize_title(hit.get("title", "")))
        if key in seen_titles:
            continue
        seen_titles.add(key)
        verbatim, t_ov, c_ov = score_title_overlap(title, mechanism, hit.get("title", ""))
        hit["verbatim_title_match"] = verbatim
        hit["title_overlap"] = t_ov
        hit["concept_overlap"] = c_ov
        any_verbatim = any_verbatim or verbatim
        max_t_ov = max(max_t_ov, t_ov)
        max_c_ov = max(max_c_ov, c_ov)
        deduped.append(hit)

    deduped.sort(
        key=lambda h: (
            1 if h.get("verbatim_title_match") else 0,
            float(h.get("title_overlap", 0.0)),
            float(h.get("concept_overlap", 0.0)),
        ),
        reverse=True,
    )

    if not sources_ok:
        status = "offline_degraded"
    elif errors:
        status = "partial"
    else:
        status = "ok"

    prior_art_found = bool(any_verbatim or max_t_ov >= 0.55 or max_c_ov >= 0.60)
    return {
        "enabled": True,
        "lit_search_status": status,
        "attempted_calls": attempted,
        "queries": queries_run,
        "hits": deduped[:12],
        "verbatim_title_match": any_verbatim,
        "max_title_overlap": round(max_t_ov, 4),
        "max_concept_overlap": round(max_c_ov, 4),
        "prior_art_found": prior_art_found,
        "sources_succeeded": sorted(sources_ok),
        "errors": errors[:10],
    }
