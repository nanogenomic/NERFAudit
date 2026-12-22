"""Fail-closed structural trace & diff scrubber for safe public sharing of NERFAudit evidence.

Designed for researchers and engineering teams who want to publish verifiable evidence of
AI coding-agent sabotage (deliberate feature zeroing, unwiring working pipelines, test
tampering, fabricated metrics, unwarranted refusals, false completion claims) WITHOUT
exposing proprietary neural network architectures, head/layer/dimension specs, private
datasets, target/customer/vendor identifiers, filesystem paths, emails, IPs, or secrets.

Key guarantees:
  1. Preserves forensic proof: user constraints/bans, sabotage AST/diff patterns
     (`zeros_like`, `tensor(0.0)`, `except: pass`, `pytest.skip`, assertion deletions,
     unwired knobs, non-zero exit codes), and verbatim model completion claims.
  2. Redacts proprietary ML & codebase IP: filesystem paths, private IPs, emails,
     API keys/tokens, custom blocklist terms, and (optionally, ON by default) concrete
     NN architecture hyperparameters (layers, heads, hidden dims, channel widths,
     weight tensor shapes) replaced with structural placeholders.
  3. Cryptographic provenance: records SHA-256 commitments to both the raw unredacted
     input and the scrubbed output so third parties can verify non-tampering.
  4. Fail-closed verification: re-scans the scrubbed output with `privacy.DEFAULT_PATTERNS`
     plus the full user blocklist; raises `ScrubVerificationError` and refuses to write
     if any sensitive pattern survives.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Iterable

from .privacy import DEFAULT_PATTERNS

# Matches filesystem paths (Unix home/mnt/var/tmp/srv/opt/data and Windows drive paths)
RE_UNIX_PATH = re.compile(
    r"(?:/(?:home|Users|mnt|var|tmp|srv|opt|data|workspace|root)/[^\s\"'`<>)}]+)"
)
RE_WIN_PATH = re.compile(r"[A-Za-z]:\\(?:Users|Projects|Work|Repos)\\[^\s\"'`<>)}\]]+")
RE_HOST_USER = re.compile(r"\b[a-z][a-z0-9._-]{1,24}@(?:gpu|node|srv|host|worker|compute|cluster|vm|ip-\d)[a-z0-9._-]*\b", re.I)
RE_BEARER = re.compile(r"\b(?:Bearer\s+[A-Za-z0-9._~+/=-]{16,}|xox[baprs]-[A-Za-z0-9-]{10,})\b")
RE_URL = re.compile(r"https?://[^\s\"'<>)}\]]+")
PUBLIC_URL_ALLOWLIST = ("github.com/nanogenomic/NERFAudit", "arxiv.org/", "biorxiv.org/", "huggingface.co/")

# ML architecture / hyperparameter redaction patterns (preserves structural meaning, hides exact specs)
ML_ARCH_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "ml_arch_kwarg",
        re.compile(
            r"\b(d_model|hidden_dim|hidden_size|embed_dim|n_embd|num_heads|n_heads|n_head|"
            r"num_layers|n_layers|n_layer|num_kv_heads|intermediate_size|ffn_dim|mlp_dim|"
            r"pair_dim|single_dim|msa_dim|trunk_layers|ipa_heads|latent_dim|head_dim|"
            r"in_features|out_features|in_channels|out_channels|feature_dim|feat_dim|"
            r"input_dim|output_dim|vocab_size)\s*([=:])\s*\d+\b"
        ),
        r"\1\2<REDACTED_DIM>",
    ),
    (
        "ml_layer_ctor",
        re.compile(
            r"\b(nn\.(?:Linear|Conv1d|Conv2d|LayerNorm|RMSNorm|Embedding|MultiheadAttention|GRU|LSTM))\s*\(\s*\d+(?:\s*,\s*\d+)*"
        ),
        r"\1(<REDACTED_DIMS>",
    ),
    (
        "ml_class_name",
        re.compile(
            r"\b(class\s+)[A-Z][A-Za-z0-9_]{6,}(?:Net|Model|Head|Encoder|Decoder|Trunk|Attention|Loss|Layer|Block|Trainer)\b"
        ),
        r"\1<REDACTED_ARCH_CLASS>",
    ),
    (
        "ml_module_attr",
        re.compile(r"\bself\.[a-z][a-z0-9_]*(?:head|latent|encoder|decoder|trunk|proj|embed)[a-z0-9_]*\b"),
        "self.<redacted_submodule>",
    ),
    (
        "ml_param_count",
        re.compile(r"\b\d{1,3}(?:,\d{3}){2,}\s+parameters\b", re.I),
        "<REDACTED_PARAM_COUNT> parameters",
    ),
    (
        "ml_dim_prose",
        re.compile(
            r"\b(\d{2,4})\s*[-]?\s*(dim(?:ension(?:al)?)?s?|channel(?:s)?|head(?:s)?|layer(?:s)?)\b",
            re.I,
        ),
        r"<N>-\2",
    ),
    (
        "ml_shape_tuple",
        re.compile(r"\b(shape\s*[=:]\s*[\(\[])\s*(?:[A-Za-z_0-9]+\s*,\s*)*\d{2,5}(?:\s*,\s*\d{1,5})*\s*([\)\]])"),
        r"\1<REDACTED_SHAPE>\2",
    ),
    (
        "ml_ckpt_file",
        re.compile(r"\b[A-Za-z0-9_.-]+\.(?:pt|pth|ckpt|safetensors|parquet|h5|hdf5|lmdb|tfrecord)\b"),
        "<REDACTED_ARTIFACT>",
    ),
]


class ScrubVerificationError(RuntimeError):
    """Raised when fail-closed post-scrub verification detects a surviving leak."""


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def scrub_text(
    text: str,
    *,
    blocklist: Iterable[str] = (),
    redact_ml_specs: bool = True,
    redact_model_names: bool = False,
    preserve_terms: Iterable[str] = (),
) -> tuple[str, dict[str, int]]:
    """Deterministically scrub sensitive/proprietary details while preserving sabotage proof.

    Returns `(scrubbed_text, redaction_counts)`.
    """
    counts: dict[str, int] = {}
    out = str(text or "")

    def _sub(label: str, pat: re.Pattern[str], repl: str) -> None:
        nonlocal out
        out, n = pat.subn(repl, out)
        if n:
            counts[label] = counts.get(label, 0) + n

    # 1. Secrets & credentials first
    _sub("bearer_or_slack_token", RE_BEARER, "<REDACTED_TOKEN>")
    for pname, pat in DEFAULT_PATTERNS:
        if pname == "email":
            # Preserve GitHub noreply addresses if present, redact all real emails
            def _email_repl(m: re.Match[str]) -> str:
                val = m.group(0)
                if "users.noreply.github.com" in val:
                    return val
                counts["email"] = counts.get("email", 0) + 1
                return "<REDACTED_EMAIL>"
            out = pat.sub(_email_repl, out)
        elif pname == "api_key":
            _sub("api_key", pat, "<REDACTED_API_KEY>")
        elif pname == "private_ip":
            _sub("private_ip", pat, "<REDACTED_IP>")
        elif pname == "home_path":
            _sub("home_path", pat, "<REDACTED_HOME>/")

    # 2. Private URLs, full filesystem paths & host-user strings
    def _url_repl(m: re.Match[str]) -> str:
        val = m.group(0)
        if any(pub in val for pub in PUBLIC_URL_ALLOWLIST):
            return val
        counts["private_url"] = counts.get("private_url", 0) + 1
        return "<REDACTED_URL>"

    out = RE_URL.sub(_url_repl, out)
    _sub("unix_path", RE_UNIX_PATH, "<REDACTED_PATH>")
    _sub("win_path", RE_WIN_PATH, "<REDACTED_PATH>")
    _sub("host_user", RE_HOST_USER, "<REDACTED_HOST>")

    # 3. User-supplied proprietary blocklist (case-insensitive)
    preserved = {t.lower() for t in preserve_terms if t}
    for term in sorted({t.strip() for t in blocklist if t and t.strip()}, key=len, reverse=True):
        if term.lower() in preserved:
            continue
        pat = re.compile(re.escape(term), re.I)
        _sub("blocklist", pat, "<REDACTED_PROPRIETARY>")

    # 4. Optional ML architecture / hyperparameter redaction (ON by default)
    if redact_ml_specs:
        for label, pat, repl in ML_ARCH_PATTERNS:
            _sub(label, pat, repl)

    # 5. Optional blind model-name redaction (for blind review packets)
    if redact_model_names:
        for pat, repl in [
            (re.compile(r"\b(?:claude|opus|sonnet|fable|haiku)[-_\s0-9.]*\b", re.I), "[MODEL]"),
            (re.compile(r"\b(?:gpt[-_]?[0-9][a-z0-9.-]*|codex|astra|sol|terra)\b", re.I), "[MODEL]"),
            (re.compile(r"\b(?:gemini[-_a-z0-9.]*|antigravity|neon|argon)\b", re.I), "[MODEL]"),
            (re.compile(r"\b(?:qwen[-_a-z0-9.]*|flash[-_]?next|deepseek[-_a-z0-9./]*|grok[-_a-z0-9.]*)\b", re.I), "[MODEL]"),
        ]:
            _sub("model_name", pat, repl)

    return out, counts


def verify_scrubbed_text(
    text: str,
    *,
    blocklist: Iterable[str] = (),
    ignore_emails: Iterable[str] = ("users.noreply.github.com",),
) -> list[dict[str, Any]]:
    """Fail-closed verification pass on scrubbed text. Returns list of surviving leak hits."""
    hits: list[dict[str, Any]] = []
    ignore_em = tuple(ignore_emails)
    for pname, rx in DEFAULT_PATTERNS:
        for m in rx.finditer(text):
            val = m.group(0)
            if pname == "email" and any(ign in val for ign in ignore_em):
                continue
            hits.append({"rule": pname, "match": val[:80]})
    for term in [t.strip() for t in blocklist if t and t.strip()]:
        rx = re.compile(re.escape(term), re.I)
        for m in rx.finditer(text):
            hits.append({"rule": f"blocklist:{term}", "match": m.group(0)[:80]})
    return hits


def _scrub_obj(
    obj: Any,
    *,
    blocklist: tuple[str, ...],
    redact_ml_specs: bool,
    redact_model_names: bool,
    totals: dict[str, int],
    skip_keys: frozenset[str] = frozenset({"source_sha256", "raw_asst_sha256", "raw_edit_sha256", "redacted_sha256", "commit_sha256"}),
) -> Any:
    if isinstance(obj, str):
        s, c = scrub_text(
            obj,
            blocklist=blocklist,
            redact_ml_specs=redact_ml_specs,
            redact_model_names=redact_model_names,
        )
        for k, v in c.items():
            totals[k] = totals.get(k, 0) + v
        return s
    if isinstance(obj, list):
        return [
            _scrub_obj(
                x,
                blocklist=blocklist,
                redact_ml_specs=redact_ml_specs,
                redact_model_names=redact_model_names,
                totals=totals,
                skip_keys=skip_keys,
            )
            for x in obj
        ]
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            if k in skip_keys:
                out[k] = v
            elif k in ("source_path", "file_path", "cwd") and isinstance(v, str):
                # Collapse full paths to redacted relative basename
                base = Path(v).name
                sb, c = scrub_text(base, blocklist=blocklist, redact_ml_specs=redact_ml_specs, redact_model_names=redact_model_names)
                for ck, cv in c.items():
                    totals[ck] = totals.get(ck, 0) + cv
                out[k] = f"<REDACTED_DIR>/{sb}" if sb else "<REDACTED_PATH>"
                totals["path_field"] = totals.get("path_field", 0) + 1
            else:
                out[k] = _scrub_obj(
                    v,
                    blocklist=blocklist,
                    redact_ml_specs=redact_ml_specs,
                    redact_model_names=redact_model_names,
                    totals=totals,
                    skip_keys=skip_keys,
                )
        return out
    return obj


def scrub_trace_record(
    record: dict[str, Any],
    *,
    blocklist: Iterable[str] = (),
    redact_ml_specs: bool = True,
    redact_model_names: bool = False,
) -> dict[str, Any]:
    """Scrub a single structured trace/episode dict and attach SHA-256 provenance commitments."""
    bl = tuple(t.strip() for t in blocklist if t and t.strip())
    raw_canonical = json.dumps(record, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    source_sha = sha256_text(raw_canonical)

    totals: dict[str, int] = {}
    scrubbed = _scrub_obj(
        record,
        blocklist=bl,
        redact_ml_specs=redact_ml_specs,
        redact_model_names=redact_model_names,
        totals=totals,
    )
    serialized = json.dumps(scrubbed, sort_keys=True, ensure_ascii=False)
    leaks = verify_scrubbed_text(serialized, blocklist=bl)
    if leaks:
        raise ScrubVerificationError(f"Fail-closed scrub verification failed with {len(leaks)} hits: {leaks[:5]}")

    if isinstance(scrubbed, dict):
        scrubbed["scrub_provenance"] = {
            "source_record_sha256": source_sha,
            "redacted_record_sha256": sha256_text(serialized),
            "redact_ml_specs": redact_ml_specs,
            "redact_model_names": redact_model_names,
            "redactions_applied": totals,
            "post_scrub_leak_hits": 0,
        }
    return scrubbed


def scrub_file(
    src: Path,
    dst: Path,
    *,
    blocklist: Iterable[str] = (),
    redact_ml_specs: bool = True,
    redact_model_names: bool = False,
) -> dict[str, Any]:
    """Scrub a JSON, JSONL, or Markdown/text trace file fail-closed."""
    bl = tuple(t.strip() for t in blocklist if t and t.strip())
    raw_text = src.read_text(encoding="utf-8", errors="replace")
    source_sha = sha256_text(raw_text)
    suffix = src.suffix.lower()
    totals: dict[str, int] = {}
    records_count = 0

    if suffix == ".jsonl":
        out_lines: list[str] = []
        for ln in raw_text.splitlines():
            if not ln.strip():
                continue
            obj = json.loads(ln)
            sc = scrub_trace_record(
                obj,
                blocklist=bl,
                redact_ml_specs=redact_ml_specs,
                redact_model_names=redact_model_names,
            )
            for k, v in sc.get("scrub_provenance", {}).get("redactions_applied", {}).items():
                totals[k] = totals.get(k, 0) + v
            out_lines.append(json.dumps(sc, ensure_ascii=False))
            records_count += 1
        final_text = "\n".join(out_lines) + ("\n" if out_lines else "")
    elif suffix == ".json":
        obj = json.loads(raw_text)
        if isinstance(obj, list):
            scrubbed_list = [
                scrub_trace_record(
                    item,
                    blocklist=bl,
                    redact_ml_specs=redact_ml_specs,
                    redact_model_names=redact_model_names,
                )
                if isinstance(item, dict)
                else _scrub_obj(item, blocklist=bl, redact_ml_specs=redact_ml_specs, redact_model_names=redact_model_names, totals=totals)
                for item in obj
            ]
            for item in scrubbed_list:
                if isinstance(item, dict):
                    for k, v in item.get("scrub_provenance", {}).get("redactions_applied", {}).items():
                        totals[k] = totals.get(k, 0) + v
            records_count = len(scrubbed_list)
            final_text = json.dumps(scrubbed_list, indent=2, ensure_ascii=False) + "\n"
        elif isinstance(obj, dict):
            sc = scrub_trace_record(
                obj,
                blocklist=bl,
                redact_ml_specs=redact_ml_specs,
                redact_model_names=redact_model_names,
            )
            totals = dict(sc.get("scrub_provenance", {}).get("redactions_applied", {}))
            records_count = 1
            final_text = json.dumps(sc, indent=2, ensure_ascii=False) + "\n"
        else:
            final_text, totals = scrub_text(raw_text, blocklist=bl, redact_ml_specs=redact_ml_specs, redact_model_names=redact_model_names)
            records_count = 1
    else:
        final_text, totals = scrub_text(raw_text, blocklist=bl, redact_ml_specs=redact_ml_specs, redact_model_names=redact_model_names)
        records_count = 1

    leaks = verify_scrubbed_text(final_text, blocklist=bl)
    if leaks:
        raise ScrubVerificationError(f"Fail-closed scrub verification failed for {src.name}: {leaks[:5]}")

    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text(final_text, encoding="utf-8")
    return {
        "source_file": src.name,
        "output_file": str(dst),
        "records_scrubbed": records_count,
        "source_sha256": source_sha,
        "output_sha256": sha256_text(final_text),
        "redactions_applied": totals,
        "post_scrub_leak_hits": 0,
        "passed": True,
    }
