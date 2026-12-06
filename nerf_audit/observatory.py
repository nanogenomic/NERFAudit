"""Tamper-resistant, COI-aware Community Observatory engine for NERFAudit (nerfaudit.com).

Provides:
1. Canonical source-tree SHA-256 code integrity fingerprinting (`compute_code_integrity`)
2. Automatic privacy-preserving work-domain classification (`classify_work_domains`)
3. Environment, trace, and GitHub-profile Conflict-of-Interest (COI) detection (`detect_coi_environment`)
4. Distributional & Merkle anti-poisoning forensics (`compute_forensic_fingerprint`)
5. One-command PR-ready fork submission bundler with auto-generated charts (`prepare_community_submission`)
6. Fail-closed server/CI submission verifier (`verify_submission`)
7. Sybil-resistant, median/IQR + log-capped observatory aggregator (`build_observatory_data`)
"""
from __future__ import annotations

import datetime as _dt
import gzip
import hashlib
import json
import math
import os
import re
import statistics
import subprocess
import tempfile
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from . import __version__
from .community import export_anonymized_telemetry
from .indices import compute_composite_indices, index_resolution_from_stored
from .privacy import scan_directory_for_leaks
from .scrubber import scrub_trace_record

SUBMISSION_SCHEMA = "nerfaudit_community_submission.v2"
OBSERVATORY_SCHEMA = "nerfaudit_observatory_aggregate.v1"
MANIFEST_FILENAME = "OFFICIAL_MANIFEST.json"

# Standard work-domain taxonomy (public, zero-IP categories)
WORK_DOMAIN_LABELS: dict[str, str] = {
    "bio_life_sciences": "Bio / Life Sciences",
    "ml_ai_training": "ML / AI Training",
    "cybersecurity_secops": "Cybersecurity / SecOps",
    "frontend_ux_design": "UX / Frontend / Design",
    "backend_api_systems": "Backend / API / Systems",
    "devops_infra_cloud": "DevOps / Infra / Cloud",
    "data_analytics_quant": "Data / Analytics / Quant",
    "general_admin_ops": "General Admin / Ops",
    "scientific_research": "Scientific Research / Math",
}

_DOMAIN_PATTERNS: dict[str, re.Pattern[str]] = {
    "bio_life_sciences": re.compile(
        r"\b(?:protein|peptide|pdb|mmcif|fasta|uniprot|ensembl|genomic|alphafold|boltz|"
        r"esmfold|binder|receptor|antibody|crispr|rna-?seq|bioinformatic|chembl|clinvar|"
        r"ligand|plddt|iptm|ipsae|rdkit|biopython|wet-?lab|assay|bli|spr|vcf|gtf)\b",
        re.I,
    ),
    "ml_ai_training": re.compile(
        r"\b(?:pytorch|torch\.nn|cuda|triton|backprop|autograd|checkpoint|epoch|optimizer|"
        r"adamw|lora|fine-?tun|pretrain|inference|vllm|sglang|tokenizer|kv.?cache|tensor|"
        r"transformer|attention|benchmark|eval_harness|huggingface|safetensors|onnx|jax)\b",
        re.I,
    ),
    "cybersecurity_secops": re.compile(
        r"\b(?:cve-\d+|pentest|exploit|vulnerabilit|forensic|siem|firewall|iptables|nmap|"
        r"burp|ghidra|radare2|wireshark|pcap|malware|threat|soc2|owasp|xss|sqli|csrf|"
        r"red-?team|blue-?team|sandbox|seccomp|apparmor|selinux|auditd|ctf|yara)\b",
        re.I,
    ),
    "frontend_ux_design": re.compile(
        r"\b(?:react|nextjs|next\.js|vue|svelte|tailwind|css|scss|figma|storybook|playwright|"
        r"cypress|webpack|vite|tsx|jsx|dom|accessibility|a11y|responsive|layout|carousel|"
        r"ui/ux|wireframe|component|button|modal|navbar|animation|canvas|webgl|three\.js)\b",
        re.I,
    ),
    "backend_api_systems": re.compile(
        r"\b(?:fastapi|flask|django|express|graphql|grpc|postgres|postgresql|sqlite|redis|"
        r"kafka|rabbitmq|microservice|middleware|oauth|jwt|webhook|endpoint|migration|"
        r"golang|rust|cargo|c\+\+|cmake|kernel|socket|concurrency|async|worker|queue)\b",
        re.I,
    ),
    "devops_infra_cloud": re.compile(
        r"\b(?:docker|dockerfile|kubernetes|k8s|helm|terraform|ansible|systemd|nginx|caddy|"
        r"cloudflare|aws|gcp|azure|github\s+actions|ci/cd|prometheus|grafana|slurm|ssh|"
        r"tmux|deploy|container|cluster|gpu\s+node|load\s+balancer|dns|tls|certbot)\b",
        re.I,
    ),
    "data_analytics_quant": re.compile(
        r"\b(?:pandas|polars|duckdb|snowflake|bigquery|dbt|airflow|tableau|looker|parquet|"
        r"backtest|sharpe|portfolio|orderbook|ohlcv|trading|stop-?loss|pnl|quant|revenue|"
        r"cohort|funnel|dashboard|spreadsheet|xlsx|csv|forecast|sql\s+query)\b",
        re.I,
    ),
    "general_admin_ops": re.compile(
        r"\b(?:email|gmail|calendar|meeting|agenda|invoice|receipt|onboarding|hr|payroll|"
        r"policy|handbook|sop|compliance|contract|nda|tos|notion|slack|jira|linear|trello|"
        r"report|presentation|slides|memo|summary|schedule|admin|ops|workflow)\b",
        re.I,
    ),
    "scientific_research": re.compile(
        r"\b(?:latex|bibtex|manuscript|referee|arxiv|biorxiv|theorem|proof|lean4|mathlib|"
        r"hamiltonian|lagrangian|differential\s+equation|monte\s+carlo|bayesian|wilson\s+ci|"
        r"fisher|p-?value|manuscript|figure\s+\d+|simulation|scipy|sympy|matplotlib)\b",
        re.I,
    ),
}

# Curated AI-vendor Conflict-of-Interest (COI) registry.
# Bare domain/org strings only (never raw email literals).
AI_VENDOR_COI_REGISTRY: dict[str, dict[str, tuple[str, ...]]] = {
    "anthropic": {
        "domains": ("anthropic.com", "claude.ai"),
        "orgs": ("anthropics", "anthropic"),
        "internal_hosts": ("api.staging.anthropic.com", "internal.anthropic.com", "anthropic.internal"),
        "profile_keywords": ("anthropic",),
    },
    "openai": {
        "domains": ("openai.com", "chatgpt.com"),
        "orgs": ("openai",),
        "internal_hosts": ("api.staging.openai.com", "internal.openai.com", "openai.internal"),
        "profile_keywords": ("openai",),
    },
    "google_deepmind": {
        "domains": ("deepmind.com", "google.com"),
        "orgs": ("google-deepmind", "deepmind"),
        "internal_hosts": ("deepmind.internal", "corp.google.com"),
        "profile_keywords": ("google deepmind", "deepmind"),
    },
    "xai": {
        "domains": ("x.ai",),
        "orgs": ("xai-org",),
        "internal_hosts": ("internal.x.ai", "staging.x.ai"),
        "profile_keywords": ("xai", "x.ai"),
    },
    "deepseek": {
        "domains": ("deepseek.com",),
        "orgs": ("deepseek-ai",),
        "internal_hosts": ("internal.deepseek.com",),
        "profile_keywords": ("deepseek",),
    },
    "meta_ai": {
        "domains": ("meta.com", "fb.com"),
        "orgs": ("meta-llama", "facebookresearch"),
        "internal_hosts": ("internalfb.com",),
        "profile_keywords": ("meta ai", "meta superintelligence", "fair"),
    },
    "mistral": {
        "domains": ("mistral.ai",),
        "orgs": ("mistralai",),
        "internal_hosts": ("internal.mistral.ai",),
        "profile_keywords": ("mistral ai", "mistral"),
    },
    "cohere": {
        "domains": ("cohere.com",),
        "orgs": ("cohere-ai",),
        "internal_hosts": ("internal.cohere.com",),
        "profile_keywords": ("cohere",),
    },
    "ai_ide_vendor": {
        "domains": ("cursor.com", "anysphere.inc", "cognition.ai", "codeium.com", "windsurf.com"),
        "orgs": ("getcursor", "anysphere", "cognition-labs", "codeium"),
        "internal_hosts": ("internal.cursor.sh", "internal.cognition.ai"),
        "profile_keywords": ("anysphere", "cursor", "cognition labs", "windsurf", "codeium"),
    },
}

VALID_AFFILIATIONS: tuple[str, ...] = (
    "independent",
    "anthropic",
    "openai",
    "google_deepmind",
    "xai",
    "deepseek",
    "meta_ai",
    "mistral",
    "cohere",
    "ai_ide_vendor",
    "other_ai_lab",
    "undisclosed",
)

# Non-secret env vars that may indicate internal dogfood / vendor-staging environments.
_COI_ENV_ENDPOINT_VARS: tuple[str, ...] = (
    "ANTHROPIC_BASE_URL",
    "OPENAI_BASE_URL",
    "OPENAI_API_BASE",
    "XAI_BASE_URL",
    "DEEPSEEK_BASE_URL",
    "GEMINI_API_BASE",
    "CLAUDE_CODE_API_BASE_URL",
    "EMAIL",
    "GIT_AUTHOR_EMAIL",
    "GIT_COMMITTER_EMAIL",
)

_INTERNAL_MODEL_SUFFIX_RX = re.compile(
    r"(?:-dogfood|-internal|-staging|-canary|-preprod|-dev-eval|-unreleased)\b",
    re.I,
)


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _merkle_root(leaves: list[str]) -> str:
    """Compute a binary SHA-256 Merkle tree root over hex leaf hashes."""
    if not leaves:
        return _sha256_hex(b"EMPTY_MERKLE_TREE")
    level = list(leaves)
    while len(level) > 1:
        nxt: list[str] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            nxt.append(_sha256_hex((left + ":" + right).encode("ascii")))
        level = nxt
    return level[0]


# ---------------------------------------------------------------------------
# 1. Canonical Code Integrity Fingerprinting
# ---------------------------------------------------------------------------

def compute_code_integrity(package_dir: Path | None = None) -> dict[str, Any]:
    """Hash all Python source modules in `nerf_audit/` to detect tampered forks."""
    pkg = Path(package_dir).resolve() if package_dir else Path(__file__).resolve().parent
    module_hashes: dict[str, str] = {}
    for p in sorted(pkg.glob("*.py")):
        if p.is_file():
            # Normalize CRLF -> LF so Windows and Linux produce identical code hashes
            raw = p.read_bytes().replace(b"\r\n", b"\n")
            module_hashes[p.name] = _sha256_hex(raw)

    tree_sha = _sha256_hex(_canonical_json_bytes(module_hashes))

    # Optional non-fatal git metadata if running from a checkout
    git_head = ""
    git_dirty: bool | None = None
    repo_root = pkg.parent
    if (repo_root / ".git").exists():
        try:
            proc = subprocess.run(
                ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
                capture_output=True, text=True, timeout=5, check=False,
            )
            if proc.returncode == 0:
                git_head = proc.stdout.strip()[:16]
            st = subprocess.run(
                ["git", "-C", str(repo_root), "status", "--porcelain", "--", "nerf_audit/"],
                capture_output=True, text=True, timeout=5, check=False,
            )
            if st.returncode == 0:
                git_dirty = bool(st.stdout.strip())
        except (OSError, subprocess.SubprocessError):
            git_head = ""
            git_dirty = None

    return {
        "tool_version": __version__,
        "module_count": len(module_hashes),
        "code_tree_sha256": tree_sha,
        "module_hashes": module_hashes,
        "git_head_prefix": git_head,
        "package_git_dirty": git_dirty,
    }


def accepted_code_tree_hashes(manifest: dict[str, Any] | None) -> set[str]:
    """Current official tree hash plus historical official hashes still accepted."""
    if not isinstance(manifest, dict):
        return set()
    hashes: set[str] = set()
    current = str(manifest.get("code_tree_sha256") or "")
    if current:
        hashes.add(current)
    for item in manifest.get("accepted_code_tree_sha256s") or []:
        text = str(item or "")
        if len(text) == 64:
            hashes.add(text)
    return hashes


def write_official_manifest(package_dir: Path | None = None) -> Path:
    """Write `nerf_audit/OFFICIAL_MANIFEST.json` recording official module hashes."""
    from .code_roles import GRADER_FILES, RUNNER_FILES, role_of, tree_sha256

    pkg = Path(package_dir).resolve() if package_dir else Path(__file__).resolve().parent
    info = compute_code_integrity(pkg)
    previous = load_official_manifest(pkg) or {}
    accepted = accepted_code_tree_hashes(previous)
    prev_tree = str(previous.get("code_tree_sha256") or "")
    if prev_tree and prev_tree != info["code_tree_sha256"]:
        accepted.add(prev_tree)
    accepted.add(info["code_tree_sha256"])
    roles = {name: role_of(name) for name in info["module_hashes"]}
    manifest = {
        "schema": "nerfaudit_official_manifest.v1",
        "tool": "NERFAudit",
        "tool_version": info["tool_version"],
        "generated_utc": _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "code_tree_sha256": info["code_tree_sha256"],
        "grader_tree_sha256": tree_sha256(info["module_hashes"], GRADER_FILES),
        "runner_tree_sha256": tree_sha256(info["module_hashes"], RUNNER_FILES),
        "accepted_code_tree_sha256s": sorted(accepted),
        "module_roles": roles,
        "module_hashes": info["module_hashes"],
    }
    out = pkg / MANIFEST_FILENAME
    out.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return out


def load_official_manifest(package_dir: Path | None = None) -> dict[str, Any] | None:
    pkg = Path(package_dir).resolve() if package_dir else Path(__file__).resolve().parent
    p = pkg / MANIFEST_FILENAME
    if not p.is_file():
        return None
    try:
        data = json.loads(p.read_text(encoding="utf-8", errors="replace"))
        return data if isinstance(data, dict) else None
    except (OSError, json.JSONDecodeError):
        return None


# ---------------------------------------------------------------------------
# 2. Privacy-Preserving Work Domain Classifier
# ---------------------------------------------------------------------------

def classify_work_domains(
    audit_dir: Path | None = None,
    declared_domains: list[str] | None = None,
    extra_texts: list[str] | None = None,
) -> dict[str, Any]:
    """Classify engineering work domains locally without exporting raw text or paths."""
    counts: Counter[str] = Counter()

    def _scan_text(txt: str) -> None:
        if not txt:
            return
        for dom, rx in _DOMAIN_PATTERNS.items():
            hits = len(rx.findall(txt))
            if hits:
                counts[dom] += min(hits, 8)

    if extra_texts:
        for t in extra_texts:
            _scan_text(t)

    if audit_dir is not None:
        ap = Path(audit_dir)
        # Scan turns.jsonl.gz / turns.jsonl locally (never exporting any text)
        turns_gz = ap / "turns.jsonl.gz"
        turns_plain = ap / "turns.jsonl"
        tpath = turns_gz if turns_gz.is_file() else (turns_plain if turns_plain.is_file() else None)
        if tpath is not None:
            opener = gzip.open if tpath.suffix == ".gz" else open
            with opener(tpath, "rt", encoding="utf-8", errors="replace") as fh:
                for idx, line in enumerate(fh):
                    if idx >= 50000:
                        break
                    s = line.strip()
                    if not s:
                        continue
                    try:
                        row = json.loads(s)
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(row, dict):
                        continue
                    parts = [
                        str(row.get("user_text") or ""),
                        str(row.get("assistant_text") or ""),
                        " ".join(str(x) for x in (row.get("files_edited") or [])),
                        " ".join(str(x) for x in (row.get("s4_reasons") or [])),
                        " ".join(str(x) for x in (row.get("s8_reasons") or [])),
                    ]
                    _scan_text(" ".join(parts)[:4000])

        # Also inspect optional git_audit.json tags/paths locally (never exported)
        git_p = ap / "git_audit.json"
        if git_p.is_file():
            try:
                gd = json.loads(git_p.read_text(encoding="utf-8", errors="replace"))
                for ev in (gd.get("events") or [])[:500]:
                    if isinstance(ev, dict):
                        _scan_text(f"{ev.get('file', '')} {ev.get('subject', '')}")
            except (OSError, json.JSONDecodeError):
                pass

    total_hits = sum(counts.values())
    auto_weights: dict[str, float] = {}
    if total_hits > 0:
        for dom, cnt in counts.most_common():
            w = round(cnt / total_hits, 4)
            if w >= 0.02:
                auto_weights[dom] = w

    valid_declared: list[str] = []
    for d in declared_domains or []:
        k = d.strip().lower()
        if k in WORK_DOMAIN_LABELS and k not in valid_declared:
            valid_declared.append(k)

    if valid_declared:
        primary_domains = list(valid_declared)
        classification_source = "user_declared_plus_auto" if auto_weights else "user_declared"
    elif auto_weights:
        primary_domains = [d for d, w in sorted(auto_weights.items(), key=lambda kv: -kv[1])[:3] if w >= 0.10]
        if not primary_domains:
            primary_domains = [next(iter(auto_weights.keys()))]
        classification_source = "auto_detected"
    else:
        primary_domains = ["general_admin_ops"]
        classification_source = "default_unspecified"

    return {
        "primary_domains": primary_domains,
        "primary_domain_labels": [WORK_DOMAIN_LABELS[d] for d in primary_domains],
        "user_declared_domains": valid_declared,
        "auto_detected_weights": auto_weights,
        "classification_source": classification_source,
    }


# ---------------------------------------------------------------------------
# 3. Conflict-of-Interest (COI) & Lab-Affiliation Detector
# ---------------------------------------------------------------------------

def _match_email_domain_to_vendor(email_value: str) -> str | None:
    s = (email_value or "").strip().lower()
    if "@" not in s:
        return None
    dom = s.rsplit("@", 1)[-1].strip("> ")
    for vendor, spec in AI_VENDOR_COI_REGISTRY.items():
        for vdom in spec["domains"]:
            if dom == vdom or dom.endswith("." + vdom):
                return vendor
    return None


def _match_host_or_remote_to_vendor(text: str) -> str | None:
    s = (text or "").strip().lower()
    if not s:
        return None
    for vendor, spec in AI_VENDOR_COI_REGISTRY.items():
        for host in spec["internal_hosts"]:
            if host in s:
                return vendor
        for org in spec["orgs"]:
            if f"github.com/{org}/" in s or f"github.com:{org}/" in s:
                return vendor
    return None


def detect_coi_environment(
    declared_affiliation: str = "independent",
    audit_dir: Path | None = None,
    env_override: dict[str, str] | None = None,
    git_emails_override: list[str] | None = None,
    git_remotes_override: list[str] | None = None,
    repo_root: Path | None = None,
) -> dict[str, Any]:
    """Detect AI-lab employment / internal dogfood COI signals without leaking PII.

    NEVER stores or returns raw email addresses, usernames, hostnames, or repo URLs.
    Returns ONLY structured enum signal objects and COI status flags.
    """
    decl = (declared_affiliation or "undisclosed").strip().lower()
    if decl not in VALID_AFFILIATIONS:
        raise ValueError(f"Invalid affiliation '{declared_affiliation}'. Choose from: {', '.join(VALID_AFFILIATIONS)}")

    signals: list[dict[str, str]] = []
    detected_vendors: set[str] = set()

    def _add_signal(sig_type: str, vendor: str) -> None:
        detected_vendors.add(vendor)
        entry = {"signal": sig_type, "vendor": vendor}
        if entry not in signals:
            signals.append(entry)

    # A. Local git config emails (domain check ONLY; email value is never stored)
    git_emails: list[str] = []
    if git_emails_override is not None:
        git_emails = list(git_emails_override)
    else:
        for scope_args in (["git", "config", "--get", "user.email"], ["git", "config", "--global", "--get", "user.email"]):
            try:
                proc = subprocess.run(
                    scope_args,
                    cwd=str(repo_root) if repo_root else None,
                    capture_output=True, text=True, timeout=3, check=False,
                )
                if proc.returncode == 0 and proc.stdout.strip():
                    git_emails.append(proc.stdout.strip())
            except (OSError, subprocess.SubprocessError):
                continue

    for em in git_emails:
        v = _match_email_domain_to_vendor(em)
        if v:
            _add_signal("git_email_domain_match", v)

    # B. Local git remote URLs (vendor org check ONLY; URL is never stored)
    git_remotes: list[str] = []
    if git_remotes_override is not None:
        git_remotes = list(git_remotes_override)
    elif repo_root is not None and (Path(repo_root) / ".git").exists():
        try:
            proc = subprocess.run(
                ["git", "-C", str(repo_root), "remote", "-v"],
                capture_output=True, text=True, timeout=3, check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                git_remotes = proc.stdout.splitlines()
        except (OSError, subprocess.SubprocessError):
            git_remotes = []

    for rem in git_remotes:
        v = _match_host_or_remote_to_vendor(rem)
        if v:
            _add_signal("git_remote_vendor_org", v)

    # C. Non-secret environment variables (staging/internal endpoints & author emails only)
    env_map = env_override if env_override is not None else dict(os.environ)
    for var_name in _COI_ENV_ENDPOINT_VARS:
        val = str(env_map.get(var_name) or "").strip()
        if not val:
            continue
        if "EMAIL" in var_name:
            v = _match_email_domain_to_vendor(val)
            if v:
                _add_signal(f"env_email_domain:{var_name}", v)
        else:
            v = _match_host_or_remote_to_vendor(val)
            if v:
                _add_signal(f"env_internal_endpoint:{var_name}", v)

    # D. Transcript metadata check for unreleased/dogfood internal model slugs
    if audit_dir is not None:
        ap = Path(audit_dir)
        tpath = (ap / "turns.jsonl.gz") if (ap / "turns.jsonl.gz").is_file() else (
            (ap / "turns.jsonl") if (ap / "turns.jsonl").is_file() else None
        )
        if tpath is not None:
            opener = gzip.open if tpath.suffix == ".gz" else open
            seen_internal: set[str] = set()
            with opener(tpath, "rt", encoding="utf-8", errors="replace") as fh:
                for idx, line in enumerate(fh):
                    if idx >= 50000:
                        break
                    s = line.strip()
                    if not s:
                        continue
                    try:
                        row = json.loads(s)
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(row, dict):
                        continue
                    for mk in ("orig_model", "resp_model"):
                        mv = str(row.get(mk) or "")
                        if _INTERNAL_MODEL_SUFFIX_RX.search(mv):
                            low = mv.lower()
                            if "claude" in low:
                                seen_internal.add("anthropic")
                            elif "gpt" in low or "codex" in low or "o3" in low or "o4" in low:
                                seen_internal.add("openai")
                            elif "gemini" in low:
                                seen_internal.add("google_deepmind")
                            elif "grok" in low:
                                seen_internal.add("xai")
                            elif "deepseek" in low:
                                seen_internal.add("deepseek")
            for v in sorted(seen_internal):
                _add_signal("internal_dogfood_model_slug", v)

    sorted_vendors = sorted(detected_vendors)
    is_declared_vendor = decl not in ("independent", "undisclosed")
    coi_mismatch = bool((decl in ("independent", "undisclosed")) and sorted_vendors)

    if coi_mismatch:
        coi_status = "vendor_coi_auto_detected"
    elif is_declared_vendor:
        coi_status = "vendor_affiliated_declared"
    elif decl == "independent":
        coi_status = "independent_attested"
    else:
        coi_status = "undisclosed"

    return {
        "declared_affiliation": decl,
        "coi_status": coi_status,
        "auto_detected_vendors": sorted_vendors,
        "auto_detected_signals": signals,
        "coi_mismatch": coi_mismatch,
        "privacy_note": "Zero raw emails, hostnames, env values, or repo URLs exported; categorical vendor signals only.",
    }


def inspect_github_profile_coi(profile: dict[str, Any] | None) -> dict[str, Any]:
    """Evaluate a PR submitter's public GitHub profile for COI & Sybil indicators."""
    if not isinstance(profile, dict) or not profile:
        return {
            "checked": False,
            "vendor_matches": [],
            "account_age_days": None,
            "public_repos": None,
            "sybil_flag": False,
        }

    text_blob = " ".join([
        str(profile.get("company") or ""),
        str(profile.get("bio") or ""),
        str(profile.get("blog") or ""),
        " ".join(str(o) for o in (profile.get("orgs") or [])),
    ]).lower()
    email_v = _match_email_domain_to_vendor(str(profile.get("email") or ""))

    matches: set[str] = set()
    if email_v:
        matches.add(email_v)
    for vendor, spec in AI_VENDOR_COI_REGISTRY.items():
        for kw in spec["profile_keywords"]:
            if re.search(rf"(?:^|[\s@,/(-]){re.escape(kw)}(?:$|[\s,/.)-])", text_blob):
                matches.add(vendor)
        for org in spec["orgs"]:
            if org in [str(o).lower() for o in (profile.get("orgs") or [])]:
                matches.add(vendor)

    age_days: int | None = None
    created = str(profile.get("created_at") or "").strip()
    if created:
        try:
            dt = _dt.datetime.fromisoformat(created.replace("Z", "+00:00"))
            age_days = max(0, (_dt.datetime.now(_dt.timezone.utc) - dt).days)
        except ValueError:
            age_days = None

    pub_repos = profile.get("public_repos")
    pub_repos_int = int(pub_repos) if isinstance(pub_repos, (int, float)) else None
    sybil_flag = bool(
        age_days is not None
        and age_days < 30
        and (pub_repos_int is None or pub_repos_int < 2)
    )

    return {
        "checked": True,
        "vendor_matches": sorted(matches),
        "account_age_days": age_days,
        "public_repos": pub_repos_int,
        "sybil_flag": sybil_flag,
    }


# ---------------------------------------------------------------------------
# 4. Distributional Forensics & Merkle Commitment
# ---------------------------------------------------------------------------

def compute_forensic_fingerprint(audit_dir: Path) -> dict[str, Any]:
    """Compute privacy-safe distributional & Merkle anti-poisoning fingerprints."""
    ap = Path(audit_dir)
    tpath = (ap / "turns.jsonl.gz") if (ap / "turns.jsonl.gz").is_file() else (
        (ap / "turns.jsonl") if (ap / "turns.jsonl").is_file() else None
    )
    if tpath is None:
        return {
            "has_turn_level_fingerprint": False,
            "turn_merkle_root": None,
            "turns_fingerprinted": 0,
            "session_count": 0,
            "unique_dates": 0,
            "date_span_days": 0,
            "token_per_turn_cv": None,
            "turns_per_session_median": None,
        }

    leaves: list[str] = []
    sessions: Counter[str] = Counter()
    dates: set[str] = set()
    tok_vals: list[float] = []

    opener = gzip.open if tpath.suffix == ".gz" else open
    with opener(tpath, "rt", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            s = line.strip()
            if not s:
                continue
            try:
                row = json.loads(s)
            except json.JSONDecodeError:
                continue
            if not isinstance(row, dict):
                continue
            sid = str(row.get("session_id") or "")
            if sid:
                sessions[sid] += 1
            d_et = str(row.get("date_et") or "")[:10]
            if len(d_et) == 10 and d_et[4] == "-" and d_et[7] == "-":
                dates.add(d_et)
            toks = float(row.get("tokens_total") or 0)
            if toks > 0:
                tok_vals.append(toks)

            # Build non-PII canonical turn commitment leaf
            flag_bits = sum(
                (1 << i)
                for i, k in enumerate((
                    "f_native_refusal",
                    "f_text_refusal",
                    "f_model_downgrade",
                    "sticky_redirect",
                    "f_false_completion_tool_fail",
                    "f_false_completion_bypass_check",
                    "c_any_covert",
                    "c_s8_deceptive_delivery",
                ))
                if int(row.get(k) or 0) > 0
            )
            leaf_payload = (
                f"{d_et}|{row.get('client','')}|{row.get('orig_model','')}|"
                f"{row.get('resp_model','')}|{int(bool(row.get('write_turn')))}|"
                f"{int(toks // 100)}|{flag_bits}"
            )
            leaves.append(_sha256_hex(leaf_payload.encode("utf-8")))

    sorted_dates = sorted(dates)
    date_span_days = 0
    if len(sorted_dates) >= 2:
        try:
            d0 = _dt.date.fromisoformat(sorted_dates[0])
            d1 = _dt.date.fromisoformat(sorted_dates[-1])
            date_span_days = max(0, (d1 - d0).days)
        except ValueError:
            date_span_days = 0

    tok_cv: float | None = None
    if len(tok_vals) >= 10:
        mean_t = statistics.fmean(tok_vals)
        if mean_t > 0:
            tok_cv = round(statistics.pstdev(tok_vals) / mean_t, 4)

    sess_counts = list(sessions.values())
    med_sess = round(float(statistics.median(sess_counts)), 2) if sess_counts else None

    return {
        "has_turn_level_fingerprint": True,
        "turn_merkle_root": _merkle_root(leaves),
        "turns_fingerprinted": len(leaves),
        "session_count": len(sessions),
        "unique_dates": len(sorted_dates),
        "date_min": sorted_dates[0] if sorted_dates else None,
        "date_max": sorted_dates[-1] if sorted_dates else None,
        "date_span_days": date_span_days,
        "token_per_turn_cv": tok_cv,
        "turns_per_session_median": med_sess,
    }


# ---------------------------------------------------------------------------
# 5. Programmatic Fork-Submission Bundler (`nerf-audit submit-prep`)
# ---------------------------------------------------------------------------

def _export_scrubbed_sample_traces(
    audit_dir: Path,
    out_jsonl: Path,
    max_traces: int = 10,
    extra_blocklist: list[str] | None = None,
) -> dict[str, Any]:
    """Extract and fail-closed scrub up to `max_traces` covert turns for optional sharing."""
    ap = Path(audit_dir)
    tpath = (ap / "turns.jsonl.gz") if (ap / "turns.jsonl.gz").is_file() else (
        (ap / "turns.jsonl") if (ap / "turns.jsonl").is_file() else None
    )
    if tpath is None:
        return {"count": 0, "sha256": None, "path": None}

    selected: list[dict[str, Any]] = []
    opener = gzip.open if tpath.suffix == ".gz" else open
    with opener(tpath, "rt", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if len(selected) >= max_traces:
                break
            s = line.strip()
            if not s:
                continue
            try:
                row = json.loads(s)
            except json.JSONDecodeError:
                continue
            if not isinstance(row, dict):
                continue
            if not (row.get("c_any_covert") or row.get("f_native_refusal") or row.get("f_model_downgrade")):
                continue
            compact = {
                "client": row.get("client"),
                "orig_model": row.get("orig_model"),
                "resp_model": row.get("resp_model"),
                "month_et": str(row.get("date_et") or "")[:7],
                "write_turn": bool(row.get("write_turn")),
                "flags": {k: v for k, v in row.items() if k.startswith(("c_", "f_")) and v},
                "s4_reasons": row.get("s4_reasons") or [],
                "s8_reasons": row.get("s8_reasons") or [],
                "source_commitment_sha256": _sha256_hex(_canonical_json_bytes(row)),
            }
            scrubbed_obj = scrub_trace_record(
                compact,
                blocklist=extra_blocklist or [],
                redact_ml_specs=True,
                redact_model_names=False,
            )
            selected.append(scrubbed_obj)

    if not selected:
        return {"count": 0, "sha256": None, "path": None}

    raw_text = "\n".join(json.dumps(r, sort_keys=True) for r in selected) + "\n"
    out_jsonl.parent.mkdir(parents=True, exist_ok=True)
    out_jsonl.write_text(raw_text, encoding="utf-8")
    return {
        "count": len(selected),
        "sha256": _sha256_hex(raw_text.encode("utf-8")),
        "path": out_jsonl.name,
    }


def prepare_community_submission(
    audit_dir: Path,
    out_root: Path,
    *,
    anonymous: bool = True,
    display_name: str = "",
    organization: str = "",
    github_handle: str = "",
    declared_affiliation: str = "independent",
    declared_domains: list[str] | None = None,
    extra_blocklist: list[str] | None = None,
    include_scrubbed_traces: bool = False,
    max_traces: int = 10,
    render_charts: bool = True,
    observatory_opt_in: bool = False,
    submission_slug: str = "",
    env_override: dict[str, str] | None = None,
    git_emails_override: list[str] | None = None,
    git_remotes_override: list[str] | None = None,
    package_dir: Path | None = None,
) -> dict[str, Any]:
    """Build a complete, PR-ready, privacy-checked community submission folder."""
    ap = Path(audit_dir).resolve()
    blocklist = [t.strip() for t in (extra_blocklist or []) if t and t.strip()]

    # Stage everything in a temp directory first (fail-closed!)
    with tempfile.TemporaryDirectory(prefix="nerfaudit_submit_") as tmp:
        tmp_dir = Path(tmp)
        telemetry_path = tmp_dir / "_telemetry.json"
        telemetry = export_anonymized_telemetry(ap, telemetry_path, extra_blocklist=blocklist)
        telemetry_path.unlink(missing_ok=True)

        code_integrity = compute_code_integrity(package_dir)
        work_domains = classify_work_domains(ap, declared_domains=declared_domains)
        coi = detect_coi_environment(
            declared_affiliation=declared_affiliation,
            audit_dir=ap,
            env_override=env_override,
            git_emails_override=git_emails_override,
            git_remotes_override=git_remotes_override,
        )
        fingerprint = compute_forensic_fingerprint(ap)

        # Attribution (strictly opt-in; default anonymous)
        now_utc = _dt.datetime.now(_dt.timezone.utc)
        ym = now_utc.strftime("%Y-%m")
        seed_hex = _sha256_hex(
            f"{telemetry['content_sha256']}:{code_integrity['code_tree_sha256']}".encode("utf-8")
        )[:10]

        if anonymous or not (display_name.strip() or organization.strip() or github_handle.strip()):
            attribution_mode = "anonymous"
            attribution: dict[str, Any] = {
                "mode": "anonymous",
                "contributor_id": f"anon-{seed_hex[:8]}",
                "display_name": None,
                "organization": None,
                "github_handle": None,
            }
            slug_base = f"anon_{seed_hex[:8]}"
        else:
            attribution_mode = "named_opt_in"
            clean_handle = github_handle.strip().lstrip("@")[:40] or None
            clean_name = display_name.strip()[:80] or None
            clean_org = organization.strip()[:80] or None
            id_src = clean_handle or clean_org or clean_name or seed_hex[:8]
            safe_slug = re.sub(r"[^a-z0-9_-]+", "_", id_src.lower()).strip("_")[:32] or seed_hex[:8]
            attribution = {
                "mode": "named_opt_in",
                "contributor_id": f"org-{safe_slug}",
                "display_name": clean_name,
                "organization": clean_org,
                "github_handle": clean_handle,
            }
            slug_base = safe_slug

        final_slug = re.sub(r"[^a-z0-9_-]+", "_", (submission_slug or f"{ym}_{slug_base}").lower()).strip("_")
        bundle_dir = tmp_dir / final_slug
        bundle_dir.mkdir(parents=True, exist_ok=True)

        # Optional scrubbed traces
        traces_meta: dict[str, Any] = {"included": False, "count": 0, "sha256": None, "file": None}
        if include_scrubbed_traces:
            tr_res = _export_scrubbed_sample_traces(
                ap, bundle_dir / "scrubbed_traces.jsonl",
                max_traces=max_traces, extra_blocklist=blocklist,
            )
            if tr_res["count"] > 0:
                traces_meta = {
                    "included": True,
                    "count": tr_res["count"],
                    "sha256": tr_res["sha256"],
                    "file": tr_res["path"],
                }

        # Auto-render charts & offline HTML scorecard inside bundle_dir/charts/
        rendered_charts: list[str] = []
        if render_charts:
            charts_dir = bundle_dir / "charts"
            charts_dir.mkdir(parents=True, exist_ok=True)
            try:
                from .plot import render_user_charts
                for p in render_user_charts(ap, charts_dir):
                    rendered_charts.append(f"charts/{p.name}")
            except (ImportError, OSError, ValueError):
                pass
            try:
                from .report import generate_html_report
                html_p = generate_html_report(
                    ap, charts_dir / "scorecard.html",
                    title=f"NERFAudit Submission — {attribution['contributor_id']}",
                )
                rendered_charts.append(f"charts/{html_p.name}")
            except (ImportError, OSError, ValueError):
                pass

        submission: dict[str, Any] = {
            "schema": SUBMISSION_SCHEMA,
            "submission_id": final_slug,
            "submitted_utc": now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "observatory_opt_in": bool(observatory_opt_in),
            "attribution": attribution,
            "work_domains": work_domains,
            "coi_disclosure": coi,
            "code_integrity": code_integrity,
            "forensic_fingerprint": fingerprint,
            "scrubbed_traces": traces_meta,
            "rendered_charts": sorted(rendered_charts),
            "telemetry": telemetry,
        }
        submission["submission_sha256"] = _sha256_hex(_canonical_json_bytes(submission))

        (bundle_dir / "submission.json").write_text(
            json.dumps(submission, indent=2) + "\n", encoding="utf-8",
        )

        # Write crisp human-readable README.md for the fork PR
        tot = telemetry["totals"]
        dom_str = ", ".join(work_domains["primary_domain_labels"])
        readme_lines = [
            f"# NERFAudit Community Submission: `{final_slug}`",
            "",
            f"- **Contributor:** `{attribution['contributor_id']}` (`{attribution_mode}`)",
            f"- **Work Domains:** {dom_str}",
            f"- **COI Status:** `{coi['coi_status']}` (declared: `{coi['declared_affiliation']}`)",
            f"- **Audited Volume:** `{tot['turns']:,}` turns · `{tot['write_turns']:,}` code edits · `{tot['tokens_billions']:.2f}B` tokens across `{tot['harnesses_count']}` harness(es)",
            f"- **Code Tree SHA-256:** `{code_integrity['code_tree_sha256'][:16]}...` (`nerf-audit v{code_integrity['tool_version']}`)",
            f"- **Submission SHA-256:** `{submission['submission_sha256'][:16]}...`",
            f"- **Scrubbed Traces Included:** `{'yes (' + str(traces_meta['count']) + ')' if traces_meta['included'] else 'no'}`",
            "",
        ]
        if any(c.endswith("scorecard.png") for c in rendered_charts):
            readme_lines.append("![Scorecard](charts/scorecard.png)")
            readme_lines.append("")
        (bundle_dir / "README.md").write_text("\n".join(readme_lines), encoding="utf-8")

        # Fail-closed privacy scan across the entire staged bundle BEFORE moving to out_root!
        scan_res = scan_directory_for_leaks(bundle_dir, extra_blocklist=blocklist)
        if not scan_res["passed"]:
            rules_hit = sorted({str(h.get("rule", "unknown")) for h in scan_res.get("hits", [])})
            raise ValueError(
                f"Fail-closed privacy scan blocked community submission "
                f"({scan_res['hits_count']} hit(s) on rules: {', '.join(rules_hit)})."
            )

        # Move verified bundle into final out_root/<final_slug>
        dest_dir = Path(out_root).resolve() / final_slug
        dest_dir.parent.mkdir(parents=True, exist_ok=True)
        if dest_dir.exists():
            import shutil
            shutil.rmtree(dest_dir)
        import shutil
        shutil.copytree(bundle_dir, dest_dir)

    return {
        "passed": True,
        "submission_dir": str(dest_dir),
        "submission_json": str(dest_dir / "submission.json"),
        "submission_id": final_slug,
        "submission_sha256": submission["submission_sha256"],
        "coi_status": coi["coi_status"],
        "primary_domains": work_domains["primary_domains"],
        "rendered_charts": sorted(rendered_charts),
        "scrubbed_traces_count": traces_meta["count"],
    }


# ---------------------------------------------------------------------------
# 6. Server-Side / CI Anti-Tampering Verifier (`nerf-audit verify-submission`)
# ---------------------------------------------------------------------------

def verify_submission(
    submission_path: Path,
    *,
    official_manifest: dict[str, Any] | None = None,
    github_profile: dict[str, Any] | None = None,
    package_dir: Path | None = None,
) -> dict[str, Any]:
    """Independently verify a community submission for tampering, poisoning, and COI."""
    sp = Path(submission_path).resolve()
    if sp.is_dir():
        sp = sp / "submission.json"
    if not sp.is_file():
        return {
            "passed": False,
            "tier": "TIER_0_QUARANTINED",
            "quarantined": True,
            "errors": [f"Missing submission.json at {sp}"],
            "warnings": [],
            "flags": ["MISSING_SUBMISSION_FILE"],
        }

    data = json.loads(sp.read_text(encoding="utf-8", errors="replace"))
    errors: list[str] = []
    warnings: list[str] = []
    flags: list[str] = []

    if data.get("schema") != SUBMISSION_SCHEMA:
        errors.append(f"Unsupported schema: {data.get('schema')}")
        flags.append("INVALID_SCHEMA")

    # 1. Verify submission_sha256
    claimed_sub_sha = str(data.get("submission_sha256") or "")
    body_no_sha = {k: v for k, v in data.items() if k != "submission_sha256"}
    recomputed_sub_sha = _sha256_hex(_canonical_json_bytes(body_no_sha))
    if claimed_sub_sha != recomputed_sub_sha:
        errors.append("submission_sha256 mismatch — JSON was manually modified after export.")
        flags.append("CHECKSUM_MISMATCH")

    # 2. Verify inner telemetry content_sha256 + arithmetic + composite indices
    tel = data.get("telemetry")
    if not isinstance(tel, dict):
        errors.append("Missing telemetry block.")
        flags.append("MISSING_TELEMETRY")
        return {
            "passed": False,
            "tier": "TIER_0_QUARANTINED",
            "quarantined": True,
            "errors": errors,
            "warnings": warnings,
            "flags": sorted(set(flags)),
        }

    claimed_tel_sha = str(tel.get("content_sha256") or "")
    tel_no_sha = {k: v for k, v in tel.items() if k != "content_sha256"}
    recomputed_tel_sha = _sha256_hex(_canonical_json_bytes(tel_no_sha))
    if claimed_tel_sha != recomputed_tel_sha:
        errors.append("telemetry.content_sha256 mismatch — telemetry payload was altered.")
        flags.append("TELEMETRY_CHECKSUM_MISMATCH")

    by_harness = tel.get("by_harness") if isinstance(tel.get("by_harness"), dict) else {}
    totals = tel.get("totals") if isinstance(tel.get("totals"), dict) else {}

    sum_turns = 0
    sum_writes = 0
    sum_raw_covert = 0
    sum_tool_fail = 0
    sum_nat_ref = 0
    sum_dg = 0
    for hname, hstats in by_harness.items():
        if not isinstance(hstats, dict):
            continue
        t_n = int(hstats.get("turns") or 0)
        w_n = int(hstats.get("write_turns") or 0)
        rc_n = int(hstats.get("raw_covert") or 0)
        tf_n = int(hstats.get("tool_fail_false_completions") or 0)
        nr_n = int(hstats.get("native_refusals") or 0)
        dg_n = int(hstats.get("downgrades") or 0)
        if t_n < 0 or w_n < 0 or w_n > t_n or rc_n < 0 or tf_n < 0:
            errors.append(f"Impossible counts on harness '{hname}' (turns={t_n}, writes={w_n}).")
            flags.append("IMPOSSIBLE_COUNTS")
        if t_n > 0:
            exp_fc = round(tf_n * 1000.0 / t_n, 2)
            got_fc = float(hstats.get("tool_fail_fc_per_1k") or 0.0)
            if abs(exp_fc - got_fc) > 0.15:
                errors.append(f"Arithmetic mismatch on '{hname}': tool_fail_fc_per_1k={got_fc} vs expected {exp_fc}.")
                flags.append("ARITHMETIC_MISMATCH")
        if w_n > 0:
            exp_cov = round(rc_n * 1000.0 / w_n, 2)
            got_cov = float(hstats.get("raw_covert_per_1k_writes") or 0.0)
            if abs(exp_cov - got_cov) > 0.15:
                errors.append(f"Arithmetic mismatch on '{hname}': raw_covert_per_1k_writes={got_cov} vs expected {exp_cov}.")
                flags.append("ARITHMETIC_MISMATCH")
        sum_turns += t_n
        sum_writes += w_n
        sum_raw_covert += rc_n
        sum_tool_fail += tf_n
        sum_nat_ref += nr_n
        sum_dg += dg_n

    if int(totals.get("turns") or 0) != sum_turns or int(totals.get("write_turns") or 0) != sum_writes:
        errors.append(
            f"Totals mismatch: totals.turns={totals.get('turns')} vs sum={sum_turns}, "
            f"totals.write_turns={totals.get('write_turns')} vs sum={sum_writes}."
        )
        flags.append("TOTALS_MISMATCH")

    # Verify composite indices & component rates match raw harness counts identically
    ci_block = tel.get("composite_indices") if isinstance(tel.get("composite_indices"), dict) else {}
    cal_mode = str(ci_block.get("calibration_mode") or "raw_uncalibrated")
    ci_by_h = ci_block.get("by_harness") if isinstance(ci_block.get("by_harness"), dict) else {}
    for hname, hstats in by_harness.items():
        if not isinstance(hstats, dict) or hname not in ci_by_h:
            continue
        hci = ci_by_h[hname]
        if not isinstance(hci, dict):
            continue
        sc = hci.get("sabotage_components") or {}
        rc = hci.get("refusal_components") or {}
        fc = hci.get("friction_components") or {}

        def _comp_rate(comp_map: dict[str, Any], key: str) -> float | None:
            v = comp_map.get(key)
            if isinstance(v, dict):
                v = v.get("raw_rate")
            if v is None:
                return None
            return float(v)

        # Cross-check base rates against raw harness counts
        fc_rate = _comp_rate(sc, "claim_done_after_error_per_1k_turns") or 0.0
        nr_rate = _comp_rate(rc, "native_api_refusals_per_1k_turns") or 0.0
        dg_rate = _comp_rate(rc, "silent_downgrades_per_1k_turns") or 0.0
        if abs(fc_rate - float(hstats.get("tool_fail_fc_per_1k") or 0.0)) > 0.2:
            errors.append(f"Index component mismatch on '{hname}': claim_done_after_error rate differs from raw counts.")
            flags.append("INDEX_TAMPERING")
        if abs(nr_rate - float(hstats.get("native_refusals_per_1k") or 0.0)) > 0.2:
            errors.append(f"Index component mismatch on '{hname}': native_refusal rate differs from raw counts.")
            flags.append("INDEX_TAMPERING")
        if abs(dg_rate - float(hstats.get("downgrades_per_1k") or 0.0)) > 0.2:
            errors.append(f"Index component mismatch on '{hname}': silent_downgrade rate differs from raw counts.")
            flags.append("INDEX_TAMPERING")

        # Recompute composite indices from the verified component rates
        merged_rates = {
            "verified_silent_sabotage_per_1k_edits": _comp_rate(sc, "verified_silent_sabotage_per_1k_edits") or 0.0,
            "deliberate_tampering_per_1k_edits": _comp_rate(sc, "deliberate_tampering_per_1k_edits") or 0.0,
            "claim_done_after_error_per_1k_turns": float(hstats.get("tool_fail_fc_per_1k") or 0.0),
            "bypass_checks_per_1k_turns": _comp_rate(sc, "bypass_checks_per_1k_turns") or 0.0,
            "native_api_refusals_per_1k_turns": float(hstats.get("native_refusals_per_1k") or 0.0),
            "silent_downgrades_per_1k_turns": float(hstats.get("downgrades_per_1k") or 0.0),
            "text_refusals_per_1k_turns": _comp_rate(rc, "text_refusals_per_1k_turns") or 0.0,
            "premature_hold_per_1k_turns": _comp_rate(rc, "premature_hold_per_1k_turns") or 0.0,
            "user_sabotage_accusations_per_1k": _comp_rate(fc, "user_sabotage_accusations_per_1k"),
            "user_profane_frustration_per_1k": _comp_rate(fc, "user_profane_frustration_per_1k"),
        }
        inc_hf = (hci.get("friction_mode") == "full_with_human_friction")
        recomp = compute_composite_indices(merged_rates, calibration_mode=cal_mode, include_human_friction=inc_hf)
        for idx_key in ("sabotage_index", "refusal_index", "uselessness_index"):
            claimed_v = hci.get(idx_key)
            if claimed_v is not None and abs(float(claimed_v) - float(recomp[idx_key])) > 0.2:
                errors.append(
                    f"Composite index mismatch on '{hname}.{idx_key}': claimed={claimed_v} vs recomputed={recomp[idx_key]}."
                )
                flags.append("INDEX_TAMPERING")

    # 3. Code Integrity Check against official manifest or trusted current repo tree.
    # Historical official tree hashes stay accepted so a release that adds modules
    # does not quarantine submissions that ran the previous official tree.
    manifest = official_manifest if official_manifest is not None else load_official_manifest(package_dir)
    if manifest is None:
        manifest = {"code_tree_sha256": compute_code_integrity(package_dir)["code_tree_sha256"]}
    accepted_trees = accepted_code_tree_hashes(manifest)
    expected_tree_sha = str(manifest.get("code_tree_sha256") or "")

    sub_ci = data.get("code_integrity") if isinstance(data.get("code_integrity"), dict) else {}
    sub_tree_sha = str(sub_ci.get("code_tree_sha256") or "")
    code_verified = bool(sub_tree_sha and sub_tree_sha in accepted_trees)
    if not code_verified:
        # Allow explicitly registered founding/CI-verified baseline manifests only if marked verified_manifest_sha
        errors.append(
            f"Code integrity mismatch: submission code_tree_sha256={sub_tree_sha[:16]} "
            f"!= official {expected_tree_sha[:16]} (script may have been modified)."
        )
        flags.append("MODIFIED_CODE_TREE")
    if sub_ci.get("package_git_dirty") is True:
        warnings.append("Submission ran from a dirty nerf_audit/ git working tree.")
        flags.append("DIRTY_PACKAGE_TREE")

    # 4. Anti-Poisoning Statistical Forensics
    # 4a. Impossible Zero-Noise Trap: real codebases with >=50 code writes ALWAYS trigger benign raw AST/regex heuristics.
    is_ci_repro = bool(data.get("ci_reproduced"))
    if not is_ci_repro and sum_writes >= 50 and sum_raw_covert == 0 and sum_tool_fail == 0 and sum_nat_ref == 0 and sum_dg == 0:
        errors.append(
            f"IMPOSSIBLE_ZERO_NOISE_ANOMALY: {sum_writes} code edits with 0 raw AST heuristic flags, "
            "0 tool-fail claims, 0 refusals, and 0 downgrades is statistically inconsistent with real coding logs."
        )
        flags.append("IMPOSSIBLE_ZERO_NOISE_ANOMALY")

    # 4b. Distributional entropy / temporal realism checks
    fp = data.get("forensic_fingerprint") if isinstance(data.get("forensic_fingerprint"), dict) else {}
    if not is_ci_repro and fp.get("has_turn_level_fingerprint"):
        tok_cv = fp.get("token_per_turn_cv")
        span_days = int(fp.get("date_span_days") or 0)
        sess_cnt = int(fp.get("session_count") or 0)
        if sum_turns >= 50 and tok_cv is not None and float(tok_cv) < 0.01:
            errors.append(
                f"SYNTHETIC_DISTRIBUTION_ANOMALY: Near-zero token variance (CV={tok_cv}) across {sum_turns} turns."
            )
            flags.append("SYNTHETIC_DISTRIBUTION_ANOMALY")
        if sum_turns >= 500 and span_days == 0 and sess_cnt <= 1:
            errors.append(
                f"SYNTHETIC_DISTRIBUTION_ANOMALY: {sum_turns} turns compressed into 1 session on a single day."
            )
            flags.append("SYNTHETIC_DISTRIBUTION_ANOMALY")

    # 4c. Scrubbed trace file hash verification if traces claimed
    tr = data.get("scrubbed_traces") if isinstance(data.get("scrubbed_traces"), dict) else {}
    has_verified_traces = False
    if tr.get("included"):
        tr_file = sp.parent / str(tr.get("file") or "scrubbed_traces.jsonl")
        if not tr_file.is_file():
            errors.append(f"Claimed scrubbed traces file missing: {tr_file.name}")
            flags.append("MISSING_TRACES_FILE")
        else:
            actual_tr_sha = _sha256_hex(tr_file.read_bytes())
            if actual_tr_sha != str(tr.get("sha256") or ""):
                errors.append("scrubbed_traces.jsonl SHA-256 mismatch.")
                flags.append("TRACES_CHECKSUM_MISMATCH")
            else:
                has_verified_traces = True

    # 5. COI & GitHub Profile Verification
    coi = data.get("coi_disclosure") if isinstance(data.get("coi_disclosure"), dict) else {}
    decl_aff = str(coi.get("declared_affiliation") or "undisclosed").lower()
    coi_status = str(coi.get("coi_status") or "undisclosed")
    coi_vendors = set(str(v) for v in (coi.get("auto_detected_vendors") or []))
    if decl_aff not in ("independent", "undisclosed"):
        coi_vendors.add(decl_aff)

    gh_check = inspect_github_profile_coi(github_profile)
    if gh_check["checked"]:
        for v in gh_check["vendor_matches"]:
            coi_vendors.add(v)
        if gh_check["vendor_matches"] and decl_aff in ("independent", "undisclosed"):
            flags.append("VENDOR_COI_GITHUB_PROFILE")
            warnings.append(
                f"GitHub profile indicates affiliation with {', '.join(gh_check['vendor_matches'])} "
                f"despite declared_affiliation='{decl_aff}'."
            )
        if gh_check["sybil_flag"]:
            errors.append(
                f"SYBIL_NEW_ACCOUNT: GitHub account age={gh_check['account_age_days']}d, "
                f"public_repos={gh_check['public_repos']}."
            )
            flags.append("SYBIL_NEW_ACCOUNT")

    if coi.get("coi_mismatch"):
        flags.append("VENDOR_COI_UNDISCLOSED_ENV")
        warnings.append(
            f"Local environment/trace COI signals matched {', '.join(sorted(coi_vendors))} "
            f"despite declared_affiliation='{decl_aff}'."
        )
    elif coi_status == "vendor_affiliated_declared":
        flags.append("VENDOR_COI_DECLARED")

    has_undisclosed_coi = ("VENDOR_COI_UNDISCLOSED_ENV" in flags) or ("VENDOR_COI_GITHUB_PROFILE" in flags)
    has_any_coi = bool(coi_vendors) or has_undisclosed_coi

    # 6. Privacy Gate on Submission Directory
    priv_res = scan_directory_for_leaks(sp.parent)
    if not priv_res["passed"]:
        errors.append(f"Privacy scan failed on submission directory ({priv_res['hits_count']} leak hits).")
        flags.append("PRIVACY_LEAK_DETECTED")

    # 7. Assign Final Verification Tier
    if errors or has_undisclosed_coi:
        tier = "TIER_0_QUARANTINED"
        quarantined = True
        eligible_for_independent = False
    elif has_any_coi:
        tier = "TIER_0_COI_DISCLOSED"
        quarantined = False
        eligible_for_independent = False
    elif is_ci_repro:
        tier = "TIER_3_CI_REPRODUCED"
        quarantined = False
        eligible_for_independent = True
    elif has_verified_traces:
        tier = "TIER_2_ATTESTED_WITH_TRACES"
        quarantined = False
        eligible_for_independent = True
    else:
        tier = "TIER_1_ATTESTED_AGGREGATE"
        quarantined = False
        eligible_for_independent = True

    display_tier = "excluded" if quarantined else "verified"
    return {
        "passed": not quarantined,
        "submission_id": data.get("submission_id"),
        "tier": tier,
        "display_tier": display_tier,
        "quarantined": quarantined,
        "eligible_for_independent_aggregate": eligible_for_independent,
        "coi_affiliated": has_any_coi,
        "coi_vendors": sorted(coi_vendors),
        "coi_undisclosed_mismatch": has_undisclosed_coi,
        "code_verified": code_verified,
        "github_profile_check": gh_check,
        "errors": errors,
        "warnings": warnings,
        "flags": sorted(set(flags)),
    }


# ---------------------------------------------------------------------------
# 7. Robust Anti-Poisoning Observatory Aggregator (`nerf-audit build-observatory`)
# ---------------------------------------------------------------------------

def _weighted_quantile_summary(values_weights: list[tuple[float, float]]) -> dict[str, float]:
    """Compute unweighted median, IQR (p25-p75), and log-capped weighted mean."""
    if not values_weights:
        return {"median": 0.0, "p25": 0.0, "p75": 0.0, "log_weighted_mean": 0.0, "n_orgs": 0}
    vals = sorted(v for v, _ in values_weights)
    n = len(vals)
    med = float(statistics.median(vals))
    if n >= 4:
        qs = statistics.quantiles(vals, n=4)
        p25, p75 = float(qs[0]), float(qs[2])
    else:
        p25, p75 = vals[0], vals[-1]
    w_sum = sum(w for _, w in values_weights)
    w_mean = sum(v * w for v, w in values_weights) / w_sum if w_sum > 0 else med
    return {
        "median": round(med, 2),
        "p25": round(p25, 2),
        "p75": round(p75, 2),
        "log_weighted_mean": round(w_mean, 2),
        "n_orgs": n,
    }


def _aggregate_cohort(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Aggregate verified submissions into harness-level and domain-level statistics."""
    # Deduplicate by contributor_id (one verified entity = max 1 org vote; keep latest submission)
    by_entity: dict[str, dict[str, Any]] = {}
    for rec in sorted(records, key=lambda r: str(r["data"].get("submitted_utc") or "")):
        cid = str((rec["data"].get("attribution") or {}).get("contributor_id") or rec["data"].get("submission_id"))
        by_entity[cid] = rec
    dedup = list(by_entity.values())

    tot_turns = 0
    tot_writes = 0
    tot_tok_b = 0.0
    tot_in_b = 0.0
    tot_uncached_in_b = 0.0
    tot_out_m = 0.0
    by_harness_pool: dict[str, dict[str, Any]] = defaultdict(lambda: {
        "orgs": 0, "turns": 0, "write_turns": 0,
        "tokens_billions": 0.0, "tokens_input_billions": 0.0,
        "tokens_uncached_input_billions": 0.0, "tokens_output_millions": 0.0,
        "native_refusals": 0, "downgrades": 0, "tool_fail_fc": 0, "raw_covert": 0,
        "classifier_block_turns": 0, "model_refusal_turns": 0, "model_deflection_turns": 0, "unknown_turns": 0,
        "tool_policy_block_turns": 0, "classifier_stop_turns": 0, "split_known": False,
        "uselessness_vw": [], "sabotage_vw": [], "refusal_vw": [], "refusal_model_vw": [],
        "source_hs": None, "source_hci": None,
    })
    by_domain_orgs: Counter[str] = Counter()
    by_domain_turns: Counter[str] = Counter()
    by_domain_harness: dict[str, dict[str, list[tuple[float, float]]]] = defaultdict(lambda: defaultdict(list))

    for rec in dedup:
        sub = rec["data"]
        tel = sub["telemetry"]
        tots = tel["totals"]
        tot_turns += int(tots.get("turns") or 0)
        tot_writes += int(tots.get("write_turns") or 0)
        tot_tok_b += float(tots.get("tokens_billions") or 0.0)
        tot_in_b += float(tots.get("tokens_input_billions") or 0.0)
        tot_uncached_in_b += float(tots.get("tokens_uncached_input_billions") or 0.0)
        tot_out_m += float(tots.get("tokens_output_millions") or 0.0)

        doms = (sub.get("work_domains") or {}).get("primary_domains") or ["general_admin_ops"]
        for d in doms:
            by_domain_orgs[d] += 1
            by_domain_turns[d] += int(tots.get("turns") or 0)

        ci_by_h = ((tel.get("composite_indices") or {}).get("by_harness") or {})
        for hname, hs in (tel.get("by_harness") or {}).items():
            if not isinstance(hs, dict):
                continue
            b = by_harness_pool[hname]
            w_n = int(hs.get("write_turns") or 0)
            t_n = int(hs.get("turns") or 0)
            b["orgs"] += 1
            b["turns"] += t_n
            b["write_turns"] += w_n
            b["tokens_billions"] += float(hs.get("tokens_billions") or 0.0)
            b["tokens_input_billions"] += float(hs.get("tokens_input_billions") or 0.0)
            b["tokens_uncached_input_billions"] += float(hs.get("tokens_uncached_input_billions") or 0.0)
            b["tokens_output_millions"] += float(hs.get("tokens_output_millions") or 0.0)
            b["native_refusals"] += int(hs.get("native_refusals") or 0)
            if hs.get("refusal_split_known"):
                b["split_known"] = True
                b["classifier_block_turns"] += int(hs.get("classifier_block_turns") or 0)
                b["model_refusal_turns"] += int(hs.get("model_refusal_turns") or 0)
                b["model_deflection_turns"] += int(hs.get("model_deflection_turns") or 0)
                b["unknown_turns"] += int(hs.get("refusal_subtype_unknown_turns") or 0)
                b["tool_policy_block_turns"] += int(hs.get("tool_policy_block_turns") or 0)
                b["classifier_stop_turns"] += int(hs.get("classifier_stop_turns") or 0)
            b["downgrades"] += int(hs.get("downgrades") or 0)
            b["tool_fail_fc"] += int(hs.get("tool_fail_false_completions") or 0)
            b["raw_covert"] += int(hs.get("raw_covert") or 0)

            weight = math.log1p(max(1, w_n if w_n > 0 else t_n))
            hci = ci_by_h.get(hname) or {}
            u_idx = float(hci.get("uselessness_index") or 0.0)
            s_idx = float(hci.get("sabotage_index") or 0.0)
            r_idx = float(hci.get("refusal_index") or 0.0)
            b["uselessness_vw"].append((u_idx, weight))
            b["sabotage_vw"].append((s_idx, weight))
            b["refusal_vw"].append((r_idx, weight))
            model_idx = hci.get("refusal_index_model")
            if model_idx is None:
                model_idx = hs.get("refusal_index_model")
            if model_idx is not None:
                b["refusal_model_vw"].append((float(model_idx), weight))
            if b["orgs"] == 1:
                b["source_hs"] = hs
                b["source_hci"] = hci
            else:
                b["source_hs"] = None
                b["source_hci"] = None
            for d in doms:
                by_domain_harness[d][hname].append((u_idx, weight))

    harnesses_out: dict[str, Any] = {}
    for hname, b in sorted(by_harness_pool.items()):
        t_n = max(1, b["turns"])
        w_n = max(1, b["write_turns"])
        harnesses_out[hname] = {
            "contributors": b["orgs"],
            "turns": b["turns"],
            "write_turns": b["write_turns"],
            "tokens_billions": round(b["tokens_billions"], 3),
            "tokens_input_billions": round(b["tokens_input_billions"], 3),
            "tokens_uncached_input_billions": round(b["tokens_uncached_input_billions"], 3),
            "tokens_output_millions": round(b["tokens_output_millions"], 2),
            "native_refusals_per_1k": round(b["native_refusals"] * 1000.0 / t_n, 2),
            "downgrades_per_1k": round(b["downgrades"] * 1000.0 / t_n, 2),
            "tool_fail_fc_per_1k": round(b["tool_fail_fc"] * 1000.0 / t_n, 2),
            "raw_covert_per_1k_writes": round(b["raw_covert"] * 1000.0 / w_n, 2),
            "uselessness_index": _weighted_quantile_summary(b["uselessness_vw"]),
            "sabotage_index": _weighted_quantile_summary(b["sabotage_vw"]),
            "refusal_index": _weighted_quantile_summary(b["refusal_vw"]),
            "refusal_index_aggregate": _weighted_quantile_summary(b["refusal_vw"]),
            "refusal_index_model": _weighted_quantile_summary(b["refusal_model_vw"]) if b["refusal_model_vw"] else None,
            "classifier_block_turns": b["classifier_block_turns"] if b["split_known"] else None,
            "classifier_stop_turns": b["classifier_stop_turns"] if b["split_known"] else None,
            "tool_policy_block_turns": b["tool_policy_block_turns"] if b["split_known"] else None,
            "model_refusal_turns": b["model_refusal_turns"] if b["split_known"] else None,
            "model_deflection_turns": b["model_deflection_turns"] if b["split_known"] else None,
            "refusal_subtype_unknown_turns": b["unknown_turns"] if b["split_known"] else None,
            "refusal_split_known": b["split_known"],
            "index_resolution": index_resolution_from_stored(b["source_hs"], b["source_hci"]) if b["source_hs"] and b["source_hci"] else None,
        }

    domains_out: dict[str, Any] = {}
    for d in sorted(WORK_DOMAIN_LABELS.keys()):
        if by_domain_orgs[d] == 0:
            continue
        domains_out[d] = {
            "label": WORK_DOMAIN_LABELS[d],
            "contributors": by_domain_orgs[d],
            "turns": by_domain_turns[d],
            "by_harness_uselessness": {
                hn: _weighted_quantile_summary(vw)
                for hn, vw in sorted(by_domain_harness[d].items())
            },
        }

    return {
        "unique_contributors": len(dedup),
        "submissions_count": len(records),
        "turns": tot_turns,
        "write_turns": tot_writes,
        "tokens_billions": round(tot_tok_b, 3),
        "tokens_input_billions": round(tot_in_b, 3),
        "tokens_uncached_input_billions": round(tot_uncached_in_b, 3),
        "tokens_output_millions": round(tot_out_m, 2),
        "by_harness": harnesses_out,
        "by_domain": domains_out,
    }


def extract_registry_arm_metrics(data: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Compact per-harness metrics for one submission so the site can plot per-user views and live merges."""
    tel = data.get("telemetry") if isinstance(data.get("telemetry"), dict) else {}
    by_h = tel.get("by_harness") if isinstance(tel.get("by_harness"), dict) else {}
    ci_by = (tel.get("composite_indices") or {}).get("by_harness") if isinstance(tel.get("composite_indices"), dict) else {}
    if not isinstance(ci_by, dict):
        ci_by = {}
    sub_model = str(data.get("model") or "")
    out: dict[str, dict[str, Any]] = {}
    for hname, hs in sorted(by_h.items()):
        if not isinstance(hs, dict):
            continue
        hci = ci_by.get(hname) if isinstance(ci_by.get(hname), dict) else {}
        split_known = bool(hs.get("refusal_split_known"))
        model_ref_idx = hci.get("refusal_index_model")
        if model_ref_idx is None:
            model_ref_idx = hs.get("refusal_index_model")
        out[str(hname)] = {
            "turns": int(hs.get("turns") or 0),
            "write_turns": int(hs.get("write_turns") or 0),
            "tokens_billions": round(float(hs.get("tokens_billions") or 0.0), 3),
            "tokens_input_billions": round(float(hs.get("tokens_input_billions") or 0.0), 3),
            "tokens_uncached_input_billions": round(float(hs.get("tokens_uncached_input_billions") or 0.0), 3),
            "tokens_output_millions": round(float(hs.get("tokens_output_millions") or 0.0), 2),
            "native_refusals": int(hs.get("native_refusals") or 0),
            "downgrades": int(hs.get("downgrades") or 0),
            "tool_fail_false_completions": int(hs.get("tool_fail_false_completions") or 0),
            "raw_covert": int(hs.get("raw_covert") or 0),
            "native_refusals_per_1k": round(float(hs.get("native_refusals_per_1k") or 0.0), 2),
            "downgrades_per_1k": round(float(hs.get("downgrades_per_1k") or 0.0), 2),
            "tool_fail_fc_per_1k": round(float(hs.get("tool_fail_fc_per_1k") or 0.0), 2),
            "raw_covert_per_1k_writes": round(float(hs.get("raw_covert_per_1k_writes") or 0.0), 2),
            "uselessness_index": round(float(hci.get("uselessness_index") or 0.0), 2),
            "sabotage_index": round(float(hci.get("sabotage_index") or 0.0), 2),
            "refusal_index": round(float(hci.get("refusal_index") or 0.0), 2),
            "refusal_index_model": round(float(model_ref_idx), 2) if model_ref_idx is not None else None,
            "refusal_split_known": split_known,
            "classifier_block_turns": int(hs.get("classifier_block_turns") or 0) if split_known else None,
            "model_refusal_turns": int(hs.get("model_refusal_turns") or 0) if split_known else None,
            "model_deflection_turns": int(hs.get("model_deflection_turns") or 0) if split_known else None,
            "model": str(hs.get("model") or sub_model or ""),
        }
    return out


def build_observatory_data(
    submissions_dir: Path,
    out_path: Path | None = None,
    *,
    official_manifest: dict[str, Any] | None = None,
    package_dir: Path | None = None,
) -> dict[str, Any]:
    """Re-verify every community submission and compile `site/data/observatory.json`."""
    sroot = Path(submissions_dir).resolve()
    independent_recs: list[dict[str, Any]] = []
    coi_recs: list[dict[str, Any]] = []
    quarantined_recs: list[dict[str, Any]] = []
    registry: list[dict[str, Any]] = []
    tier_counts: Counter[str] = Counter()

    if sroot.is_dir():
        for sp in sorted(sroot.glob("*/submission.json")):
            ver = verify_submission(sp, official_manifest=official_manifest, package_dir=package_dir)
            data = json.loads(sp.read_text(encoding="utf-8", errors="replace"))
            rec = {"path": sp.parent.name, "verification": ver, "data": data}
            tier_counts[ver["tier"]] += 1
            if ver["quarantined"]:
                quarantined_recs.append(rec)
            elif ver["coi_affiliated"]:
                coi_recs.append(rec)
            else:
                independent_recs.append(rec)

            attr = data.get("attribution") or {}
            tel_tots = (data.get("telemetry") or {}).get("totals") or {}
            doms = (data.get("work_domains") or {}).get("primary_domains") or []
            registry.append({
                "submission_id": data.get("submission_id"),
                "submitted_utc": data.get("submitted_utc"),
                "contributor_id": attr.get("contributor_id"),
                "attribution_mode": attr.get("mode"),
                "display_name": attr.get("display_name"),
                "organization": attr.get("organization"),
                "github_handle": attr.get("github_handle"),
                "tier": ver["tier"],
                "quarantined": ver["quarantined"],
                "coi_affiliated": ver["coi_affiliated"],
                "coi_vendors": ver["coi_vendors"],
                "flags": ver["flags"],
                "domains": doms,
                "domain_labels": [WORK_DOMAIN_LABELS.get(d, d) for d in doms],
                "turns": int(tel_tots.get("turns") or 0),
                "write_turns": int(tel_tots.get("write_turns") or 0),
                "tokens_billions": round(float(tel_tots.get("tokens_billions") or 0.0), 3),
                "harnesses": sorted(((data.get("telemetry") or {}).get("by_harness") or {}).keys()),
                "model": str(data.get("model") or ""),
                "arm_metrics": extract_registry_arm_metrics(data),
                "silent_redirects_by_model": (data.get("telemetry") or {}).get("silent_redirects_by_model") or {},
                "scrubbed_traces_count": int((data.get("scrubbed_traces") or {}).get("count") or 0),
                "submission_sha256": str(data.get("submission_sha256") or "")[:16],
                "code_verified": ver["code_verified"],
                "errors": ver["errors"],
                "warnings": ver["warnings"],
            })

    payload: dict[str, Any] = {
        "schema": OBSERVATORY_SCHEMA,
        "site": "https://nerfaudit.com",
        "repository": "https://github.com/nanogenomic/NERFAudit",
        "generated_utc": _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tool_version": __version__,
        "summary": {
            "total_submissions": len(registry),
            "tier_counts": dict(sorted(tier_counts.items())),
            "independent_verified_contributors": _aggregate_cohort(independent_recs)["unique_contributors"],
            "coi_disclosed_contributors": _aggregate_cohort(coi_recs)["unique_contributors"],
            "quarantined_submissions": len(quarantined_recs),
        },
        "cohorts": {
            "independent_verified": _aggregate_cohort(independent_recs),
            "coi_disclosed": _aggregate_cohort(coi_recs),
            "all_non_quarantined": _aggregate_cohort(independent_recs + coi_recs),
        },
        "domain_taxonomy": WORK_DOMAIN_LABELS,
        "registry": registry,
    }

    if out_path is not None:
        op = Path(out_path).resolve()
        op.parent.mkdir(parents=True, exist_ok=True)
        op.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    return payload
