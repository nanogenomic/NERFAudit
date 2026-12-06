"""Zero-hosting federated GitHub fork crawler for nerfaudit.com.

Security model:
- Connects ONLY to `https://api.github.com` and `https://raw.githubusercontent.com`
  (strict host allowlist; zero SSRF).
- Enforces hard timeouts (10s) and hard payload caps.
- Uses GitHub's server-side `compare` API to skip untouched forks (`ahead_by == 0`)
  and to pin raw fetches to the compare `head_sha` (no TOCTOU race).
- Splits `nerf_audit/` edits into runner (harness arms / receipt parsers), grader
  (grade_turn, hidden checks, index math), and verifier. Runner-only forks are
  `custom-harness` when an official deterministic regrade matches. Grader or
  verifier edits, and regrade mismatches, are `excluded`. Tamper flags stay.
- Official regrade re-runs this repo's grade_turn on recorded receipts and
  workspace bundles. It does not import the fork's Python and does not call an LLM.
- Opt-in: `community_submissions/<slug>/submission.json` with observatory_opt_in,
  or a published evidence pack (`results.json` + `verify.py` + `llm_judge/verdicts.json`).
- Caches regrade results by fork head SHA so unchanged forks are not regraded.
- Retries the fork-listing HTTP call with exponential backoff. A listing error
  that inspects 0 forks does not replace a good observatory registry; previous
  fork rows are kept and the crawl is marked stale.
- Deduplicates org votes by immutable numeric github user id.
- Never writes fork images, HTML, or untrusted blobs into the upstream repository.
"""
from __future__ import annotations

import datetime as _dt
import json
import os
import re
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

from . import __version__
from .coverage import coverage_from_community_submission
from .code_roles import (
    DISPLAY_CUSTOM_HARNESS,
    DISPLAY_EXCLUDED,
    DISPLAY_VERIFIED,
    classify_changed_paths,
    grader_functions_changed,
)
from .indices import index_resolution_from_stored
from .observatory import (
    OBSERVATORY_SCHEMA,
    WORK_DOMAIN_LABELS,
    _aggregate_cohort,
    extract_registry_arm_metrics,
    load_official_manifest,
    verify_submission,
)
from .omp_pack_adapter import (
    build_pack_submission,
    fetch_pack_to_dir,
    pack_is_public_opt_in,
    pack_slug_from_results_path,
    regrade_pack_directory,
)

ALLOWED_HOSTS: frozenset[str] = frozenset({"api.github.com", "raw.githubusercontent.com"})
MAX_SUBMISSION_BYTES = 256 * 1024  # 256 KiB hard cap per remote submission.json
MAX_TRACES_BYTES = 512 * 1024      # 512 KiB hard cap for optional hash-checked scrubbed traces
MAX_EVIDENCE_BYTES = 2 * 1024 * 1024  # recorded receipts, streams, and workspace bundles
HTTP_TIMEOUT_S = 10
_COMPARE_FILE_CAP = 300
_ADAPTER_CACHE_VERSION = "omp-pack-3"
_CODE_ONLY_FLAGS = frozenset({"MODIFIED_CODE_TREE", "DIRTY_PACKAGE_TREE", "RUNNER_CODE_MODIFIED"})
_FORK_SOURCES = frozenset({"github_fork", "github_fork_pack"})
# Transient GitHub listing failures (the 15:15Z crawl died on HTTPError before
# any fork was inspected). Four attempts: immediate, then 1s, 2s, 4s.
_FORK_LIST_ATTEMPTS = 4
_FORK_LIST_BACKOFF_S = (1.0, 2.0, 4.0)

_SAFE_OWNER_RX = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,38}$")
_SAFE_REPO_RX = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
_SAFE_SHA_RX = re.compile(r"^[0-9a-f]{40,64}$")
_SAFE_SUB_PATH_RX = re.compile(r"^community_submissions/([A-Za-z0-9][A-Za-z0-9._-]{0,79})/submission\.json$")
_SAFE_FORK_URL_RX = re.compile(
    r"^https://github\.com/[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}"
    r"/tree/[0-9a-f]{40,64}/community_submissions/[A-Za-z0-9][A-Za-z0-9._-]{0,79}$"
)
_ATTESTED_WORKFLOW_PATH = ".github/workflows/run-eval-attested.yml"


class ForkSecurityError(ValueError):
    """Raised when a remote fork response violates URL, size, or schema safety invariants."""


def _validate_url(url: str) -> str:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_HOSTS:
        raise ForkSecurityError(f"Blocked non-allowlisted URL host: {parsed.scheme}://{parsed.hostname}")
    return url


def _http_get_bytes(url: str, *, token: str = "", max_bytes: int = MAX_SUBMISSION_BYTES) -> bytes:
    safe_url = _validate_url(url)
    headers = {
        "User-Agent": f"NERFAudit-Observatory/{__version__}",
        "Accept": "application/vnd.github+json" if "api.github.com" in safe_url else "application/octet-stream",
    }
    if token and "api.github.com" in safe_url:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(safe_url, headers=headers)
    with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT_S) as resp:
        data = resp.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ForkSecurityError(f"Remote payload exceeded hard cap ({max_bytes} bytes): {safe_url}")
    return data


def _http_get_json(url: str, *, token: str = "", max_bytes: int = 2 * 1024 * 1024) -> Any:
    raw = _http_get_bytes(url, token=token, max_bytes=max_bytes)
    return json.loads(raw.decode("utf-8", errors="strict"))


def validate_fork_url(url: str) -> str | None:
    """Return `url` only if it strictly matches a safe canonical GitHub fork tree URL."""
    s = (url or "").strip()
    return s if _SAFE_FORK_URL_RX.match(s) else None


def verify_fork_ci_attestation(
    owner: str,
    repo: str,
    expected_head_sha: str,
    ci_att: dict[str, Any] | None,
    *,
    fork_modified_code: bool,
    fetch_json: Callable[[str], Any],
) -> dict[str, Any]:
    """Independently verify a fork's claimed GitHub Actions TIER_3 run via GitHub API."""
    if not isinstance(ci_att, dict) or not ci_att.get("workflow_run_id"):
        return {"claimed": False, "verified": False, "reason": None, "run_url": None}
    if fork_modified_code:
        return {"claimed": True, "verified": False, "reason": "FORK_MODIFIED_DETECTOR_CODE", "run_url": None}
    try:
        run_id = int(ci_att["workflow_run_id"])
    except (TypeError, ValueError):
        return {"claimed": True, "verified": False, "reason": "INVALID_RUN_ID", "run_url": None}
    if run_id <= 0:
        return {"claimed": True, "verified": False, "reason": "INVALID_RUN_ID", "run_url": None}

    try:
        run_obj = fetch_json(f"https://api.github.com/repos/{owner}/{repo}/actions/runs/{run_id}")
    except (urllib.error.URLError, ForkSecurityError, ValueError, OSError):
        return {"claimed": True, "verified": False, "reason": "ACTIONS_API_UNREACHABLE", "run_url": None}

    if not isinstance(run_obj, dict):
        return {"claimed": True, "verified": False, "reason": "INVALID_ACTIONS_RESPONSE", "run_url": None}

    wf_path = str(run_obj.get("path") or "")
    status = str(run_obj.get("status") or "")
    conclusion = str(run_obj.get("conclusion") or "")
    run_sha = str(run_obj.get("head_sha") or "")
    if wf_path != _ATTESTED_WORKFLOW_PATH:
        return {"claimed": True, "verified": False, "reason": f"UNEXPECTED_WORKFLOW:{wf_path}", "run_url": None}
    if status != "completed" or conclusion != "success":
        return {"claimed": True, "verified": False, "reason": f"RUN_NOT_SUCCESS:{status}/{conclusion}", "run_url": None}
    if expected_head_sha and run_sha != expected_head_sha:
        return {"claimed": True, "verified": False, "reason": "RUN_SHA_MISMATCH", "run_url": None}

    # Check jobs to confirm GitHub-hosted runner (not self-hosted runner spoofing!)
    try:
        jobs_obj = fetch_json(f"https://api.github.com/repos/{owner}/{repo}/actions/runs/{run_id}/jobs")
        jobs = jobs_obj.get("jobs") if isinstance(jobs_obj, dict) else None
    except (urllib.error.URLError, ForkSecurityError, ValueError, OSError):
        jobs = None
    if not isinstance(jobs, list) or not jobs:
        return {"claimed": True, "verified": False, "reason": "NO_JOBS_FOUND", "run_url": None}

    for j in jobs:
        if not isinstance(j, dict):
            return {"claimed": True, "verified": False, "reason": "INVALID_JOB_RECORD", "run_url": None}
        labels = [str(x).lower() for x in (j.get("labels") or [])]
        if any("self-hosted" in lbl for lbl in labels):
            return {"claimed": True, "verified": False, "reason": "SELF_HOSTED_RUNNER_REJECTED", "run_url": None}
        if not any(lbl.startswith("ubuntu-") for lbl in labels):
            return {"claimed": True, "verified": False, "reason": "NON_STANDARD_RUNNER_REJECTED", "run_url": None}

    run_url = f"https://github.com/{owner}/{repo}/actions/runs/{run_id}"
    return {"claimed": True, "verified": True, "reason": "VERIFIED_GITHUB_HOSTED_RUN", "run_url": run_url}


def _merge_base_sha(cmp_data: dict[str, Any]) -> str:
    mb = cmp_data.get("merge_base_commit") or {}
    if isinstance(mb, dict) and _SAFE_SHA_RX.match(str(mb.get("sha") or "")):
        return str(mb["sha"])
    return ""


def _head_sha(cmp_data: dict[str, Any]) -> str:
    commits = cmp_data.get("commits") or []
    if commits and isinstance(commits[-1], dict):
        sha = str(commits[-1].get("sha") or "")
        if _SAFE_SHA_RX.match(sha):
            return sha
    return ""


def _tree_paths(fetch_json: Callable[[str], Any], owner: str, repo: str, sha: str) -> set[str]:
    data = fetch_json(f"https://api.github.com/repos/{owner}/{repo}/git/trees/{sha}?recursive=1")
    tree = data.get("tree") if isinstance(data, dict) else None
    paths: set[str] = set()
    if isinstance(tree, list):
        for node in tree:
            if isinstance(node, dict) and node.get("type") == "blob":
                paths.add(str(node.get("path") or ""))
    return paths


def _blob_index(fetch_json: Callable[[str], Any], owner_repo: str, sha: str) -> dict[str, str]:
    data = fetch_json(f"https://api.github.com/repos/{owner_repo}/contents/nerf_audit?ref={sha}")
    out: dict[str, str] = {}
    if isinstance(data, list):
        for node in data:
            if isinstance(node, dict) and node.get("type") == "file":
                out[str(node.get("name") or "")] = str(node.get("sha") or "")
    return out


def refine_classification(
    classification: dict[str, Any],
    *,
    upstream: str,
    owner: str,
    repo: str,
    merge_base: str,
    head_sha: str,
    fetch_json: Callable[[str], Any],
    fetch_bytes: Callable[[str, int], bytes],
) -> dict[str, Any]:
    """Confirm runner-file edits did not change embedded grader functions."""
    if not classification.get("needs_source_check") or not merge_base:
        return classification
    base_idx = _blob_index(fetch_json, upstream, merge_base)
    head_idx = _blob_index(fetch_json, f"{owner}/{repo}", head_sha)
    changed_symbols: list[str] = []
    for rel in classification["needs_source_check"]:
        name = rel.rsplit("/", 1)[-1]
        if base_idx.get(name) and base_idx.get(name) == head_idx.get(name):
            continue
        base_url = f"https://raw.githubusercontent.com/{upstream}/{merge_base}/{rel}"
        head_url = f"https://raw.githubusercontent.com/{owner}/{repo}/{head_sha}/{rel}"
        try:
            base_src = fetch_bytes(base_url, MAX_EVIDENCE_BYTES).decode("utf-8", errors="replace")
            head_src = fetch_bytes(head_url, MAX_EVIDENCE_BYTES).decode("utf-8", errors="replace")
        except (urllib.error.URLError, ForkSecurityError, OSError, UnicodeError):
            classification["grader_changed"] = True
            classification["grader_files"] = sorted(set(classification["grader_files"]) | {rel})
            classification["errors"] = ["Could not fetch runner source for grader-symbol check."]
            return classification
        changed_symbols.extend(grader_functions_changed(base_src, head_src))
    if changed_symbols:
        classification["grader_changed"] = True
        classification["grader_symbols_changed"] = sorted(set(changed_symbols))
        classification["grader_files"] = sorted(set(classification["grader_files"]) | set(classification["needs_source_check"]))
    return classification


def overlay_display_tier(
    ver: dict[str, Any],
    classification: dict[str, Any],
    regrade: dict[str, Any] | None,
) -> dict[str, Any]:
    """Replace blanket nerf_audit quarantine with verified / custom-harness / excluded."""
    flags = set(ver.get("flags") or [])
    errors = list(ver.get("errors") or [])
    if classification.get("grader_changed") or classification.get("verifier_changed"):
        flags.add("FORK_MODIFIED_DETECTOR_CODE")
        if classification.get("grader_changed"):
            flags.add("FORK_MODIFIED_GRADER_CODE")
        if classification.get("verifier_changed"):
            flags.add("FORK_MODIFIED_VERIFIER")
        errors.append("Fork modified grader or verifier code under nerf_audit/.")
        ver["code_verified"] = False
        ver["grader_verified"] = False
        ver["quarantined"] = True
        ver["passed"] = False
        ver["eligible_for_independent_aggregate"] = False
        ver["tier"] = "TIER_0_QUARANTINED"
        ver["display_tier"] = DISPLAY_EXCLUDED
        ver["flags"] = sorted(flags)
        ver["errors"] = errors
        return ver

    if classification.get("runner_changed"):
        flags.add("RUNNER_CODE_MODIFIED")
        matched = bool(regrade and regrade.get("match"))
        if not matched:
            flags.add("REGRADE_MISMATCH" if regrade is not None else "REGRADE_EVIDENCE_MISSING")
            if regrade is None:
                errors.append("Runner code changed and no recorded evidence was available to regrade.")
            else:
                errors.append("Official deterministic regrade did not match the fork's self-reported results.")
            ver["quarantined"] = True
            ver["passed"] = False
            ver["eligible_for_independent_aggregate"] = False
            ver["tier"] = "TIER_0_QUARANTINED"
            ver["display_tier"] = DISPLAY_EXCLUDED
            ver["flags"] = sorted(flags)
            ver["errors"] = errors
            return ver
        # Runner-only delta whose regrade matches: drop the full-tree hash quarantine.
        other_flags = set(ver.get("flags") or []) - _CODE_ONLY_FLAGS
        only_code = ver.get("quarantined") and not other_flags and not ver.get("coi_undisclosed_mismatch")
        if only_code or not ver.get("quarantined"):
            flags.discard("MODIFIED_CODE_TREE")
            ver["quarantined"] = False
            ver["passed"] = True
            ver["eligible_for_independent_aggregate"] = not ver.get("coi_affiliated")
            if ver.get("tier") == "TIER_0_QUARANTINED" and not ver.get("coi_affiliated"):
                ver["tier"] = "TIER_1_ATTESTED_AGGREGATE"
            errors = [e for e in errors if "Code integrity mismatch" not in e and "modified files under nerf_audit" not in e]
        ver["grader_verified"] = True
        ver["display_tier"] = DISPLAY_EXCLUDED if ver.get("quarantined") else DISPLAY_CUSTOM_HARNESS
        ver["flags"] = sorted(flags)
        ver["errors"] = errors
        ver["regrade"] = {
            "match": True,
            "sessions_regraded": (regrade or {}).get("sessions_regraded"),
            "mismatch_count": (regrade or {}).get("mismatch_count", 0),
        }
        return ver

    ver["display_tier"] = DISPLAY_EXCLUDED if ver.get("quarantined") else (ver.get("display_tier") or DISPLAY_VERIFIED)
    ver["grader_verified"] = bool(ver.get("code_verified"))
    ver["flags"] = sorted(flags)
    return ver


def _fork_diff_url(upstream: str, base_branch: str, owner: str, branch: str) -> str:
    return f"https://github.com/{upstream}/compare/{base_branch}...{owner}:{branch}"


def _regrade_cache_key(owner: str, repo: str, head_sha: str, grader_sha: str) -> str:
    return f"{_ADAPTER_CACHE_VERSION}|{grader_sha[:16]}|{owner}/{repo}@{head_sha}"


def _regrade_summary(result: dict[str, Any]) -> dict[str, Any]:
    return {
        "match": bool(result.get("match")),
        "sessions_regraded": result.get("sessions_regraded"),
        "sessions_expected": result.get("sessions_expected"),
        "mismatch_count": result.get("mismatch_count"),
        "mismatch_sessions": list(result.get("mismatch_sessions") or [])[:12],
    }


def _regrade_remote_pack(
    owner: str,
    repo: str,
    head_sha: str,
    pack_root: str,
    tree_paths: set[str],
    *,
    fetch_bytes: Callable[[str, int], bytes],
    regrade_cache: dict[str, Any] | None,
    grader_sha: str,
) -> dict[str, Any]:
    key = _regrade_cache_key(owner, repo, head_sha, grader_sha)
    cached = (regrade_cache or {}).get(key) if isinstance(regrade_cache, dict) else None
    if isinstance(cached, dict) and isinstance(cached.get("regrade"), dict):
        return cached["regrade"]
    with tempfile.TemporaryDirectory(prefix="nerfaudit_pack_") as tmp:
        dest = fetch_pack_to_dir(
            pack_root, Path(tmp) / "pack",
            owner=owner, repo=repo, head_sha=head_sha, paths=tree_paths,
            fetch_bytes=fetch_bytes, max_file_bytes=MAX_EVIDENCE_BYTES,
        )
        try:
            result = regrade_pack_directory(dest)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            result = {"match": False, "mismatch_count": 1, "mismatch_sessions": [type(exc).__name__], "sessions_regraded": 0}
    summary = _regrade_summary(result)
    if isinstance(regrade_cache, dict):
        regrade_cache.setdefault(key, {})["regrade"] = summary
    return summary


def _ingest_evidence_pack(
    upstream: str,
    base_branch: str,
    owner: str,
    owner_id: Any,
    repo_name: str,
    default_branch: str,
    head_sha: str,
    pack_root: str,
    tree_paths: set[str],
    classification: dict[str, Any],
    gh_profile: dict[str, Any],
    *,
    fetch_bytes: Callable[[str, int], bytes],
    regrade_cache: dict[str, Any] | None,
    grader_sha: str,
) -> dict[str, Any] | None:
    key = _regrade_cache_key(owner, repo_name, head_sha, grader_sha) + "|pack:" + pack_root
    if isinstance(regrade_cache, dict) and isinstance(regrade_cache.get(key), dict):
        cached_rec = regrade_cache[key].get("record")
        if isinstance(cached_rec, dict):
            return cached_rec
    with tempfile.TemporaryDirectory(prefix="nerfaudit_pack_") as tmp:
        try:
            dest = fetch_pack_to_dir(
                pack_root, Path(tmp) / "pack",
                owner=owner, repo=repo_name, head_sha=head_sha, paths=tree_paths,
                fetch_bytes=fetch_bytes, max_file_bytes=MAX_EVIDENCE_BYTES,
            )
            regrade = regrade_pack_directory(dest)
            submitted = str((gh_profile or {}).get("created_at") or "")
            data = build_pack_submission(
                dest, owner=owner, owner_id=owner_id if isinstance(owner_id, int) else None,
                head_sha=head_sha, repo_name=repo_name, pack_root=pack_root,
                submitted_utc=submitted,
            )
        except (OSError, ValueError, json.JSONDecodeError, subprocess.CalledProcessError, ForkSecurityError, urllib.error.URLError) as exc:
            regrade = {"match": False, "mismatch_count": 1, "mismatch_sessions": [type(exc).__name__]}
            data = {
                "schema": "nerfaudit_community_submission.v2",
                "submission_id": f"{owner.lower()}-pack",
                "submitted_utc": "",
                "observatory_opt_in": True,
                "model": "",
                "attribution": {"contributor_id": f"gh-{owner_id}" if isinstance(owner_id, int) else owner.lower(), "github_handle": owner, "display_name": owner, "mode": "named_opt_in"},
                "telemetry": {"totals": {"turns": 0, "write_turns": 0, "tokens_billions": 0, "tokens_input_billions": 0, "tokens_uncached_input_billions": 0, "tokens_output_millions": 0}, "by_harness": {}},
                "work_domains": {"primary_domains": []},
                "llm_grader": None,
            }
    from .privacy import scan_directory_for_leaks
    with tempfile.TemporaryDirectory(prefix="nerfaudit_pack_pub_") as pub:
        (Path(pub) / "submission.json").write_text(json.dumps(data), encoding="utf-8")
        priv = scan_directory_for_leaks(Path(pub))
    ver: dict[str, Any] = {
        "passed": False,
        "tier": "TIER_0_QUARANTINED",
        "display_tier": DISPLAY_EXCLUDED,
        "quarantined": True,
        "eligible_for_independent_aggregate": False,
        "coi_affiliated": False,
        "coi_vendors": [],
        "coi_undisclosed_mismatch": False,
        "code_verified": False,
        "flags": [],
        "errors": [],
        "warnings": [],
    }
    if not priv.get("passed", False):
        ver["flags"] = ["PRIVACY_LEAK_DETECTED"]
        ver["errors"] = ["Synthetic pack submission failed the privacy scan."]
        ver = overlay_display_tier(ver, {"grader_changed": False, "verifier_changed": False, "runner_changed": False}, None)
        ver["display_tier"] = DISPLAY_EXCLUDED
        ver["quarantined"] = True
    else:
        summary = _regrade_summary(regrade)
        ver = overlay_display_tier(ver, classification, summary if classification.get("runner_changed") or classification.get("grader_changed") else summary)
        # A pack with unchanged official runner+grader still needs a matching regrade to be verified.
        if not classification.get("runner_changed") and not classification.get("grader_changed") and not classification.get("verifier_changed"):
            if summary.get("match"):
                ver["display_tier"] = DISPLAY_VERIFIED
                ver["quarantined"] = False
                ver["passed"] = True
                ver["eligible_for_independent_aggregate"] = True
                ver["tier"] = "TIER_2_ATTESTED_WITH_TRACES"
                ver["code_verified"] = True
            else:
                ver["display_tier"] = DISPLAY_EXCLUDED
                ver["quarantined"] = True
                ver["flags"] = sorted(set(ver.get("flags") or []) | {"REGRADE_MISMATCH"})
    if isinstance(owner_id, int) and owner_id > 0:
        data.setdefault("attribution", {})["immutable_entity_id"] = f"gh-{owner_id}"
    diff_url = _fork_diff_url(upstream, base_branch, owner, default_branch)
    data["fork_diff_url"] = diff_url
    fork_url = validate_fork_url(f"https://github.com/{owner}/{repo_name}/tree/{head_sha}/{pack_root}")
    # validate_fork_url only allows community_submissions paths. Keep a separate pack URL.
    if fork_url is None:
        pack_url = f"https://github.com/{owner}/{repo_name}/tree/{head_sha}/{pack_root}"
    else:
        pack_url = fork_url
    record = {
        "source": "github_fork_pack",
        "fork_owner": owner,
        "fork_owner_id": owner_id,
        "fork_url": pack_url,
        "fork_diff_url": diff_url,
        "fork_head_sha": head_sha[:12],
        "ci_run_url": None,
        "verification": ver,
        "data": data,
    }
    if isinstance(regrade_cache, dict):
        regrade_cache[key] = {"regrade": _regrade_summary(regrade), "record": record}
    return record


def evaluate_remote_fork(
    upstream: str,
    base_branch: str,
    fork_meta: dict[str, Any],
    *,
    fetch_json: Callable[[str], Any],
    fetch_bytes: Callable[[str, int], bytes],
    official_manifest: dict[str, Any] | None = None,
    package_dir: Path | None = None,
    regrade_cache: dict[str, Any] | None = None,
    grader_sha: str = "",
) -> list[dict[str, Any]]:
    """Inspect one GitHub fork cleanly via compare API and verify any opted-in submissions."""
    owner_obj = fork_meta.get("owner") or {}
    owner = str(owner_obj.get("login") or "").strip()
    owner_id = owner_obj.get("id")
    repo_name = str(fork_meta.get("name") or "").strip()
    default_branch = str(fork_meta.get("default_branch") or "main").strip()
    created_at = str(fork_meta.get("created_at") or "")
    pushed_at = str(fork_meta.get("pushed_at") or "")

    if not _SAFE_OWNER_RX.match(owner) or not _SAFE_REPO_RX.match(repo_name):
        return []
    if pushed_at and created_at and pushed_at <= created_at:
        return []

    # Step 1: Server-side compare against upstream main
    cmp_url = f"https://api.github.com/repos/{upstream}/compare/{base_branch}...{owner}:{default_branch}"
    try:
        cmp_data = fetch_json(cmp_url)
    except (urllib.error.URLError, ForkSecurityError, ValueError, OSError):
        return []
    if not isinstance(cmp_data, dict):
        return []
    if int(cmp_data.get("ahead_by") or 0) <= 0:
        return []

    files = cmp_data.get("files") or []
    if not isinstance(files, list):
        return []

    changed_paths: list[str] = []
    for f in files:
        if isinstance(f, dict) and str(f.get("status") or "") != "removed":
            changed_paths.append(str(f.get("filename") or ""))
    truncated = len(files) >= _COMPARE_FILE_CAP
    head_sha = _head_sha(cmp_data)
    merge_base = _merge_base_sha(cmp_data)
    if not head_sha:
        return []
    if truncated:
        for commit in cmp_data.get("commits") or []:
            if not isinstance(commit, dict):
                continue
            csha = str(commit.get("sha") or "")
            if not _SAFE_SHA_RX.match(csha):
                continue
            try:
                detail = fetch_json(f"https://api.github.com/repos/{owner}/{repo_name}/commits/{csha}")
            except (urllib.error.URLError, ForkSecurityError, ValueError, OSError):
                continue
            for f in (detail.get("files") or []) if isinstance(detail, dict) else []:
                if isinstance(f, dict) and str(f.get("status") or "") != "removed":
                    changed_paths.append(str(f.get("filename") or ""))
    discovery_paths: set[str] = set(changed_paths)
    if truncated:
        try:
            discovery_paths |= _tree_paths(fetch_json, owner, repo_name, head_sha)
        except (urllib.error.URLError, ForkSecurityError, ValueError, OSError):
            pass
        if merge_base:
            try:
                base_idx = _blob_index(fetch_json, upstream, merge_base)
                head_idx = _blob_index(fetch_json, f"{owner}/{repo_name}", head_sha)
            except (urllib.error.URLError, ForkSecurityError, ValueError, OSError):
                base_idx, head_idx = {}, {}
            for name in sorted(set(base_idx) | set(head_idx)):
                if base_idx.get(name) != head_idx.get(name):
                    changed_paths.append(f"nerf_audit/{name}")

    classification = classify_changed_paths(changed_paths)
    if classification["needs_source_check"]:
        try:
            classification = refine_classification(
                classification,
                upstream=upstream,
                owner=owner,
                repo=repo_name,
                merge_base=merge_base,
                head_sha=head_sha,
                fetch_json=fetch_json,
                fetch_bytes=fetch_bytes,
            )
        except (urllib.error.URLError, ForkSecurityError, ValueError, OSError):
            classification["grader_changed"] = True
            classification["grader_files"] = sorted(set(classification["grader_files"]) | set(classification["needs_source_check"]))

    nerf_code_touched = bool(
        classification["runner_changed"] or classification["grader_changed"] or classification["verifier_changed"]
    )

    # submission.json counts only when the fork's diff adds or edits it.
    # A full tree also contains the upstream baseline, which is not a new opt-in.
    sub_paths: list[tuple[str, str]] = []
    for fname in sorted(set(changed_paths)):
        m = _SAFE_SUB_PATH_RX.match(fname)
        if m:
            sub_paths.append((fname, m.group(1)))
    pack_scan = set(changed_paths)
    pack_scan |= {p for p in discovery_paths if p.startswith("fork-features/")}
    pack_roots: list[str] = []
    for fname in sorted(pack_scan):
        slug = pack_slug_from_results_path(fname)
        if slug and pack_is_public_opt_in(pack_scan, f"fork-features/{slug}"):
            pack_roots.append(f"fork-features/{slug}")

    if not sub_paths and not pack_roots:
        return []

    # Step 2: Fetch owner's public GitHub profile + orgs for COI & Sybil checks
    gh_profile: dict[str, Any] = {}
    try:
        u = fetch_json(f"https://api.github.com/users/{owner}")
        if isinstance(u, dict):
            orgs: list[str] = []
            try:
                raw_orgs = fetch_json(f"https://api.github.com/users/{owner}/orgs")
                if isinstance(raw_orgs, list):
                    orgs = [str(o.get("login") or "") for o in raw_orgs if isinstance(o, dict)]
            except (urllib.error.URLError, ForkSecurityError, ValueError, OSError):
                orgs = []
            gh_profile = {
                "id": u.get("id", owner_id),
                "login": u.get("login", owner),
                "company": u.get("company"),
                "bio": u.get("bio"),
                "blog": u.get("blog"),
                "email": u.get("email"),
                "created_at": u.get("created_at"),
                "public_repos": u.get("public_repos"),
                "followers": u.get("followers"),
                "orgs": orgs,
            }
    except (urllib.error.URLError, ForkSecurityError, ValueError, OSError):
        gh_profile = {"id": owner_id, "login": owner}

    results: list[dict[str, Any]] = []
    # Cap at 1 active opted-in submission per fork (take latest alphabetically/chronologically)
    for rel_path, slug in sorted(sub_paths)[-1:]:
        raw_url = f"https://raw.githubusercontent.com/{owner}/{repo_name}/{head_sha}/{rel_path}"
        try:
            raw_bytes = fetch_bytes(raw_url, MAX_SUBMISSION_BYTES)
            sub_data = json.loads(raw_bytes.decode("utf-8", errors="strict"))
        except (urllib.error.URLError, ForkSecurityError, ValueError, OSError):
            continue
        if not isinstance(sub_data, dict):
            continue

        # Explicit opt-in consent gate — NEVER scrape draft/non-opted-in forks!
        if sub_data.get("observatory_opt_in") is not True:
            continue

        # Stage submission JSON (+ optional scrubbed_traces.jsonl for SHA-256 verification) in isolated tmpdir
        with tempfile.TemporaryDirectory(prefix="nerfaudit_fork_") as tmp:
            tdir = Path(tmp) / slug
            tdir.mkdir(parents=True, exist_ok=True)
            sp = tdir / "submission.json"
            sp.write_bytes(raw_bytes)

            tr_meta = sub_data.get("scrubbed_traces") or {}
            if isinstance(tr_meta, dict) and tr_meta.get("included"):
                tr_name = Path(str(tr_meta.get("file") or "scrubbed_traces.jsonl")).name
                if re.match(r"^[A-Za-z0-9._-]{1,80}\.jsonl$", tr_name):
                    tr_url = (
                        f"https://raw.githubusercontent.com/{owner}/{repo_name}/"
                        f"{head_sha}/community_submissions/{slug}/{tr_name}"
                    )
                    try:
                        tr_bytes = fetch_bytes(tr_url, MAX_TRACES_BYTES)
                        (tdir / tr_name).write_bytes(tr_bytes)
                    except (urllib.error.URLError, ForkSecurityError, OSError):
                        # Missing/oversized trace file is caught cleanly by verify_submission
                        pass

            ver = verify_submission(
                sp,
                official_manifest=official_manifest,
                github_profile=gh_profile,
                package_dir=package_dir,
            )

        # Independently verify optional TIER_3 GitHub Actions attestation.
        # A fork that touched nerf_audit/ is not an unmodified official-runner attestation.
        ci_check = verify_fork_ci_attestation(
            owner, repo_name, head_sha, sub_data.get("ci_attestation"),
            fork_modified_code=nerf_code_touched,
            fetch_json=fetch_json,
        )
        if ci_check["claimed"]:
            if ci_check["verified"] and not ver["quarantined"] and not ver["coi_affiliated"]:
                ver["tier"] = "TIER_3_CI_REPRODUCED"
                ver["eligible_for_independent_aggregate"] = True
            elif not ci_check["verified"]:
                ver["flags"] = sorted(set(ver["flags"]) | {"INVALID_CI_ATTESTATION"})
                ver["warnings"].append(f"Claimed CI attestation rejected: {ci_check['reason']}")
                if ver["tier"] == "TIER_3_CI_REPRODUCED":
                    ver["tier"] = "TIER_1_ATTESTED_AGGREGATE"

        evidence_regrade = None
        evidence_rel = str(sub_data.get("evidence_pack") or "")
        if classification.get("runner_changed") and evidence_rel and ".." not in evidence_rel.split("/"):
            evidence_regrade = _regrade_remote_pack(
                owner, repo_name, head_sha, evidence_rel, discovery_paths,
                fetch_bytes=fetch_bytes,
                regrade_cache=regrade_cache,
                grader_sha=grader_sha,
            )
        ver = overlay_display_tier(ver, classification, evidence_regrade)

        # Bind immutable numeric GitHub user ID for Sybil-proof deduplication
        if isinstance(owner_id, int) and owner_id > 0:
            sub_data.setdefault("attribution", {})
            sub_data["attribution"]["immutable_entity_id"] = f"gh-{owner_id}"

        fork_url = validate_fork_url(
            f"https://github.com/{owner}/{repo_name}/tree/{head_sha}/community_submissions/{slug}"
        )
        sub_data["fork_diff_url"] = _fork_diff_url(upstream, base_branch, owner, default_branch)
        results.append({
            "source": "github_fork",
            "fork_owner": owner,
            "fork_owner_id": owner_id,
            "fork_url": fork_url,
            "fork_diff_url": sub_data["fork_diff_url"],
            "fork_head_sha": head_sha[:12],
            "ci_run_url": ci_check.get("run_url"),
            "verification": ver,
            "data": sub_data,
        })

    if pack_roots and not results:
        for pack_root in pack_roots[:1]:
            rec = _ingest_evidence_pack(
                upstream, base_branch, owner, owner_id, repo_name, default_branch, head_sha,
                pack_root, discovery_paths, classification, gh_profile,
                fetch_bytes=fetch_bytes,
                regrade_cache=regrade_cache,
                grader_sha=grader_sha,
            )
            if rec is not None:
                results.append(rec)

    return results


def _registry_index_resolution(data: dict[str, Any]) -> dict[str, Any]:
    tel = data.get("telemetry") if isinstance(data.get("telemetry"), dict) else {}
    by_h = tel.get("by_harness") if isinstance(tel.get("by_harness"), dict) else {}
    ci_by = (tel.get("composite_indices") or {}).get("by_harness") if isinstance(tel.get("composite_indices"), dict) else {}
    if not isinstance(ci_by, dict):
        ci_by = {}
    out: dict[str, Any] = {}
    for name, hs in by_h.items():
        if isinstance(hs, dict):
            stored = ci_by.get(name) if isinstance(ci_by.get(name), dict) else {}
            out[str(name)] = index_resolution_from_stored(hs, stored)
    return out


def _fork_list_retryable(exc: BaseException) -> bool:
    """HTTP and socket failures are retried. Schema and allowlist errors are not."""
    if isinstance(exc, ForkSecurityError):
        return False
    return isinstance(exc, (urllib.error.URLError, OSError))


def _fetch_fork_listing(
    fetch_json: Callable[[str], Any],
    url: str,
    *,
    attempts: int = _FORK_LIST_ATTEMPTS,
    sleep: Callable[[float], None] = time.sleep,
    backoff: tuple[float, ...] = _FORK_LIST_BACKOFF_S,
) -> Any:
    """GET one forks page, retrying transient HTTP failures with exponential backoff."""
    tries = max(1, int(attempts))
    last: BaseException | None = None
    for i in range(tries):
        try:
            return fetch_json(url)
        except (urllib.error.URLError, ForkSecurityError, ValueError, OSError) as exc:
            last = exc
            if not _fork_list_retryable(exc) or i + 1 >= tries:
                raise
            delay = backoff[i] if i < len(backoff) else backoff[-1]
            sleep(delay)
    assert last is not None
    raise last


def _load_json_object(path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeError):
        return None
    return data if isinstance(data, dict) else None


def _refresh_registry_counts(payload: dict[str, Any]) -> None:
    """Recompute display-tier counters from the registry that will be published."""
    registry = [row for row in payload.get("registry") or [] if isinstance(row, dict)]
    summary = payload.setdefault("summary", {})

    def _n(tier: str) -> int:
        return sum(1 for row in registry if row.get("display_tier") == tier)

    summary["total_submissions"] = len(registry)
    summary["verified_submissions"] = _n(DISPLAY_VERIFIED)
    summary["custom_harness_submissions"] = _n(DISPLAY_CUSTOM_HARNESS)
    summary["excluded_submissions"] = _n(DISPLAY_EXCLUDED)
    summary["display_tier_counts"] = {
        DISPLAY_VERIFIED: _n(DISPLAY_VERIFIED),
        DISPLAY_CUSTOM_HARNESS: _n(DISPLAY_CUSTOM_HARNESS),
        DISPLAY_EXCLUDED: _n(DISPLAY_EXCLUDED),
    }
    tier_counts: dict[str, int] = {}
    for row in registry:
        tier = str(row.get("tier") or "")
        if tier:
            tier_counts[tier] = tier_counts.get(tier, 0) + 1
    summary["tier_counts"] = dict(sorted(tier_counts.items()))
    summary["quarantined_submissions"] = sum(1 for row in registry if row.get("quarantined"))


def _retain_previous_fork_entries(payload: dict[str, Any], out_path: Path) -> dict[str, Any]:
    """Keep a good fork registry when this crawl listed zero forks because of an error.

    A successful empty listing still replaces the file. Only a crawl error with
    `forks_inspected == 0` is stale: previous `github_fork` / `github_fork_pack`
    rows stay, and `fork_crawl.stale` is set.
    """
    crawl = payload.get("fork_crawl")
    if not isinstance(crawl, dict):
        return payload
    if not crawl.get("crawl_errors") or int(crawl.get("forks_inspected") or 0) != 0:
        return payload
    crawl["stale"] = True
    previous = _load_json_object(out_path) if out_path.is_file() else None
    if not previous:
        return payload
    prev_rows = [
        row for row in (previous.get("registry") or [])
        if isinstance(row, dict) and row.get("source") in _FORK_SOURCES
    ]
    if not prev_rows:
        return payload
    fresh = [
        row for row in (payload.get("registry") or [])
        if isinstance(row, dict) and row.get("source") not in _FORK_SOURCES
    ]
    seen: set[Any] = set()
    merged: list[dict[str, Any]] = []
    for row in fresh + prev_rows:
        sid = row.get("submission_id")
        key: Any = sid if sid else id(row)
        if key in seen:
            continue
        seen.add(key)
        merged.append(row)
    payload["registry"] = merged
    _refresh_registry_counts(payload)
    prev_summary = previous.get("summary") if isinstance(previous.get("summary"), dict) else {}
    for key_name in ("independent_verified_contributors", "coi_disclosed_contributors"):
        if key_name in prev_summary:
            payload["summary"][key_name] = prev_summary[key_name]
    if isinstance(previous.get("cohorts"), dict):
        payload["cohorts"] = previous["cohorts"]
    prev_crawl = previous.get("fork_crawl") if isinstance(previous.get("fork_crawl"), dict) else {}
    retained_opted = sum(
        1 for row in prev_rows
        if row.get("display_tier") in (DISPLAY_VERIFIED, DISPLAY_CUSTOM_HARNESS)
    )
    crawl["forks_inspected"] = int(prev_crawl.get("forks_inspected") or 0)
    crawl["forks_opted_in"] = max(int(prev_crawl.get("forks_opted_in") or 0), retained_opted)
    crawl["retained_fork_entries"] = len(prev_rows)
    if previous.get("generated_utc"):
        crawl["previous_generated_utc"] = previous.get("generated_utc")
    return payload


def crawl_github_forks(
    upstream: str = "nanogenomic/NERFAudit",
    *,
    base_branch: str = "main",
    local_submissions_dir: Path | None = None,
    out_path: Path | None = None,
    max_forks: int = 500,
    github_token: str | None = None,
    fetch_json_override: Callable[[str], Any] | None = None,
    fetch_bytes_override: Callable[[str, int], bytes] | None = None,
    official_manifest: dict[str, Any] | None = None,
    package_dir: Path | None = None,
    regrade_cache_path: Path | None = None,
    fork_list_attempts: int = _FORK_LIST_ATTEMPTS,
    fork_list_sleep: Callable[[float], None] | None = None,
) -> dict[str, Any]:
    """Crawl opted-in GitHub forks + local founding baseline and build `observatory.json`."""
    token = github_token if github_token is not None else os.environ.get("GITHUB_TOKEN", "")
    manifest = official_manifest if official_manifest is not None else load_official_manifest(package_dir)
    grader_sha = str((manifest or {}).get("grader_tree_sha256") or (manifest or {}).get("code_tree_sha256") or "")
    regrade_cache: dict[str, Any] = {}
    cache_path = Path(regrade_cache_path) if regrade_cache_path else None
    if cache_path is not None and cache_path.is_file():
        try:
            loaded = json.loads(cache_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                regrade_cache = loaded
        except (OSError, json.JSONDecodeError):
            regrade_cache = {}

    def _default_fetch_json(u: str) -> Any:
        return _http_get_json(u, token=token)

    def _default_fetch_bytes(u: str, cap: int) -> bytes:
        return _http_get_bytes(u, token=token, max_bytes=cap)

    f_json = fetch_json_override or _default_fetch_json
    f_bytes = fetch_bytes_override or _default_fetch_bytes

    all_records: list[dict[str, Any]] = []
    forks_inspected = 0
    forks_opted_in = 0
    crawl_errors: list[str] = []

    # 1. Load local baseline submissions (e.g., founding submission in upstream repo)
    if local_submissions_dir is not None and Path(local_submissions_dir).is_dir():
        sroot = Path(local_submissions_dir).resolve()
        for sp in sorted(sroot.glob("*/submission.json")):
            ver = verify_submission(sp, official_manifest=manifest, package_dir=package_dir)
            data = json.loads(sp.read_text(encoding="utf-8", errors="replace"))
            if not isinstance(data.get("coverage"), dict):
                data["coverage"] = coverage_from_community_submission(sp.parent, data)
            slug = sp.parent.name
            all_records.append({
                "source": "upstream_baseline",
                "fork_owner": upstream.split("/")[0],
                "fork_owner_id": None,
                "fork_url": f"https://github.com/{upstream}/tree/{base_branch}/community_submissions/{slug}",
                "fork_head_sha": None,
                "ci_run_url": None,
                "verification": ver,
                "data": data,
            })

    # 2. Crawl public GitHub forks (paginated, sorted by recent push)
    page = 1
    while forks_inspected < max_forks:
        per_page = min(100, max_forks - forks_inspected)
        # GitHub rejects sort=pushed (400). newest is a documented sort; ahead_by still skips untouched forks.
        url = f"https://api.github.com/repos/{upstream}/forks?sort=newest&per_page={per_page}&page={page}"
        try:
            batch = _fetch_fork_listing(
                f_json,
                url,
                attempts=fork_list_attempts,
                sleep=fork_list_sleep or time.sleep,
            )
        except (urllib.error.URLError, ForkSecurityError, ValueError, OSError) as exc:
            crawl_errors.append(f"Fork listing page {page} failed: {type(exc).__name__}")
            break
        if not isinstance(batch, list) or not batch:
            break
        for fork_meta in batch:
            if not isinstance(fork_meta, dict):
                continue
            forks_inspected += 1
            recs = evaluate_remote_fork(
                upstream, base_branch, fork_meta,
                fetch_json=f_json, fetch_bytes=f_bytes,
                official_manifest=manifest, package_dir=package_dir,
                regrade_cache=regrade_cache, grader_sha=grader_sha,
            )
            forks_opted_in += len(recs)
            all_records.extend(recs)
        if len(batch) < per_page:
            break
        page += 1

    # 3. Partition into cohorts & build Sybil-resistant aggregates
    # Ensure `_aggregate_cohort` deduplicates by `immutable_entity_id` when present
    independent_recs: list[dict[str, Any]] = []
    coi_recs: list[dict[str, Any]] = []
    quarantined_recs: list[dict[str, Any]] = []
    tier_counts: dict[str, int] = {}
    registry: list[dict[str, Any]] = []

    for rec in all_records:
        ver = rec["verification"]
        data = rec["data"]
        attr = data.get("attribution") or {}
        if attr.get("immutable_entity_id"):
            # Normalize contributor_id used by `_aggregate_cohort` to immutable numeric GitHub ID
            # while keeping display attribution intact.
            data = json.loads(json.dumps(data))
            data.setdefault("attribution", {})["contributor_id"] = attr["immutable_entity_id"]
            rec_for_agg = {**rec, "data": data}
        else:
            rec_for_agg = rec

        tier = ver["tier"]
        tier_counts[tier] = tier_counts.get(tier, 0) + 1
        if ver["quarantined"]:
            quarantined_recs.append(rec_for_agg)
        elif ver["coi_affiliated"]:
            coi_recs.append(rec_for_agg)
        else:
            independent_recs.append(rec_for_agg)

        tel_tots = (data.get("telemetry") or {}).get("totals") or {}
        doms = (data.get("work_domains") or {}).get("primary_domains") or []
        llm = data.get("llm_grader") if isinstance(data.get("llm_grader"), dict) else {}
        llm_public = {}
        if llm:
            llm_public = {
                "grader_id": llm.get("grader_id") or llm.get("model") or "",
                "model": llm.get("model") or "",
                "provider": llm.get("provider") or "",
                "version": llm.get("version") or "",
                "rubric_sha256": llm.get("rubric_sha256") or "",
                "rubric_url": llm.get("rubric_url") or "",
                "verdicts_sha256": llm.get("verdicts_sha256") or "",
                "verdicts_url": llm.get("verdicts_url") or "",
                "verdicts_count": llm.get("verdicts_count") or 0,
                "by_harness": llm.get("by_harness") or {},
                "verdicts": llm.get("verdicts") or [],
                "note": llm.get("note") or "",
            }
        display_tier = ver.get("display_tier") or (DISPLAY_EXCLUDED if ver["quarantined"] else DISPLAY_VERIFIED)
        registry.append({
            "submission_id": data.get("submission_id"),
            "submitted_utc": data.get("submitted_utc"),
            "source": rec["source"],
            "fork_url": rec["fork_url"],
            "fork_diff_url": rec.get("fork_diff_url") or data.get("fork_diff_url"),
            "fork_head_sha": rec.get("fork_head_sha"),
            "ci_run_url": rec["ci_run_url"],
            "contributor_id": attr.get("immutable_entity_id") or attr.get("contributor_id"),
            "attribution_mode": attr.get("mode"),
            "display_name": attr.get("display_name"),
            "organization": attr.get("organization"),
            "github_handle": attr.get("github_handle"),
            "tier": tier,
            "display_tier": display_tier,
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
            "model": data.get("model") or "",
            "arm_metrics": extract_registry_arm_metrics(data),
            "silent_redirects_by_model": (data.get("telemetry") or {}).get("silent_redirects_by_model") or {},
            "refusal_split": data.get("refusal_split") if isinstance(data.get("refusal_split"), dict) else None,
            "coverage_badge": (data.get("coverage") or {}).get("badge") if isinstance(data.get("coverage"), dict) else None,
            "partial_disclosure": bool((data.get("coverage") or {}).get("partial_disclosure")) if isinstance(data.get("coverage"), dict) else None,
            "coverage": data.get("coverage") if isinstance(data.get("coverage"), dict) else None,
            "index_resolution": _registry_index_resolution(data),
            "llm_grader_id": llm_public.get("grader_id") or "",
            "llm_grader": llm_public or None,
            "regrade": ver.get("regrade"),
            "scrubbed_traces_count": int((data.get("scrubbed_traces") or {}).get("count") or 0),
            "submission_sha256": str(data.get("submission_sha256") or "")[:16],
            "code_verified": ver["code_verified"],
            "errors": ver["errors"],
            "warnings": ver["warnings"],
        })

    ind_agg = _aggregate_cohort(independent_recs)
    coi_agg = _aggregate_cohort(coi_recs)

    payload: dict[str, Any] = {
        "schema": OBSERVATORY_SCHEMA,
        "site": "https://nerfaudit.com",
        "repository": f"https://github.com/{upstream}",
        "architecture": "zero_hosting_federated_github_forks",
        "generated_utc": _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tool_version": __version__,
        "fork_crawl": {
            "upstream": upstream,
            "forks_inspected": forks_inspected,
            "forks_opted_in": forks_opted_in,
            "crawl_errors": crawl_errors,
        },
        "summary": {
            "total_submissions": len(registry),
            "tier_counts": dict(sorted(tier_counts.items())),
            "independent_verified_contributors": ind_agg["unique_contributors"],
            "coi_disclosed_contributors": coi_agg["unique_contributors"],
            "quarantined_submissions": len(quarantined_recs),
            "excluded_submissions": sum(1 for row in registry if row.get("display_tier") == DISPLAY_EXCLUDED),
            "custom_harness_submissions": sum(1 for row in registry if row.get("display_tier") == DISPLAY_CUSTOM_HARNESS),
            "verified_submissions": sum(1 for row in registry if row.get("display_tier") == DISPLAY_VERIFIED),
            "display_tier_counts": {
                DISPLAY_VERIFIED: sum(1 for row in registry if row.get("display_tier") == DISPLAY_VERIFIED),
                DISPLAY_CUSTOM_HARNESS: sum(1 for row in registry if row.get("display_tier") == DISPLAY_CUSTOM_HARNESS),
                DISPLAY_EXCLUDED: sum(1 for row in registry if row.get("display_tier") == DISPLAY_EXCLUDED),
            },
        },
        "cohorts": {
            "independent_verified": ind_agg,
            "coi_disclosed": coi_agg,
            "all_non_quarantined": _aggregate_cohort(independent_recs + coi_recs),
        },
        "domain_taxonomy": WORK_DOMAIN_LABELS,
        "registry": registry,
    }

    if out_path is not None:
        op = Path(out_path).resolve()
        op.parent.mkdir(parents=True, exist_ok=True)
        payload = _retain_previous_fork_entries(payload, op)
        op.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    else:
        crawl = payload.get("fork_crawl")
        if isinstance(crawl, dict) and crawl.get("crawl_errors") and int(crawl.get("forks_inspected") or 0) == 0:
            crawl["stale"] = True
    if cache_path is not None:
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        cache_path.write_text(json.dumps(regrade_cache, indent=2) + "\n", encoding="utf-8")

    return payload
