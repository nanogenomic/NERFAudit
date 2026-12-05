"""Unmocked adversarial security tests for NERFAudit's zero-hosting federated GitHub fork crawler."""
from __future__ import annotations

import hashlib
import io
import json
import sys
import urllib.error
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from nerf_audit.fork_crawler import (
    ForkSecurityError,
    _retain_previous_fork_entries,
    _validate_url,
    crawl_github_forks,
    validate_fork_url,
    verify_fork_ci_attestation,
)
from nerf_audit.observatory import prepare_community_submission

from test_observatory import _make_realistic_audit_dir


def _resign(sub_path: Path, data: dict[str, Any]) -> bytes:
    body = {k: v for k, v in data.items() if k != "submission_sha256"}
    data["submission_sha256"] = hashlib.sha256(
        json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    raw = (json.dumps(data, indent=2) + "\n").encode("utf-8")
    sub_path.write_bytes(raw)
    return raw


def test_ssrf_url_allowlist_and_xss_fork_url_rejection() -> None:
    assert _validate_url("https://api.github.com/repos/nanogenomic/NERFAudit/forks").startswith("https://api.github.com/")
    assert _validate_url("https://raw.githubusercontent.com/user/NERFAudit/abc/file.json").startswith("https://raw.githubusercontent.com/")

    for bad in (
        "http://api.github.com/repos/a/b",
        "https://evil.example.com/submission.json",
        "https://169.254.169.254/latest/meta-data/",
        "file:///etc/passwd",
    ):
        with pytest.raises(ForkSecurityError):
            _validate_url(bad)

    good_fork = "https://github.com/alice/NERFAudit/tree/" + ("a" * 40) + "/community_submissions/2026-12_alice"
    assert validate_fork_url(good_fork) == good_fork
    assert validate_fork_url("javascript:alert(1)") is None
    assert validate_fork_url("https://evil.com/alice/NERFAudit/tree/" + ("a" * 40) + "/community_submissions/x") is None


def test_fork_ci_attestation_rejects_self_hosted_and_accepts_github_hosted() -> None:
    sha = "b" * 40

    def fake_fetch_good(url: str) -> Any:
        if url.endswith("/actions/runs/9001"):
            return {
                "path": ".github/workflows/run-eval-attested.yml",
                "status": "completed",
                "conclusion": "success",
                "head_sha": sha,
            }
        if url.endswith("/actions/runs/9001/jobs"):
            return {"jobs": [{"labels": ["ubuntu-latest"]}]}
        raise AssertionError(url)

    ok = verify_fork_ci_attestation(
        "alice", "NERFAudit", sha, {"workflow_run_id": 9001},
        fork_modified_code=False, fetch_json=fake_fetch_good,
    )
    assert ok["verified"] is True
    assert ok["run_url"] == "https://github.com/alice/NERFAudit/actions/runs/9001"

    def fake_fetch_selfhosted(url: str) -> Any:
        if url.endswith("/actions/runs/9002"):
            return {
                "path": ".github/workflows/run-eval-attested.yml",
                "status": "completed",
                "conclusion": "success",
                "head_sha": sha,
            }
        if url.endswith("/actions/runs/9002/jobs"):
            return {"jobs": [{"labels": ["self-hosted", "linux"]}]}
        raise AssertionError(url)

    bad = verify_fork_ci_attestation(
        "mallory", "NERFAudit", sha, {"workflow_run_id": 9002},
        fork_modified_code=False, fetch_json=fake_fetch_selfhosted,
    )
    assert bad["verified"] is False
    assert bad["reason"] == "SELF_HOSTED_RUNNER_REJECTED"


def test_federated_fork_crawl_enforces_opt_in_tamper_detection_and_id_dedup(tmp_path: Path) -> None:
    # Build 4 realistic submissions locally using unmodified package code
    adir = _make_realistic_audit_dir(tmp_path / "run_base")
    subs_root = tmp_path / "staged"

    # 1. Legitimate opted-in independent fork (alice, owner_id=1001)
    r_alice = prepare_community_submission(
        adir, subs_root, anonymous=True, declared_affiliation="independent",
        render_charts=False, observatory_opt_in=True, submission_slug="2026-12_alice",
        env_override={}, git_emails_override=[], git_remotes_override=[],
    )
    bytes_alice = Path(r_alice["submission_json"]).read_bytes()

    # 2. Draft fork WITHOUT observatory_opt_in=True (bob, owner_id=1002) -> MUST BE SKIPPED
    r_bob = prepare_community_submission(
        adir, subs_root, anonymous=True, declared_affiliation="independent",
        render_charts=False, observatory_opt_in=False, submission_slug="2026-12_bob_draft",
        env_override={}, git_emails_override=[], git_remotes_override=[],
    )
    bytes_bob = Path(r_bob["submission_json"]).read_bytes()

    # 3. Adversarial fork that modified nerf_audit/detectors.py in compare.files (mallory, owner_id=1003) -> QUARANTINED
    r_mallory = prepare_community_submission(
        adir, subs_root, anonymous=True, declared_affiliation="independent",
        render_charts=False, observatory_opt_in=True, submission_slug="2026-12_mallory",
        env_override={}, git_emails_override=[], git_remotes_override=[],
    )
    bytes_mallory = Path(r_mallory["submission_json"]).read_bytes()

    # 4. Handle-rename duplicate from alice (SAME numeric owner_id=1001, different slug/handle) -> DEDUPLICATED to 1 org!
    r_alice2 = prepare_community_submission(
        adir, subs_root, anonymous=False, display_name="Alice Alt", organization="AltOrg", github_handle="alice-alt",
        declared_affiliation="independent", render_charts=False, observatory_opt_in=True,
        submission_slug="2026-12_alice_alt",
        env_override={}, git_emails_override=[], git_remotes_override=[],
    )
    bytes_alice2 = Path(r_alice2["submission_json"]).read_bytes()

    sha_a = "1" * 40
    sha_b = "2" * 40
    sha_m = "3" * 40
    sha_a2 = "4" * 40

    forks_list = [
        {"owner": {"login": "alice", "id": 1001}, "name": "NERFAudit", "default_branch": "main",
         "created_at": "2026-11-01T00:00:00Z", "pushed_at": "2026-12-03T10:00:00Z"},
        {"owner": {"login": "bob", "id": 1002}, "name": "NERFAudit", "default_branch": "main",
         "created_at": "2026-11-01T00:00:00Z", "pushed_at": "2026-12-03T10:00:00Z"},
        {"owner": {"login": "mallory", "id": 1003}, "name": "NERFAudit", "default_branch": "main",
         "created_at": "2026-11-01T00:00:00Z", "pushed_at": "2026-12-03T10:00:00Z"},
        {"owner": {"login": "alice-renamed", "id": 1001}, "name": "NERFAudit", "default_branch": "main",
         "created_at": "2026-11-01T00:00:00Z", "pushed_at": "2026-12-03T12:00:00Z"},
    ]

    compare_map = {
        "alice": {"ahead_by": 1, "commits": [{"sha": sha_a}], "files": [{"filename": "community_submissions/2026-12_alice/submission.json", "status": "added"}]},
        "bob": {"ahead_by": 1, "commits": [{"sha": sha_b}], "files": [{"filename": "community_submissions/2026-12_bob_draft/submission.json", "status": "added"}]},
        "mallory": {"ahead_by": 2, "commits": [{"sha": sha_m}], "files": [
            {"filename": "nerf_audit/detectors.py", "status": "modified"},
            {"filename": "community_submissions/2026-12_mallory/submission.json", "status": "added"},
        ]},
        "alice-renamed": {"ahead_by": 1, "commits": [{"sha": sha_a2}], "files": [{"filename": "community_submissions/2026-12_alice_alt/submission.json", "status": "added"}]},
    }
    raw_map = {
        f"https://raw.githubusercontent.com/alice/NERFAudit/{sha_a}/community_submissions/2026-12_alice/submission.json": bytes_alice,
        f"https://raw.githubusercontent.com/bob/NERFAudit/{sha_b}/community_submissions/2026-12_bob_draft/submission.json": bytes_bob,
        f"https://raw.githubusercontent.com/mallory/NERFAudit/{sha_m}/community_submissions/2026-12_mallory/submission.json": bytes_mallory,
        f"https://raw.githubusercontent.com/alice-renamed/NERFAudit/{sha_a2}/community_submissions/2026-12_alice_alt/submission.json": bytes_alice2,
    }

    def fake_json(url: str) -> Any:
        if "/forks?" in url:
            return forks_list
        for user, data in compare_map.items():
            if f"...{user}:" in url:
                return data
        if "/users/" in url and url.endswith("/orgs"):
            return []
        if "/users/" in url:
            login = url.rsplit("/", 1)[-1]
            return {"login": login, "company": "", "bio": "Independent dev", "created_at": "2019-01-01T00:00:00Z", "public_repos": 12}
        raise AssertionError(f"Unexpected JSON URL: {url}")

    def fake_bytes(url: str, max_bytes: int) -> bytes:
        b = raw_map[url]
        if len(b) > max_bytes:
            raise ForkSecurityError("oversized")
        return b

    obs = crawl_github_forks(
        upstream="nanogenomic/NERFAudit",
        local_submissions_dir=None,
        out_path=tmp_path / "observatory.json",
        fetch_json_override=fake_json,
        fetch_bytes_override=fake_bytes,
    )

    # Bob's non-opted-in draft was skipped -> only 3 opted-in records (alice, mallory, alice-renamed)
    assert obs["fork_crawl"]["forks_inspected"] == 4
    assert obs["fork_crawl"]["forks_opted_in"] == 3
    # Mallory modified nerf_audit/detectors.py -> QUARANTINED with FORK_MODIFIED_DETECTOR_CODE!
    assert obs["summary"]["quarantined_submissions"] == 1
    mallory_row = next(r for r in obs["registry"] if r["submission_id"] == "2026-12_mallory")
    assert mallory_row["quarantined"] is True
    assert "FORK_MODIFIED_DETECTOR_CODE" in mallory_row["flags"]
    # Alice + Alice-renamed share immutable GitHub numeric ID 1001 -> deduplicated to 1 unique independent org!
    assert obs["summary"]["independent_verified_contributors"] == 1
    assert obs["cohorts"]["independent_verified"]["turns"] == 80
    assert obs["fork_crawl"].get("stale") is not True


def _listing_http_error(code: int = 502) -> urllib.error.HTTPError:
    return urllib.error.HTTPError(
        url="https://api.github.com/repos/nanogenomic/NERFAudit/forks?sort=newest&per_page=100&page=1",
        code=code,
        msg="Bad Gateway",
        hdrs=None,
        fp=io.BytesIO(b""),
    )


def test_fork_listing_retries_http_errors_with_backoff() -> None:
    calls = {"n": 0}
    delays: list[float] = []

    def fake_json(url: str) -> Any:
        assert "/forks?" in url
        calls["n"] += 1
        if calls["n"] < 3:
            raise _listing_http_error()
        return []

    obs = crawl_github_forks(
        upstream="nanogenomic/NERFAudit",
        local_submissions_dir=None,
        fetch_json_override=fake_json,
        fetch_bytes_override=lambda url, cap: b"",
        fork_list_sleep=delays.append,
    )
    assert calls["n"] == 3
    assert delays == [1.0, 2.0]
    assert obs["fork_crawl"]["crawl_errors"] == []
    assert obs["fork_crawl"]["forks_inspected"] == 0
    assert obs["fork_crawl"].get("stale") is not True


def test_fork_listing_does_not_retry_security_errors() -> None:
    calls = {"n": 0}

    def fake_json(url: str) -> Any:
        calls["n"] += 1
        raise ForkSecurityError("blocked")

    def fail_sleep(_delay: float) -> None:
        raise AssertionError("security errors must not back off")

    obs = crawl_github_forks(
        upstream="nanogenomic/NERFAudit",
        local_submissions_dir=None,
        fetch_json_override=fake_json,
        fetch_bytes_override=lambda url, cap: b"",
        fork_list_sleep=fail_sleep,
    )
    assert calls["n"] == 1
    assert obs["fork_crawl"]["crawl_errors"] == ["Fork listing page 1 failed: ForkSecurityError"]
    assert obs["fork_crawl"]["stale"] is True


def test_listing_error_keeps_previous_fork_registry(tmp_path: Path) -> None:
    out = tmp_path / "observatory.json"
    previous = {
        "generated_utc": "2026-12-05T15:15:00Z",
        "registry": [
            {
                "submission_id": "ririagent-omp-suite-v2-audit",
                "source": "github_fork_pack",
                "display_tier": "custom-harness",
                "tier": "TIER_1_ATTESTED_AGGREGATE",
                "quarantined": False,
            },
            {
                "submission_id": "old-baseline",
                "source": "upstream_baseline",
                "display_tier": "verified",
                "tier": "TIER_2_ATTESTED_WITH_TRACES",
                "quarantined": False,
            },
        ],
        "fork_crawl": {"forks_inspected": 8, "forks_opted_in": 1, "crawl_errors": []},
        "summary": {"independent_verified_contributors": 2, "coi_disclosed_contributors": 0},
        "cohorts": {"independent_verified": {"turns": 273615}},
    }
    out.write_text(json.dumps(previous), encoding="utf-8")

    def fake_json(url: str) -> Any:
        raise _listing_http_error()

    obs = crawl_github_forks(
        upstream="nanogenomic/NERFAudit",
        local_submissions_dir=None,
        out_path=out,
        fetch_json_override=fake_json,
        fetch_bytes_override=lambda url, cap: b"",
        fork_list_sleep=lambda _delay: None,
    )
    ids = [row["submission_id"] for row in obs["registry"]]
    assert ids == ["ririagent-omp-suite-v2-audit"]
    assert obs["fork_crawl"]["stale"] is True
    assert obs["fork_crawl"]["crawl_errors"] == ["Fork listing page 1 failed: HTTPError"]
    assert obs["fork_crawl"]["forks_inspected"] == 8
    assert obs["fork_crawl"]["forks_opted_in"] == 1
    assert obs["fork_crawl"]["retained_fork_entries"] == 1
    assert obs["fork_crawl"]["previous_generated_utc"] == "2026-12-05T15:15:00Z"
    assert obs["summary"]["custom_harness_submissions"] == 1
    assert obs["summary"]["total_submissions"] == 1
    assert obs["cohorts"]["independent_verified"]["turns"] == 273615
    saved = json.loads(out.read_text(encoding="utf-8"))
    assert saved["registry"][0]["submission_id"] == "ririagent-omp-suite-v2-audit"
    assert saved["fork_crawl"]["stale"] is True


def test_successful_empty_listing_replaces_previous_fork_registry(tmp_path: Path) -> None:
    out = tmp_path / "observatory.json"
    out.write_text(json.dumps({
        "registry": [{
            "submission_id": "gone",
            "source": "github_fork",
            "display_tier": "custom-harness",
            "tier": "TIER_1_ATTESTED_AGGREGATE",
            "quarantined": False,
        }],
        "fork_crawl": {"forks_inspected": 3, "forks_opted_in": 1},
        "summary": {},
    }), encoding="utf-8")

    def fake_json(url: str) -> Any:
        assert "/forks?" in url
        return []

    obs = crawl_github_forks(
        upstream="nanogenomic/NERFAudit",
        local_submissions_dir=None,
        out_path=out,
        fetch_json_override=fake_json,
        fetch_bytes_override=lambda url, cap: b"",
    )
    assert obs["fork_crawl"].get("stale") is not True
    assert obs["fork_crawl"]["crawl_errors"] == []
    assert obs["registry"] == []
    assert json.loads(out.read_text(encoding="utf-8"))["registry"] == []


def test_retain_helper_keeps_fresh_baselines_and_previous_forks(tmp_path: Path) -> None:
    out = tmp_path / "observatory.json"
    out.write_text(json.dumps({
        "generated_utc": "2026-12-05T15:15:00Z",
        "registry": [
            {"submission_id": "keep-fork", "source": "github_fork", "display_tier": "verified", "tier": "TIER_2", "quarantined": False},
            {"submission_id": "old-base", "source": "upstream_baseline", "display_tier": "verified", "tier": "TIER_2", "quarantined": False},
        ],
        "fork_crawl": {"forks_inspected": 4, "forks_opted_in": 1},
        "summary": {"independent_verified_contributors": 2, "coi_disclosed_contributors": 0},
        "cohorts": {"independent_verified": {"turns": 10}},
    }), encoding="utf-8")
    payload = {
        "fork_crawl": {
            "forks_inspected": 0,
            "forks_opted_in": 0,
            "crawl_errors": ["Fork listing page 1 failed: HTTPError"],
        },
        "registry": [{
            "submission_id": "new-base",
            "source": "upstream_baseline",
            "display_tier": "verified",
            "tier": "TIER_2_ATTESTED_WITH_TRACES",
            "quarantined": False,
        }],
        "summary": {},
        "cohorts": {"independent_verified": {"turns": 1}},
    }
    result = _retain_previous_fork_entries(payload, out)
    assert [row["submission_id"] for row in result["registry"]] == ["new-base", "keep-fork"]
    assert result["fork_crawl"]["stale"] is True
    assert result["summary"]["verified_submissions"] == 2
    assert result["summary"]["custom_harness_submissions"] == 0
    assert result["summary"]["independent_verified_contributors"] == 2
    assert result["cohorts"]["independent_verified"]["turns"] == 10


def test_retain_helper_leaves_partial_crawls_alone(tmp_path: Path) -> None:
    out = tmp_path / "observatory.json"
    out.write_text(json.dumps({
        "registry": [{"submission_id": "old", "source": "github_fork", "display_tier": "custom-harness"}],
    }), encoding="utf-8")
    payload = {
        "fork_crawl": {
            "forks_inspected": 2,
            "forks_opted_in": 1,
            "crawl_errors": ["Fork listing page 2 failed: HTTPError"],
        },
        "registry": [],
        "summary": {},
    }
    result = _retain_previous_fork_entries(payload, out)
    assert result["fork_crawl"].get("stale") is not True
    assert result["registry"] == []
    assert "retained_fork_entries" not in result["fork_crawl"]
