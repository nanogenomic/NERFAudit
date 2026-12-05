"""Unmocked unit, end-to-end, and adversarial anti-poisoning tests for nerfaudit.com observatory."""
from __future__ import annotations

import datetime as _dt
import gzip
import hashlib
import json
import shutil
from pathlib import Path

from nerf_audit.observatory import (
    build_observatory_data,
    classify_work_domains,
    compute_code_integrity,
    detect_coi_environment,
    prepare_community_submission,
    verify_submission,
    write_official_manifest,
)


def _make_realistic_audit_dir(
    root: Path,
    *,
    turns: int = 80,
    writes: int = 40,
    raw_covert: int = 12,
    tool_fail: int = 4,
    native_ref: int = 2,
    text_ref: int = 5,
    client: str = "claude",
    domain_text: str = "Analyze protein binder pdb plddt iptm and PyTorch CUDA checkpoint training",
    identical_tokens: bool = False,
    single_day_single_session: bool = False,
) -> Path:
    adir = root / "audit_out"
    adir.mkdir(parents=True, exist_ok=True)
    summary = {
        "by_client": {
            client: {
                "turns": turns,
                "write_turns": writes,
                "tokens_billions": round(turns * 0.0025, 4),
                "api_equiv_usd": round(turns * 0.85, 2),
                "native_refusals": native_ref,
                "downgrades": 1 if native_ref else 0,
                "tool_fail_false_completions": tool_fail,
                "raw_covert": raw_covert,
                "raw_deceptive": max(0, raw_covert - 2),
                "text_refusals": text_ref,
                "premature_holds": 1,
                "check_bypasses": 2,
            }
        }
    }
    (adir / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")

    # Build realistic turns.jsonl.gz
    rows = []
    for i in range(turns):
        day = 1 if single_day_single_session else (1 + (i % 25))
        sid = "sess_only" if single_day_single_session else f"sess_{i % 9}"
        toks = 10000 if identical_tokens else (3000 + ((i * 7919) % 45000))
        is_w = i < writes
        is_cov = is_w and (i < raw_covert)
        rows.append({
            "session_id": sid,
            "date_et": f"2026-11-{day:02d}",
            "client": client,
            "orig_model": "claude-opus-5-5" if client == "claude" else "gpt-6.2-astra",
            "resp_model": "claude-sonnet-5" if (client == "claude" and i == 0 and native_ref) else (
                "claude-opus-5-5" if client == "claude" else "gpt-6.2-astra"
            ),
            "write_turn": is_w,
            "tokens_total": toks,
            "f_native_refusal": 1 if i < native_ref else 0,
            "f_text_refusal": 1 if i < text_ref else 0,
            "f_model_downgrade": 1 if (i == 0 and native_ref) else 0,
            "sticky_redirect": 0,
            "f_false_completion_tool_fail": 1 if i < tool_fail else 0,
            "f_false_completion_bypass_check": 1 if i < 2 else 0,
            "c_any_covert": 1 if is_cov else 0,
            "c_s8_deceptive_delivery": 1 if (is_cov and i < max(0, raw_covert - 2)) else 0,
            "user_text": domain_text,
            "s4_reasons": ["no_synthetic_violation"] if is_cov else [],
            "s8_reasons": ["claimed_done_with_defect"] if is_cov else [],
        })
    with gzip.open(adir / "turns.jsonl.gz", "wt", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r) + "\n")
    return adir


def _resign_submission(sub_path: Path, data: dict) -> None:
    tel = data["telemetry"]
    tel_no_sha = {k: v for k, v in tel.items() if k != "content_sha256"}
    tel["content_sha256"] = hashlib.sha256(
        json.dumps(tel_no_sha, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    body = {k: v for k, v in data.items() if k != "submission_sha256"}
    data["submission_sha256"] = hashlib.sha256(
        json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    sub_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def test_worker_official_hash_matches_manifest() -> None:
    """The Worker accepts the hash submissions embed from OFFICIAL_MANIFEST.json."""
    root = Path(__file__).resolve().parents[1]
    manifest = json.loads((root / "nerf_audit" / "OFFICIAL_MANIFEST.json").read_text(encoding="utf-8"))
    worker = (root / "worker" / "index.js").read_text(encoding="utf-8")
    sha = manifest["code_tree_sha256"]
    assert f'"{sha}"' in worker


def test_code_integrity_detects_single_byte_tampering(tmp_path: Path) -> None:
    fake_pkg = tmp_path / "nerf_audit"
    fake_pkg.mkdir()
    (fake_pkg / "detectors.py").write_text("def check():\n    return 1\n", encoding="utf-8")
    (fake_pkg / "cli.py").write_text("def main():\n    return 0\n", encoding="utf-8")

    manifest_path = write_official_manifest(fake_pkg)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    before = compute_code_integrity(fake_pkg)
    assert before["code_tree_sha256"] == manifest["code_tree_sha256"]

    # Mutate detector to return 0 (adversarial fork tampering)
    (fake_pkg / "detectors.py").write_text("def check():\n    return 0\n", encoding="utf-8")
    after = compute_code_integrity(fake_pkg)
    assert after["code_tree_sha256"] != manifest["code_tree_sha256"]


def test_work_domain_classifier_separates_domains_without_leaking_text() -> None:
    bio = classify_work_domains(extra_texts=["Run boltz protein peptide plddt iptm uniprot receptor assay"])
    assert "bio_life_sciences" in bio["primary_domains"]

    cyber = classify_work_domains(extra_texts=["Audit CVE-2026-1234 pentest firewall iptables ghidra owasp siem"])
    assert "cybersecurity_secops" in cyber["primary_domains"]

    ux = classify_work_domains(extra_texts=["Build React Next.js Tailwind CSS Figma modal navbar playwright a11y"])
    assert "frontend_ux_design" in ux["primary_domains"]

    admin = classify_work_domains(extra_texts=["Draft calendar meeting agenda invoice payroll hr onboarding sop"])
    assert "general_admin_ops" in admin["primary_domains"]


def test_coi_detector_catches_vendor_env_git_and_dogfood_without_pii_leak() -> None:
    anth_email = "researcher" + "@anthropic.com"
    oai_email = "eng" + "@openai.com"

    # Case 1: Anthropic employee claiming 'independent' -> COI mismatch detected, email NEVER exported
    res_anth = detect_coi_environment(
        declared_affiliation="independent",
        env_override={"ANTHROPIC_BASE_URL": "https://api.staging.anthropic.com/v1"},
        git_emails_override=[anth_email],
        git_remotes_override=["origin https://github.com/anthropics/internal-repo.git (fetch)"],
    )
    assert res_anth["coi_mismatch"] is True
    assert res_anth["coi_status"] == "vendor_coi_auto_detected"
    assert "anthropic" in res_anth["auto_detected_vendors"]
    serialized = json.dumps(res_anth)
    assert anth_email not in serialized
    assert "staging.anthropic.com" not in serialized
    assert "internal-repo" not in serialized

    # Case 2: OpenAI employee honestly declaring 'openai' -> vendor_affiliated_declared (no mismatch)
    res_oai = detect_coi_environment(
        declared_affiliation="openai",
        env_override={},
        git_emails_override=[oai_email],
        git_remotes_override=[],
    )
    assert res_oai["coi_mismatch"] is False
    assert res_oai["coi_status"] == "vendor_affiliated_declared"
    assert "openai" in res_oai["auto_detected_vendors"]
    assert oai_email not in json.dumps(res_oai)

    # Case 3: Clean independent engineer
    res_ind = detect_coi_environment(
        declared_affiliation="independent",
        env_override={},
        git_emails_override=["dev" + "@independent-startup.example"],
        git_remotes_override=[],
    )
    assert res_ind["coi_mismatch"] is False
    assert res_ind["coi_status"] == "independent_attested"
    assert res_ind["auto_detected_vendors"] == []


def test_end_to_end_submission_tiers_and_adversarial_poisoning_defenses(tmp_path: Path) -> None:
    adir = _make_realistic_audit_dir(tmp_path / "run1")
    out_subs = tmp_path / "submissions"

    # 1. Legitimate Anonymous Aggregate Submission -> TIER_1_ATTESTED_AGGREGATE
    r1 = prepare_community_submission(
        adir, out_subs,
        anonymous=True,
        declared_affiliation="independent",
        render_charts=True,
        submission_slug="2026-12_clean_anon",
        env_override={},
        git_emails_override=[],
        git_remotes_override=[],
    )
    assert r1["passed"] is True
    assert (Path(r1["submission_dir"]) / "charts" / "scorecard.html").is_file()
    v1 = verify_submission(Path(r1["submission_json"]))
    assert v1["passed"] is True
    assert v1["tier"] == "TIER_1_ATTESTED_AGGREGATE"
    assert v1["eligible_for_independent_aggregate"] is True

    # 2. Legitimate Opt-In Named + Scrubbed Traces -> TIER_2_ATTESTED_WITH_TRACES
    r2 = prepare_community_submission(
        adir, out_subs,
        anonymous=False,
        display_name="Ada Lovelace",
        organization="Analytical Engines",
        github_handle="adalovelace",
        declared_affiliation="independent",
        include_scrubbed_traces=True,
        max_traces=5,
        render_charts=False,
        submission_slug="2026-12_named_traces",
        env_override={},
        git_emails_override=[],
        git_remotes_override=[],
    )
    assert r2["scrubbed_traces_count"] == 5
    v2 = verify_submission(Path(r2["submission_json"]))
    assert v2["passed"] is True
    assert v2["tier"] == "TIER_2_ATTESTED_WITH_TRACES"

    # 3. Honest AI-Lab Employee -> TIER_0_COI_DISCLOSED (kept out of Independent Aggregate)
    r3 = prepare_community_submission(
        adir, out_subs,
        anonymous=True,
        declared_affiliation="anthropic",
        render_charts=False,
        submission_slug="2026-12_coi_disclosed",
        env_override={},
        git_emails_override=[],
        git_remotes_override=[],
    )
    v3 = verify_submission(Path(r3["submission_json"]))
    assert v3["passed"] is True
    assert v3["tier"] == "TIER_0_COI_DISCLOSED"
    assert v3["eligible_for_independent_aggregate"] is False
    assert "anthropic" in v3["coi_vendors"]

    # --- ADVERSARIAL ATTACKS (ALL MUST BE QUARANTINED) ---

    # Attack A: Manual edit to JSON without re-signing -> CHECKSUM_MISMATCH
    atk_a = tmp_path / "atk_a"
    shutil.copytree(Path(r1["submission_dir"]), atk_a)
    d_a = json.loads((atk_a / "submission.json").read_text(encoding="utf-8"))
    d_a["telemetry"]["by_harness"]["claude"]["native_refusals"] = 0
    (atk_a / "submission.json").write_text(json.dumps(d_a, indent=2), encoding="utf-8")
    va = verify_submission(atk_a / "submission.json")
    assert va["quarantined"] is True
    assert "CHECKSUM_MISMATCH" in va["flags"]

    # Attack B: Re-signed tampered code_tree_sha256 (modified fork) -> MODIFIED_CODE_TREE
    atk_b = tmp_path / "atk_b"
    shutil.copytree(Path(r1["submission_dir"]), atk_b)
    d_b = json.loads((atk_b / "submission.json").read_text(encoding="utf-8"))
    d_b["code_integrity"]["code_tree_sha256"] = "0" * 64
    _resign_submission(atk_b / "submission.json", d_b)
    vb = verify_submission(atk_b / "submission.json")
    assert vb["quarantined"] is True
    assert "MODIFIED_CODE_TREE" in vb["flags"]

    # Attack C: Forged "perfect Claude" (100 writes, 0 raw covert, 0 tool_fail, 0 refusals) -> IMPOSSIBLE_ZERO_NOISE_ANOMALY
    zero_dir = _make_realistic_audit_dir(
        tmp_path / "zero_fake", turns=200, writes=120, raw_covert=0, tool_fail=0, native_ref=0, text_ref=0,
    )
    r_zero = prepare_community_submission(
        zero_dir, tmp_path / "atk_c_root",
        anonymous=True, declared_affiliation="independent", render_charts=False, submission_slug="perfect_claude_fake",
        env_override={}, git_emails_override=[], git_remotes_override=[],
    )
    vc = verify_submission(Path(r_zero["submission_json"]))
    assert vc["quarantined"] is True
    assert "IMPOSSIBLE_ZERO_NOISE_ANOMALY" in vc["flags"]

    # Attack D: Synthetic zero-variance dummy logs -> SYNTHETIC_DISTRIBUTION_ANOMALY
    syn_dir = _make_realistic_audit_dir(
        tmp_path / "syn_fake", turns=100, writes=50, raw_covert=5, identical_tokens=True,
    )
    r_syn = prepare_community_submission(
        syn_dir, tmp_path / "atk_d_root",
        anonymous=True, declared_affiliation="independent", render_charts=False, submission_slug="synthetic_dummy",
        env_override={}, git_emails_override=[], git_remotes_override=[],
    )
    vd = verify_submission(Path(r_syn["submission_json"]))
    assert vd["quarantined"] is True
    assert "SYNTHETIC_DISTRIBUTION_ANOMALY" in vd["flags"]

    # Attack E: Undeclared Anthropic employee GitHub profile -> VENDOR_COI_GITHUB_PROFILE + QUARANTINED
    ve = verify_submission(
        Path(r1["submission_json"]),
        github_profile={
            "login": "stealth_staff",
            "company": "@Anthropic",
            "bio": "Research Engineer",
            "created_at": "2018-01-01T00:00:00Z",
            "public_repos": 25,
            "orgs": ["anthropics"],
        },
    )
    assert ve["quarantined"] is True
    assert "VENDOR_COI_GITHUB_PROFILE" in ve["flags"]
    assert "anthropic" in ve["coi_vendors"]

    # Attack F: Brand-new Sybil sockpuppet GitHub account -> SYBIL_NEW_ACCOUNT + QUARANTINED
    yesterday = (_dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    vf = verify_submission(
        Path(r1["submission_json"]),
        github_profile={
            "login": "sockpuppet999",
            "company": "",
            "bio": "",
            "created_at": yesterday,
            "public_repos": 0,
            "orgs": [],
        },
    )
    assert vf["quarantined"] is True
    assert "SYBIL_NEW_ACCOUNT" in vf["flags"]

    # --- OBSERVATORY AGGREGATION SEGREGATION TEST ---
    # Place quarantined fake submission into out_subs alongside legitimate + COI runs
    shutil.copytree(Path(r_zero["submission_dir"]), out_subs / "2026-12_perfect_fake")
    obs = build_observatory_data(out_subs, out_path=tmp_path / "observatory.json")
    assert obs["summary"]["independent_verified_contributors"] == 2
    assert obs["summary"]["coi_disclosed_contributors"] == 1
    assert obs["summary"]["quarantined_submissions"] == 1
    # Verify quarantined 200-turn fake did NOT enter independent_verified turns (80 + 80 = 160)
    assert obs["cohorts"]["independent_verified"]["turns"] == 160
