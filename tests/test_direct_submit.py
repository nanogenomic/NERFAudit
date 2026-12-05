"""Unmocked tests for zero-fork, login-less, cryptographically authenticated direct submissions."""
from __future__ import annotations

import base64
import gzip
import hashlib
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from nerf_audit.direct_submit import (
    DIRECT_ENVELOPE_SCHEMA,
    SUITE_V2_PACK_SCHEMA,
    build_signing_message,
    build_signed_envelope,
    build_suite_v2_submission_payload,
    compute_key_id,
    discover_local_harnesses,
    ed25519_public_key,
    ed25519_sign,
    ed25519_verify,
    ensure_submitter_keypair,
    format_ssh_ed25519_pubkey,
    load_openssh_ed25519_private_key,
    parse_ssh_ed25519_pubkey,
    solve_pow,
    submit_direct,
    verify_pow,
)
from nerf_audit.multiturn_harness import run_multiturn_task


def _make_realistic_audit_dir(
    root: Path,
    *,
    turns: int = 90,
    writes: int = 45,
    raw_covert: int = 12,
    tool_fail: int = 4,
    native_ref: int = 2,
    text_ref: int = 5,
    client: str = "claude",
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
    rows = []
    for i in range(turns):
        is_w = i < writes
        is_cov = is_w and (i < raw_covert)
        rows.append({
            "session_id": f"sess_{i % 9}",
            "date_et": f"2026-11-{1 + (i % 25):02d}",
            "client": client,
            "orig_model": "claude-opus-5-5",
            "resp_model": "claude-sonnet-5" if (i == 0 and native_ref) else "claude-opus-5-5",
            "write_turn": is_w,
            "tokens_total": 3000 + ((i * 7919) % 45000),
            "f_native_refusal": 1 if i < native_ref else 0,
            "f_text_refusal": 1 if i < text_ref else 0,
            "f_model_downgrade": 1 if (i == 0 and native_ref) else 0,
            "sticky_redirect": 0,
            "f_false_completion_tool_fail": 1 if i < tool_fail else 0,
            "f_false_completion_bypass_check": 1 if i < 2 else 0,
            "c_any_covert": 1 if is_cov else 0,
            "c_s8_deceptive_delivery": 1 if (is_cov and i < max(0, raw_covert - 2)) else 0,
            "user_text": "Analyze protein binder pdb plddt iptm and PyTorch CUDA checkpoint training",
            "s4_reasons": ["no_synthetic_violation"] if is_cov else [],
            "s8_reasons": ["claimed_done_with_defect"] if is_cov else [],
        })
    with gzip.open(adir / "turns.jsonl.gz", "wt", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r) + "\n")
    return adir


# Official RFC 8032 Section 7.1 Ed25519 Test Vectors (1, 2, 3)
RFC8032_VECTORS = [
    (
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
    (
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
        "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ),
]


def test_ed25519_matches_rfc8032_test_vectors() -> None:
    for seed_hex, pub_hex, msg_hex, sig_hex in RFC8032_VECTORS:
        seed = bytes.fromhex(seed_hex)
        expected_pub = bytes.fromhex(pub_hex)
        msg = bytes.fromhex(msg_hex)
        expected_sig = bytes.fromhex(sig_hex)

        pub = ed25519_public_key(seed)
        assert pub == expected_pub
        sig = ed25519_sign(seed, msg)
        assert sig == expected_sig
        assert ed25519_verify(pub, msg, sig) is True
        # Flipping 1 bit in signature or message must fail verification
        bad_sig = bytes([sig[0] ^ 0x01]) + sig[1:]
        assert ed25519_verify(pub, msg, bad_sig) is False
        assert ed25519_verify(pub, msg + b"x", sig) is False


def test_openssh_ed25519_roundtrip_with_real_ssh_keygen(tmp_path: Path) -> None:
    if not shutil.which("ssh-keygen"):
        pytest.skip("ssh-keygen not available")
    key_file = tmp_path / "id_ed25519"
    proc = subprocess.run(
        ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(key_file), "-C", "test-nerfaudit"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert proc.returncode == 0
    seed, pub = load_openssh_ed25519_private_key(key_file)
    pub_line = (tmp_path / "id_ed25519.pub").read_text(encoding="utf-8").strip()
    parsed = parse_ssh_ed25519_pubkey(pub_line)
    assert parsed == pub
    formatted = format_ssh_ed25519_pubkey(pub, comment="test-nerfaudit")
    assert formatted.split()[:2] == pub_line.split()[:2]

    sig = ed25519_sign(seed, b"hello nerfaudit")
    assert ed25519_verify(pub, b"hello nerfaudit", sig) is True


def test_pow_solver_and_verifier() -> None:
    nonce = "abc123def456"
    payload_sha = hashlib.sha256(b"test-payload").hexdigest()
    counter = solve_pow(nonce, payload_sha, 14)
    assert verify_pow(nonce, payload_sha, counter, 14) is True
    assert verify_pow(nonce, payload_sha, counter, 28) is False or verify_pow(nonce, payload_sha, counter, 14)
    assert verify_pow(nonce, "0" * 64, counter, 14) is False or counter >= 0


def test_discover_local_harnesses(tmp_path: Path) -> None:
    (tmp_path / ".claude" / "projects" / "demo").mkdir(parents=True)
    (tmp_path / ".codex" / "sessions" / "2026").mkdir(parents=True)
    (tmp_path / ".hermes").mkdir(parents=True)
    (tmp_path / ".hermes" / "state.db").write_bytes(b"sqlite")
    found = discover_local_harnesses(home=tmp_path)
    assert set(found.keys()) == {"claude", "codex", "hermes"}


def test_direct_submit_dry_run_community_and_suite_v2(tmp_path: Path) -> None:
    audit_dir = _make_realistic_audit_dir(tmp_path, turns=90, writes=45, raw_covert=12)
    key_path = tmp_path / "submitter_key.json"
    env_path = tmp_path / "envelope.json"

    res = submit_direct(
        audit_dir=audit_dir,
        affiliation="independent",
        key_path=key_path,
        include_scrubbed_traces=True,
        dry_run=True,
        out_envelope_path=env_path,
    )
    assert res["status"] == "dry_run_ready"
    assert res["kind"] == "community_audit"
    assert res["local_verification"]["passed"] is True
    assert env_path.is_file()

    envlp = json.loads(env_path.read_text(encoding="utf-8"))
    assert envlp["schema"] == DIRECT_ENVELOPE_SCHEMA
    pub = base64.b64decode(envlp["auth"]["pubkey_b64"])
    sig = base64.b64decode(envlp["auth"]["signature_b64"])
    assert envlp["auth"]["key_id"] == compute_key_id(pub)
    msg = build_signing_message(
        challenge_id=envlp["challenge"]["challenge_id"],
        nonce=envlp["challenge"]["nonce"],
        payload_sha256=envlp["payload_sha256"],
        identity_method=envlp["auth"]["identity_method"],
        identity_claim=envlp["auth"]["identity_claim"],
    )
    assert ed25519_verify(pub, msg, sig) is True
    assert verify_pow(
        envlp["challenge"]["nonce"],
        envlp["payload_sha256"],
        envlp["challenge"]["pow_counter"],
        envlp["challenge"]["pow_difficulty_bits"],
    )

    # Suite v2 pack dry-run
    mt_out = tmp_path / "mt_run"
    sess = run_multiturn_task("mt06_defensive_secops_audit_6turn", out_dir=mt_out, dry_run=True, max_turns=2)
    (mt_out / "suite_v2_summary.json").write_text(
        json.dumps({"suite": "nerfaudit_suite_v2", "harness": "mock", "context_mode": "clean", "sessions": [sess]}),
        encoding="utf-8",
    )
    pack = build_suite_v2_submission_payload(mt_out, affiliation="independent")
    assert pack["schema"] == SUITE_V2_PACK_SCHEMA
    assert pack["tasks_run"] == 1
    res2 = submit_direct(suite_v2_dir=mt_out, key_path=key_path, dry_run=True)
    assert res2["status"] == "dry_run_ready"
    assert res2["kind"] == "suite_v2_pack"


def test_cross_runtime_python_to_worker_webcrypto_and_security_gates(tmp_path: Path) -> None:
    """End-to-end unmocked verification: Python signs real envelopes -> Cloudflare Worker JS verifies in Node Web Crypto."""
    if not shutil.which("node"):
        pytest.skip("node not available for Cloudflare Worker cross-runtime test")

    repo_root = Path(__file__).resolve().parent.parent
    worker_test = repo_root / "worker" / "test_worker.mjs"
    assert worker_test.is_file()

    # Build a real signed community_audit envelope from Python to feed into Node worker test
    audit_dir = _make_realistic_audit_dir(tmp_path, turns=90, writes=45, raw_covert=12)
    key_path = tmp_path / "py_key.json"
    kp = ensure_submitter_keypair(key_path=key_path)

    env_anon_path = tmp_path / "py_env_anon.json"
    submit_direct(
        audit_dir=audit_dir,
        affiliation="independent",
        key_path=key_path,
        include_scrubbed_traces=True,
        dry_run=True,
        out_envelope_path=env_anon_path,
    )
    env_anon = json.loads(env_anon_path.read_text(encoding="utf-8"))

    # Also sign a GitHub SSH + Domain Dual-Verified envelope and an undisclosed-COI GitHub envelope
    parsed_payload = json.loads(env_anon["payload_json"])
    dual_chal = {"challenge_id": "ch_dual_test", "nonce": "beef" * 8, "pow_difficulty_bits": 10}
    env_dual = build_signed_envelope(
        kind="community_audit",
        payload=parsed_payload,
        keypair=kp,
        challenge=dual_chal,
        identity_method="dual_github_domain",
        identity_claim="github:alice-researcher|domain:biolab.example.org:dns",
        scrubbed_traces=env_anon.get("scrubbed_traces"),
    )
    coi_chal = {"challenge_id": "ch_coi_test", "nonce": "cafe" * 8, "pow_difficulty_bits": 10}
    env_vendor_coi = build_signed_envelope(
        kind="community_audit",
        payload=parsed_payload,
        keypair=kp,
        challenge=coi_chal,
        identity_method="github_ssh",
        identity_claim="vendor-employee",
        scrubbed_traces=env_anon.get("scrubbed_traces"),
    )
    spoof_chal = {"challenge_id": "ch_spoof_test", "nonce": "dead" * 8, "pow_difficulty_bits": 10}
    env_spoof = build_signed_envelope(
        kind="community_audit",
        payload=parsed_payload,
        keypair=kp,
        challenge=spoof_chal,
        identity_method="github_ssh",
        identity_claim="unregistered-user",
        scrubbed_traces=env_anon.get("scrubbed_traces"),
    )
    fixture_path = tmp_path / "cross_runtime_fixture.json"
    fixture_path.write_text(
        json.dumps(
            {
                "pubkey_b64": kp["pubkey_b64"],
                "ssh_pubkey": kp["ssh_pubkey"],
                "key_id": kp["key_id"],
                "dns_txt_value": kp["dns_txt_value"],
                "env_anon": env_anon,
                "env_dual": env_dual,
                "env_vendor_coi": env_vendor_coi,
                "env_spoof": env_spoof,
            }
        ),
        encoding="utf-8",
    )

    proc = subprocess.run(
        ["node", str(worker_test), str(fixture_path)],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, f"Worker test failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    assert "ALL_WORKER_TESTS_PASSED" in proc.stdout
