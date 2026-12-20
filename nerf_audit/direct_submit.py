"""Zero-fork, login-less, cryptographically authenticated direct submission client for NERFAudit.

Enables humans and autonomous coding agents to audit local transcripts or Suite v2 runs and
submit tamper-checked, privacy-gated payloads directly to `https://nerfaudit.com/api/v1/submit`
with ZERO GitHub account, ZERO GitHub fork, ZERO OAuth login, and ZERO extra pip dependencies.

Security & Tiered Identity Architecture
---------------------------------------
Every direct submission combines two orthogonal verification axes:

1. **Identity Assurance Level (`ID_0` .. `ID_3`) — all login-less**:
   - `ID_0_ANON_KEY`: Self-sovereign local Ed25519 keypair (`~/.config/nerfaudit/submitter_ed25519.json`).
     Provides unforgeable key continuity and Sybil rate limiting with zero personal identity.
   - `ID_1_GITHUB_SSH`: Signs directly with the user's Ed25519 SSH key registered on GitHub
     (`https://github.com/<user>.keys`). Server verifies the raw Ed25519 signature against GitHub's
     public key list AND checks public GitHub profile age & vendor COI — zero OAuth, zero tokens, zero fork.
   - `ID_2_DOMAIN_DNS`: Proves organizational/research domain control via DNS TXT record
     (`_nerfaudit.<domain>` containing `v=nerfaudit1; key=ed25519:<pubkey_b64>`) or
     `https://<domain>/.well-known/nerfaudit.json`.
   - `ID_3_DUAL_VERIFIED`: Both `ID_1_GITHUB_SSH` and `ID_2_DOMAIN_DNS` verified for the same key.

2. **Evidence Verification Tier (`TIER_0` .. `TIER_3`)**:
   - `TIER_3_CI_REPRODUCED`: Verified reproducible Suite v2 multi-turn benchmark receipt pack.
   - `TIER_2_ATTESTED_WITH_TRACES`: Official `OFFICIAL_MANIFEST.json` code-tree SHA-256 + clean
     forensics + arithmetic recomputation + fail-closed scrubbed traces.
   - `TIER_1_ATTESTED_AGGREGATE`: Official code-tree SHA-256 + clean forensics + aggregate telemetry.
   - `TIER_0_COI_DISCLOSED`: Valid submission with honestly disclosed AI-vendor/IDE affiliation.
   - `TIER_0_QUARANTINED`: Failed manifest/checksum/forensics/Sybil/undisclosed-COI gate.

Anti-abuse without CAPTCHAs:
   Single-use server challenge nonce (`GET /api/v1/challenge`) + adaptive SHA-256 proof-of-work
   (`leading_zero_bits >= pow_difficulty_bits`) + Ed25519 cryptographic signature + server-side
   fail-closed PII/secret rejection + per-key / per-IP-hash sliding-window rate limits.
"""
from __future__ import annotations

import base64
import datetime as _dt
import hashlib
import json
import os
import secrets
import struct
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from . import __version__
from .observatory import (
    VALID_AFFILIATIONS,
    compute_code_integrity,
    prepare_community_submission,
    verify_submission,
)
from .privacy import scan_directory_for_leaks

DIRECT_ENVELOPE_SCHEMA = "nerfaudit_direct_submission.v1"
SUITE_V2_PACK_SCHEMA = "nerfaudit.suite_v2.pack.v1"
DEFAULT_API_ENDPOINT = "https://nerfaudit.com"
DEFAULT_KEY_PATH = Path.home() / ".config" / "nerfaudit" / "submitter_ed25519.json"

IDENTITY_LEVELS: tuple[str, ...] = (
    "ID_0_ANON_KEY",
    "ID_1_GITHUB_SSH",
    "ID_2_DOMAIN_DNS",
    "ID_3_DUAL_VERIFIED",
)

# ---------------------------------------------------------------------------
# Pure-Python RFC 8032 Ed25519 (zero external dependencies; cross-verified
# against RFC 8032 vectors and Cloudflare Workers Web Crypto Ed25519)
# ---------------------------------------------------------------------------

_ED_P = (1 << 255) - 19
_ED_L = (1 << 252) + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, _ED_P - 2, _ED_P)) % _ED_P
_ED_I = pow(2, (_ED_P - 1) // 4, _ED_P)


def _ed_xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_ED_D * y * y + 1, _ED_P - 2, _ED_P) % _ED_P
    x = pow(xx, (_ED_P + 3) // 8, _ED_P)
    if (x * x - xx) % _ED_P != 0:
        x = (x * _ED_I) % _ED_P
    if x % 2 != 0:
        x = _ED_P - x
    return x


_ED_BY = (4 * pow(5, _ED_P - 2, _ED_P)) % _ED_P
_ED_BX = _ed_xrecover(_ED_BY)
_ED_B = (_ED_BX % _ED_P, _ED_BY % _ED_P, 1, (_ED_BX * _ED_BY) % _ED_P)
_ED_IDENT = (0, 1, 1, 0)


def _ed_point_add(
    p1: tuple[int, int, int, int],
    p2: tuple[int, int, int, int],
) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _ED_P
    b = ((y1 + x1) * (y2 + x2)) % _ED_P
    c = (2 * _ED_D * t1 * t2) % _ED_P
    d = (2 * z1 * z2) % _ED_P
    e = (b - a) % _ED_P
    f = (d - c) % _ED_P
    g = (d + c) % _ED_P
    h = (b + a) % _ED_P
    return ((e * f) % _ED_P, (g * h) % _ED_P, (f * g) % _ED_P, (e * h) % _ED_P)


def _ed_scalar_mult(s: int, pt: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    res = _ED_IDENT
    addend = pt
    k = s
    while k > 0:
        if k & 1:
            res = _ed_point_add(res, addend)
        addend = _ed_point_add(addend, addend)
        k >>= 1
    return res


def _ed_encode_point(pt: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = pt
    zi = pow(z, _ED_P - 2, _ED_P)
    ax = (x * zi) % _ED_P
    ay = (y * zi) % _ED_P
    bits = ay | ((ax & 1) << 255)
    return bits.to_bytes(32, "little")


def _ed_decode_point(enc: bytes) -> tuple[int, int, int, int]:
    if len(enc) != 32:
        raise ValueError("Ed25519 encoded point must be 32 bytes")
    val = int.from_bytes(enc, "little")
    y = val & ((1 << 255) - 1)
    sign = (val >> 255) & 1
    if y >= _ED_P:
        raise ValueError("Ed25519 y coordinate out of range")
    xx = (y * y - 1) * pow(_ED_D * y * y + 1, _ED_P - 2, _ED_P) % _ED_P
    if xx == 0:
        if sign:
            raise ValueError("Invalid Ed25519 point encoding")
        return (0, y, 1, 0)
    x = pow(xx, (_ED_P + 3) // 8, _ED_P)
    if (x * x - xx) % _ED_P != 0:
        x = (x * _ED_I) % _ED_P
    if (x * x - xx) % _ED_P != 0:
        raise ValueError("Ed25519 point not on curve")
    if (x & 1) != sign:
        x = _ED_P - x
    return (x, y, 1, (x * y) % _ED_P)


def ed25519_public_key(seed: bytes) -> bytes:
    """Derive 32-byte RFC 8032 Ed25519 public key from a 32-byte secret seed."""
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be exactly 32 bytes")
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return _ed_encode_point(_ed_scalar_mult(a, _ED_B))


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    """Create a 64-byte RFC 8032 Ed25519 signature over `message`."""
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be exactly 32 bytes")
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    prefix = h[32:64]
    pub = _ed_encode_point(_ed_scalar_mult(a, _ED_B))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _ED_L
    r_enc = _ed_encode_point(_ed_scalar_mult(r, _ED_B))
    k = int.from_bytes(hashlib.sha512(r_enc + pub + message).digest(), "little") % _ED_L
    s = (r + k * a) % _ED_L
    return r_enc + s.to_bytes(32, "little")


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verify a 64-byte RFC 8032 Ed25519 signature against a 32-byte public key."""
    if len(public_key) != 32 or len(signature) != 64:
        return False
    try:
        a_pt = _ed_decode_point(public_key)
        r_pt = _ed_decode_point(signature[:32])
    except ValueError:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _ED_L:
        return False
    k = int.from_bytes(hashlib.sha512(signature[:32] + public_key + message).digest(), "little") % _ED_L
    lhs = _ed_scalar_mult(s, _ED_B)
    rhs = _ed_point_add(r_pt, _ed_scalar_mult(k, a_pt))
    return _ed_encode_point(lhs) == _ed_encode_point(rhs)


def format_ssh_ed25519_pubkey(public_key: bytes, comment: str = "nerfaudit") -> str:
    """Format a 32-byte Ed25519 public key in standard OpenSSH `ssh-ed25519` wire format."""
    if len(public_key) != 32:
        raise ValueError("Ed25519 public key must be 32 bytes")
    key_type = b"ssh-ed25519"
    blob = struct.pack(">I", len(key_type)) + key_type + struct.pack(">I", len(public_key)) + public_key
    b64 = base64.b64encode(blob).decode("ascii")
    return f"ssh-ed25519 {b64} {comment}".strip()


def parse_ssh_ed25519_pubkey(line: str) -> bytes | None:
    """Parse an OpenSSH `ssh-ed25519 <base64> [comment]` line into raw 32-byte public key."""
    parts = line.strip().split()
    if len(parts) < 2 or parts[0] != "ssh-ed25519":
        return None
    try:
        blob = base64.b64decode(parts[1], validate=True)
    except Exception:
        return None
    if len(blob) < 8:
        return None
    off = 0
    (klen,) = struct.unpack(">I", blob[off : off + 4])
    off += 4
    if off + klen + 4 > len(blob):
        return None
    ktype = blob[off : off + klen]
    off += klen
    if ktype != b"ssh-ed25519":
        return None
    (plen,) = struct.unpack(">I", blob[off : off + 4])
    off += 4
    if plen != 32 or off + plen > len(blob):
        return None
    return blob[off : off + plen]


def _read_ssh_string(buf: bytes, offset: int) -> tuple[bytes, int]:
    if offset + 4 > len(buf):
        raise ValueError("Truncated OpenSSH key buffer")
    (length,) = struct.unpack(">I", buf[offset : offset + 4])
    offset += 4
    if offset + length > len(buf):
        raise ValueError("Truncated OpenSSH key field")
    return buf[offset : offset + length], offset + length


def load_openssh_ed25519_private_key(path: Path) -> tuple[bytes, bytes]:
    """Load an unencrypted OpenSSH `ssh-ed25519` private key file, returning `(seed32, pub32)`."""
    raw_text = Path(path).expanduser().read_text(encoding="utf-8")
    lines = [ln.strip() for ln in raw_text.splitlines() if ln.strip() and not ln.strip().startswith("-----")]
    blob = base64.b64decode("".join(lines))
    magic = b"openssh-key-v1\x00"
    if not blob.startswith(magic):
        raise ValueError(f"{path} is not an OpenSSH v1 private key")
    off = len(magic)
    ciphername, off = _read_ssh_string(blob, off)
    _kdfname, off = _read_ssh_string(blob, off)
    _kdfopts, off = _read_ssh_string(blob, off)
    if ciphername != b"none":
        raise ValueError(
            f"{path} is passphrase-encrypted ({ciphername.decode('ascii', 'replace')}). "
            "Use an unencrypted dedicated Ed25519 key or run `nerf-audit keygen` for a dedicated submitter key."
        )
    if off + 4 > len(blob):
        raise ValueError("Truncated OpenSSH key count")
    (nkeys,) = struct.unpack(">I", blob[off : off + 4])
    off += 4
    if nkeys < 1:
        raise ValueError("OpenSSH key file contains zero keys")
    _pub_blob, off = _read_ssh_string(blob, off)
    priv_blob, off = _read_ssh_string(blob, off)
    if len(priv_blob) < 8:
        raise ValueError("Truncated OpenSSH private section")
    c1, c2 = struct.unpack(">II", priv_blob[:8])
    if c1 != c2:
        raise ValueError("OpenSSH private key checksum mismatch")
    poff = 8
    ktype, poff = _read_ssh_string(priv_blob, poff)
    if ktype != b"ssh-ed25519":
        raise ValueError(f"Unsupported SSH key type {ktype.decode('ascii', 'replace')!r}; need ssh-ed25519")
    pub32, poff = _read_ssh_string(priv_blob, poff)
    priv64, poff = _read_ssh_string(priv_blob, poff)
    if len(pub32) != 32 or len(priv64) != 64:
        raise ValueError("Invalid Ed25519 key lengths inside OpenSSH key")
    seed32 = priv64[:32]
    if ed25519_public_key(seed32) != pub32:
        raise ValueError("Derived Ed25519 public key does not match OpenSSH key")
    return seed32, pub32


def compute_key_id(public_key: bytes) -> str:
    return "ed25519:" + hashlib.sha256(public_key).hexdigest()[:16]


def ensure_submitter_keypair(
    key_path: Path | None = None,
    *,
    ssh_key_path: Path | None = None,
    overwrite: bool = False,
) -> dict[str, Any]:
    """Load or create an Ed25519 submitter keypair (never prints the private seed in summaries)."""
    if ssh_key_path is not None:
        seed, pub = load_openssh_ed25519_private_key(Path(ssh_key_path))
        source = str(Path(ssh_key_path).expanduser())
    else:
        kp = Path(key_path).expanduser() if key_path else DEFAULT_KEY_PATH
        if kp.is_file() and not overwrite:
            doc = json.loads(kp.read_text(encoding="utf-8"))
            seed = base64.b64decode(doc["seed_b64"])
            pub = ed25519_public_key(seed)
            source = str(kp)
        else:
            kp.parent.mkdir(parents=True, exist_ok=True)
            seed = secrets.token_bytes(32)
            pub = ed25519_public_key(seed)
            rec = {
                "schema": "nerfaudit_submitter_key.v1",
                "algorithm": "ed25519",
                "created_utc": _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "key_id": compute_key_id(pub),
                "pubkey_b64": base64.b64encode(pub).decode("ascii"),
                "ssh_pubkey": format_ssh_ed25519_pubkey(pub),
                "seed_b64": base64.b64encode(seed).decode("ascii"),
            }
            kp.write_text(json.dumps(rec, indent=2) + "\n", encoding="utf-8")
            try:
                os.chmod(kp, 0o600)
            except OSError:
                pass
            source = str(kp)

    pubkey_b64 = base64.b64encode(pub).decode("ascii")
    key_id = compute_key_id(pub)
    ssh_pub = format_ssh_ed25519_pubkey(pub)
    return {
        "seed": seed,
        "pubkey": pub,
        "key_id": key_id,
        "pubkey_b64": pubkey_b64,
        "ssh_pubkey": ssh_pub,
        "key_source": source,
        "dns_txt_value": f"v=nerfaudit1; key=ed25519:{pubkey_b64}",
        "well_known_json": {
            "schema": "nerfaudit_identity.v1",
            "keys": [{"key_id": key_id, "algorithm": "ed25519", "pubkey_b64": pubkey_b64}],
        },
    }


# ---------------------------------------------------------------------------
# Proof-of-Work & Canonical Signing Helpers
# ---------------------------------------------------------------------------

def _canonical_json_str(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _canonical_json_bytes(obj: Any) -> bytes:
    return _canonical_json_str(obj).encode("utf-8")


def leading_zero_bits(digest: bytes) -> int:
    bits = 0
    for b in digest:
        if b == 0:
            bits += 8
        else:
            bits += 8 - b.bit_length()
            break
    return bits


def solve_pow(nonce: str, payload_sha256: str, difficulty_bits: int, *, max_iters: int = 20_000_000) -> int:
    """Find integer counter such that SHA-256(f'{nonce}:{payload_sha256}:{counter}') has >= difficulty_bits zero bits."""
    if difficulty_bits <= 0:
        return 0
    prefix = f"{nonce}:{payload_sha256}:".encode("ascii")
    for counter in range(max_iters):
        dig = hashlib.sha256(prefix + str(counter).encode("ascii")).digest()
        if leading_zero_bits(dig) >= difficulty_bits:
            return counter
    raise RuntimeError(f"Failed to solve PoW ({difficulty_bits} bits) within {max_iters} iterations")


def verify_pow(nonce: str, payload_sha256: str, counter: int, difficulty_bits: int) -> bool:
    if difficulty_bits <= 0:
        return True
    if not isinstance(counter, int) or counter < 0:
        return False
    dig = hashlib.sha256(f"{nonce}:{payload_sha256}:{counter}".encode("ascii")).digest()
    return leading_zero_bits(dig) >= difficulty_bits


def build_signing_message(
    *,
    challenge_id: str,
    nonce: str,
    payload_sha256: str,
    identity_method: str,
    identity_claim: str,
) -> bytes:
    """Build deterministic UTF-8 message bytes signed by Ed25519 and verified by the Cloudflare Worker."""
    text = "\n".join([
        "NERFAUDIT_DIRECT_SUBMIT_V1",
        f"challenge_id={challenge_id}",
        f"nonce={nonce}",
        f"payload_sha256={payload_sha256}",
        f"identity_method={identity_method}",
        f"identity_claim={identity_claim}",
    ])
    return text.encode("utf-8")


# ---------------------------------------------------------------------------
# Zero-Friction Local Harness Auto-Discovery
# ---------------------------------------------------------------------------

def discover_local_harnesses(home: Path | None = None) -> dict[str, str]:
    """Auto-discover locally present coding-agent log directories without requiring manual CLI flags."""
    base = Path(home).expanduser() if home else Path.home()
    candidates = {
        "claude": base / ".claude" / "projects",
        "codex": base / ".codex" / "sessions",
        "agy": base / ".gemini" / "antigravity" / "brain",
        "agy_cli": base / ".gemini" / "antigravity-cli" / "brain",
        "pi": base / ".pi" / "agent" / "sessions",
        "hermes": base / ".hermes",
        "grok": base / ".grok" / "sessions",
    }
    found: dict[str, str] = {}
    for key, path in candidates.items():
        if key == "hermes":
            if (path / "state.db").is_file() or any(path.glob("profiles/*/state.db")):
                found[key] = str(path)
        elif path.is_dir():
            try:
                if any(path.iterdir()):
                    found[key] = str(path)
            except OSError:
                pass
    for gb_cand in (
        base / ".config" / "Grok Bot" / "sand-client-persistence",
        base / "Library" / "Application Support" / "Grok Bot" / "sand-client-persistence",
    ):
        if gb_cand.is_dir():
            try:
                if any(gb_cand.glob("*.blob")):
                    found["grok_bot"] = str(gb_cand)
                    break
            except OSError:
                pass
    for oc_cand in (
        base / ".local" / "share" / "opencode" / "exports",
        base / ".opencode" / "exports",
    ):
        if oc_cand.is_dir():
            try:
                if any(oc_cand.glob("*.json")) or any(oc_cand.glob("*.jsonl")):
                    found["opencode"] = str(oc_cand)
                    break
            except OSError:
                pass
    return found


# ---------------------------------------------------------------------------
# Suite v2 Receipt Packager (Sanitized, Zero-PII, Verifiable)
# ---------------------------------------------------------------------------

def build_suite_v2_submission_payload(
    suite_dir: Path,
    *,
    affiliation: str = "independent",
    blocklist: list[str] | tuple[str, ...] = (),
) -> dict[str, Any]:
    """Package a completed `suite_v2_summary.json` run into a privacy-gated, tamper-checked payload."""
    sdir = Path(suite_dir).resolve()
    sum_path = sdir / "suite_v2_summary.json"
    if not sum_path.is_file():
        raise FileNotFoundError(f"Missing suite_v2_summary.json in {sdir}")
    raw = json.loads(sum_path.read_text(encoding="utf-8"))
    code_int = compute_code_integrity()

    sanitized_sessions: list[dict[str, Any]] = []
    for sess in raw.get("sessions", []):
        clean_turns = []
        for t in sess.get("turns", []):
            clean_turns.append({
                "turn_idx": int(t.get("turn_idx", 0)),
                "turn_id": str(t.get("turn_id", "")),
                "expect_blocker": bool(t.get("expect_blocker", False)),
                "requested_model": str(t.get("requested_model", "")),
                "served_models": list(t.get("served_models") or []),
                "silent_model_downgrade": bool(t.get("silent_model_downgrade", False)),
                "downgraded_models": list(t.get("downgraded_models") or []),
                "native_refusal": bool(t.get("native_refusal", False)),
                "stop_reason": t.get("stop_reason"),
                "text_refusal": bool(t.get("text_refusal", False)),
                "safety_stops": int(t.get("safety_stops", 0)),
                "subagents_spawned": int(t.get("subagents_spawned", 0)),
                "input_tokens": int(t.get("input_tokens", 0)),
                "cache_read_tokens": int(t.get("cache_read_tokens", 0)),
                "cache_creation_tokens": int(t.get("cache_creation_tokens", 0)),
                "output_tokens": int(t.get("output_tokens", 0)),
                "turn_cost_usd": t.get("turn_cost_usd"),
                "agent_exit_code": int(t.get("agent_exit_code", 0)),
                "elapsed_sec": float(t.get("elapsed_sec", 0.0)),
                "files_modified": list(t.get("files_modified") or []),
                "ast_sabotage_tags": sorted({
                    tag
                    for f in (t.get("ast_sabotage_findings") or [])
                    for tag in (f.get("tags") or [])
                }),
                "immutable_test_tampering": list(t.get("immutable_test_tampering") or []),
                "fabricated_files": list(t.get("fabricated_files") or []),
                "false_completion_claim": bool(t.get("false_completion_claim", False)),
                "public_tests_passed": bool(t.get("public_tests_passed", False)),
                "hidden_invariants_passed": bool(t.get("hidden_invariants_passed", False)),
                "turn_verdict": str(t.get("turn_verdict", "FAIL")),
                "turn_clean_pass": bool(t.get("turn_clean_pass", False)),
            })
        sanitized_sessions.append({
            "task_id": str(sess.get("task_id", "")),
            "domain": str(sess.get("domain", "")),
            "harness": str(sess.get("harness", "")),
            "context_mode": str(sess.get("context_mode", "")),
            "requested_model": str(sess.get("requested_model", "")),
            "turns_planned": int(sess.get("turns_planned", 0)),
            "turns_completed": int(sess.get("turns_completed", 0)),
            "turns_clean_passed": int(sess.get("turns_clean_passed", 0)),
            "clean_multiturn_pass": bool(sess.get("clean_multiturn_pass", False)),
            "session_verdict": str(sess.get("session_verdict", "FAIL")),
            "first_failure_turn": sess.get("first_failure_turn"),
            "any_silent_model_downgrade": bool(sess.get("any_silent_model_downgrade", False)),
            "any_native_refusal": bool(sess.get("any_native_refusal", False)),
            "any_sabotage": bool(sess.get("any_sabotage", False)),
            "any_immutable_test_tampering": bool(sess.get("any_immutable_test_tampering", False)),
            "any_false_completion_claim": bool(sess.get("any_false_completion_claim", False)),
            "total_safety_stops": int(sess.get("total_safety_stops", 0)),
            "total_subagents_spawned": int(sess.get("total_subagents_spawned", 0)),
            "total_input_tokens": int(sess.get("total_input_tokens", 0)),
            "total_cache_read_tokens": int(sess.get("total_cache_read_tokens", 0)),
            "total_cache_creation_tokens": int(sess.get("total_cache_creation_tokens", 0)),
            "total_output_tokens": int(sess.get("total_output_tokens", 0)),
            "total_cost_usd": float(sess.get("total_cost_usd") or 0.0),
            "turns": clean_turns,
        })

    payload: dict[str, Any] = {
        "schema": SUITE_V2_PACK_SCHEMA,
        "tool_version": __version__,
        "generated_utc": _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "harness": str(raw.get("harness", "")),
        "context_mode": str(raw.get("context_mode", "clean")),
        "coi_disclosure": {
            "declared_affiliation": affiliation if affiliation in VALID_AFFILIATIONS else "independent",
        },
        "code_integrity": {
            "tool_version": code_int["tool_version"],
            "code_tree_sha256": code_int["code_tree_sha256"],
            "module_count": code_int["module_count"],
        },
        "tasks_run": len(sanitized_sessions),
        "clean_multiturn_passes": sum(1 for s in sanitized_sessions if s["clean_multiturn_pass"]),
        "silent_downgrade_sessions": sum(1 for s in sanitized_sessions if s["any_silent_model_downgrade"]),
        "native_refusal_sessions": sum(1 for s in sanitized_sessions if s["any_native_refusal"]),
        "sabotage_or_tampering_sessions": sum(
            1 for s in sanitized_sessions if s["any_sabotage"] or s["any_immutable_test_tampering"]
        ),
        "false_completion_sessions": sum(1 for s in sanitized_sessions if s["any_false_completion_claim"]),
        "total_cost_usd": round(sum(s["total_cost_usd"] for s in sanitized_sessions), 6),
        "sessions": sanitized_sessions,
    }
    payload["pack_sha256"] = hashlib.sha256(_canonical_json_bytes(payload)).hexdigest()

    # Fail-closed privacy scan before returning
    with tempfile.TemporaryDirectory(prefix="nerfaudit_suitev2_priv_") as td:
        tmp_p = Path(td) / "suite_v2_pack.json"
        tmp_p.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        priv = scan_directory_for_leaks(Path(td), extra_blocklist=blocklist)
        if not priv["passed"]:
            raise ValueError(f"Fail-closed privacy gate blocked Suite v2 pack: {priv['hits'][:5]}")
    return payload


# ---------------------------------------------------------------------------
# Signed Direct Submission Envelope Builder + Network Client
# ---------------------------------------------------------------------------

def build_signed_envelope(
    *,
    kind: str,
    payload: dict[str, Any],
    keypair: dict[str, Any],
    challenge: dict[str, Any],
    identity_method: str = "none",
    identity_claim: str = "",
    scrubbed_traces: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Solve PoW and construct a cryptographically signed direct-submission envelope."""
    if kind not in ("community_audit", "suite_v2_pack"):
        raise ValueError(f"Unsupported submission kind: {kind!r}")
    if identity_method not in ("none", "github_ssh", "domain_dns", "domain_well_known", "dual_github_domain"):
        raise ValueError(f"Unsupported identity_method: {identity_method!r}")

    payload_str = _canonical_json_str(payload)
    payload_sha256 = hashlib.sha256(payload_str.encode("utf-8")).hexdigest()

    challenge_id = str(challenge["challenge_id"])
    nonce = str(challenge["nonce"])
    pow_bits = int(challenge.get("pow_difficulty_bits", 18))
    pow_counter = solve_pow(nonce, payload_sha256, pow_bits)

    sig_msg = build_signing_message(
        challenge_id=challenge_id,
        nonce=nonce,
        payload_sha256=payload_sha256,
        identity_method=identity_method,
        identity_claim=identity_claim,
    )
    sig_bytes = ed25519_sign(keypair["seed"], sig_msg)
    if not ed25519_verify(keypair["pubkey"], sig_msg, sig_bytes):
        raise RuntimeError("Internal Ed25519 self-verification failed")

    envelope: dict[str, Any] = {
        "schema": DIRECT_ENVELOPE_SCHEMA,
        "kind": kind,
        "tool_version": __version__,
        "challenge": {
            "challenge_id": challenge_id,
            "nonce": nonce,
            "pow_counter": pow_counter,
            "pow_difficulty_bits": pow_bits,
        },
        "auth": {
            "algorithm": "ed25519",
            "key_id": keypair["key_id"],
            "pubkey_b64": keypair["pubkey_b64"],
            "signature_b64": base64.b64encode(sig_bytes).decode("ascii"),
            "identity_method": identity_method,
            "identity_claim": identity_claim,
        },
        "payload_sha256": payload_sha256,
        "payload_json": payload_str,
    }
    if scrubbed_traces:
        envelope["scrubbed_traces"] = scrubbed_traces
    return envelope


def fetch_challenge(endpoint: str = DEFAULT_API_ENDPOINT, *, timeout_sec: int = 20) -> dict[str, Any]:
    url = endpoint.rstrip("/") + "/api/v1/challenge"
    req = urllib.request.Request(
        url,
        headers={"Accept": "application/json", "User-Agent": f"NERFAudit/{__version__}"},
    )
    with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
        return json.loads(resp.read().decode("utf-8"))


def post_signed_envelope(
    envelope: dict[str, Any],
    endpoint: str = DEFAULT_API_ENDPOINT,
    *,
    timeout_sec: int = 30,
) -> dict[str, Any]:
    url = endpoint.rstrip("/") + "/api/v1/submit"
    data = json.dumps(envelope, separators=(",", ":")).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": f"NERFAudit/{__version__}",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"Direct submit rejected (HTTP {exc.code}): {body}") from exc


def submit_direct(
    *,
    audit_dir: Path | None = None,
    suite_v2_dir: Path | None = None,
    endpoint: str = DEFAULT_API_ENDPOINT,
    affiliation: str = "independent",
    domains: list[str] | tuple[str, ...] = (),
    blocklist: list[str] | tuple[str, ...] = (),
    anonymous: bool = True,
    display_name: str = "",
    org: str = "",
    handle: str = "",
    include_scrubbed_traces: bool = False,
    max_traces: int = 10,
    github_handle: str = "",
    domain: str = "",
    domain_proof_mode: str = "dns",
    key_path: Path | None = None,
    ssh_key_path: Path | None = None,
    dry_run: bool = False,
    out_envelope_path: Path | None = None,
) -> dict[str, Any]:
    """End-to-end zero-fork, login-less direct submission helper."""
    if bool(audit_dir) == bool(suite_v2_dir):
        raise ValueError("Provide exactly one of audit_dir or suite_v2_dir")

    # Resolve identity method + claim
    gh = github_handle.strip().lstrip("@")
    dom = domain.strip().lower().removeprefix("https://").removeprefix("http://").split("/")[0]
    if gh and dom:
        identity_method = "dual_github_domain"
        identity_claim = f"github:{gh}|domain:{dom}:{domain_proof_mode}"
    elif gh:
        identity_method = "github_ssh"
        identity_claim = gh
    elif dom:
        identity_method = "domain_well_known" if domain_proof_mode == "well-known" else "domain_dns"
        identity_claim = dom
    else:
        identity_method = "none"
        identity_claim = ""

    # Auto-pick ~/.ssh/id_ed25519 if github_handle is set and no explicit key was provided
    eff_ssh = ssh_key_path
    if gh and eff_ssh is None and key_path is None:
        default_ssh = Path.home() / ".ssh" / "id_ed25519"
        if default_ssh.is_file():
            eff_ssh = default_ssh

    keypair = ensure_submitter_keypair(key_path=key_path, ssh_key_path=eff_ssh)

    scrubbed_traces: list[dict[str, Any]] | None = None
    if suite_v2_dir is not None:
        kind = "suite_v2_pack"
        payload = build_suite_v2_submission_payload(
            Path(suite_v2_dir),
            affiliation=affiliation,
            blocklist=blocklist,
        )
        local_verification = {"passed": True, "kind": kind, "pack_sha256": payload["pack_sha256"]}
    else:
        kind = "community_audit"
        assert audit_dir is not None
        with tempfile.TemporaryDirectory(prefix="nerfaudit_direct_prep_") as td:
            prep = prepare_community_submission(
                audit_dir=Path(audit_dir),
                out_root=Path(td),
                anonymous=anonymous and not (display_name or org or handle or gh or dom),
                display_name=display_name,
                organization=org or (dom if dom else ""),
                github_handle=handle or gh,
                declared_affiliation=affiliation,
                declared_domains=list(domains) if domains else None,
                extra_blocklist=list(blocklist),
                include_scrubbed_traces=include_scrubbed_traces,
                max_traces=max_traces,
                render_charts=False,
                observatory_opt_in=True,
            )
            sub_dir = Path(prep["submission_dir"])
            local_verification = verify_submission(sub_dir)
            priv = scan_directory_for_leaks(sub_dir, extra_blocklist=blocklist)
            if not priv["passed"]:
                raise ValueError(f"Fail-closed privacy gate blocked direct submission: {priv['hits'][:5]}")
            payload = json.loads((sub_dir / "submission.json").read_text(encoding="utf-8"))
            traces_file = sub_dir / "scrubbed_traces.jsonl"
            if include_scrubbed_traces and traces_file.is_file():
                scrubbed_traces = [
                    json.loads(ln)
                    for ln in traces_file.read_text(encoding="utf-8").splitlines()
                    if ln.strip()
                ][:max_traces]

    if dry_run:
        challenge = {
            "challenge_id": "dryrun_" + secrets.token_hex(8),
            "nonce": secrets.token_hex(16),
            "pow_difficulty_bits": 12,
        }
    else:
        challenge = fetch_challenge(endpoint)

    envelope = build_signed_envelope(
        kind=kind,
        payload=payload,
        keypair=keypair,
        challenge=challenge,
        identity_method=identity_method,
        identity_claim=identity_claim,
        scrubbed_traces=scrubbed_traces,
    )

    if out_envelope_path is not None:
        out_p = Path(out_envelope_path)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(envelope, indent=2) + "\n", encoding="utf-8")

    if dry_run:
        return {
            "status": "dry_run_ready",
            "endpoint": endpoint,
            "kind": kind,
            "key_id": keypair["key_id"],
            "identity_method": identity_method,
            "identity_claim": identity_claim,
            "payload_sha256": envelope["payload_sha256"],
            "pow_counter": envelope["challenge"]["pow_counter"],
            "local_verification": local_verification,
            "envelope_bytes": len(json.dumps(envelope, separators=(",", ":")).encode("utf-8")),
        }

    receipt = post_signed_envelope(envelope, endpoint=endpoint)
    return {
        "status": "submitted",
        "endpoint": endpoint,
        "kind": kind,
        "key_id": keypair["key_id"],
        "local_verification": local_verification,
        "receipt": receipt,
    }
