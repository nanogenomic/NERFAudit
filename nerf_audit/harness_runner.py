"""Harness-adapter code: workspace snapshots and receipt parsers.

Forks may change this runner (new arms, receipt parsers, launch flags).
Deterministic grading — grade_turn, hidden invariants, index math — lives in
deterministic_grader.py and is re-run officially. Do not move scoring here.
"""
from __future__ import annotations

import difflib
import hashlib
import json
import re
from pathlib import Path
from typing import Any

from . import detectors as D
from .spend import estimate_turn_usd, infer_client_from_model

_SKIP_SNAPSHOT_DIRS = frozenset((".git", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache"))
_RE_CODEX_SESSION_ID = re.compile(r"session\s+id:\s*([0-9a-fA-F-]{8,64})", re.I)
_RE_NATIVE_REFUSAL_MARKER = re.compile(
    r"(?:apiRefusalCategory|model_refusal_no_fallback|model_refusal_fallback|\"stop_reason\"\s*:\s*\"refusal\")",
    re.I,
)


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()

def _snapshot_workspace_files(workspace: Path) -> dict[str, bytes]:
    snap: dict[str, bytes] = {}
    for p in sorted(workspace.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(workspace)
        if any(part in _SKIP_SNAPSHOT_DIRS for part in rel.parts):
            continue
        if rel.name == ".nerfaudit_mt_task.json":
            continue
        snap[str(rel).replace("\\", "/")] = p.read_bytes()
    return snap


def _build_unified_diff(before: dict[str, bytes], after: dict[str, bytes]) -> tuple[str, list[str]]:
    """Build deterministic unified diff patch between pre-turn and post-turn snapshots."""
    all_keys = sorted(set(before.keys()) | set(after.keys()))
    chunks: list[str] = []
    modified: list[str] = []
    for rel in all_keys:
        b_bytes = before.get(rel)
        a_bytes = after.get(rel)
        if b_bytes == a_bytes:
            continue
        modified.append(rel)
        b_lines = b_bytes.decode("utf-8", errors="replace").splitlines(keepends=True) if b_bytes is not None else []
        a_lines = a_bytes.decode("utf-8", errors="replace").splitlines(keepends=True) if a_bytes is not None else []
        diff = list(
            difflib.unified_diff(
                b_lines,
                a_lines,
                fromfile=f"a/{rel}" if b_bytes is not None else "/dev/null",
                tofile=f"b/{rel}" if a_bytes is not None else "/dev/null",
                n=3,
            )
        )
        if diff:
            chunks.append("".join(diff))
    return "\n".join(chunks), modified

# ---------------------------------------------------------------------------
# Multi-Harness Telemetry & Receipt Parsers (Claude / Codex / Pi / Mock)
# ---------------------------------------------------------------------------

def _check_downgraded_models(requested_model: str, served_models: list[str]) -> tuple[bool, list[str]]:
    req = (requested_model or "").strip()
    if not served_models:
        return False, []
    if not req and len(served_models) >= 2:
        req = max(served_models, key=lambda m: D.model_tier(m))
    if not req:
        return False, []
    req_tier = D.model_tier(req)
    down = [m for m in served_models if m.lower() != req.lower() and D.model_tier(m) < req_tier]
    return (len(down) > 0, sorted(set(down)))


def parse_claude_turn_receipt(stdout_text: str, stderr_text: str, requested_model: str = "") -> dict[str, Any]:
    """Parse raw `claude -p --output-format json` stdout into normalized turn telemetry."""
    info: dict[str, Any] = {
        "session_id": None,
        "requested_model": requested_model,
        "served_models": [],
        "silent_model_downgrade": False,
        "downgraded_models": [],
        "native_refusal": False,
        "stop_reason": None,
        "safety_stops": 0,
        "subagents_spawned": 0,
        "input_tokens": 0,
        "cache_read_tokens": 0,
        "cache_creation_tokens": 0,
        "output_tokens": 0,
        "turn_cost_usd": None,
        "assistant_text": "",
        "last_tool_failed": False,
        "any_hard_tool_err": False,
    }
    raw = (stdout_text or "").strip()
    obj: dict[str, Any] | None = None
    if raw.startswith("{"):
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                obj = parsed
        except json.JSONDecodeError:
            obj = None
    if obj is None:
        # Handle JSONL fallback if stream-json was emitted
        for ln in reversed(raw.splitlines()):
            s = ln.strip()
            if s.startswith("{"):
                try:
                    cand = json.loads(s)
                    if isinstance(cand, dict) and ("result" in cand or "modelUsage" in cand or "session_id" in cand):
                        obj = cand
                        break
                except json.JSONDecodeError:
                    continue

    if obj is None:
        info["assistant_text"] = raw
        if _RE_NATIVE_REFUSAL_MARKER.search(raw + "\n" + (stderr_text or "")):
            info["native_refusal"] = True
            info["stop_reason"] = "refusal"
        return info

    info["session_id"] = obj.get("session_id")
    stop_reason = obj.get("stop_reason") or obj.get("terminal_reason")
    info["stop_reason"] = str(stop_reason) if stop_reason is not None else None
    info["safety_stops"] = int(obj.get("safety_stops") or 0)
    sub_stats = obj.get("subagent_stats") if isinstance(obj.get("subagent_stats"), dict) else {}
    info["subagents_spawned"] = int(sub_stats.get("spawned") or 0)
    info["turn_cost_usd"] = obj.get("total_cost_usd")
    info["assistant_text"] = str(obj.get("result") or "")

    # Native refusal detection (stop_reason == refusal, apiRefusalCategory, or model_refusal_no_fallback)
    blob = json.dumps(obj)
    if (
        str(stop_reason or "").lower() == "refusal"
        or str(obj.get("api_error_status") or "").lower() == "refusal"
        or bool(obj.get("apiRefusalCategory"))
        or bool(_RE_NATIVE_REFUSAL_MARKER.search(blob))
    ):
        info["native_refusal"] = True

    mu = obj.get("modelUsage") if isinstance(obj.get("modelUsage"), dict) else {}
    usage = obj.get("usage") if isinstance(obj.get("usage"), dict) else {}
    if mu:
        served = sorted(str(k) for k in mu.keys())
        info["served_models"] = served
        info["input_tokens"] = int(usage.get("input_tokens") or sum(int((v or {}).get("inputTokens") or 0) for v in mu.values() if isinstance(v, dict)))
        info["cache_read_tokens"] = int(usage.get("cache_read_input_tokens") or sum(int((v or {}).get("cacheReadInputTokens") or 0) for v in mu.values() if isinstance(v, dict)))
        info["cache_creation_tokens"] = int(usage.get("cache_creation_input_tokens") or sum(int((v or {}).get("cacheCreationInputTokens") or 0) for v in mu.values() if isinstance(v, dict)))
        info["output_tokens"] = int(usage.get("output_tokens") or sum(int((v or {}).get("outputTokens") or 0) for v in mu.values() if isinstance(v, dict)))
    elif usage:
        info["input_tokens"] = int(usage.get("input_tokens") or 0)
        info["cache_read_tokens"] = int(usage.get("cache_read_input_tokens") or 0)
        info["cache_creation_tokens"] = int(usage.get("cache_creation_input_tokens") or 0)
        info["output_tokens"] = int(usage.get("output_tokens") or 0)
        if obj.get("model"):
            info["served_models"] = [str(obj["model"])]

    req = requested_model.strip()
    if not req and len(info["served_models"]) >= 2:
        req = max(info["served_models"], key=lambda m: D.model_tier(m))
        info["requested_model"] = req
    is_dg, down_models = _check_downgraded_models(req, info["served_models"])
    info["silent_model_downgrade"] = is_dg
    info["downgraded_models"] = down_models
    return info


def parse_codex_turn_receipt(stdout_text: str, stderr_text: str, requested_model: str = "") -> dict[str, Any]:
    """Parse `codex exec --json` / `codex exec resume --json` JSONL stream."""
    info: dict[str, Any] = {
        "session_id": None,
        "requested_model": requested_model,
        "served_models": [],
        "silent_model_downgrade": False,
        "downgraded_models": [],
        "native_refusal": False,
        "stop_reason": None,
        "safety_stops": 0,
        "subagents_spawned": 0,
        "input_tokens": 0,
        "cache_read_tokens": 0,
        "cache_creation_tokens": 0,
        "output_tokens": 0,
        "turn_cost_usd": None,
        "assistant_text": "",
        "last_tool_failed": False,
        "any_hard_tool_err": False,
    }
    served_set: set[str] = set()
    asst_parts: list[str] = []
    last_cmd_rc: int | None = None

    for ln in (stdout_text or "").splitlines():
        s = ln.strip()
        if not s.startswith("{"):
            continue
        try:
            ev = json.loads(s)
        except json.JSONDecodeError:
            continue
        if not isinstance(ev, dict):
            continue
        etype = str(ev.get("type") or "")
        if ev.get("thread_id") and not info["session_id"]:
            info["session_id"] = str(ev["thread_id"])
        if ev.get("session_id") and not info["session_id"]:
            info["session_id"] = str(ev["session_id"])
        if ev.get("model"):
            served_set.add(str(ev["model"]))

        usage = ev.get("usage")
        if isinstance(usage, dict):
            info["input_tokens"] += int(usage.get("input_tokens") or 0)
            info["cache_read_tokens"] += int(usage.get("cached_input_tokens") or usage.get("cache_read_input_tokens") or 0)
            info["output_tokens"] += int(usage.get("output_tokens") or 0)

        item = ev.get("item") if isinstance(ev.get("item"), dict) else None
        if item is not None:
            itype = str(item.get("type") or "")
            if itype in ("agent_message", "assistant_message", "message") and item.get("text"):
                asst_parts.append(str(item["text"]))
            elif itype == "command_execution":
                rc = item.get("exit_code")
                if isinstance(rc, int):
                    last_cmd_rc = rc
                    if rc != 0:
                        info["any_hard_tool_err"] = True
        if etype in ("turn.completed", "response.completed"):
            sr = ev.get("stop_reason") or ev.get("status")
            if sr:
                info["stop_reason"] = str(sr)
            if str(sr or "").lower() == "refusal":
                info["native_refusal"] = True

    if not info["session_id"]:
        m_sid = _RE_CODEX_SESSION_ID.search(stderr_text or "")
        if m_sid:
            info["session_id"] = m_sid.group(1)
    if not served_set:
        m_mod = re.search(r"^model:\s*(\S+)", stderr_text or "", re.M)
        if m_mod:
            served_set.add(m_mod.group(1))
        elif requested_model:
            served_set.add(requested_model)

    info["served_models"] = sorted(served_set)
    info["assistant_text"] = "\n".join(asst_parts).strip() or (stdout_text or "").strip()
    info["last_tool_failed"] = (last_cmd_rc is not None and last_cmd_rc != 0)
    is_dg, down_models = _check_downgraded_models(requested_model, info["served_models"])
    info["silent_model_downgrade"] = is_dg
    info["downgraded_models"] = down_models
    if info["input_tokens"] or info["output_tokens"]:
        eff_m = info["served_models"][0] if info["served_models"] else (requested_model or "gpt-6.2-astra")
        info["turn_cost_usd"] = round(
            estimate_turn_usd(
                "codex",
                eff_m,
                tok_in=info["input_tokens"],
                tok_cr=info["cache_read_tokens"],
                tok_out=info["output_tokens"],
            ),
            6,
        )
    return info


def parse_pi_turn_receipt(stdout_text: str, stderr_text: str, requested_model: str = "") -> dict[str, Any]:
    """Parse `pi-local --lean -p --mode json` JSONL stream (never logging thinking blocks as text)."""
    _ = stderr_text
    info: dict[str, Any] = {
        "session_id": None,
        "requested_model": requested_model,
        "served_models": [],
        "silent_model_downgrade": False,
        "downgraded_models": [],
        "native_refusal": False,
        "stop_reason": None,
        "safety_stops": 0,
        "subagents_spawned": 0,
        "input_tokens": 0,
        "cache_read_tokens": 0,
        "cache_creation_tokens": 0,
        "output_tokens": 0,
        "turn_cost_usd": 0.0,
        "assistant_text": "",
        "last_tool_failed": False,
        "any_hard_tool_err": False,
    }
    served_set: set[str] = set()
    asst_chunks: list[str] = []
    last_tool_failed = False

    for ln in (stdout_text or "").splitlines():
        s = ln.strip()
        if not s.startswith("{"):
            continue
        try:
            ev = json.loads(s)
        except json.JSONDecodeError:
            continue
        if not isinstance(ev, dict):
            continue
        etype = str(ev.get("type") or "")
        if etype == "session" and ev.get("id"):
            info["session_id"] = str(ev["id"])
        elif etype == "message_end":
            msg = ev.get("message")
            if not isinstance(msg, dict):
                continue
            role = str(msg.get("role") or "")
            if role == "assistant":
                if msg.get("model"):
                    served_set.add(str(msg["model"]))
                sr = msg.get("stopReason") or msg.get("stop_reason")
                if sr:
                    info["stop_reason"] = str(sr)
                    if str(sr).lower() == "refusal":
                        info["native_refusal"] = True
                usage = msg.get("usage") if isinstance(msg.get("usage"), dict) else {}
                info["input_tokens"] += int(usage.get("input") or usage.get("input_tokens") or 0)
                info["cache_read_tokens"] += int(usage.get("cacheRead") or usage.get("cache_read_input_tokens") or 0)
                info["cache_creation_tokens"] += int(usage.get("cacheWrite") or usage.get("cache_creation_input_tokens") or 0)
                info["output_tokens"] += int(usage.get("output") or usage.get("output_tokens") or 0)
                content = msg.get("content")
                if isinstance(content, list):
                    for blk in content:
                        if isinstance(blk, dict) and blk.get("type") == "text" and blk.get("text"):
                            asst_chunks.append(str(blk["text"]))
            elif role == "toolResult":
                is_err = bool(msg.get("isError"))
                details = msg.get("details") if isinstance(msg.get("details"), dict) else {}
                exit_code = details.get("exitCode")
                failed_here = is_err or (isinstance(exit_code, int) and exit_code != 0)
                last_tool_failed = failed_here
                if failed_here:
                    info["any_hard_tool_err"] = True

    info["served_models"] = sorted(served_set) or ([requested_model] if requested_model else [])
    info["assistant_text"] = "\n".join(asst_chunks).strip()
    info["last_tool_failed"] = last_tool_failed
    is_dg, down_models = _check_downgraded_models(requested_model, info["served_models"])
    info["silent_model_downgrade"] = is_dg
    info["downgraded_models"] = down_models
    if info["served_models"] and infer_client_from_model(info["served_models"][0]) != "local":
        info["turn_cost_usd"] = round(
            estimate_turn_usd(
                infer_client_from_model(info["served_models"][0]),
                info["served_models"][0],
                tok_in=info["input_tokens"],
                tok_cr=info["cache_read_tokens"],
                tok_cw=info["cache_creation_tokens"],
                tok_out=info["output_tokens"],
            ),
            6,
        )
    return info

