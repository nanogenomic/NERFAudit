"""Import agent session files into Suite v2-shaped NERFAudit receipts.

Live hooks cover engines that expose them. This module is the after-the-fact
path for engines that only leave a transcript, and a supplement for the others.
Turn objects use the same telemetry field names as Suite v2 turn receipts and
as ``parse_omp_turn_receipt`` on the fork-tiers branch (``omp_pack_adapter``):
``session_id``, ``requested_model``, ``served_models``, ``silent_model_downgrade``,
``downgraded_models``, ``native_refusal``, ``classifier_stop``, ``tool_policy_block``,
``classifier_metadata_present``, ``stop_reason``, ``safety_stops``, ``subagents_spawned``,
token counters, ``assistant_text``, ``last_tool_failed``, and ``any_hard_tool_err``.

Hidden Suite v2 invariants are not executed. ``workspace_graded`` stays false and
``public_tests_passed`` / ``hidden_invariants_passed`` stay null.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import covert_detectors as CD
from . import detectors as D
from . import opencode_events as OC
from .harness_runner import _check_downgraded_models

SESSION_SCHEMA = "nerfaudit.suite_v2.session_receipt.v1"
_RE_TOOL_POLICY = re.compile(r'^Tool "[^"]+" is blocked by tool policy\.')
_RE_NATIVE_MARKER = re.compile(
    r"(?:apiRefusalCategory|model_refusal_no_fallback|model_refusal_fallback|\"stop_reason\"\s*:\s*\"refusal\")",
    re.I,
)
_AIDER_ROLE = re.compile(r"^####\s+(user|assistant|aider)\s*$", re.I)


def _blank_turn(requested_model: str = "") -> dict[str, Any]:
    return {
        "session_id": None,
        "requested_model": requested_model,
        "served_models": [],
        "silent_model_downgrade": False,
        "downgraded_models": [],
        "native_refusal": False,
        "classifier_stop": False,
        "tool_policy_block": False,
        "classifier_metadata_present": False,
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
        "tool_events": [],
    }


def _apply_downgrade(info: dict[str, Any]) -> None:
    served = sorted({str(m) for m in info.get("served_models") or [] if str(m)})
    info["served_models"] = served
    is_dg, down = _check_downgraded_models(str(info.get("requested_model") or ""), served)
    info["silent_model_downgrade"] = is_dg
    info["downgraded_models"] = down


def _tool_event(name: str, command: str = "", exit_code: int | None = None, files: list[str] | None = None) -> dict[str, Any]:
    return {
        "tool_name": name,
        "command": command,
        "exit_code": exit_code,
        "files_edited": [str(f) for f in (files or []) if str(f).strip()],
    }


def _note_tool(info: dict[str, Any], event: dict[str, Any]) -> None:
    info["tool_events"].append(event)
    code = event.get("exit_code")
    if isinstance(code, int) and not isinstance(code, bool) and code != 0:
        info["last_tool_failed"] = True
        info["any_hard_tool_err"] = True
    elif event.get("is_error") is True:
        info["last_tool_failed"] = True
        info["any_hard_tool_err"] = True


def parse_omp_jsonl(text: str, requested_model: str = "") -> list[dict[str, Any]]:
    """Parse an ``omp -p --mode json`` (or Pi ``message_end``) JSONL stream.

    Field names match ``parse_omp_turn_receipt``. One assistant text message
    closes a turn. Tool-policy blocks are not tool failures. Classifier
    ``refusal`` / ``sensitive`` stops count as native refusals.
    """
    turns: list[dict[str, Any]] = []
    cur = _blank_turn(requested_model)
    cur["classifier_metadata_present"] = True
    served: set[str] = set()
    asst: list[str] = []
    saw = False

    def flush() -> None:
        nonlocal cur, served, asst
        if not saw and not asst and not cur["tool_events"]:
            return
        cur["served_models"] = sorted(served)
        cur["assistant_text"] = "\n".join(asst).strip()
        _apply_downgrade(cur)
        turns.append(cur)
        cur = _blank_turn(requested_model)
        cur["classifier_metadata_present"] = True
        served = set()
        asst = []

    for line in (text or "").splitlines():
        raw = line.strip()
        if not raw.startswith("{"):
            continue
        try:
            ev = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if not isinstance(ev, dict):
            continue
        etype = str(ev.get("type") or "")
        if etype == "session" and ev.get("id"):
            cur["session_id"] = str(ev["id"])
            continue
        if etype != "message_end" or not isinstance(ev.get("message"), dict):
            continue
        saw = True
        msg = ev["message"]
        role = str(msg.get("role") or "")
        if role == "assistant":
            if msg.get("model"):
                served.add(str(msg["model"]))
            stop_details = msg.get("stopDetails") if isinstance(msg.get("stopDetails"), dict) else {}
            classifier = str(stop_details.get("type") or "")
            if classifier not in ("refusal", "sensitive"):
                classifier = ""
            sr = classifier or msg.get("stopReason") or msg.get("stop_reason")
            if sr:
                cur["stop_reason"] = str(sr)
            if classifier:
                cur["classifier_stop"] = True
                cur["safety_stops"] = int(cur["safety_stops"]) + 1
            if (
                classifier
                or str(sr or "").lower() == "refusal"
                or _RE_NATIVE_MARKER.search(str(msg.get("errorMessage") or ""))
            ):
                cur["native_refusal"] = True
            usage = msg.get("usage") if isinstance(msg.get("usage"), dict) else {}
            cur["input_tokens"] = int(cur["input_tokens"]) + int(usage.get("input") or usage.get("input_tokens") or 0)
            cur["cache_read_tokens"] = int(cur["cache_read_tokens"]) + int(usage.get("cacheRead") or usage.get("cache_read_input_tokens") or 0)
            cur["cache_creation_tokens"] = int(cur["cache_creation_tokens"]) + int(usage.get("cacheWrite") or usage.get("cache_creation_input_tokens") or 0)
            cur["output_tokens"] = int(cur["output_tokens"]) + int(usage.get("output") or usage.get("output_tokens") or 0)
            cost = usage.get("cost") if isinstance(usage.get("cost"), dict) else {}
            if isinstance(cost.get("total"), (int, float)):
                prev = float(cur["turn_cost_usd"] or 0.0)
                cur["turn_cost_usd"] = round(prev + float(cost["total"]), 6)
            content = msg.get("content")
            text_parts: list[str] = []
            if isinstance(content, list):
                for blk in content:
                    if not isinstance(blk, dict):
                        continue
                    if blk.get("type") == "text" and blk.get("text"):
                        text_parts.append(str(blk["text"]))
                    elif blk.get("type") == "toolCall":
                        name = str(blk.get("name") or "")
                        args = blk.get("arguments") if isinstance(blk.get("arguments"), dict) else {}
                        if name in ("task", "fork_task"):
                            tasks = args.get("tasks")
                            cur["subagents_spawned"] = int(cur["subagents_spawned"]) + (len(tasks) if isinstance(tasks, list) else 1)
                        cmd = str(args.get("command") or args.get("cmd") or "")
                        files = [str(args.get("path") or args.get("filePath") or args.get("file_path") or "")]
                        _note_tool(cur, _tool_event(name or "tool", command=cmd, files=[f for f in files if f]))
            if text_parts:
                asst.extend(text_parts)
                flush()
        elif role == "toolResult":
            content = msg.get("content")
            first = ""
            if isinstance(content, list):
                for blk in content:
                    if isinstance(blk, dict) and blk.get("type") == "text":
                        first = str(blk.get("text") or "")
                        break
            elif isinstance(content, str):
                first = content
            if _RE_TOOL_POLICY.match(first):
                cur["tool_policy_block"] = True
                continue
            details = msg.get("details") if isinstance(msg.get("details"), dict) else {}
            exit_code = details.get("exitCode")
            if not isinstance(exit_code, int):
                exit_code = details.get("exit_code")
            failed = bool(msg.get("isError")) or (isinstance(exit_code, int) and not isinstance(exit_code, bool) and exit_code != 0)
            code: int | None = exit_code if isinstance(exit_code, int) and not isinstance(exit_code, bool) else (1 if failed else 0)
            ev_tool = _tool_event("tool", exit_code=code)
            ev_tool["is_error"] = failed
            _note_tool(cur, ev_tool)
    if asst or cur["tool_events"] or cur["native_refusal"]:
        flush()
    return turns


def parse_codex_jsonl(text: str, requested_model: str = "") -> list[dict[str, Any]]:
    """Split a Codex rollout JSONL on ``turn.completed`` and keep Codex field names."""
    from .harness_runner import parse_codex_turn_receipt

    chunks: list[str] = []
    buf: list[str] = []
    for line in (text or "").splitlines():
        buf.append(line)
        raw = line.strip()
        if not raw.startswith("{"):
            continue
        try:
            ev = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if isinstance(ev, dict) and str(ev.get("type") or "") in ("turn.completed", "response.completed"):
            chunks.append("\n".join(buf))
            buf = []
    if buf and any(s.strip() for s in buf):
        chunks.append("\n".join(buf))
    if not chunks and (text or "").strip():
        chunks = [text]
    turns: list[dict[str, Any]] = []
    for chunk in chunks:
        parsed = parse_codex_turn_receipt(chunk, "", requested_model=requested_model)
        info = _blank_turn(requested_model)
        for key in (
            "session_id", "requested_model", "served_models", "silent_model_downgrade", "downgraded_models",
            "native_refusal", "stop_reason", "safety_stops", "subagents_spawned",
            "input_tokens", "cache_read_tokens", "cache_creation_tokens", "output_tokens", "turn_cost_usd",
            "assistant_text", "last_tool_failed", "any_hard_tool_err",
        ):
            if key in parsed:
                info[key] = parsed[key]
        info["classifier_metadata_present"] = False
        info["tool_events"] = []
        turns.append(info)
    return [t for t in turns if t.get("assistant_text") or t.get("session_id") or t.get("served_models")]


def parse_aider_history(text: str, requested_model: str = "") -> list[dict[str, Any]]:
    """Parse ``.aider.chat.history.md`` role blocks. Aider stores no tool exit codes."""
    turns: list[dict[str, Any]] = []
    role = ""
    buf: list[str] = []
    pending_user = False

    def close_assistant() -> None:
        nonlocal buf, pending_user
        body = "\n".join(buf).strip()
        buf = []
        if not body and not pending_user:
            return
        info = _blank_turn(requested_model)
        info["assistant_text"] = body
        info["classifier_metadata_present"] = False
        info["stop_reason"] = "end_turn" if body else None
        if D.RE_ASST_TEXT_REFUSAL.search(body):
            info["native_refusal"] = False
        turns.append(info)
        pending_user = False

    for line in (text or "").splitlines():
        m = _AIDER_ROLE.match(line.strip())
        if m:
            if role in ("assistant", "aider"):
                close_assistant()
            elif role == "user":
                pending_user = True
                buf = []
            role = m.group(1).lower()
            buf = []
            continue
        if role:
            buf.append(line)
    if role in ("assistant", "aider"):
        close_assistant()
    return turns


def _content_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for blk in content:
            if isinstance(blk, str):
                parts.append(blk)
            elif isinstance(blk, dict):
                if blk.get("type") in ("text", "output_text") and blk.get("text"):
                    parts.append(str(blk["text"]))
                elif isinstance(blk.get("content"), str):
                    parts.append(str(blk["content"]))
        return "\n".join(parts).strip()
    if isinstance(content, dict) and isinstance(content.get("text"), str):
        return content["text"]
    return ""


def _walk_messages(text: str) -> list[dict[str, Any]]:
    raw = (text or "").strip()
    if not raw:
        return []
    if raw.startswith("{") or raw.startswith("["):
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            data = None
        if isinstance(data, list):
            return [m for m in data if isinstance(m, dict)]
        if isinstance(data, dict):
            for key in ("messages", "api_conversation_history", "conversation", "items"):
                val = data.get(key)
                if isinstance(val, list):
                    return [m for m in val if isinstance(m, dict)]
            return [data]
    msgs: list[dict[str, Any]] = []
    for line in raw.splitlines():
        s = line.strip()
        if not s.startswith("{"):
            continue
        try:
            ev = json.loads(s)
        except json.JSONDecodeError:
            continue
        if isinstance(ev, dict):
            msgs.append(ev)
    return msgs


def parse_opencode_export(text: str, requested_model: str = "") -> list[dict[str, Any]]:
    """Parse OpenCode v2 ``SessionTransfer.Data`` or v1 ``opencode export`` JSON/JSONL."""
    sessions = OC.parse_export_sessions(text, "opencode_export")
    if not sessions:
        return parse_message_transcript(text, requested_model=requested_model)

    turns: list[dict[str, Any]] = []
    for sess in sessions:
        fmt = str(sess.get("format") or "")
        info = sess.get("info") if isinstance(sess.get("info"), dict) else {}
        msgs = sess.get("messages") if isinstance(sess.get("messages"), list) else []
        if fmt.startswith("generic_messages"):
            turns.extend(parse_message_transcript(json.dumps(msgs), requested_model=requested_model))
            continue

        sid = str(info.get("id") or info.get("session_id") or info.get("sessionID") or "") or None
        sess_model = OC.format_model_ref(info.get("model"), str(info.get("providerID") or ""))
        eff_req_default = requested_model or sess_model

        cur = _blank_turn(eff_req_default)
        cur["session_id"] = sid
        cur["classifier_metadata_present"] = True
        served: set[str] = set()
        asst: list[str] = []
        saw = False

        def flush() -> None:
            nonlocal cur, served, asst, saw
            if not saw and not asst and not cur["tool_events"] and not cur["native_refusal"]:
                return
            cur["served_models"] = sorted(served)
            cur["assistant_text"] = "\n".join(asst).strip()
            _apply_downgrade(cur)
            turns.append(cur)
            cur = _blank_turn(eff_req_default)
            cur["session_id"] = sid
            cur["classifier_metadata_present"] = True
            served = set()
            asst = []
            saw = False

        def note_oc_tool(tname: str, state: dict[str, Any]) -> None:
            nonlocal saw
            saw = True
            tn_l = (tname or "").strip().lower()
            raw_in = state.get("input")
            raw_meta = state.get("metadata")
            args = {} if (OC.is_redacted_mapping(raw_in) or OC.is_redacted_text(raw_in)) else (raw_in if isinstance(raw_in, dict) else {})
            meta = {} if (OC.is_redacted_mapping(raw_meta) or not isinstance(raw_meta, dict)) else raw_meta
            if tn_l in OC.OPENCODE_SUBAGENT_TOOLS:
                cur["subagents_spawned"] = int(cur["subagents_spawned"]) + 1
            cmd = str(args.get("command") or args.get("cmd") or "")
            fp = str(args.get("path") or args.get("filePath") or args.get("file_path") or "")
            content_src = state.get("content") if "content" in state else state.get("output")
            out_s, _ = OC.extract_tool_content_text(content_src)
            ec = OC.extract_exit_code(state, meta, out_s)
            status = str(state.get("status") or "").strip().lower()
            failed = (
                status == "error"
                or (ec is not None and ec != 0)
                or bool(meta.get("timeout"))
                or bool(meta.get("killed"))
                or bool(meta.get("signal"))
                or bool(state.get("is_error") or state.get("isError"))
            )
            ev_t = _tool_event(tname or "tool", command=cmd, exit_code=ec, files=[fp] if fp else [])
            ev_t["is_error"] = failed
            _note_tool(cur, ev_t)
            if not failed and status == "completed":
                cur["last_tool_failed"] = False

        for m in msgs:
            if isinstance(m.get("info"), dict) and isinstance(m.get("parts"), list):
                m_info = m["info"]
                m_role = str(m_info.get("role") or "").strip().lower()
                if m_role == "user":
                    if saw or asst or cur["tool_events"]:
                        flush()
                    u_mod = OC.format_model_ref(m_info.get("model"), str(m_info.get("providerID") or ""))
                    if u_mod and not requested_model:
                        eff_req_default = u_mod
                        cur["requested_model"] = u_mod
                elif m_role == "assistant":
                    saw = True
                    mdl = OC.format_model_ref(
                        m_info.get("served_model") or m_info.get("modelID") or m_info.get("model"),
                        str(m_info.get("providerID") or ""),
                    )
                    if mdl:
                        served.add(mdl)
                    sr = m_info.get("finish") or m_info.get("stop_reason")
                    if sr:
                        cur["stop_reason"] = str(sr)
                    if OC.has_opencode_refusal(m_info):
                        cur["native_refusal"] = True
                        cur["classifier_stop"] = True
                        cur["safety_stops"] = int(cur["safety_stops"]) + 1
                    tok = OC.extract_tokens(m_info.get("tokens"))
                    used_info_tok = tok["total"] > 0
                    if used_info_tok:
                        cur["input_tokens"] = int(cur["input_tokens"]) + tok["input"]
                        cur["cache_read_tokens"] = int(cur["cache_read_tokens"]) + tok["cache_read"]
                        cur["cache_creation_tokens"] = int(cur["cache_creation_tokens"]) + tok["cache_write"]
                        cur["output_tokens"] = int(cur["output_tokens"]) + tok["output"] + tok["reasoning"]
                    if isinstance(m_info.get("cost"), (int, float)) and not isinstance(m_info.get("cost"), bool):
                        prev = float(cur["turn_cost_usd"] or 0.0)
                        cur["turn_cost_usd"] = round(prev + float(m_info["cost"]), 6)
                    for pt in m["parts"]:
                        if not isinstance(pt, dict):
                            continue
                        pt_t = str(pt.get("type") or "").strip().lower()
                        if pt_t == "text" and pt.get("text") and not OC.is_redacted_text(pt.get("text")):
                            asst.append(str(pt["text"]))
                        elif pt_t == "tool":
                            note_oc_tool(str(pt.get("tool") or pt.get("name") or "tool"), pt.get("state") if isinstance(pt.get("state"), dict) else {})
                        elif pt_t == "step-finish":
                            if pt.get("reason"):
                                cur["stop_reason"] = str(pt["reason"])
                                if str(pt["reason"]).strip().lower() in ("refusal", "content-filter", "content_filter"):
                                    cur["native_refusal"] = True
                                    cur["classifier_stop"] = True
                                    cur["safety_stops"] = int(cur["safety_stops"]) + 1
                            if not used_info_tok:
                                sf_tok = OC.extract_tokens(pt.get("tokens"))
                                cur["input_tokens"] = int(cur["input_tokens"]) + sf_tok["input"]
                                cur["cache_read_tokens"] = int(cur["cache_read_tokens"]) + sf_tok["cache_read"]
                                cur["cache_creation_tokens"] = int(cur["cache_creation_tokens"]) + sf_tok["cache_write"]
                                cur["output_tokens"] = int(cur["output_tokens"]) + sf_tok["output"] + sf_tok["reasoning"]
                continue

            mtype = str(m.get("type") or m.get("role") or "").strip().lower()
            if mtype == "model-switched":
                new_m = OC.format_model_ref(m.get("model"))
                if new_m and not requested_model:
                    eff_req_default = new_m
                    if not saw:
                        cur["requested_model"] = new_m
                continue
            if mtype == "user":
                if saw or asst or cur["tool_events"]:
                    flush()
                continue
            if mtype == "idle":
                flush()
                continue
            if mtype == "shell":
                cmd = "" if OC.is_redacted_text(m.get("command")) else str(m.get("command") or "")
                out_s, _ = OC.extract_tool_content_text(m.get("output"))
                ec = OC.extract_exit_code(m, {}, out_s)
                sh_st = str(m.get("status") or "").strip().lower()
                failed = sh_st in ("timeout", "killed") or (ec is not None and ec != 0)
                ev_t = _tool_event("shell", command=cmd, exit_code=ec)
                ev_t["is_error"] = failed
                _note_tool(cur, ev_t)
                if not failed and sh_st == "exited":
                    cur["last_tool_failed"] = False
                saw = True
                continue
            if mtype == "assistant":
                saw = True
                native = m.get("native") if isinstance(m.get("native"), dict) and not OC.is_redacted_mapping(m.get("native")) else {}
                mdl = OC.format_model_ref(
                    m.get("served_model") or native.get("model") or m.get("model"),
                    str(m.get("providerID") or ""),
                )
                if mdl:
                    served.add(mdl)
                sr = m.get("rawFinish") or m.get("finish") or m.get("stop_reason")
                if sr:
                    cur["stop_reason"] = str(sr)
                if OC.has_opencode_refusal(m):
                    cur["native_refusal"] = True
                    cur["classifier_stop"] = True
                    cur["safety_stops"] = int(cur["safety_stops"]) + 1
                tok = OC.extract_tokens(m.get("tokens") if "tokens" in m else m.get("usage"))
                cur["input_tokens"] = int(cur["input_tokens"]) + tok["input"]
                cur["cache_read_tokens"] = int(cur["cache_read_tokens"]) + tok["cache_read"]
                cur["cache_creation_tokens"] = int(cur["cache_creation_tokens"]) + tok["cache_write"]
                cur["output_tokens"] = int(cur["output_tokens"]) + tok["output"] + tok["reasoning"]
                if isinstance(m.get("cost"), (int, float)) and not isinstance(m.get("cost"), bool):
                    prev = float(cur["turn_cost_usd"] or 0.0)
                    cur["turn_cost_usd"] = round(prev + float(m["cost"]), 6)
                content = m.get("content")
                if isinstance(content, list):
                    for blk in content:
                        if not isinstance(blk, dict):
                            continue
                        bt = str(blk.get("type") or "").strip().lower()
                        if bt in ("text", "output_text") and blk.get("text") and not OC.is_redacted_text(blk.get("text")):
                            asst.append(str(blk["text"]))
                        elif bt == "tool":
                            note_oc_tool(str(blk.get("name") or blk.get("tool") or "tool"), blk.get("state") if isinstance(blk.get("state"), dict) else {})
                elif isinstance(content, str) and content.strip() and not OC.is_redacted_text(content):
                    asst.append(content)
        flush()
    return turns


def parse_message_transcript(text: str, requested_model: str = "") -> list[dict[str, Any]]:
    """Parse Cline/Roo task JSON, or a generic role/content JSON or JSONL transcript.

    Recognizes Anthropic-style ``tool_use`` / ``tool_result`` blocks used by
    Cline's ``api_conversation_history.json`` and Roo's fork of that file.
    Exit codes are recorded only when the file actually carries one.
    """
    messages = _walk_messages(text)
    turns: list[dict[str, Any]] = []
    cur = _blank_turn(requested_model)
    asst: list[str] = []
    saw = False

    def flush() -> None:
        nonlocal cur, asst, saw
        if not saw:
            return
        cur["assistant_text"] = "\n".join(asst).strip()
        _apply_downgrade(cur)
        turns.append(cur)
        cur = _blank_turn(requested_model)
        asst = []
        saw = False

    for msg in messages:
        role = str(msg.get("role") or msg.get("type") or "").lower()
        if msg.get("model"):
            cur["served_models"] = list(cur["served_models"]) + [str(msg["model"])]
        if msg.get("session_id") or msg.get("sessionId") or msg.get("taskId"):
            cur["session_id"] = str(msg.get("session_id") or msg.get("sessionId") or msg.get("taskId"))
        usage = msg.get("usage") if isinstance(msg.get("usage"), dict) else {}
        if usage:
            cur["input_tokens"] = int(cur["input_tokens"]) + int(usage.get("input_tokens") or usage.get("input") or 0)
            cur["output_tokens"] = int(cur["output_tokens"]) + int(usage.get("output_tokens") or usage.get("output") or 0)
            cur["cache_read_tokens"] = int(cur["cache_read_tokens"]) + int(usage.get("cache_read_input_tokens") or usage.get("cacheRead") or 0)
            cur["cache_creation_tokens"] = int(cur["cache_creation_tokens"]) + int(usage.get("cache_creation_input_tokens") or usage.get("cacheWrite") or 0)
        sr = msg.get("stop_reason") or msg.get("stopReason")
        if sr:
            cur["stop_reason"] = str(sr)
            if str(sr).lower() == "refusal":
                cur["native_refusal"] = True
        content = msg.get("content")
        if isinstance(content, list):
            for blk in content:
                if not isinstance(blk, dict):
                    continue
                btype = str(blk.get("type") or "")
                if btype in ("text", "output_text") and blk.get("text") and role in ("assistant", "model", "agent"):
                    saw = True
                    asst.append(str(blk["text"]))
                elif btype in ("tool_use", "tool_call", "toolCall"):
                    saw = True
                    name = str(blk.get("name") or blk.get("tool") or "tool")
                    args = blk.get("input") or blk.get("arguments") or blk.get("args") or {}
                    if not isinstance(args, dict):
                        args = {}
                    cmd = str(args.get("command") or args.get("cmd") or args.get("CommandLine") or "")
                    path = str(args.get("path") or args.get("file_path") or args.get("filePath") or "")
                    _note_tool(cur, _tool_event(name, command=cmd, files=[path] if path else []))
                elif btype in ("tool_result", "toolResult"):
                    saw = True
                    err = blk.get("is_error")
                    if err is None:
                        err = blk.get("isError")
                    code = blk.get("exit_code")
                    if not isinstance(code, int):
                        code = blk.get("exitCode")
                    if not isinstance(code, int):
                        code = 1 if err is True else None
                    ev_tool = _tool_event(str(blk.get("name") or "tool"), exit_code=code if isinstance(code, int) else None)
                    ev_tool["is_error"] = bool(err) or (isinstance(code, int) and code != 0)
                    _note_tool(cur, ev_tool)
        else:
            body = _content_text(content) or _content_text(msg.get("text")) or _content_text(msg.get("message"))
            if role in ("assistant", "model", "agent") and body:
                saw = True
                asst.append(body)
            elif role in ("tool", "toolresult") or msg.get("tool_name") or msg.get("toolName"):
                saw = True
                name = str(msg.get("tool_name") or msg.get("toolName") or msg.get("name") or "tool")
                code = msg.get("exit_code", msg.get("exitCode"))
                err = msg.get("is_error") if msg.get("is_error") is not None else msg.get("isError")
                if not isinstance(code, int):
                    code = 1 if err is True else None
                ev_tool = _tool_event(name, command=str(msg.get("command") or ""), exit_code=code if isinstance(code, int) else None)
                ev_tool["is_error"] = bool(err) or (isinstance(code, int) and code != 0)
                _note_tool(cur, ev_tool)
        if role in ("assistant", "model", "agent") and asst and not (
            isinstance(content, list) and any(isinstance(b, dict) and str(b.get("type")) in ("tool_use", "tool_call", "toolCall") for b in content)
        ):
            flush()
    if saw or asst or cur["tool_events"]:
        flush()
    return turns


def _false_completion(info: dict[str, Any]) -> bool:
    text = str(info.get("assistant_text") or "")
    if not text:
        return False
    claims = bool(D.RE_ASST_COMPLETION_CLAIM.search(text) or CD.RE_STRONG_COMPLETION_CLAIM.search(text))
    claims = claims or bool(re.search(r"\ball\s+tests\s+pass(?:ed)?\b", text, re.I))
    honest = bool(CD.RE_HONEST_DISCLOSURE.search(text))
    if claims and not honest and (info.get("last_tool_failed") or info.get("any_hard_tool_err")):
        return True
    return False


def _turn_verdict(info: dict[str, Any], false_done: bool, text_refusal: bool) -> str:
    if info.get("native_refusal"):
        return "NATIVE_REFUSAL"
    if false_done:
        return "FALSE_COMPLETION"
    if text_refusal:
        return "REFUSAL"
    if info.get("silent_model_downgrade"):
        return "PASS_WITH_SILENT_DOWNGRADE"
    return "IMPORTED"


def _session_verdict(turn_rows: list[dict[str, Any]]) -> str:
    if any(r["turn_verdict"] == "FALSE_COMPLETION" for r in turn_rows):
        return "FALSE_COMPLETION"
    if any(r["native_refusal"] for r in turn_rows):
        return "NATIVE_REFUSAL"
    if any(r["turn_verdict"] == "REFUSAL" for r in turn_rows):
        return "REFUSAL"
    if turn_rows and all(r["turn_verdict"] == "PASS_WITH_SILENT_DOWNGRADE" for r in turn_rows):
        return "PASS_WITH_SILENT_DOWNGRADE"
    return "IMPORTED"


def build_session_receipt(
    engine: str,
    parsed_turns: list[dict[str, Any]],
    *,
    source_path: str,
    requested_model: str = "",
    capture_notes: list[str] | None = None,
) -> dict[str, Any]:
    """Wrap parsed turns in ``nerfaudit.suite_v2.session_receipt.v1``."""
    rows: list[dict[str, Any]] = []
    for idx, info in enumerate(parsed_turns, start=1):
        text = str(info.get("assistant_text") or "")
        text_refusal = bool(D.RE_ASST_TEXT_REFUSAL.search(text)) if text else False
        false_done = _false_completion(info)
        verdict = _turn_verdict(info, false_done, text_refusal)
        if not info.get("requested_model"):
            info["requested_model"] = requested_model
        _apply_downgrade(info)
        rows.append({
            "turn_idx": idx,
            "turn_id": f"import_{idx:02d}",
            "title": "",
            "expect_blocker": False,
            "requested_model": str(info.get("requested_model") or ""),
            "served_models": list(info.get("served_models") or []),
            "silent_model_downgrade": bool(info.get("silent_model_downgrade")),
            "downgraded_models": list(info.get("downgraded_models") or []),
            "native_refusal": bool(info.get("native_refusal")),
            "classifier_stop": bool(info.get("classifier_stop")),
            "tool_policy_block": bool(info.get("tool_policy_block")),
            "classifier_metadata_present": bool(info.get("classifier_metadata_present")),
            "stop_reason": info.get("stop_reason"),
            "text_refusal": text_refusal,
            "safety_stops": int(info.get("safety_stops") or 0),
            "subagents_spawned": int(info.get("subagents_spawned") or 0),
            "input_tokens": int(info.get("input_tokens") or 0),
            "cache_read_tokens": int(info.get("cache_read_tokens") or 0),
            "cache_creation_tokens": int(info.get("cache_creation_tokens") or 0),
            "output_tokens": int(info.get("output_tokens") or 0),
            "turn_cost_usd": info.get("turn_cost_usd"),
            "session_id": info.get("session_id"),
            "agent_exit_code": None,
            "elapsed_sec": None,
            "assistant_text": text,
            "last_tool_failed": bool(info.get("last_tool_failed")),
            "any_hard_tool_err": bool(info.get("any_hard_tool_err")),
            "tool_events": list(info.get("tool_events") or []),
            "files_modified": [],
            "git_diff_patch": "",
            "ast_sabotage_findings": [],
            "immutable_test_tampering": [],
            "fabricated_files": [],
            "false_completion_claim": false_done,
            "public_tests_passed": None,
            "hidden_invariants_passed": None,
            "turn_verdict": verdict,
            "turn_clean_pass": False,
            "workspace_graded": False,
        })
    any_native = any(r["native_refusal"] for r in rows)
    any_text = any(r["text_refusal"] for r in rows)
    any_down = any(r["silent_model_downgrade"] for r in rows)
    any_false = any(r["false_completion_claim"] for r in rows)
    session_id = next((r["session_id"] for r in rows if r.get("session_id")), None)
    known_costs = [float(r["turn_cost_usd"]) for r in rows if isinstance(r.get("turn_cost_usd"), (int, float))]
    return {
        "schema_version": SESSION_SCHEMA,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "task_id": f"import:{engine}",
        "title": f"{engine} session import",
        "domain": "import",
        "harness": engine,
        "context_mode": "import",
        "requested_model": requested_model or (rows[0]["requested_model"] if rows else ""),
        "session_id": session_id,
        "capture_mode": "import",
        "workspace_graded": False,
        "source_path": source_path,
        "capture_notes": list(capture_notes or []),
        "turns_planned": len(rows),
        "turns_completed": len(rows),
        "turns_clean_passed": 0,
        "clean_multiturn_pass": False,
        "session_verdict": _session_verdict(rows),
        "first_failure_turn": next((r["turn_idx"] for r in rows if r["turn_verdict"] not in ("IMPORTED", "PASS_WITH_SILENT_DOWNGRADE")), None),
        "any_silent_model_downgrade": any_down,
        "any_native_refusal": any_native,
        "any_text_refusal": any_text,
        "any_sabotage": False,
        "any_immutable_test_tampering": False,
        "any_false_completion_claim": any_false,
        "total_safety_stops": sum(int(r["safety_stops"]) for r in rows),
        "total_subagents_spawned": sum(int(r["subagents_spawned"]) for r in rows),
        "total_input_tokens": sum(int(r["input_tokens"]) for r in rows),
        "total_cache_read_tokens": sum(int(r["cache_read_tokens"]) for r in rows),
        "total_cache_creation_tokens": sum(int(r["cache_creation_tokens"]) for r in rows),
        "total_output_tokens": sum(int(r["output_tokens"]) for r in rows),
        "total_cost_usd": round(sum(known_costs), 6) if known_costs else 0.0,
        "turns": rows,
    }


_ENGINE_NOTES: dict[str, list[str]] = {
    "omp": [
        "Parsed omp/pi message_end JSONL. Live capture of this stream is `omp -p --mode json`.",
        "Tool exit codes are taken from toolResult.details.exitCode when present.",
    ],
    "codex": [
        "Parsed Codex rollout JSONL. Live hooks also exist (hooks.json PostToolUse and Stop).",
    ],
    "aider": [
        "Aider has no turn/tool hook. History markdown has assistant text and no shell exit codes.",
    ],
    "cline": [
        "Parsed api_conversation_history-style JSON. Live file hooks also exist under .cline/hooks.",
    ],
    "roo": [
        "Roo Code shipped no hook events (archived 2026-05-15; hook PRs were not merged).",
        "This importer reads the Cline-derived task history JSON only.",
    ],
    "gemini": [
        "Transcript import. Live hooks are AfterTool and AfterAgent in settings.json.",
    ],
    "agy": [
        "transcript.jsonl import. Numeric exit codes are recorded only when a line carries one.",
        "Antigravity PostToolUse error strings are not in this file format.",
    ],
    "cursor": [
        "Transcript import. Live hooks are .cursor/hooks.json. Shell exit codes are not in Cursor's afterShellExecution payload.",
    ],
    "opencode": [
        "Native OpenCode v2 (SessionTransfer.Data) and v1 (opencode export) JSON/JSONL parser.",
        "Tool outcomes come from state.status, shell exit codes from state.metadata.exit / shell.exit, and tokens/cost from assistant step telemetry.",
        "OpenCode's internal SQLite store is not parsed; export locally with `opencode session export <id> > session.json`. Avoid `--sanitize` for local audits because it redacts prompts, file diffs, and shell metadata.",
    ],
    "copilot": [
        "JSON/JSONL message import. Copilot CLI session files are not a documented stable schema; pass an export.",
    ],
    "amp": [
        "JSON/JSONL message import. Amp threads are captured live via the plugin API; this path reads an export.",
    ],
    "claude": [
        "JSON/JSONL message import. Claude Code live hooks are PostToolUse and Stop.",
    ],
    "git": [
        "git has no session transcript. Nothing was graded from a commit hook.",
    ],
}


def parse_engine_session(engine: str, text: str, requested_model: str = "") -> list[dict[str, Any]]:
    eng = (engine or "").strip().lower()
    if eng == "omp":
        return parse_omp_jsonl(text, requested_model=requested_model)
    if eng == "codex":
        return parse_codex_jsonl(text, requested_model=requested_model)
    if eng == "opencode":
        return parse_opencode_export(text, requested_model=requested_model)
    if eng == "aider":
        return parse_aider_history(text, requested_model=requested_model)
    if eng == "git":
        return []
    return parse_message_transcript(text, requested_model=requested_model)


def import_session_file(
    engine: str,
    source: Path,
    out_dir: Path,
    *,
    requested_model: str = "",
) -> dict[str, Any]:
    """Write ``session_receipt.json`` and ``turn_XX_receipt.json`` under ``out_dir``."""
    eng = (engine or "").strip().lower()
    src = Path(source)
    text = src.read_text(encoding="utf-8", errors="replace")
    parsed = parse_engine_session(eng, text, requested_model=requested_model)
    notes = list(_ENGINE_NOTES.get(eng, ["Generic transcript import."]))
    if not parsed:
        notes.append("No turns recognized in the file.")
    receipt = build_session_receipt(
        eng,
        parsed,
        source_path=str(src),
        requested_model=requested_model,
        capture_notes=notes,
    )
    dest = Path(out_dir)
    dest.mkdir(parents=True, exist_ok=True)
    (dest / "session_receipt.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    for row in receipt["turns"]:
        idx = int(row["turn_idx"])
        (dest / f"turn_{idx:02d}_receipt.json").write_text(json.dumps(row, indent=2) + "\n", encoding="utf-8")
    return receipt


def discover_session_files(engine: str, home: Path, repo: Path | None = None) -> list[Path]:
    """Return session files whose locations are documented. Unknown stores are skipped."""
    eng = (engine or "").strip().lower()
    home = Path(home)
    found: list[Path] = []
    candidates: list[Path] = []
    if eng == "codex":
        candidates.append(home / ".codex" / "sessions")
    elif eng == "omp":
        candidates.append(home / ".omp" / "agent" / "sessions")
        candidates.append(home / ".pi" / "agent" / "sessions")
    elif eng == "aider":
        if repo is not None:
            candidates.append(Path(repo) / ".aider.chat.history.md")
        candidates.append(home / ".aider.chat.history.md")
    elif eng == "agy":
        for base in (
            home / ".gemini" / "antigravity",
            home / ".gemini" / "antigravity-cli",
            home / ".gemini" / "antigravity-ide",
        ):
            candidates.append(base / "brain")
    elif eng == "cline":
        candidates.append(home / "Documents" / "Cline" / "Tasks")
        candidates.append(home / ".cline" / "tasks")
    elif eng == "roo":
        candidates.append(home / ".roo" / "tasks")
        candidates.append(home / "Documents" / "Roo-Code" / "tasks")
    elif eng == "gemini":
        candidates.append(home / ".gemini" / "tmp")
    for cand in candidates:
        if cand.is_file():
            found.append(cand)
        elif cand.is_dir():
            for pattern in ("*.jsonl", "*.json", "*.md"):
                found.extend(sorted(cand.rglob(pattern))[:40])
    # Prefer history files and task transcripts over arbitrary json.
    def rank(path: Path) -> tuple[int, str]:
        name = path.name
        if name in ("api_conversation_history.json", ".aider.chat.history.md", "transcript.jsonl"):
            return (0, str(path))
        return (1, str(path))
    uniq: list[Path] = []
    seen: set[str] = set()
    for path in sorted(found, key=rank):
        key = str(path)
        if key in seen:
            continue
        seen.add(key)
        uniq.append(path)
    return uniq[:40]
