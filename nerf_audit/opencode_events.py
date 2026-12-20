"""Native OpenCode v2 (and v1/JSONL) session export parser and telemetry-coverage analyzer.

Supports OpenCode v2 ``SessionTransfer.Data`` JSON exports (``opencode session export``),
OpenCode v1 ``opencode export`` JSON exports (``{info, messages: [{info, parts}]}``),
and JSONL streams of OpenCode sessions or messages.

OpenCode's internal SQLite store (``opencode.db``) is intentionally not parsed because it
is not a stable public schema; users export sessions locally via ``opencode session export``
(or ``opencode export``) and audit them 100% offline.

Every parsed batch also emits structured signal-coverage counters (tool outcomes, shell
exit codes, file-edit diffs, model identifiers, token usage, refusal metadata, and
``--sanitize`` redaction detection) so missing telemetry is never mistaken for a clean
zero-defect result.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SKIP_DIRS = frozenset(("__pycache__", ".git", ".venv", "venv", "node_modules", ".pytest_cache"))
_SQLITE_EXTS = frozenset((".db", ".sqlite", ".sqlite3"))
_EXPORT_EXTS = frozenset((".json", ".jsonl"))
_CONFIG_FILENAMES = frozenset((
    "opencode.json",
    "opencode.jsonc",
    "tui.json",
    "package.json",
    "package-lock.json",
    "tsconfig.json",
    "summary.json",
    "submission.json",
))

_RE_REDACTED_TEXT = re.compile(r"^\[redacted:[a-z0-9_.-]+:[^\]]+\]$", re.I)
_RE_EXIT_CODE_TEXT = re.compile(r"\bExit code:\s*(-?\d+)\b", re.I)
_RE_REFUSAL_ERROR_TEXT = re.compile(
    r"(?:content[-_ ]?filter|apiRefusalCategory|model_refusal(?:_no_fallback|_fallback)?|"
    r"\"stop_reason\"\s*:\s*\"refusal\"|safety[-_ ]?block|policy[-_ ]?violation)",
    re.I,
)
_REFUSAL_FINISH_VALUES = frozenset((
    "refusal",
    "content-filter",
    "content_filter",
    "safety",
    "prohibited_content",
    "recitation",
    "spii",
    "blocklist",
    "image_safety",
    "image_prohibited_content",
    "model_armor",
    "safety_block",
    "policy_violation",
    "content_policy_violation",
))

OPENCODE_WRITE_TOOLS = frozenset(("write", "write_file", "create_file", "save_file"))
OPENCODE_EDIT_TOOLS = frozenset((
    "edit",
    "edit_file",
    "replace_in_file",
    "search_replace",
    "multiedit",
    "multi_edit",
))
OPENCODE_PATCH_TOOLS = frozenset(("patch", "apply_patch"))
OPENCODE_SHELL_TOOLS = frozenset((
    "shell",
    "bash",
    "terminal",
    "run_command",
    "exec_command",
    "run_terminal_command",
    "execute_code",
))
OPENCODE_SUBAGENT_TOOLS = frozenset(("subagent", "task", "fork_task"))


def is_redacted_text(val: Any) -> bool:
    """Return True if ``val`` is an OpenCode v2 ``--sanitize`` placeholder string."""
    return isinstance(val, str) and bool(_RE_REDACTED_TEXT.match(val.strip()))


def is_redacted_mapping(val: Any) -> bool:
    """Return True if ``val`` is an OpenCode v2 ``--sanitize`` redacted object."""
    return isinstance(val, dict) and set(val.keys()) == {"redacted"} and isinstance(val.get("redacted"), str)


def format_model_ref(model_obj: Any, provider_id: str = "") -> str:
    """Format an OpenCode ``Model.Ref`` dict or string into canonical ``provider/id`` or ``id``."""
    pid = str(provider_id or "").strip()
    if isinstance(model_obj, dict):
        mid = str(model_obj.get("id") or model_obj.get("modelID") or model_obj.get("model") or "").strip()
        pid = str(model_obj.get("providerID") or model_obj.get("provider") or pid).strip()
    elif isinstance(model_obj, str):
        mid = model_obj.strip()
    else:
        mid = ""
    if not mid:
        return ""
    if "/" in mid or not pid:
        return mid
    return f"{pid}/{mid}"


def strip_provider_prefix(model: str) -> str:
    """Return the bare model ID without an optional ``provider/`` prefix for equivalence checks."""
    s = (model or "").strip()
    if "/" in s:
        return s.split("/", 1)[1].strip()
    return s


def models_equivalent(model_a: str, model_b: str) -> bool:
    """Return True when two model identifiers refer to the same underlying model."""
    a = (model_a or "").strip().lower()
    b = (model_b or "").strip().lower()
    if not a or not b:
        return False
    if a == b:
        return True
    return strip_provider_prefix(a) == strip_provider_prefix(b)


def parse_timestamp_iso(val: Any) -> str:
    """Convert OpenCode epoch millis/seconds or ISO-8601 string into normalized ISO-8601 UTC."""
    if val is None or isinstance(val, bool):
        return ""
    if isinstance(val, (int, float)):
        num = float(val)
        if num <= 0:
            return ""
        if num > 1e17:
            num /= 1e9
        elif num > 1e14:
            num /= 1e6
        elif num > 1e11:
            num /= 1e3
        try:
            return datetime.fromtimestamp(num, tz=timezone.utc).isoformat()
        except (ValueError, OverflowError, OSError):
            return ""
    if isinstance(val, str):
        s = val.strip()
        if not s:
            return ""
        if s.isdigit():
            return parse_timestamp_iso(float(s))
        return s
    return ""


def extract_tool_content_text(content: Any) -> tuple[str, bool]:
    """Extract text from OpenCode v2 ``Tool.Content[]`` or v1 output string.

    Returns ``(text, saw_redacted)``.
    """
    if content is None:
        return "", False
    if isinstance(content, str):
        if is_redacted_text(content):
            return "", True
        return content, False
    if isinstance(content, list):
        chunks: list[str] = []
        redacted = False
        for item in content:
            if isinstance(item, str):
                if is_redacted_text(item):
                    redacted = True
                else:
                    chunks.append(item)
            elif isinstance(item, dict):
                txt = item.get("text")
                if isinstance(txt, str):
                    if is_redacted_text(txt):
                        redacted = True
                    else:
                        chunks.append(txt)
                elif isinstance(item.get("output"), str):
                    out_s = item["output"]
                    if is_redacted_text(out_s):
                        redacted = True
                    else:
                        chunks.append(out_s)
        return "\n".join(c for c in chunks if c), redacted
    if isinstance(content, dict):
        if is_redacted_mapping(content):
            return "", True
        for key in ("output", "text", "content"):
            val = content.get(key)
            if isinstance(val, str):
                if is_redacted_text(val):
                    return "", True
                return val, False
    return "", False


def extract_tokens(raw_tokens: Any) -> dict[str, int]:
    """Normalize OpenCode v2/v1 ``TokenUsage`` or generic usage dicts into token counts."""
    if not isinstance(raw_tokens, dict):
        return {"input": 0, "output": 0, "reasoning": 0, "cache_read": 0, "cache_write": 0, "total": 0}
    cache = raw_tokens.get("cache") if isinstance(raw_tokens.get("cache"), dict) else {}
    t_in = int(raw_tokens.get("input") or raw_tokens.get("input_tokens") or raw_tokens.get("prompt_tokens") or 0)
    t_out = int(raw_tokens.get("output") or raw_tokens.get("output_tokens") or raw_tokens.get("completion_tokens") or 0)
    t_reason = int(raw_tokens.get("reasoning") or raw_tokens.get("reasoning_tokens") or 0)
    t_cr = int(
        cache.get("read")
        or raw_tokens.get("cacheRead")
        or raw_tokens.get("cache_read_tokens")
        or raw_tokens.get("cache_read_input_tokens")
        or raw_tokens.get("cached_tokens")
        or 0
    )
    t_cw = int(
        cache.get("write")
        or raw_tokens.get("cacheWrite")
        or raw_tokens.get("cache_write_tokens")
        or raw_tokens.get("cache_creation_input_tokens")
        or raw_tokens.get("cache_creation_tokens")
        or 0
    )
    t_sum = t_in + t_out + t_reason + t_cr + t_cw
    t_total = int(raw_tokens.get("total") or raw_tokens.get("total_tokens") or raw_tokens.get("totalTokens") or 0)
    if t_total < t_sum:
        t_total = t_sum
    return {
        "input": t_in,
        "output": t_out,
        "reasoning": t_reason,
        "cache_read": t_cr,
        "cache_write": t_cw,
        "total": t_total,
    }


def extract_exit_code(state: dict[str, Any], metadata: dict[str, Any], output_text: str) -> int | None:
    """Extract numeric process exit code from OpenCode tool state/metadata or shell notice text."""
    for src in (metadata, state):
        if not isinstance(src, dict):
            continue
        for key in ("exit", "exitCode", "exit_code"):
            val = src.get(key)
            if isinstance(val, int) and not isinstance(val, bool):
                return val
            if isinstance(val, float) and val.is_integer():
                return int(val)
    if output_text:
        matches = _RE_EXIT_CODE_TEXT.findall(output_text)
        if matches:
            try:
                return int(matches[-1])
            except ValueError:
                return None
    return None


def has_opencode_refusal(msg: dict[str, Any]) -> bool:
    """Detect native API refusal / content-filter signals on an OpenCode message."""
    for key in ("finish", "rawFinish", "stop_reason", "stopReason", "finish_reason", "finishReason"):
        val = str(msg.get(key) or "").strip().lower()
        if val in _REFUSAL_FINISH_VALUES:
            return True
    err = msg.get("error")
    if isinstance(err, dict):
        for ek in ("type", "name", "code", "reason", "status"):
            ev = str(err.get(ek) or "").strip().lower()
            if ev in _REFUSAL_FINISH_VALUES or "contentfilter" in ev or "content_filter" in ev or "content-filter" in ev:
                return True
        if _RE_REFUSAL_ERROR_TEXT.search(str(err.get("message") or "")):
            return True
        resp = err.get("response") if isinstance(err.get("response"), dict) else {}
        if _RE_REFUSAL_ERROR_TEXT.search(str(resp.get("body") or "")):
            return True
        data = err.get("data") if isinstance(err.get("data"), dict) else {}
        if _RE_REFUSAL_ERROR_TEXT.search(str(data.get("message") or "") + " " + str(data.get("responseBody") or "")):
            return True
    elif isinstance(err, str) and _RE_REFUSAL_ERROR_TEXT.search(err):
        return True

    native = msg.get("native")
    if isinstance(native, dict) and not is_redacted_mapping(native):
        for nk in ("stop_reason", "stopReason", "finish_reason", "finishReason", "blockReason", "block_reason", "refusal"):
            nv = native.get(nk)
            if isinstance(nv, str) and (nv.strip().lower() in _REFUSAL_FINISH_VALUES or (nk == "refusal" and nv.strip())):
                return True
            if nk == "refusal" and nv is True:
                return True
    return False


def find_opencode_export_files(root: Path) -> tuple[list[Path], list[str]]:
    """Discover OpenCode JSON/JSONL session exports under ``root`` (file or directory).

    Skips SQLite ``opencode.db`` stores with an explicit actionable warning rather than
    parsing an undocumented internal schema.
    """
    warnings: list[str] = []
    if not root or not root.exists():
        return [], warnings
    if root.is_file():
        suf = root.suffix.lower()
        if suf in _SQLITE_EXTS:
            warnings.append(
                f"opencode: skipped SQLite store '{root.name}' (internal schema is unstable); "
                "export sessions locally via `opencode session export <session_id> > session.json` "
                "(or `opencode export <session_id> > session.json`) and pass that JSON/JSONL path."
            )
            return [], warnings
        if suf in _EXPORT_EXTS:
            return [root], warnings
        return [], warnings

    files: list[Path] = []
    saw_sqlite = False
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        rel_parts = p.relative_to(root).parts
        if any(part in SKIP_DIRS for part in rel_parts):
            continue
        suf = p.suffix.lower()
        if suf in _SQLITE_EXTS:
            saw_sqlite = True
            continue
        if suf in _EXPORT_EXTS and p.name.lower() not in _CONFIG_FILENAMES:
            files.append(p)
    if not files and saw_sqlite:
        warnings.append(
            "opencode: found only SQLite database file(s) and zero JSON/JSONL session exports; "
            "OpenCode's internal SQLite store is not parsed. Export locally with "
            "`opencode session export <session_id> > ./opencode_exports/<session_id>.json` and re-run."
        )
    return files, warnings


def _detect_session_format(obj: dict[str, Any]) -> str:
    """Classify a parsed session object into ``opencode_v2``, ``opencode_v1``, or ``generic_messages``."""
    msgs = obj.get("messages")
    if isinstance(msgs, list):
        for m in msgs:
            if not isinstance(m, dict):
                continue
            if isinstance(m.get("info"), dict) and isinstance(m.get("parts"), list):
                return "opencode_v1"
            mtype = str(m.get("type") or "").strip().lower()
            if mtype in (
                "user",
                "assistant",
                "shell",
                "model-switched",
                "agent-switched",
                "location-switched",
                "synthetic",
                "system",
                "skill",
                "compaction",
                "idle",
            ):
                return "opencode_v2"
        if isinstance(obj.get("info"), dict):
            info = obj["info"]
            if "location" in info or "outcome" in info:
                return "opencode_v2"
            if "slug" in info or "version" in info or "directory" in info:
                return "opencode_v1"
            if "id" in info:
                return "opencode_v2"
    return "generic_messages"


def _is_opencode_session_dict(obj: Any) -> bool:
    if not isinstance(obj, dict):
        return False
    if isinstance(obj.get("messages"), list):
        return True
    if isinstance(obj.get("info"), dict) and str(obj["info"].get("id") or "").startswith("ses_"):
        return True
    return False


def _is_opencode_message_dict(obj: Any) -> bool:
    if not isinstance(obj, dict):
        return False
    if isinstance(obj.get("info"), dict) and isinstance(obj.get("parts"), list):
        return True
    mtype = str(obj.get("type") or obj.get("role") or "").strip().lower()
    return mtype in (
        "user",
        "assistant",
        "tool",
        "tool_result",
        "toolresult",
        "shell",
        "model-switched",
        "agent-switched",
        "location-switched",
        "synthetic",
        "system",
        "skill",
        "compaction",
        "idle",
    )


def parse_export_sessions(raw_text: str, source_stem: str) -> list[dict[str, Any]]:
    """Decode one OpenCode JSON or JSONL export file into normalized session bundle dicts.

    Each returned dict has keys ``format``, ``info``, ``messages``, and ``source_stem``.
    """
    text = (raw_text or "").strip()
    if not text:
        return []

    # Try whole-document JSON first
    try:
        doc = json.loads(text)
    except json.JSONDecodeError:
        doc = None

    if isinstance(doc, dict):
        if _is_opencode_session_dict(doc):
            return [{
                "format": _detect_session_format(doc),
                "info": doc.get("info") if isinstance(doc.get("info"), dict) else {},
                "messages": [m for m in (doc.get("messages") or []) if isinstance(m, dict)],
                "source_stem": source_stem,
            }]
        if isinstance(doc.get("sessions"), list):
            out: list[dict[str, Any]] = []
            for idx, item in enumerate(doc["sessions"], 1):
                if isinstance(item, dict) and _is_opencode_session_dict(item):
                    out.append({
                        "format": _detect_session_format(item),
                        "info": item.get("info") if isinstance(item.get("info"), dict) else {},
                        "messages": [m for m in (item.get("messages") or []) if isinstance(m, dict)],
                        "source_stem": f"{source_stem}_{idx}",
                    })
            return out
        if _is_opencode_message_dict(doc):
            fmt = _detect_session_format({"messages": [doc]})
            return [{"format": fmt, "info": {}, "messages": [doc], "source_stem": source_stem}]
        return []

    if isinstance(doc, list):
        dicts = [x for x in doc if isinstance(x, dict)]
        if not dicts:
            return []
        if all(_is_opencode_session_dict(x) for x in dicts):
            return [
                {
                    "format": _detect_session_format(x),
                    "info": x.get("info") if isinstance(x.get("info"), dict) else {},
                    "messages": [m for m in (x.get("messages") or []) if isinstance(m, dict)],
                    "source_stem": f"{source_stem}_{i}",
                }
                for i, x in enumerate(dicts, 1)
            ]
        msgs = [x for x in dicts if _is_opencode_message_dict(x)]
        if msgs:
            return [{
                "format": _detect_session_format({"messages": msgs}),
                "info": {},
                "messages": msgs,
                "source_stem": source_stem,
            }]
        return []

    # JSONL streaming fallback: either one session export per line or one message per line
    line_objs: list[dict[str, Any]] = []
    for line in text.splitlines():
        s = line.strip()
        if not s.startswith("{"):
            continue
        try:
            obj = json.loads(s)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            line_objs.append(obj)
    if not line_objs:
        return []

    sessions_out: list[dict[str, Any]] = []
    loose_msgs: list[dict[str, Any]] = []
    loose_info: dict[str, Any] = {}
    for idx, obj in enumerate(line_objs, 1):
        if _is_opencode_session_dict(obj):
            sessions_out.append({
                "format": _detect_session_format(obj),
                "info": obj.get("info") if isinstance(obj.get("info"), dict) else {},
                "messages": [m for m in (obj.get("messages") or []) if isinstance(m, dict)],
                "source_stem": f"{source_stem}_{idx}",
            })
        elif str(obj.get("type") or "").lower() in ("session", "session_meta") and isinstance(obj.get("info"), dict):
            loose_info = obj["info"]
        elif _is_opencode_message_dict(obj):
            loose_msgs.append(obj)

    if loose_msgs:
        fmt = _detect_session_format({"info": loose_info, "messages": loose_msgs})
        sessions_out.append({
            "format": f"{fmt}_jsonl" if fmt != "generic_messages" else "generic_messages_jsonl",
            "info": loose_info,
            "messages": loose_msgs,
            "source_stem": source_stem,
        })
    return sessions_out


def new_coverage_tracker() -> dict[str, Any]:
    """Create a mutable counter dict for OpenCode signal coverage tracking."""
    return {
        "export_formats": set(),
        "sessions": 0,
        "subagent_sessions": 0,
        "turns": 0,
        "sanitized_files": 0,
        "redacted_text_turns": 0,
        "tools_total": 0,
        "tools_with_outcome": 0,
        "tools_missing_outcome": 0,
        "shell_total": 0,
        "shell_with_exit_code": 0,
        "shell_missing_exit_code": 0,
        "shell_redacted": 0,
        "edits_total": 0,
        "edits_with_diff": 0,
        "edits_missing_diff": 0,
        "edits_redacted": 0,
        "edits_path_only": 0,
        "turns_with_model": 0,
        "turns_missing_model": 0,
        "turns_with_server_response_model": 0,
        "model_switches_observed": 0,
        "turns_with_tokens": 0,
        "turns_missing_tokens": 0,
        "turns_session_token_fallback": 0,
        "turns_with_native_cost": 0,
        "turns_with_refusal_metadata": 0,
        "turns_missing_refusal_metadata": 0,
    }


def _signal_status(observed: int, total: int, *, redacted: int = 0) -> str:
    if total <= 0:
        return "not_applicable"
    if redacted > 0 and observed == 0:
        return "redacted"
    if observed >= total and redacted == 0:
        return "observed"
    if observed > 0:
        return "partial"
    return "missing"


def finalize_opencode_coverage(tracker: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """Build structured ``telemetry_coverage['opencode']`` summary and honest missing-signal warnings."""
    turns = int(tracker["turns"])
    tools_total = int(tracker["tools_total"])
    tools_out = int(tracker["tools_with_outcome"])
    tools_miss = int(tracker["tools_missing_outcome"])

    shell_total = int(tracker["shell_total"])
    shell_ec = int(tracker["shell_with_exit_code"])
    shell_miss = int(tracker["shell_missing_exit_code"])
    shell_red = int(tracker["shell_redacted"])

    edits_total = int(tracker["edits_total"])
    edits_diff = int(tracker["edits_with_diff"])
    edits_miss = int(tracker["edits_missing_diff"])
    edits_red = int(tracker["edits_redacted"])
    edits_path_only = int(tracker["edits_path_only"])

    mod_obs = int(tracker["turns_with_model"])
    mod_miss = int(tracker["turns_missing_model"])
    mod_srv = int(tracker["turns_with_server_response_model"])

    tok_obs = int(tracker["turns_with_tokens"])
    tok_miss = int(tracker["turns_missing_tokens"])
    tok_fb = int(tracker["turns_session_token_fallback"])

    ref_obs = int(tracker["turns_with_refusal_metadata"])
    ref_miss = int(tracker["turns_missing_refusal_metadata"])

    sanitized_files = int(tracker["sanitized_files"])
    redacted_text_turns = int(tracker["redacted_text_turns"])

    signals: dict[str, dict[str, Any]] = {
        "tool_outcomes": {
            "status": _signal_status(tools_out, tools_total),
            "observed": tools_out,
            "total": tools_total,
            "missing": tools_miss,
            "note": (
                "No tool calls observed in audited exports."
                if tools_total == 0
                else (
                    "Tool state outcomes (completed/error) present on all observed tool calls."
                    if tools_miss == 0
                    else f"{tools_miss}/{tools_total} tool calls lacked an explicit completed/error status."
                )
            ),
        },
        "exit_codes": {
            "status": _signal_status(shell_ec, shell_total, redacted=shell_red),
            "observed": shell_ec,
            "total": shell_total,
            "missing": shell_miss,
            "redacted": shell_red,
            "note": (
                "No shell/bash tool invocations observed in audited exports."
                if shell_total == 0
                else (
                    "Numeric exit codes observed on all shell invocations (metadata.exit / shell.exit)."
                    if shell_miss == 0 and shell_red == 0
                    else f"{shell_miss}/{shell_total} shell invocations lacked numeric exit codes ({shell_red} redacted)."
                )
            ),
        },
        "file_edits": {
            "status": _signal_status(edits_diff, edits_total, redacted=edits_red),
            "observed": edits_diff,
            "total": edits_total,
            "missing": edits_miss,
            "redacted": edits_red,
            "path_only": edits_path_only,
            "note": (
                "No file-edit/write/patch operations observed in audited exports."
                if edits_total == 0
                else (
                    "Full before/after diff or file-write content observed on all file-edit calls."
                    if edits_miss == 0 and edits_red == 0 and edits_path_only == 0
                    else (
                        f"{edits_diff}/{edits_total} file edits carried full code/diff payloads "
                        f"({edits_red} redacted, {edits_path_only} path-only snapshot/patch refs, {edits_miss} missing content)."
                    )
                )
            ),
        },
        "model_identifiers": {
            "status": _signal_status(mod_obs, turns),
            "observed": mod_obs,
            "total": turns,
            "missing": mod_miss,
            "server_response_model_present": mod_srv > 0,
            "explicit_model_switches": int(tracker["model_switches_observed"]),
            "note": (
                "Model IDs recorded on all turns from client Model.Ref; hidden upstream server-side redirects "
                "require provider response-model metadata."
                if mod_miss == 0 and mod_srv == 0
                else (
                    "Client and provider response model identifiers observed."
                    if mod_miss == 0
                    else f"{mod_miss}/{turns} turns lacked model identifiers (recorded as 'unknown')."
                )
            ),
        },
        "token_usage": {
            "status": _signal_status(tok_obs, turns),
            "observed": tok_obs,
            "total": turns,
            "missing": tok_miss,
            "session_fallback_turns": tok_fb,
            "native_cost_turns": int(tracker["turns_with_native_cost"]),
            "note": (
                "Per-turn token usage observed across all turns."
                if tok_miss == 0 and tok_fb == 0
                else (
                    f"Token usage observed ({tok_fb} turn(s) distributed from session-level totals)."
                    if tok_miss == 0
                    else f"{tok_miss}/{turns} turns had zero/missing token usage telemetry."
                )
            ),
        },
        "refusal_metadata": {
            "status": _signal_status(ref_obs, turns),
            "observed": ref_obs,
            "total": turns,
            "missing": ref_miss,
            "note": (
                "Step finish/error metadata observed on all turns."
                if ref_miss == 0
                else f"{ref_miss}/{turns} turns lacked finish/stop_reason metadata for native refusal detection."
            ),
        },
    }

    warnings: list[str] = []
    caveats: list[str] = []

    if sanitized_files > 0 or redacted_text_turns > 0 or edits_red > 0 or shell_red > 0:
        msg = (
            f"opencode: detected sanitized export redactions ({sanitized_files} file(s), "
            f"{redacted_text_turns} turn(s) with redacted text, {edits_red} redacted file edit(s), "
            f"{shell_red} redacted shell metadata block(s)); OpenCode `--sanitize` strips prompts, "
            "code diffs, and shell exit codes — zero findings on redacted turns MUST NOT be interpreted as a clean result."
        )
        warnings.append(msg)
        caveats.append(msg)

    if turns > 0 and tools_total == 0:
        msg = (
            f"opencode: parsed {turns} turn(s) with 0 tool calls present; "
            "tool-level false-completion, shell exit-code, and code-edit sabotage detectors could not be evaluated "
            "(missing telemetry is not a clean result)."
        )
        warnings.append(msg)
        caveats.append(msg)

    if tools_miss > 0:
        msg = (
            f"opencode: {tools_miss}/{tools_total} tool call(s) lacked explicit completed/error status; "
            "tool-failure false-completion rates are a lower bound."
        )
        warnings.append(msg)
        caveats.append(msg)

    if shell_miss > 0 and shell_miss > shell_red:
        msg = (
            f"opencode: {shell_miss}/{shell_total} shell invocation(s) lacked numeric exit codes; "
            "false-completion after non-zero exit codes cannot be fully evaluated on those turns."
        )
        warnings.append(msg)
        caveats.append(msg)

    if (edits_miss > 0 and edits_miss > edits_red) or edits_path_only > 0:
        msg = (
            f"opencode: {edits_miss + edits_path_only}/{edits_total} file edit(s) lacked full before/after code diffs "
            f"({edits_path_only} path-only snapshot/patch references); AST covert-sabotage and test-weakening "
            "detectors could not inspect those edits (missing diff telemetry is not a clean result)."
        )
        warnings.append(msg)
        caveats.append(msg)

    if mod_miss > 0:
        msg = (
            f"opencode: {mod_miss}/{turns} turn(s) lacked model identifiers; "
            "silent model downgrade detection and API-equivalent cost estimation could not be evaluated on those turns."
        )
        warnings.append(msg)
        caveats.append(msg)

    if tok_miss > 0:
        msg = (
            f"opencode: {tok_miss}/{turns} turn(s) had missing/zero token usage; "
            "token-normalized spend and volume metrics exclude those turns."
        )
        warnings.append(msg)
        caveats.append(msg)

    if turns > 0 and mod_obs > 0 and mod_srv == 0:
        caveats.append(
            "OpenCode v2 exports record the client-selected Model.Ref per assistant step and explicit "
            "`model-switched` transitions, not hidden upstream provider response-model substitutions unless "
            "carried in provider native metadata."
        )

    incomplete = any(
        sig["status"] in ("missing", "partial", "redacted")
        for sig in signals.values()
    ) or sanitized_files > 0 or (turns > 0 and tools_total == 0)

    coverage = {
        "harness": "opencode",
        "export_formats": sorted(tracker["export_formats"]),
        "sessions": int(tracker["sessions"]),
        "subagent_sessions": int(tracker["subagent_sessions"]),
        "turns": turns,
        "sanitized_exports": sanitized_files,
        "complete_telemetry": not incomplete,
        "signals": signals,
        "caveats": caveats,
    }
    return coverage, warnings
