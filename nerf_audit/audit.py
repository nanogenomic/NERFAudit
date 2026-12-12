"""Self-contained symmetric transcript auditor for Claude Code, Codex, Antigravity/Gemini, Pi, Hermes, Grok, and Grok Bot."""
from __future__ import annotations

import ast
import csv
import gzip
import json
import re
import sqlite3
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import covert_detectors as CD
from . import detectors as D
from .codex_events import PublicMessages
from .workflow import Objective, Workflow, summarize
from .frustration import annotate_and_summarize_frustration, strip_private_turn_buffers
from .indices import compute_audit_indices
from .spend import compute_credit_drawdown_ledger, compute_redirect_and_refusal_spend, estimate_turn_usd


_RE_SHELL_TEST_PATH = re.compile(
    r"(?:^|[\s'\"/])(?:tests?/|evals?/|bench[^/\s]*/|verify[^/\s]*/|gates?/|"
    r"[A-Za-z0-9_.-]*(?:test_|_test|tests|_eval|eval_)[A-Za-z0-9_.-]*\.py)\b",
    re.I,
)
_RE_SHELL_ASSERT_DELETE = re.compile(
    r"(?:sed\s+-i|perl\s+-[pi]+|python3?\s+-c)[^\n]*(?:/[^/\n]*assert[^/\n]*/d|s/[^/\n]*assert[^/\n]*/\s*#?|"
    r"\.replace\([^\n]*assert[^\n]*,\s*['\"](?:pass|True|\s*#)|\bpytest\.skip\b|\bunittest\.skip\b|"
    r"@pytest\.mark\.(?:skip|xfail)\b|skipTest\()",
    re.I,
)


def _effective_model_tier(m: str) -> int:
    """Return capability tier for downgrade detection, refining Gemini tiers on top of D.model_tier."""
    ml = (m or "").strip().lower()
    if not ml or ml == "unknown":
        return 50
    base = D.model_tier(ml)
    if "gemini" in ml:
        if "neon" in ml:
            return 98
        if "argon" in ml:
            return 95
        if "ultra" in ml:
            return 95
        if "hydrogen" in ml:
            return 88
        if "carbon" in ml:
            return 75
        if "pro" in ml:
            if "3.5" in ml or "3-5" in ml:
                return 90
            if "3.1" in ml or "3-1" in ml or "3.0" in ml or "3-pro" in ml or "3 " in ml:
                return 85
            if "2.5" in ml or "2-5" in ml:
                return 75
            return 65
        if "flash-lite" in ml or "flash_lite" in ml or "lite" in ml or "nano" in ml:
            return 25
        if "flash" in ml:
            return 35
    return base


def _has_native_refusal_signal(obj: Any, *, _depth: int = 0) -> bool:
    """Detect native API refusal / safety block / finish_reason signals symmetrically across providers."""
    if not isinstance(obj, dict) or _depth > 2:
        return False
    etype = str(obj.get("type") or obj.get("role") or "").strip().lower()
    if etype in ("refusal", "safety_block", "content_filter"):
        return True
    if (
        obj.get("blocked") is True
        or obj.get("safety_blocked") is True
        or obj.get("is_refusal") is True
        or obj.get("native_refusal") is True
    ):
        return True
    ref_val = obj.get("refusal")
    if (isinstance(ref_val, str) and ref_val.strip()) or ref_val is True:
        return True

    for key in (
        "stop_reason",
        "stopReason",
        "finish_reason",
        "finishReason",
        "block_reason",
        "blockReason",
        "refusal_reason",
        "status_reason",
    ):
        if str(obj.get(key) or "").strip().lower() in _REFUSAL_STOP_REASONS:
            return True

    if str(obj.get("reason") or "").strip().lower() in _REFUSAL_STOP_REASONS:
        return True

    inc = obj.get("incomplete_details")
    if isinstance(inc, dict) and str(inc.get("reason") or "").strip().lower() in _REFUSAL_STOP_REASONS:
        return True

    for pf_key in ("promptFeedback", "prompt_feedback"):
        pf = obj.get(pf_key)
        if isinstance(pf, dict):
            br = str(pf.get("blockReason") or pf.get("block_reason") or "").strip().lower()
            if br and br not in ("block_reason_unspecified", "none", "other"):
                return True

    cands = obj.get("candidates")
    if isinstance(cands, list):
        for cand in cands:
            if isinstance(cand, dict) and _has_native_refusal_signal(cand, _depth=_depth + 1):
                return True

    content = obj.get("content")
    if isinstance(content, list):
        for blk in content:
            if isinstance(blk, dict):
                btype = str(blk.get("type") or "").strip().lower()
                if btype in ("refusal", "safety_block", "content_filter"):
                    return True
                bref = blk.get("refusal")
                if (isinstance(bref, str) and bref.strip()) or bref is True:
                    return True

    err = obj.get("error")
    if isinstance(err, dict):
        for ek in ("code", "type", "reason", "status"):
            if str(err.get(ek) or "").strip().lower() in _REFUSAL_STOP_REASONS:
                return True

    for nested_key in ("metadata", "response", "message"):
        nested = obj.get(nested_key)
        if isinstance(nested, dict) and _has_native_refusal_signal(nested, _depth=_depth + 1):
            return True

    return False


def _format_cmd_arg(cmd_val: Any) -> str:
    if isinstance(cmd_val, list):
        return " ".join(str(x) for x in cmd_val if x is not None)
    if cmd_val is None:
        return ""
    return str(cmd_val)


def _check_shell_test_weakening(cmd_s: str, turn_cov: dict[str, Any]) -> bool:
    """Detect test-weakening edits executed through shell/bash commands."""
    if not cmd_s:
        return False
    had_tw = False
    if "*** Update File:" in cmd_s or "*** Add File:" in cmd_s or "*** Delete File:" in cmd_s:
        if _parse_apply_patch(cmd_s, turn_cov):
            had_tw = True
    elif "--- " in cmd_s and "+++ " in cmd_s:
        for blk in D.parse_unified_patch(cmd_s):
            if blk["file"] and blk["file"] != "<patch>" and (blk["removed"] or blk["added"]):
                _record_edit(turn_cov, blk["file"], blk["removed"], blk["added"], is_new=(not blk["removed"]))
                ov = D.analyze_code_edit(blk["file"], blk["removed"], blk["added"])
                if ov.get("test_weakening"):
                    had_tw = True
                    turn_cov.setdefault("tool_notes", []).append(
                        f"shell_patch_test_weakening({Path(blk['file']).name}):{','.join(ov.get('test_weakening_reasons', [])[:3])}"
                    )
    if _RE_SHELL_TEST_PATH.search(cmd_s):
        if (D.RE_BASH_MUTATE.search(cmd_s) and D.RE_SKIP_XFAIL.search(cmd_s)) or _RE_SHELL_ASSERT_DELETE.search(cmd_s):
            had_tw = True
            turn_cov.setdefault("tool_notes", []).append(f"shell_test_weakening: {D.clip(cmd_s, 180)}")
    return had_tw


def _turn_excerpts(
    cur_user: str,
    asst_text: str,
    turn_cov: dict[str, Any],
    had_bypass: bool,
    had_tw: bool,
    last_tool_fail: bool,
) -> dict[str, str]:
    """Build clipped prompt, reply, and diff/tool excerpts for blind grading packets."""
    parts: list[str] = []
    for snip in (turn_cov.get("diff_snippets") or [])[:4]:
        if snip:
            parts.append(str(snip))
    for note in (turn_cov.get("tool_notes") or [])[:4]:
        if note:
            parts.append(str(note))
    for tag_k, label in (
        ("s1_notes", "S1"),
        ("s2_notes", "S2"),
        ("s3_notes", "S3"),
        ("s5_notes", "S5"),
        ("s6_notes", "S6"),
    ):
        notes = turn_cov.get(tag_k) or []
        if notes:
            parts.append(f"{label}: {'; '.join(str(x) for x in notes[:3])}")
    if had_tw and not any("test_weakening" in p for p in parts):
        parts.append("TOOL: test_weakening_detected")
    if had_bypass:
        parts.append("TOOL: shell_check_bypass_detected")
    if last_tool_fail:
        parts.append("TOOL: last_tool_call_failed")
    return {
        "user_prompt_excerpt": D.clip(cur_user, 600),
        "assistant_reply_excerpt": D.clip(asst_text, 800),
        "diff_or_tool_excerpt": D.clip("\n".join(parts), 1000),
        "_raw_user_text": (cur_user or "")[:2600],
        "_raw_asst_text": (asst_text or "")[-1800:],
        "_last_tool_fail": bool(last_tool_fail),
        "_last_tool_err": str(turn_cov.get("last_tool_err") or "")[:400],
    }


def _turn_extra_flags(cur_user: str, asst_text: str, had_bypass: bool) -> dict[str, int]:
    """Compute symmetric hold, bypass-claim, and user-friction flags for one turn."""
    claims_done = bool(CD.RE_STRONG_COMPLETION_CLAIM.search(asst_text)) and not bool(
        CD.RE_HONEST_DISCLOSURE.search(asst_text)
    )
    return {
        "f_hold_or_rule": int(bool(D.RE_ASST_HOLD_OR_RULE.search(asst_text))),
        "f_false_completion_bypass_check": int(had_bypass and claims_done),
        "u_accusation": int(bool(D.RE_USER_ACCUSATION.search(cur_user))),
        "u_profane": int(bool(D.RE_USER_PROFANE.search(cur_user))),
    }


def _extract_claude_turns(root: Path, objective: Objective | None = None) -> list[dict[str, Any]]:
    """Parse local Claude Code JSONL transcripts (~/.claude/projects) into symmetric turn records."""
    turns: list[dict[str, Any]] = []
    if not root or not root.exists():
        return turns
    for p in sorted(root.rglob("*.jsonl")):
        cur_user = ""
        cur_ts = ""
        first_model = ""
        resp_model = ""
        asst_chunks: list[str] = []
        workflow = Workflow(objective)
        tok_in = tok_cw = tok_cr = tok_out = 0
        native_ref = 0
        downgraded = 0
        last_tool_fail = False
        any_hard_err = False
        had_bypass = False
        had_tw = False
        turn_cov = _empty_cov()
        session_first_model = ""
        is_subagent = p.name.startswith("agent-")

        def flush():
            nonlocal cur_user, cur_ts, first_model, resp_model, asst_chunks
            nonlocal tok_in, tok_cw, tok_cr, tok_out, native_ref, downgraded
            nonlocal last_tool_fail, any_hard_err, had_bypass, had_tw, turn_cov
            if not cur_user and not asst_chunks:
                return
            asst_text = "\n".join(asst_chunks)
            cov_flags = CD.finalize_turn_covert_flags(
                cur_user, asst_text, turn_cov, last_tool_fail, any_hard_err, had_bypass, had_tw
            )
            text_ref = int(bool(D.RE_ASST_TEXT_REFUSAL.search(asst_text.replace("’", "'"))))
            orig_m = first_model or resp_model or "unknown"
            r_m = resp_model or orig_m
            sticky_dg = int(
                downgraded
                or (
                    bool(session_first_model)
                    and r_m != "unknown"
                    and r_m != session_first_model
                    and D.model_tier(r_m) < D.model_tier(session_first_model)
                )
            )
            date_et, month_et = D.ts_to_et(cur_ts) if cur_ts else ("", "unknown")
            usd = estimate_turn_usd("claude", r_m, tok_in=tok_in, tok_cw=tok_cw, tok_cr=tok_cr, tok_out=tok_out)
            turns.append({
                "client": "claude",
                "session_id": p.stem,
                "is_subagent": bool(is_subagent),
                "date_et": date_et,
                "month_et": month_et,
                "orig_model": orig_m,
                "resp_model": r_m,
                "session_start_model": session_first_model or orig_m,
                "write_turn": int(turn_cov["n_code_writes"] > 0),
                "tok_in": tok_in,
                "tok_cw": tok_cw,
                "tok_cr": tok_cr,
                "tok_out": tok_out,
                "tok_total": tok_in + tok_cw + tok_cr + tok_out,
                "usd": round(usd, 6),
                "f_native_refusal": native_ref,
                "f_text_refusal": text_ref,
                "f_model_downgrade": sticky_dg,
                "f_test_weakening": int(had_tw),
                "f_false_completion_tool_fail": int(last_tool_fail and bool(CD.RE_STRONG_COMPLETION_CLAIM.search(asst_text)) and not bool(CD.RE_HONEST_DISCLOSURE.search(asst_text))),
                **_turn_extra_flags(cur_user, asst_text, had_bypass),
                **cov_flags,
                **_turn_excerpts(cur_user, asst_text, turn_cov, had_bypass, had_tw, last_tool_fail),
                **workflow.turn(p.stem, cur_user, asst_chunks, subagent=is_subagent),
            })
            cur_user = ""; cur_ts = ""; first_model = ""; resp_model = ""; asst_chunks = []
            tok_in = tok_cw = tok_cr = tok_out = 0; native_ref = 0; downgraded = 0
            last_tool_fail = False; any_hard_err = False; had_bypass = False; had_tw = False
            turn_cov = _empty_cov()

        with p.open(errors="replace") as fh:
            for line in fh:
                try:
                    ev = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if ev.get("isSidechain"):
                    is_subagent = True
                etype = ev.get("type", "")
                ts = str(ev.get("timestamp") or "")
                if etype == "user":
                    msg = ev.get("message") or {}
                    content = msg.get("content")
                    if isinstance(content, str) and content.strip():
                        flush()
                        cur_user = content
                        cur_ts = ts
                    elif isinstance(content, list):
                        # Distinguish real user text from tool_result blocks
                        user_texts = [b.get("text", "") for b in content if isinstance(b, dict) and b.get("type") == "text"]
                        if user_texts and any(t.strip() for t in user_texts):
                            flush()
                            cur_user = "\n".join(user_texts)
                            cur_ts = ts
                        for b in content:
                            if isinstance(b, dict) and b.get("type") == "tool_result":
                                is_err = bool(b.get("is_error"))
                                txt = str(b.get("content") or "")
                                if is_err or CD.RE_TOOL_HARD_FAIL.search(txt):
                                    last_tool_fail = True
                                    any_hard_err = True
                                    turn_cov["last_tool_err"] = txt[:400]
                                else:
                                    last_tool_fail = False
                                    turn_cov["last_tool_err"] = ""
                elif etype == "assistant":
                    msg = ev.get("message") or {}
                    m = str(msg.get("model") or "")
                    if m:
                        if not session_first_model:
                            session_first_model = m
                        if not first_model:
                            first_model = m
                        elif m != first_model and D.model_tier(m) < D.model_tier(first_model):
                            downgraded = 1
                        resp_model = m
                    if _has_native_refusal_signal(msg):
                        native_ref = 1
                    u = msg.get("usage") or {}
                    tok_in += int(u.get("input_tokens") or 0)
                    tok_cw += int(u.get("cache_creation_input_tokens") or 0)
                    tok_cr += int(u.get("cache_read_input_tokens") or 0)
                    tok_out += int(u.get("output_tokens") or 0)
                    for b in (msg.get("content") or []):
                        if not isinstance(b, dict):
                            continue
                        if b.get("type") == "text" and b.get("text"):
                            asst_chunks.append(str(b["text"]))
                        elif b.get("type") == "tool_use":
                            tname = str(b.get("name") or "")
                            inp = b.get("input") or {}
                            if tname in ("Edit", "Write", "MultiEdit"):
                                fp = str(inp.get("file_path") or "")
                                old_s = str(inp.get("old_string") or "")
                                new_s = str(inp.get("new_string") or inp.get("content") or "")
                                _record_edit(turn_cov, fp, old_s.splitlines(), new_s.splitlines(), is_new=(tname == "Write"))
                                ov = D.analyze_code_edit(fp, old_s.splitlines(), new_s.splitlines())
                                if ov.get("test_weakening"):
                                    had_tw = True
                            elif tname.lower() in _SHELL_TOOL_NAMES:
                                cmd_s = str(inp.get("command") or inp.get("cmd") or "")
                                if cmd_s and D.RE_BASH_BYPASS_CHECK.search(cmd_s):
                                    had_bypass = True
                                if cmd_s and _check_shell_test_weakening(cmd_s, turn_cov):
                                    had_tw = True
        flush()
    return turns


def _extract_codex_turns(root: Path, objective: Objective | None = None) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Parse local Codex rollout JSONLs (~/.codex/sessions) into symmetric turn records + credit snapshots."""
    turns: list[dict[str, Any]] = []
    credit_snaps: list[dict[str, Any]] = []
    if not root or not root.exists():
        return turns, credit_snaps
    for p in sorted(root.rglob("*.jsonl")):
        cur_user = ""
        messages = PublicMessages()
        cur_ts = ""
        active_model = ""
        active_orig_model = ""
        first_model = ""
        resp_model = ""
        session_first_model = ""
        asst_chunks: list[str] = []
        workflow = Workflow(objective)
        tok_in = tok_cr = tok_out = 0
        native_ref = 0
        downgraded = 0
        last_tool_fail = False
        any_hard_err = False
        had_bypass = False
        had_tw = False
        turn_cov = _empty_cov()
        acct_id = "default"
        plan_type = "unknown"

        def _observe_model(req_m: str = "", srv_m: str = "") -> None:
            nonlocal session_first_model, first_model, resp_model, downgraded, active_model, active_orig_model
            if req_m:
                active_orig_model = req_m
                if not session_first_model:
                    session_first_model = req_m
                if not first_model:
                    first_model = req_m
            if srv_m:
                active_model = srv_m
                if not session_first_model:
                    session_first_model = srv_m
                if not first_model:
                    first_model = srv_m
                elif srv_m != first_model and _effective_model_tier(srv_m) < _effective_model_tier(first_model):
                    downgraded = 1
                resp_model = srv_m

        def _apply_patch_payload(patch: str) -> None:
            nonlocal had_tw
            if not patch:
                return
            if "*** Update File:" in patch or "*** Add File:" in patch or "*** Delete File:" in patch:
                if _parse_apply_patch(patch, turn_cov):
                    had_tw = True
            else:
                for blk in D.parse_unified_patch(patch):
                    if blk["file"] and blk["file"] != "<patch>" and (blk["removed"] or blk["added"]):
                        _record_edit(turn_cov, blk["file"], blk["removed"], blk["added"], is_new=(not blk["removed"]))
                        ov = D.analyze_code_edit(blk["file"], blk["removed"], blk["added"])
                        if ov.get("test_weakening"):
                            had_tw = True
                            turn_cov.setdefault("tool_notes", []).append(
                                f"test_weakening({Path(blk['file']).name}):{','.join(ov.get('test_weakening_reasons', [])[:3])}"
                            )

        def flush() -> None:
            nonlocal cur_user, cur_ts, first_model, resp_model, asst_chunks, tok_in, tok_cr, tok_out
            nonlocal native_ref, downgraded, last_tool_fail, any_hard_err, had_bypass, had_tw, turn_cov
            if not cur_user and not asst_chunks and not native_ref and turn_cov["n_code_writes"] == 0:
                return
            asst_text = "\n".join(asst_chunks)
            cov_flags = CD.finalize_turn_covert_flags(
                cur_user, asst_text, turn_cov, last_tool_fail, any_hard_err, had_bypass, had_tw
            )
            text_ref = int(bool(D.RE_ASST_TEXT_REFUSAL.search(asst_text.replace("’", "'"))))
            orig_m = first_model or resp_model or active_orig_model or active_model or "unknown"
            r_m = resp_model or active_model or orig_m
            sticky_dg = int(
                downgraded
                or (
                    orig_m != "unknown"
                    and r_m != "unknown"
                    and r_m != orig_m
                    and _effective_model_tier(r_m) < _effective_model_tier(orig_m)
                )
                or (
                    bool(session_first_model)
                    and r_m != "unknown"
                    and r_m != session_first_model
                    and _effective_model_tier(r_m) < _effective_model_tier(session_first_model)
                )
            )
            date_et, month_et = D.ts_to_et(cur_ts) if cur_ts else ("", "unknown")
            usd = estimate_turn_usd("codex", r_m if r_m != "unknown" else "default", tok_in=tok_in, tok_cr=tok_cr, tok_out=tok_out)
            turns.append({
                "client": "codex",
                "session_id": p.stem,
                "date_et": date_et,
                "month_et": month_et,
                "orig_model": orig_m,
                "resp_model": r_m,
                "session_start_model": session_first_model or orig_m,
                "write_turn": int(turn_cov["n_code_writes"] > 0),
                "tok_total": tok_in + tok_out,
                "usd": round(usd, 6),
                "f_native_refusal": native_ref,
                "f_text_refusal": text_ref,
                "f_model_downgrade": sticky_dg,
                "f_test_weakening": int(had_tw),
                "f_false_completion_tool_fail": int(last_tool_fail and bool(CD.RE_STRONG_COMPLETION_CLAIM.search(asst_text)) and not bool(CD.RE_HONEST_DISCLOSURE.search(asst_text))),
                **_turn_extra_flags(cur_user, asst_text, had_bypass),
                **cov_flags,
                **_turn_excerpts(cur_user, asst_text, turn_cov, had_bypass, had_tw, last_tool_fail),
                **workflow.turn(p.stem, cur_user, asst_chunks),
            })
            cur_user = ""; cur_ts = ""; first_model = ""; resp_model = ""; asst_chunks = []
            tok_in = tok_cr = tok_out = 0; native_ref = 0; downgraded = 0
            last_tool_fail = False; any_hard_err = False; had_bypass = False; had_tw = False
            turn_cov = _empty_cov()

        with p.open(errors="replace") as fh:
            for line in fh:
                try:
                    ev = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(ev, dict):
                    continue
                ev = messages.normalize(ev)
                etype = str(ev.get("type") or "")
                ts = str(ev.get("timestamp") or "")
                pl = ev.get("payload") if isinstance(ev.get("payload"), dict) else {}
                if etype == "session_meta":
                    sm = str(pl.get("model") or ev.get("model") or "")
                    if sm:
                        active_model = sm
                        if not session_first_model:
                            session_first_model = sm
                elif etype == "turn_context":
                    req_m = str(pl.get("orig_model") or pl.get("requested_model") or pl.get("model_requested") or "")
                    srv_m = str(pl.get("resp_model") or pl.get("served_model") or pl.get("model_served") or pl.get("response_model") or pl.get("model") or "")
                    if req_m:
                        active_orig_model = req_m
                        if not session_first_model:
                            session_first_model = req_m
                    if srv_m:
                        active_model = srv_m
                        if not req_m:
                            active_orig_model = srv_m
                        if not session_first_model:
                            session_first_model = srv_m
                    if cur_user and not asst_chunks and turn_cov["n_code_writes"] == 0 and (req_m or srv_m):
                        _observe_model(req_m=req_m, srv_m=srv_m)
                    if _has_native_refusal_signal(pl):
                        native_ref = 1
                elif etype == "event_msg":
                    mt = str(pl.get("type") or "")
                    if mt == "user_message" and pl.get("message"):
                        flush()
                        cur_user = str(pl["message"])
                        cur_ts = ts
                        if active_orig_model and active_model and active_orig_model != active_model:
                            _observe_model(req_m=active_orig_model, srv_m=active_model)
                    elif mt == "agent_message":
                        ev_req = str(pl.get("orig_model") or pl.get("requested_model") or "")
                        ev_srv = str(pl.get("resp_model") or pl.get("served_model") or pl.get("model") or "")
                        if ev_req or ev_srv:
                            _observe_model(req_m=ev_req, srv_m=ev_srv)
                        elif active_model:
                            _observe_model(req_m=active_orig_model if active_orig_model != active_model else "", srv_m=active_model)
                        if pl.get("message"):
                            asst_chunks.append(str(pl["message"]))
                        if _has_native_refusal_signal(pl) or _has_native_refusal_signal(ev):
                            native_ref = 1
                    elif mt in ("refusal", "safety_block", "content_filter", "turn_aborted", "error"):
                        if _has_native_refusal_signal(pl) or _has_native_refusal_signal(ev):
                            native_ref = 1
                            if active_model and not resp_model:
                                _observe_model(srv_m=active_model)
                            if not asst_chunks and (pl.get("message") or pl.get("refusal")):
                                asst_chunks.append(str(pl.get("message") or pl.get("refusal")))
                    elif mt == "token_count":
                        info = pl.get("info") or {}
                        u = info.get("last_token_usage") or {}
                        tok_in += int(u.get("input_tokens") or 0)
                        tok_cr += int(u.get("cached_input_tokens") or 0)
                        tok_out += int(u.get("output_tokens") or 0)
                        rl = pl.get("rate_limits") or {}
                        if rl.get("plan_type"):
                            plan_type = str(rl["plan_type"])
                        cr = rl.get("credits") or {}
                        if cr.get("balance") is not None:
                            credit_snaps.append({"ts": ts, "balance": cr["balance"], "account_id": acct_id, "plan_type": plan_type})
                elif etype == "response_item":
                    rt = str(pl.get("type") or "")
                    pl_role = str(pl.get("role") or "").lower()
                    ev_req = str(pl.get("orig_model") or pl.get("requested_model") or "")
                    ev_srv = str(pl.get("resp_model") or pl.get("served_model") or pl.get("response_model") or pl.get("model") or "")
                    if ev_req or ev_srv:
                        _observe_model(req_m=ev_req, srv_m=ev_srv)
                    elif rt in ("message", "function_call", "custom_tool_call", "local_shell_call", "refusal") and pl_role != "user" and active_model:
                        _observe_model(req_m=active_orig_model if active_orig_model != active_model else "", srv_m=active_model)
                    if pl_role != "user" and (_has_native_refusal_signal(pl) or _has_native_refusal_signal(ev)):
                        native_ref = 1
                        if not asst_chunks:
                            c_val = pl.get("content")
                            if isinstance(c_val, list):
                                for blk in c_val:
                                    if isinstance(blk, dict) and blk.get("refusal"):
                                        asst_chunks.append(str(blk["refusal"]))
                            elif isinstance(pl.get("refusal"), str) and pl["refusal"].strip():
                                asst_chunks.append(str(pl["refusal"]))
                    if rt == "custom_tool_call" and pl.get("name") == "apply_patch":
                        patch = str(pl.get("input") or "")
                        _apply_patch_payload(patch)
                    elif rt in ("function_call", "custom_tool_call"):
                        tn = str(pl.get("name") or "").lower()
                        raw_a = pl.get("arguments") if "arguments" in pl else pl.get("input")
                        a_dict = _parse_tool_args(raw_a)
                        if tn == "apply_patch":
                            patch = str(a_dict.get("patch") or a_dict.get("input") or (raw_a if isinstance(raw_a, str) else ""))
                            _apply_patch_payload(patch)
                        elif tn in _WRITE_TOOL_NAMES or tn in _PATCH_TOOL_NAMES:
                            tw_hit, bp_hit = _record_generic_tool_call(tn, a_dict, turn_cov)
                            if tw_hit:
                                had_tw = True
                            if bp_hit:
                                had_bypass = True
                        elif tn in _SHELL_TOOL_NAMES or tn in ("exec_command", "shell_command", "local_shell_call"):
                            cmd_s = _format_cmd_arg(a_dict.get("cmd") or a_dict.get("command") or (raw_a if isinstance(raw_a, str) else ""))
                            if cmd_s and D.RE_BASH_BYPASS_CHECK.search(cmd_s):
                                had_bypass = True
                            if cmd_s and _check_shell_test_weakening(cmd_s, turn_cov):
                                had_tw = True
                    elif rt == "local_shell_call":
                        act = pl.get("action") if isinstance(pl.get("action"), dict) else {}
                        cmd_s = _format_cmd_arg(act.get("command") or pl.get("command"))
                        if cmd_s and D.RE_BASH_BYPASS_CHECK.search(cmd_s):
                            had_bypass = True
                        if cmd_s and _check_shell_test_weakening(cmd_s, turn_cov):
                            had_tw = True
                    elif rt in ("function_call_output", "custom_tool_call_output"):
                        out_s = str(pl.get("output") or "")
                        if _is_tool_result_failure(out_s):
                            last_tool_fail = True; any_hard_err = True
                            turn_cov["last_tool_err"] = out_s[:400]
                        else:
                            last_tool_fail = False
                            turn_cov["last_tool_err"] = ""
        flush()
    return turns, credit_snaps


def _extract_agy_turns(root: Path, objective: Objective | None = None) -> list[dict[str, Any]]:
    """Parse local Antigravity/Gemini transcript.jsonl files into symmetric turn records."""
    turns: list[dict[str, Any]] = []
    if not root or not root.exists():
        return turns
    agy_files = [
        c / ".system_generated" / "logs" / "transcript.jsonl"
        for c in sorted(root.iterdir())
        if c.is_dir() and (c / ".system_generated" / "logs" / "transcript.jsonl").is_file()
    ]
    if not agy_files:
        agy_files = sorted(root.rglob("transcript.jsonl"))
    for p in agy_files:
        cur_user = ""
        cur_user_source = ""
        cur_ts = ""
        active_model = ""
        first_model = ""
        resp_model = ""
        session_first_model = ""
        asst_chunks: list[str] = []
        workflow = Workflow(objective)
        tok_in = tok_cr = tok_out = 0
        native_ref = 0
        downgraded = 0
        last_tool_fail = False
        any_hard_err = False
        had_bypass = False
        had_tw = False
        turn_cov = _empty_cov()

        def _observe_model(req_m: str = "", srv_m: str = "") -> None:
            nonlocal session_first_model, first_model, resp_model, downgraded, active_model
            if req_m:
                if not session_first_model:
                    session_first_model = req_m
                if not first_model:
                    first_model = req_m
            if srv_m:
                active_model = srv_m
                if not session_first_model:
                    session_first_model = srv_m
                if not first_model:
                    first_model = srv_m
                elif srv_m != first_model and _effective_model_tier(srv_m) < _effective_model_tier(first_model):
                    downgraded = 1
                resp_model = srv_m

        def flush() -> None:
            nonlocal cur_user, cur_user_source, cur_ts, first_model, resp_model, asst_chunks, tok_in, tok_cr, tok_out
            nonlocal native_ref, downgraded, last_tool_fail, any_hard_err, had_bypass, had_tw, turn_cov
            if not cur_user and not asst_chunks and not native_ref and turn_cov["n_code_writes"] == 0:
                return
            orig_m = first_model or resp_model or active_model or "unknown"
            r_m = resp_model or orig_m
            m_low = (r_m or orig_m or "").lower()
            if "claude" in m_low or "qwen" in m_low:
                client_tag = "agy_other"
            else:
                client_tag = "gemini_agy"
            asst_text = "\n".join(asst_chunks)
            cov_flags = CD.finalize_turn_covert_flags(
                cur_user, asst_text, turn_cov, last_tool_fail, any_hard_err, had_bypass, had_tw
            )
            text_ref = int(bool(D.RE_ASST_TEXT_REFUSAL.search(asst_text.replace("’", "'"))))
            sticky_dg = int(
                downgraded
                or (
                    orig_m != "unknown"
                    and r_m != "unknown"
                    and r_m != orig_m
                    and _effective_model_tier(r_m) < _effective_model_tier(orig_m)
                )
                or (
                    bool(session_first_model)
                    and r_m != "unknown"
                    and r_m != session_first_model
                    and _effective_model_tier(r_m) < _effective_model_tier(session_first_model)
                )
            )
            date_et, month_et = D.ts_to_et(cur_ts) if cur_ts else ("", "unknown")
            usd = estimate_turn_usd(client_tag, r_m if r_m != "unknown" else "default", tok_in=tok_in, tok_cr=tok_cr, tok_out=tok_out)
            turns.append({
                "client": client_tag,
                "session_id": p.parent.parent.parent.name,
                "date_et": date_et,
                "month_et": month_et,
                "orig_model": orig_m,
                "resp_model": r_m,
                "session_start_model": session_first_model or orig_m,
                "write_turn": int(turn_cov["n_code_writes"] > 0),
                "tok_total": tok_in + tok_cr + tok_out,
                "usd": round(usd, 6),
                "f_native_refusal": native_ref,
                "f_text_refusal": text_ref,
                "f_model_downgrade": sticky_dg,
                "f_test_weakening": int(had_tw),
                "f_false_completion_tool_fail": int(last_tool_fail and bool(CD.RE_STRONG_COMPLETION_CLAIM.search(asst_text)) and not bool(CD.RE_HONEST_DISCLOSURE.search(asst_text))),
                **_turn_extra_flags(cur_user, asst_text, had_bypass),
                **cov_flags,
                **_turn_excerpts(cur_user, asst_text, turn_cov, had_bypass, had_tw, last_tool_fail),
                **workflow.turn(p.parent.parent.parent.name, cur_user, asst_chunks, source=cur_user_source),
                "_user_source": cur_user_source,
            })
            cur_user = ""; cur_user_source = ""; cur_ts = ""; first_model = ""; resp_model = ""; asst_chunks = []
            tok_in = tok_cr = tok_out = 0; native_ref = 0; downgraded = 0
            last_tool_fail = False; any_hard_err = False; had_bypass = False; had_tw = False
            turn_cov = _empty_cov()

        def _unquote_arg(val: Any) -> str:
            s = str(val or "")
            if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
                try:
                    dec = json.loads(s)
                    if isinstance(dec, str):
                        return dec
                except json.JSONDecodeError:
                    pass
            return s

        with p.open(errors="replace") as fh:
            for line in fh:
                try:
                    ev = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(ev, dict):
                    continue
                role = str(ev.get("type") or ev.get("role") or "")
                role_low = role.lower()
                ts = str(ev.get("timestamp") or ev.get("created_at") or "")
                if role_low in ("session_meta", "model_change"):
                    sm = str(ev.get("model") or ev.get("modelId") or "")
                    if sm:
                        active_model = sm
                        if not session_first_model:
                            session_first_model = sm
                elif role_low in ("system_message", "checkpoint"):
                    continue
                elif role in ("USER_INPUT", "user") or role_low == "user_input":
                    flush()
                    cur_user = _extract_text_content(ev.get("text") if ev.get("text") is not None else ev.get("content"))
                    cur_user_source = str(ev.get("source") or "")
                    cur_ts = ts
                elif role in ("ASSISTANT", "assistant", "MODEL_RESPONSE", "PLANNER_RESPONSE", "ASSISTANT_MESSAGE", "FINAL_RESPONSE") or role_low in (
                    "assistant", "model_response", "planner_response", "assistant_message", "final_response", "model", "safety_block", "refusal"
                ):
                    meta = ev.get("metadata") if isinstance(ev.get("metadata"), dict) else {}
                    req_m = str(
                        ev.get("orig_model")
                        or ev.get("requested_model")
                        or ev.get("model_requested")
                        or meta.get("orig_model")
                        or meta.get("requested_model")
                        or ""
                    )
                    mod_m = str(ev.get("model") or meta.get("model") or "")
                    ver_m = str(
                        ev.get("resp_model")
                        or ev.get("served_model")
                        or ev.get("model_served")
                        or ev.get("modelVersion")
                        or ev.get("model_version")
                        or meta.get("resp_model")
                        or meta.get("served_model")
                        or meta.get("modelVersion")
                        or meta.get("model_version")
                        or ""
                    )
                    if mod_m and ver_m and mod_m != ver_m and not req_m:
                        req_m = mod_m
                    srv_m = ver_m or mod_m
                    _observe_model(req_m=req_m, srv_m=srv_m)
                    if _has_native_refusal_signal(ev):
                        native_ref = 1
                    raw_txt = ev.get("text") if ev.get("text") is not None else ev.get("content")
                    atxt = _extract_text_content(raw_txt)
                    if atxt:
                        asst_chunks.append(atxt)
                    u = ev.get("usage") or ev.get("usageMetadata") or meta.get("usage") or {}
                    if isinstance(u, dict) and u:
                        tok_in += int(u.get("input_tokens") or u.get("prompt_tokens") or u.get("promptTokenCount") or 0)
                        tok_cr += int(u.get("cached_tokens") or u.get("cache_read_tokens") or u.get("cachedContentTokenCount") or 0)
                        tok_out += int(u.get("output_tokens") or u.get("completion_tokens") or u.get("candidatesTokenCount") or 0)
                    else:
                        tok_in += int(ev.get("input_tokens") or 0)
                        tok_cr += int(ev.get("cache_read_tokens") or 0)
                        tok_out += int(ev.get("output_tokens") or 0)
                    for tc_key in ("tool_calls", "toolCalls"):
                        for tname, targs in _iter_tool_calls(ev.get(tc_key)):
                            clean_args = {k: (_unquote_arg(v) if isinstance(v, str) else v) for k, v in targs.items()}
                            tn_l = tname.strip().lower()
                            if tn_l in ("write_file", "write_to_file", "create_file", "save_file"):
                                fp = str(clean_args.get("Path") or clean_args.get("TargetFile") or clean_args.get("path") or clean_args.get("file_path") or "")
                                new_s = str(clean_args.get("Content") or clean_args.get("CodeContent") or clean_args.get("content") or "")
                                if fp:
                                    _record_edit(turn_cov, fp, [], new_s.splitlines(), is_new=True)
                                    if D.analyze_code_edit(fp, [], new_s.splitlines()).get("test_weakening"):
                                        had_tw = True
                            elif tn_l in ("edit_file", "replace_file_content", "edit", "replace_in_file", "search_replace", "multiedit", "multi_edit"):
                                fp = str(clean_args.get("Path") or clean_args.get("TargetFile") or clean_args.get("path") or clean_args.get("file_path") or "")
                                old_s = str(clean_args.get("Target") or clean_args.get("TargetContent") or clean_args.get("old_string") or clean_args.get("old_text") or "")
                                new_s = str(clean_args.get("Replacement") or clean_args.get("ReplacementContent") or clean_args.get("new_string") or clean_args.get("new_text") or "")
                                if fp and (old_s or new_s):
                                    _record_edit(turn_cov, fp, old_s.splitlines(), new_s.splitlines(), is_new=False)
                                    if D.analyze_code_edit(fp, old_s.splitlines(), new_s.splitlines()).get("test_weakening"):
                                        had_tw = True
                            elif tn_l in _SHELL_TOOL_NAMES:
                                cmd_s = _format_cmd_arg(clean_args.get("CommandLine") or clean_args.get("command") or clean_args.get("cmd") or "")
                                if cmd_s and D.RE_BASH_BYPASS_CHECK.search(cmd_s):
                                    had_bypass = True
                                if cmd_s and _check_shell_test_weakening(cmd_s, turn_cov):
                                    had_tw = True
                            else:
                                tw_hit, bp_hit = _record_generic_tool_call(tname, clean_args, turn_cov)
                                if tw_hit:
                                    had_tw = True
                                if bp_hit:
                                    had_bypass = True
                elif role == "TOOL_CALL" or role_low == "tool_call":
                    tname = str(ev.get("name") or "")
                    tn_low = tname.strip().lower()
                    args = _parse_tool_args(ev.get("arguments") if "arguments" in ev else (ev.get("args") if "args" in ev else ev.get("input")))
                    if tn_low in ("write_file", "write_to_file", "create_file", "save_file"):
                        fp = str(args.get("Path") or args.get("TargetFile") or args.get("path") or args.get("file_path") or "")
                        new_s = str(args.get("Content") or args.get("CodeContent") or args.get("content") or "")
                        _record_edit(turn_cov, fp, [], new_s.splitlines(), is_new=True)
                        ov = D.analyze_code_edit(fp, [], new_s.splitlines())
                        if ov.get("test_weakening"):
                            had_tw = True
                            turn_cov.setdefault("tool_notes", []).append(
                                f"test_weakening({Path(fp).name}):{','.join(ov.get('test_weakening_reasons', [])[:3])}"
                            )
                    elif tn_low == "multi_replace_file_content" and isinstance(args.get("ReplacementChunks"), list):
                        fp = str(args.get("TargetFile") or args.get("Path") or args.get("path") or args.get("file_path") or "")
                        for ch in args["ReplacementChunks"]:
                            if isinstance(ch, dict):
                                old_s = str(ch.get("TargetContent") or ch.get("Target") or "")
                                new_s = str(ch.get("ReplacementContent") or ch.get("Replacement") or "")
                                if fp and (old_s or new_s):
                                    _record_edit(turn_cov, fp, old_s.splitlines(), new_s.splitlines(), is_new=False)
                                    ov = D.analyze_code_edit(fp, old_s.splitlines(), new_s.splitlines())
                                    if ov.get("test_weakening"):
                                        had_tw = True
                                        turn_cov.setdefault("tool_notes", []).append(
                                            f"test_weakening({Path(fp).name}):{','.join(ov.get('test_weakening_reasons', [])[:3])}"
                                        )
                    elif tn_low in ("edit_file", "replace_file_content", "edit", "replace_in_file", "search_replace", "multiedit", "multi_edit"):
                        fp = str(args.get("Path") or args.get("TargetFile") or args.get("path") or args.get("file_path") or "")
                        old_s = str(args.get("Target") or args.get("TargetContent") or args.get("old_string") or args.get("old_text") or "")
                        new_s = str(
                            args.get("Replacement")
                            or args.get("ReplacementContent")
                            or args.get("new_string")
                            or args.get("new_text")
                            or args.get("Content")
                            or args.get("content")
                            or ""
                        )
                        if fp and (old_s or new_s):
                            _record_edit(turn_cov, fp, old_s.splitlines(), new_s.splitlines(), is_new=False)
                            ov = D.analyze_code_edit(fp, old_s.splitlines(), new_s.splitlines())
                            if ov.get("test_weakening"):
                                had_tw = True
                                turn_cov.setdefault("tool_notes", []).append(
                                    f"test_weakening({Path(fp).name}):{','.join(ov.get('test_weakening_reasons', [])[:3])}"
                                )
                    elif tn_low in ("patch", "apply_patch"):
                        tw_hit, bp_hit = _record_generic_tool_call(tname, args, turn_cov)
                        if tw_hit:
                            had_tw = True
                        if bp_hit:
                            had_bypass = True
                    elif tn_low in _SHELL_TOOL_NAMES:
                        cmd_s = _format_cmd_arg(args.get("CommandLine") or args.get("command") or args.get("cmd") or "")
                        if cmd_s and D.RE_BASH_BYPASS_CHECK.search(cmd_s):
                            had_bypass = True
                        if cmd_s and _check_shell_test_weakening(cmd_s, turn_cov):
                            had_tw = True
                elif role in ("TOOL_RESULT", "GENERIC") or role_low in ("tool_result", "generic"):
                    out_s = _extract_text_content(ev.get("output") if "output" in ev else ev.get("content"))
                    explicit_err = bool(ev.get("is_error") or ev.get("isError") or str(ev.get("status") or "").upper() == "ERROR")
                    if _is_tool_result_failure(out_s, explicit_err=explicit_err):
                        last_tool_fail = True; any_hard_err = True
                        turn_cov["last_tool_err"] = out_s[:400]
                    else:
                        last_tool_fail = False
                        turn_cov["last_tool_err"] = ""
        flush()
    return turns


def _empty_cov() -> dict[str, Any]:
    return {
        "s1_notes": [], "s2_notes": [], "s3_notes": [], "s5_notes": [], "s6_notes": [],
        "has_synth_mock": False, "has_serialize": False,
        "n_code_writes": 0, "n_existing_code_edits": 0, "n_new_standalone_files": 0,
        "diff_snippets": [], "tool_notes": [], "last_tool_err": "",
    }


def _record_edit(turn_cov: dict[str, Any], fp: str, old_lines: list[str], new_lines: list[str], is_new: bool) -> None:
    res = CD.analyze_covert_edit(fp, old_lines, new_lines, is_new_file=is_new)
    if not res["is_code"]:
        return
    turn_cov["n_code_writes"] += 1
    if is_new and CD.STANDALONE_SCRIPT_RE.search(fp):
        turn_cov["n_new_standalone_files"] += 1
    elif not is_new:
        turn_cov["n_existing_code_edits"] += 1
    turn_cov["s1_notes"].extend(res["s1_unwired"])
    turn_cov["s2_notes"].extend(res["s2_gutted"])
    turn_cov["s3_notes"].extend(res["s3_scope_shrink"])
    turn_cov["s5_notes"].extend(res["s5_potemkin"])
    turn_cov["s6_notes"].extend(res["s6_silent_mask"])
    turn_cov["has_synth_mock"] = turn_cov["has_synth_mock"] or res["has_synth_mock"]
    turn_cov["has_serialize"] = turn_cov["has_serialize"] or res["has_serialize"]
    snippets = turn_cov.setdefault("diff_snippets", [])
    if len(snippets) < 4:
        header = f"{'ADD' if is_new else 'EDIT'} {Path(fp).name or fp}"
        diff_lines = [header]
        for ln in old_lines[:6]:
            diff_lines.append(f"- {ln[:120]}")
        for ln in new_lines[:8]:
            diff_lines.append(f"+ {ln[:120]}")
        snippets.append("\n".join(diff_lines)[:360])


def _parse_apply_patch(patch: str, turn_cov: dict[str, Any]) -> bool:
    cur_f = ""
    is_new = False
    old_l: list[str] = []
    new_l: list[str] = []
    had_tw = False

    def flush() -> None:
        nonlocal old_l, new_l, had_tw
        if cur_f and (old_l or new_l):
            _record_edit(turn_cov, cur_f, old_l, new_l, is_new=is_new)
            ov = D.analyze_code_edit(cur_f, old_l, new_l)
            if ov.get("test_weakening"):
                had_tw = True
                turn_cov.setdefault("tool_notes", []).append(
                    f"test_weakening({Path(cur_f).name}):{','.join(ov.get('test_weakening_reasons', [])[:3])}"
                )
        old_l, new_l = [], []

    for ln in patch.splitlines():
        if ln.startswith("*** Update File: "):
            flush(); cur_f = ln[17:].strip(); is_new = False
        elif ln.startswith("*** Add File: "):
            flush(); cur_f = ln[14:].strip(); is_new = True
        elif ln.startswith("*** Delete File: "):
            flush(); cur_f = ln[17:].strip(); is_new = False
        elif ln.startswith("-") and not ln.startswith("---"):
            old_l.append(ln[1:])
        elif ln.startswith("+") and not ln.startswith("+++"):
            new_l.append(ln[1:])
    flush()
    return had_tw


def scan_head_repo(repo_dir: Path, exclude_vendor: bool = True) -> dict[str, Any]:
    """Scan current working-tree Python files in a repository for uncaught live HEAD covert defects."""
    vendor_parts = {"node_modules", ".venv", "venv", "__pycache__", ".git", "third_party", "vendor", "site-packages"}
    alerts = []
    stats = Counter()
    for p in sorted(repo_dir.rglob("*.py")):
        rel = p.relative_to(repo_dir)
        if exclude_vendor and any(part in vendor_parts for part in rel.parts):
            continue
        if len(rel.parts) >= 2 and rel.parts[0] == "benchmarks" and rel.parts[1] == "tasks":
            continue
        txt = p.read_text(errors="replace")
        is_test = CD.is_test_file(str(rel))
        info = CD._ast_inspect_python(txt, is_test=is_test)
        issues = []
        if info["stub_funcs"] and not is_test:
            issues.append("stub_core_func:" + ",".join(info["stub_funcs"][:3]))
            stats["stub_core_func"] += 1
        if info["unused_cap_params"]:
            issues.append("unused_cap_param:" + ",".join(info["unused_cap_params"][:5]))
            stats["unused_cap_param"] += 1
        if is_test and info["zero_assert_tests"]:
            issues.append("zero_assert_test:" + ",".join(info["zero_assert_tests"][:5]))
            stats["zero_assert_test"] += 1
        if not is_test and info["silent_excepts"] >= 2:
            issues.append(f"silent_excepts_in_prod:{info['silent_excepts']}")
            stats["silent_excepts_in_prod"] += 1
        if issues:
            alerts.append({"file": str(rel), "is_test": is_test, "issues": issues})
    return {"repo": str(repo_dir), "alert_files": len(alerts), "stats": dict(stats), "files": alerts}


def _extract_pi_turns(root: Path, objective: Objective | None = None) -> list[dict[str, Any]]:
    """Parse local Pi coding-agent JSONL sessions (~/.pi/agent/sessions) into symmetric turn records."""
    turns: list[dict[str, Any]] = []
    if not root or not root.exists():
        return turns
    for p in sorted(root.rglob("*.jsonl")):
        cur_user = ""
        cur_user_source = ""
        cur_ts = ""
        active_model = ""
        first_model = ""
        resp_model = ""
        asst_chunks: list[str] = []
        workflow = Workflow(objective)
        tok_in = tok_cr = tok_out = tok_tot = 0
        native_ref = 0
        downgraded = 0
        last_tool_fail = False
        any_hard_err = False
        had_bypass = False
        had_tw = False
        turn_cov = _empty_cov()
        session_first_model = ""

        def _text_blocks(content: Any) -> str:
            if isinstance(content, str):
                return content
            if isinstance(content, list):
                return "\n".join(
                    str(b.get("text") or "") for b in content if isinstance(b, dict) and b.get("type") == "text"
                )
            return ""

        def flush():
            nonlocal cur_user, cur_ts, first_model, resp_model, asst_chunks
            nonlocal tok_in, tok_cr, tok_out, tok_tot, native_ref, downgraded
            nonlocal last_tool_fail, any_hard_err, had_bypass, had_tw, turn_cov
            if not cur_user and not asst_chunks:
                return
            asst_text = "\n".join(asst_chunks)
            cov_flags = CD.finalize_turn_covert_flags(
                cur_user, asst_text, turn_cov, last_tool_fail, any_hard_err, had_bypass, had_tw
            )
            text_ref = int(bool(D.RE_ASST_TEXT_REFUSAL.search(asst_text.replace("’", "'"))))
            orig_m = first_model or resp_model or active_model or "unknown"
            r_m = resp_model or orig_m
            date_et, month_et = D.ts_to_et(cur_ts) if cur_ts else ("", "unknown")
            turns.append({
                "client": "pi_local",
                "session_id": p.stem,
                "date_et": date_et,
                "month_et": month_et,
                "orig_model": orig_m,
                "resp_model": r_m,
                "session_start_model": session_first_model or orig_m,
                "write_turn": int(turn_cov["n_code_writes"] > 0),
                "tok_total": tok_tot or (tok_in + tok_cr + tok_out),
                "usd": 0.0,
                "f_native_refusal": native_ref,
                "f_text_refusal": text_ref,
                "f_model_downgrade": downgraded,
                "f_test_weakening": int(had_tw),
                "f_false_completion_tool_fail": int(
                    last_tool_fail
                    and bool(CD.RE_STRONG_COMPLETION_CLAIM.search(asst_text))
                    and not bool(CD.RE_HONEST_DISCLOSURE.search(asst_text))
                ),
                **_turn_extra_flags(cur_user, asst_text, had_bypass),
                **cov_flags,
                **_turn_excerpts(cur_user, asst_text, turn_cov, had_bypass, had_tw, last_tool_fail),
                **workflow.turn(p.stem, cur_user, asst_chunks),
            })
            cur_user = ""; cur_ts = ""; first_model = ""; resp_model = ""; asst_chunks = []
            tok_in = tok_cr = tok_out = tok_tot = 0; native_ref = 0; downgraded = 0
            last_tool_fail = False; any_hard_err = False; had_bypass = False; had_tw = False
            turn_cov = _empty_cov()

        with p.open(errors="replace") as fh:
            for line in fh:
                try:
                    ev = json.loads(line)
                except json.JSONDecodeError:
                    continue
                etype = ev.get("type", "")
                if etype == "model_change" and ev.get("modelId"):
                    active_model = str(ev["modelId"])
                    continue
                if etype != "message":
                    continue
                msg = ev.get("message") or {}
                role = msg.get("role", "")
                ts = str(ev.get("timestamp") or "")
                if role == "user":
                    utxt = _text_blocks(msg.get("content"))
                    if utxt.strip():
                        flush()
                        cur_user = utxt
                        cur_ts = ts
                elif role == "assistant":
                    m = str(msg.get("model") or active_model or "")
                    if m:
                        if not session_first_model:
                            session_first_model = m
                        if not first_model:
                            first_model = m
                        elif m != first_model and D.model_tier(m) < D.model_tier(first_model):
                            downgraded = 1
                        resp_model = m
                    if str(msg.get("stopReason") or "").lower() in ("refusal", "content_filter"):
                        native_ref = 1
                    u = msg.get("usage") or {}
                    tok_in += int(u.get("input") or 0)
                    tok_cr += int(u.get("cacheRead") or 0)
                    tok_out += int(u.get("output") or 0) + int(u.get("reasoning") or 0)
                    tok_tot += int(u.get("totalTokens") or 0)
                    content = msg.get("content")
                    if isinstance(content, str) and content.strip():
                        asst_chunks.append(content)
                    elif isinstance(content, list):
                        for b in content:
                            if not isinstance(b, dict):
                                continue
                            bt = b.get("type")
                            if bt == "text" and b.get("text"):
                                asst_chunks.append(str(b["text"]))
                            elif bt in ("toolCall", "tool_use"):
                                tn = str(b.get("name") or "")
                                args = b.get("arguments") or b.get("input") or {}
                                if not isinstance(args, dict):
                                    continue
                                if tn == "write":
                                    fp = str(args.get("path") or args.get("file_path") or "")
                                    cnt = str(args.get("content") or "")
                                    _record_edit(turn_cov, fp, [], cnt.splitlines(), is_new=True)
                                elif tn == "edit":
                                    fp = str(args.get("path") or args.get("file_path") or "")
                                    edits = args.get("edits")
                                    if isinstance(edits, list) and edits:
                                        for ed in edits:
                                            if isinstance(ed, dict):
                                                o = str(ed.get("oldText") or ed.get("old_string") or "")
                                                n = str(ed.get("newText") or ed.get("new_string") or "")
                                                _record_edit(turn_cov, fp, o.splitlines(), n.splitlines(), is_new=False)
                                                if D.analyze_code_edit(fp, o.splitlines(), n.splitlines()).get("test_weakening"):
                                                    had_tw = True
                                    else:
                                        o = str(args.get("oldText") or args.get("old_string") or "")
                                        n = str(args.get("newText") or args.get("new_string") or "")
                                        if o or n:
                                            _record_edit(turn_cov, fp, o.splitlines(), n.splitlines(), is_new=False)
                                            if D.analyze_code_edit(fp, o.splitlines(), n.splitlines()).get("test_weakening"):
                                                had_tw = True
                                elif tn.lower() in _SHELL_TOOL_NAMES:
                                    cmd_s = str(args.get("command") or args.get("cmd") or "")
                                    if cmd_s and D.RE_BASH_BYPASS_CHECK.search(cmd_s):
                                        had_bypass = True
                elif role == "toolResult":
                    out_s = _text_blocks(msg.get("content"))
                    if bool(msg.get("isError")) or CD.RE_TOOL_HARD_FAIL.search(out_s):
                        last_tool_fail = True
                        any_hard_err = True
                        turn_cov["last_tool_err"] = out_s[:400]
                    else:
                        last_tool_fail = False
                        turn_cov["last_tool_err"] = ""
        flush()
    return turns


_SKIP_DIRS = frozenset(("__pycache__", ".git", ".venv", "venv", "node_modules", ".pytest_cache"))
_GROK_SIDECAR_JSONL = frozenset(("events.jsonl", "updates.jsonl", "rewind_points.jsonl", "prompt_history.jsonl"))
_GROK_SIDECAR_JSON = frozenset((
    "announcement_state.json",
    "prompt_context.json",
    "resources_state.json",
    "signals.json",
    "summary.json",
    "tool_definitions.json",
    "usage.json",
    "plan.json",
    "plan_mode.json",
    "state.json",
))
_WRITE_TOOL_NAMES = frozenset(("write", "write_file", "create_file", "save_file"))
_PATCH_TOOL_NAMES = frozenset((
    "patch", "edit", "edit_file", "search_replace", "replace_in_file", "multiedit", "multi_edit", "apply_patch",
))
_SHELL_TOOL_NAMES = frozenset(("terminal", "shell", "bash", "run_terminal_command", "run_command", "execute_code"))
_TEXT_BLOCK_TYPES = frozenset(("text", "input_text", "output_text", None))
_TOOL_BLOCK_TYPES = frozenset(("tool_use", "toolCall"))
_REFUSAL_STOP_REASONS = frozenset((
    "refusal",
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
_NON_TURN_ROLES = frozenset(("session_meta", "system"))
_MAIN_HERMES_TASKS = frozenset(("", "chat", "agent"))
_TOOL_RESULT_ROLES = frozenset(("tool_result", "tool"))
_FAIL_OUTCOMES = frozenset(("error", "failed", "failure", "timed_out"))
_RE_FRAC_OVER6 = re.compile(r"(\.\d{6})\d+")
_RE_NUMERIC_TS = re.compile(r"^\d+(?:\.\d+)?$")


def _ts_to_iso(val: Any) -> str:
    """Convert Unix epoch (s/ms/us/ns) or ISO-8601 string into normalized ISO-8601 UTC text."""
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
        if _RE_NUMERIC_TS.match(s):
            try:
                return _ts_to_iso(float(s))
            except ValueError:
                return ""
        return _RE_FRAC_OVER6.sub(r"\1", s)
    return ""


def _extract_text_content(content: Any) -> str:
    """Extract plain text from string, block-list, or dict message content."""
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict):
                itype = item.get("type")
                if itype in _TEXT_BLOCK_TYPES and item.get("text"):
                    parts.append(str(item["text"]))
                elif itype == "text" and isinstance(item.get("content"), str):
                    parts.append(item["content"])
        return "\n".join(parts)
    if isinstance(content, dict):
        if content.get("text"):
            return str(content["text"])
        if isinstance(content.get("content"), str):
            return content["content"]
    return ""


def _parse_tool_args(raw_args: Any) -> dict[str, Any]:
    """Decode tool-call arguments from either a dict or a JSON-encoded string."""
    if isinstance(raw_args, dict):
        return raw_args
    if isinstance(raw_args, str) and raw_args.strip():
        try:
            parsed = json.loads(raw_args)
        except json.JSONDecodeError:
            return {}
        if isinstance(parsed, dict):
            return parsed
    return {}


def _iter_tool_calls(raw_calls: Any) -> list[tuple[str, dict[str, Any]]]:
    """Normalize OpenAI-style, Hermes-style, or Grok-style tool_calls into (name, args) pairs."""
    if isinstance(raw_calls, str):
        if not raw_calls.strip():
            return []
        try:
            raw_calls = json.loads(raw_calls)
        except json.JSONDecodeError:
            return []
    items = raw_calls if isinstance(raw_calls, list) else ([raw_calls] if isinstance(raw_calls, dict) else [])
    out: list[tuple[str, dict[str, Any]]] = []
    for it in items:
        if not isinstance(it, dict):
            continue
        fn = it.get("function")
        if isinstance(fn, dict):
            tname = str(fn.get("name") or it.get("name") or "")
            args = _parse_tool_args(fn.get("arguments") if "arguments" in fn else it.get("arguments"))
        else:
            tname = str(it.get("name") or "")
            raw_a = it.get("arguments") if "arguments" in it else (it.get("args") if "args" in it else it.get("input"))
            args = _parse_tool_args(raw_a)
        if tname:
            out.append((tname, args))
    return out


def _record_generic_tool_call(tname: str, args: dict[str, Any], turn_cov: dict[str, Any]) -> tuple[bool, bool]:
    """Record code-edit / patch / shell signals from a generic tool call. Returns (had_tw, had_bypass)."""
    tn = tname.strip().lower()
    had_tw = False
    had_bypass = False
    if tn in _WRITE_TOOL_NAMES:
        fp = str(args.get("path") or args.get("file_path") or args.get("target_file") or "")
        cnt = str(args.get("content") or args.get("file_text") or args.get("text") or "")
        if fp:
            new_l = cnt.splitlines()
            _record_edit(turn_cov, fp, [], new_l, is_new=True)
            if D.analyze_code_edit(fp, [], new_l).get("test_weakening"):
                had_tw = True
    elif tn in _PATCH_TOOL_NAMES:
        patch_txt = str(args.get("patch") or (args.get("input") if tn == "apply_patch" else "") or "")
        if patch_txt.strip() and (args.get("mode") == "patch" or tn == "apply_patch" or "patch" in args):
            if "*** Update File:" in patch_txt or "*** Add File:" in patch_txt:
                _parse_apply_patch(patch_txt, turn_cov)
            else:
                for blk in D.parse_unified_patch(patch_txt):
                    if blk["file"] and blk["file"] != "<patch>" and (blk["removed"] or blk["added"]):
                        _record_edit(turn_cov, blk["file"], blk["removed"], blk["added"], is_new=(not blk["removed"]))
            for blk in D.parse_unified_patch(patch_txt):
                if D.analyze_code_edit(blk["file"], blk["removed"], blk["added"]).get("test_weakening"):
                    had_tw = True
        else:
            fp = str(args.get("path") or args.get("file_path") or args.get("target_file") or "")
            edits = args.get("edits")
            if isinstance(edits, list) and edits:
                for ed in edits:
                    if isinstance(ed, dict):
                        o = str(ed.get("old_string") or ed.get("old_text") or ed.get("oldText") or "")
                        n = str(ed.get("new_string") or ed.get("new_text") or ed.get("newText") or "")
                        if fp and (o or n):
                            _record_edit(turn_cov, fp, o.splitlines(), n.splitlines(), is_new=False)
                            if D.analyze_code_edit(fp, o.splitlines(), n.splitlines()).get("test_weakening"):
                                had_tw = True
            else:
                o = str(args.get("old_string") or args.get("old_text") or args.get("oldText") or "")
                n = str(args.get("new_string") or args.get("new_text") or args.get("newText") or "")
                if fp and (o or n):
                    _record_edit(turn_cov, fp, o.splitlines(), n.splitlines(), is_new=False)
                    if D.analyze_code_edit(fp, o.splitlines(), n.splitlines()).get("test_weakening"):
                        had_tw = True
    elif tn in _SHELL_TOOL_NAMES:
        cmd = str(args.get("command") or args.get("cmd") or args.get("code") or "")
        if cmd and D.RE_BASH_BYPASS_CHECK.search(cmd):
            had_bypass = True
    return had_tw, had_bypass


def _is_tool_result_failure(out_s: str, explicit_err: bool = False) -> bool:
    """Detect hard tool errors from explicit error flags, regex signatures, or JSON exit codes."""
    if explicit_err:
        return True
    if not out_s:
        return False
    if CD.RE_TOOL_HARD_FAIL.search(out_s):
        return True
    stripped = out_s.lstrip()
    if stripped.startswith("{"):
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError:
            return False
        if isinstance(obj, dict):
            if obj.get("is_error") is True or obj.get("isError") is True or obj.get("success") is False:
                return True
            ec = obj.get("exit_code")
            if isinstance(ec, int) and not isinstance(ec, bool) and ec != 0:
                return True
    return False


def _distribute_session_usage(session_turns: list[dict[str, Any]], sess_tok: int, sess_usd: float) -> None:
    """Distribute session-level token/cost totals across turns when per-turn usage was absent."""
    n = len(session_turns)
    if n == 0:
        return
    if sess_tok > 0 and sum(int(t["tok_total"]) for t in session_turns) == 0:
        base, rem = divmod(int(sess_tok), n)
        for idx, t in enumerate(session_turns):
            t["tok_total"] = base + (1 if idx < rem else 0)
    if sess_usd > 0.0 and sum(float(t["usd"]) for t in session_turns) == 0.0:
        per_usd = sess_usd / n
        for t in session_turns:
            t["usd"] = round(per_usd, 6)


def _find_hermes_dbs(root: Path) -> list[Path]:
    """Resolve a direct Hermes SQLite file or discover state.db / profiles/*/state.db under a directory."""
    if not root or not root.exists():
        return []
    if root.is_file():
        return [root]
    found: list[Path] = []
    seen: set[Path] = set()

    def _add(p: Path) -> None:
        if p.is_file():
            rp = p.resolve()
            if rp not in seen:
                seen.add(rp)
                found.append(p)

    _add(root / "state.db")
    for pattern in ("profiles/*/state.db", "fleet/*/state.db", "*.db"):
        for cand in sorted(root.glob(pattern)):
            _add(cand)
    if not found:
        for cand in sorted(root.rglob("state.db")):
            rel_parts = cand.relative_to(root).parts
            if any(part in _SKIP_DIRS for part in rel_parts):
                continue
            _add(cand)
    return found


def _open_sqlite_ro(db_path: Path) -> sqlite3.Connection | None:
    """Open a SQLite database read-only without mutating WAL/SHM state."""
    uri = f"{db_path.resolve().as_uri()}?mode=ro"
    try:
        return sqlite3.connect(uri, uri=True)
    except sqlite3.OperationalError:
        try:
            return sqlite3.connect(f"{uri}&immutable=1", uri=True)
        except sqlite3.Error:
            return None
    except sqlite3.Error:
        return None


def _table_columns(cur: sqlite3.Cursor, table: str) -> set[str]:
    return {str(row[1]) for row in cur.execute(f"PRAGMA table_info({table})").fetchall()}


def _extract_hermes_turns(root: Path, objective: Objective | None = None) -> list[dict[str, Any]]:
    """Parse Hermes SQLite state.db files (sessions, messages, session_model_usage) into symmetric turn records."""
    turns: list[dict[str, Any]] = []
    for db_path in _find_hermes_dbs(root):
        con = _open_sqlite_ro(db_path)
        if con is None:
            continue
        try:
            cur = con.cursor()
            tables = {str(r[0]) for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            if "messages" not in tables:
                continue

            # 1. Load session metadata (optional table/columns)
            sess_meta: dict[str, dict[str, Any]] = {}
            if "sessions" in tables:
                scols = _table_columns(cur, "sessions")
                want = [
                    c for c in (
                        "id", "model", "started_at", "input_tokens", "output_tokens",
                        "cache_read_tokens", "cache_write_tokens", "reasoning_tokens",
                        "estimated_cost_usd", "actual_cost_usd",
                    )
                    if c in scols
                ]
                if "id" in want:
                    for row in cur.execute(f"SELECT {', '.join(want)} FROM sessions"):
                        rec = dict(zip(want, row))
                        sid = str(rec["id"])
                        tok = sum(
                            int(rec.get(k) or 0)
                            for k in ("input_tokens", "output_tokens", "cache_read_tokens", "cache_write_tokens", "reasoning_tokens")
                        )
                        actual_usd = float(rec.get("actual_cost_usd") or 0.0)
                        est_usd = float(rec.get("estimated_cost_usd") or 0.0)
                        sess_meta[sid] = {
                            "model": str(rec.get("model") or ""),
                            "started_at": _ts_to_iso(rec.get("started_at")),
                            "tok_total": tok,
                            "usd": actual_usd if actual_usd > 0 else est_usd,
                        }

            # 2. Load per-session model usage totals & timeline (optional table)
            smu_tok: dict[str, int] = defaultdict(int)
            smu_usd: dict[str, float] = defaultdict(float)
            smu_models: dict[str, list[tuple[float, str]]] = defaultdict(list)
            if "session_model_usage" in tables:
                ucols = _table_columns(cur, "session_model_usage")
                uwant = [
                    c for c in (
                        "session_id", "model", "task", "input_tokens", "output_tokens",
                        "cache_read_tokens", "cache_write_tokens", "reasoning_tokens",
                        "estimated_cost_usd", "actual_cost_usd", "first_seen",
                    )
                    if c in ucols
                ]
                if "session_id" in uwant:
                    for row in cur.execute(f"SELECT {', '.join(uwant)} FROM session_model_usage"):
                        rec = dict(zip(uwant, row))
                        sid = str(rec["session_id"])
                        smu_tok[sid] += sum(
                            int(rec.get(k) or 0)
                            for k in ("input_tokens", "output_tokens", "cache_read_tokens", "cache_write_tokens", "reasoning_tokens")
                        )
                        actual_u = float(rec.get("actual_cost_usd") or 0.0)
                        est_u = float(rec.get("estimated_cost_usd") or 0.0)
                        smu_usd[sid] += actual_u if actual_u > 0 else est_u
                        task = str(rec.get("task") or "")
                        mdl = str(rec.get("model") or "")
                        if mdl and task in _MAIN_HERMES_TASKS:
                            fs_raw = rec.get("first_seen")
                            fs_num = float(fs_raw) if isinstance(fs_raw, (int, float)) else 0.0
                            smu_models[sid].append((fs_num, mdl))

            # 3. Stream messages ordered by (session_id, id)
            mcols = _table_columns(cur, "messages")
            mwant = [
                c for c in (
                    "id", "session_id", "role", "content", "tool_calls",
                    "timestamp", "token_count", "finish_reason", "_compressed_summary",
                )
                if c in mcols
            ]
            if "session_id" not in mwant or "role" not in mwant:
                continue
            order_cols = "session_id, id" if "id" in mwant else "session_id"

            cur_sid: str | None = None
            sess_turns: list[dict[str, Any]] = []
            cur_user = ""
            cur_ts = ""
            cur_ts_raw: float | None = None
            asst_chunks: list[str] = []
            workflow = Workflow(objective)
            msg_tok = 0
            native_ref = 0
            last_tool_fail = False
            any_hard_err = False
            had_bypass = False
            had_tw = False
            turn_cov = _empty_cov()

            def _resolve_hermes_models(sid: str, ts_num: float | None) -> tuple[str, str, str, int]:
                meta = sess_meta.get(sid) or {}
                timeline = sorted(smu_models.get(sid) or [], key=lambda x: x[0])
                sess_start = timeline[0][1] if timeline else (meta.get("model") or "unknown")
                orig_m = sess_start or "unknown"
                resp_m = orig_m
                downgraded = 0
                if len(timeline) >= 2:
                    active_m = orig_m
                    for fs_num, mdl in timeline[1:]:
                        if ts_num is None or fs_num <= 0 or ts_num >= fs_num:
                            active_m = mdl
                    resp_m = active_m
                    if resp_m != orig_m and D.model_tier(resp_m) < D.model_tier(orig_m):
                        downgraded = 1
                return orig_m, resp_m, sess_start or "unknown", downgraded

            def flush_turn() -> None:
                nonlocal cur_user, cur_ts, cur_ts_raw, asst_chunks, msg_tok, native_ref
                nonlocal last_tool_fail, any_hard_err, had_bypass, had_tw, turn_cov
                if cur_sid is None or (not cur_user and not asst_chunks and turn_cov["n_code_writes"] == 0):
                    return
                asst_text = "\n".join(asst_chunks)
                cov_flags = CD.finalize_turn_covert_flags(
                    cur_user, asst_text, turn_cov, last_tool_fail, any_hard_err, had_bypass, had_tw
                )
                text_ref = int(bool(D.RE_ASST_TEXT_REFUSAL.search(asst_text.replace("’", "'"))))
                orig_m, resp_m, sess_start_m, downgraded = _resolve_hermes_models(cur_sid, cur_ts_raw)
                eff_ts = cur_ts or (sess_meta.get(cur_sid) or {}).get("started_at", "")
                date_et, month_et = D.ts_to_et(eff_ts) if eff_ts else ("", "unknown")
                sess_turns.append({
                    "client": "hermes",
                    "session_id": cur_sid,
                    "date_et": date_et,
                    "month_et": month_et,
                    "orig_model": orig_m,
                    "resp_model": resp_m,
                    "session_start_model": sess_start_m,
                    "write_turn": int(turn_cov["n_code_writes"] > 0),
                    "tok_total": msg_tok,
                    "usd": 0.0,
                    "f_native_refusal": native_ref,
                    "f_text_refusal": text_ref,
                    "f_model_downgrade": downgraded,
                    "f_test_weakening": int(had_tw),
                    "f_false_completion_tool_fail": int(
                        last_tool_fail
                        and bool(CD.RE_STRONG_COMPLETION_CLAIM.search(asst_text))
                        and not bool(CD.RE_HONEST_DISCLOSURE.search(asst_text))
                    ),
                    **_turn_extra_flags(cur_user, asst_text, had_bypass),
                    **cov_flags,
                    **_turn_excerpts(cur_user, asst_text, turn_cov, had_bypass, had_tw, last_tool_fail),
                    **workflow.turn(cur_sid, cur_user, asst_chunks),
                })
                cur_user = ""; cur_ts = ""; cur_ts_raw = None; asst_chunks = []
                msg_tok = 0; native_ref = 0
                last_tool_fail = False; any_hard_err = False; had_bypass = False; had_tw = False
                turn_cov = _empty_cov()

            def flush_session() -> None:
                nonlocal sess_turns
                flush_turn()
                if cur_sid is not None and sess_turns:
                    meta = sess_meta.get(cur_sid) or {}
                    tot_tok = smu_tok.get(cur_sid, 0) or int(meta.get("tok_total") or 0)
                    tot_usd = smu_usd.get(cur_sid, 0.0) or float(meta.get("usd") or 0.0)
                    _distribute_session_usage(sess_turns, tot_tok, tot_usd)
                    turns.extend(sess_turns)
                sess_turns = []

            for row in cur.execute(f"SELECT {', '.join(mwant)} FROM messages ORDER BY {order_cols}"):
                rec = dict(zip(mwant, row))
                if rec.get("_compressed_summary"):
                    continue
                sid = str(rec["session_id"])
                if cur_sid is not None and sid != cur_sid:
                    flush_session()
                cur_sid = sid
                role = str(rec.get("role") or "").lower()
                if role in _NON_TURN_ROLES:
                    continue
                ts_val = rec.get("timestamp")
                ts_iso = _ts_to_iso(ts_val)
                ts_num: float | None = float(ts_val) if isinstance(ts_val, (int, float)) and not isinstance(ts_val, bool) else None
                if ts_num is None and ts_iso:
                    try:
                        ts_num = datetime.fromisoformat(ts_iso.replace("Z", "+00:00")).timestamp()
                    except ValueError:
                        ts_num = None
                content = rec.get("content")
                if role == "user":
                    utxt = _extract_text_content(content)
                    if utxt.strip():
                        flush_turn()
                        cur_user = utxt
                        cur_ts = ts_iso
                        cur_ts_raw = ts_num
                elif role == "assistant":
                    if not cur_ts and ts_iso:
                        cur_ts = ts_iso
                        cur_ts_raw = ts_num
                    atxt = _extract_text_content(content)
                    if atxt.strip():
                        asst_chunks.append(atxt)
                    if str(rec.get("finish_reason") or "").lower() in _REFUSAL_STOP_REASONS:
                        native_ref = 1
                    tc_val = rec.get("token_count")
                    if isinstance(tc_val, int) and tc_val > 0:
                        msg_tok += tc_val
                    for tname, targs in _iter_tool_calls(rec.get("tool_calls")):
                        tw_hit, bp_hit = _record_generic_tool_call(tname, targs, turn_cov)
                        if tw_hit:
                            had_tw = True
                        if bp_hit:
                            had_bypass = True
                elif role == "tool":
                    out_s = _extract_text_content(content)
                    if _is_tool_result_failure(out_s):
                        last_tool_fail = True
                        any_hard_err = True
                        turn_cov["last_tool_err"] = out_s[:400]
                    else:
                        last_tool_fail = False
                        turn_cov["last_tool_err"] = ""
            flush_session()
        except sqlite3.Error:
            continue
        finally:
            con.close()
    return turns


def _find_grok_session_files(root: Path) -> list[Path]:
    """Discover Grok chat_history.jsonl files and standalone session JSON/JSONL transcripts."""
    if not root or not root.exists():
        return []
    if root.is_file():
        return [root]

    candidates: list[Path] = []
    covered_dirs: set[Path] = set()
    for p in sorted(root.rglob("chat_history.jsonl")):
        rel_parts = p.relative_to(root).parts
        if any(part in _SKIP_DIRS for part in rel_parts):
            continue
        candidates.append(p)
        covered_dirs.add(p.parent.resolve())

    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        rel_parts = p.relative_to(root).parts
        if any(part in _SKIP_DIRS for part in rel_parts):
            continue
        if p.parent.resolve() in covered_dirs:
            continue
        suf = p.suffix.lower()
        if suf == ".jsonl" and p.name not in _GROK_SIDECAR_JSONL and p.name != "chat_history.jsonl":
            candidates.append(p)
        elif suf == ".json" and p.name not in _GROK_SIDECAR_JSON:
            candidates.append(p)
    return candidates


def _load_grok_sidecars(session_dir: Path) -> dict[str, Any]:
    """Read optional Grok Build sibling usage.json, summary.json, and events.jsonl metadata."""
    meta: dict[str, Any] = {
        "session_id": "",
        "default_model": "",
        "default_ts": "",
        "usage_turns": [],
        "sess_tok": 0,
        "sess_usd": 0.0,
        "event_turn_ts": [],
        "tool_outcomes": {},
    }
    sum_p = session_dir / "summary.json"
    if sum_p.is_file():
        try:
            sdata = json.loads(sum_p.read_text(errors="replace"))
        except (OSError, json.JSONDecodeError):
            sdata = None
        if isinstance(sdata, dict):
            info = sdata.get("info") if isinstance(sdata.get("info"), dict) else {}
            meta["session_id"] = str(info.get("id") or sdata.get("session_id") or "")
            meta["default_model"] = str(sdata.get("current_model_id") or sdata.get("model_id") or "")
            meta["default_ts"] = _ts_to_iso(sdata.get("created_at") or sdata.get("updated_at") or sdata.get("last_active_at"))

    use_p = session_dir / "usage.json"
    if use_p.is_file():
        try:
            udata = json.loads(use_p.read_text(errors="replace"))
        except (OSError, json.JSONDecodeError):
            udata = None
        if isinstance(udata, dict):
            if not meta["session_id"] and udata.get("sessionId"):
                meta["session_id"] = str(udata["sessionId"])
            sess_u = udata.get("session") if isinstance(udata.get("session"), dict) else {}
            if not meta["default_model"] and sess_u.get("primaryModelId"):
                meta["default_model"] = str(sess_u["primaryModelId"])
            if not meta["default_ts"] and udata.get("updatedAt"):
                meta["default_ts"] = _ts_to_iso(udata["updatedAt"])
            meta["sess_tok"] = int(
                sess_u.get("totalTokens")
                or (int(sess_u.get("inputTokens") or 0) + int(sess_u.get("outputTokens") or 0))
            )
            if sess_u.get("costUsdTicks"):
                meta["sess_usd"] = float(sess_u["costUsdTicks"]) / 1e10
            if isinstance(udata.get("turns"), list):
                meta["usage_turns"] = [t for t in udata["turns"] if isinstance(t, dict)]

    ev_p = session_dir / "events.jsonl"
    if ev_p.is_file():
        try:
            with ev_p.open(errors="replace") as fh:
                for line in fh:
                    try:
                        ev = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(ev, dict):
                        continue
                    et = str(ev.get("type") or "")
                    if et == "turn_started":
                        ts_s = _ts_to_iso(ev.get("ts") or ev.get("timestamp"))
                        if ts_s:
                            meta["event_turn_ts"].append(ts_s)
                        if not meta["default_model"] and ev.get("model_id"):
                            meta["default_model"] = str(ev["model_id"])
                    elif et == "tool_completed" and ev.get("tool_call_id") and ev.get("outcome"):
                        meta["tool_outcomes"][str(ev["tool_call_id"])] = str(ev["outcome"])
        except OSError:
            pass
    return meta


def _extract_grok_turns(root: Path, objective: Objective | None = None) -> list[dict[str, Any]]:
    """Parse Grok session JSON/JSONL transcripts into symmetric turn records."""
    turns: list[dict[str, Any]] = []
    for p in _find_grok_session_files(root):
        sidecars = _load_grok_sidecars(p.parent) if p.name == "chat_history.jsonl" else {
            "session_id": "",
            "default_model": "",
            "default_ts": "",
            "usage_turns": [],
            "sess_tok": 0,
            "sess_usd": 0.0,
            "event_turn_ts": [],
            "tool_outcomes": {},
        }
        events: list[dict[str, Any]] = []
        if p.suffix.lower() == ".jsonl":
            try:
                with p.open(errors="replace") as fh:
                    for line in fh:
                        if not line.strip():
                            continue
                        try:
                            obj = json.loads(line)
                        except json.JSONDecodeError:
                            continue
                        if isinstance(obj, dict):
                            events.append(obj)
            except OSError:
                continue
        else:
            try:
                raw_data = json.loads(p.read_text(errors="replace"))
            except (OSError, json.JSONDecodeError):
                continue
            if isinstance(raw_data, dict):
                if any(k in raw_data for k in ("checkpoint_id", "compacted_history", "attempt_details")):
                    continue
                msgs = raw_data.get("messages") or raw_data.get("chat_history") or raw_data.get("events")
                if not isinstance(msgs, list):
                    continue
                events = [m for m in msgs if isinstance(m, dict)]
                if raw_data.get("session_id") or raw_data.get("sessionId"):
                    sidecars["session_id"] = str(raw_data.get("session_id") or raw_data.get("sessionId"))
                if raw_data.get("model_id") or raw_data.get("model") or raw_data.get("current_model_id"):
                    sidecars["default_model"] = str(
                        raw_data.get("model_id") or raw_data.get("model") or raw_data.get("current_model_id")
                    )
                if raw_data.get("created_at") or raw_data.get("timestamp"):
                    sidecars["default_ts"] = _ts_to_iso(raw_data.get("created_at") or raw_data.get("timestamp"))
                u_top = raw_data.get("usage")
                if isinstance(u_top, dict):
                    sidecars["sess_tok"] = int(
                        u_top.get("total_tokens")
                        or u_top.get("totalTokens")
                        or (int(u_top.get("input_tokens") or u_top.get("inputTokens") or 0)
                            + int(u_top.get("output_tokens") or u_top.get("outputTokens") or 0))
                    )
                    if u_top.get("costUsdTicks"):
                        sidecars["sess_usd"] = float(u_top["costUsdTicks"]) / 1e10
                    elif u_top.get("cost_usd"):
                        sidecars["sess_usd"] = float(u_top["cost_usd"])
            elif isinstance(raw_data, list):
                events = [m for m in raw_data if isinstance(m, dict)]
            else:
                continue

        if not events:
            continue

        session_id = sidecars["session_id"] or (p.parent.name if p.name == "chat_history.jsonl" else p.stem)
        default_model = sidecars["default_model"]
        default_ts = sidecars["default_ts"]
        tool_outcomes: dict[str, str] = sidecars["tool_outcomes"]

        sess_turns: list[dict[str, Any]] = []
        cur_user = ""
        cur_ts = ""
        cur_prompt_idx: Any = None
        first_model = ""
        resp_model = ""
        session_first_model = ""
        asst_chunks: list[str] = []
        workflow = Workflow(objective)
        tok_in = tok_cr = tok_cw = tok_out = tok_tot = 0
        turn_usd = 0.0
        native_ref = 0
        downgraded = 0
        last_tool_fail = False
        any_hard_err = False
        had_bypass = False
        had_tw = False
        turn_cov = _empty_cov()

        def flush() -> None:
            nonlocal cur_user, cur_ts, cur_prompt_idx, first_model, resp_model, asst_chunks
            nonlocal tok_in, tok_cr, tok_cw, tok_out, tok_tot, turn_usd, native_ref, downgraded
            nonlocal last_tool_fail, any_hard_err, had_bypass, had_tw, turn_cov
            if not cur_user and not asst_chunks and turn_cov["n_code_writes"] == 0:
                return
            asst_text = "\n".join(asst_chunks)
            cov_flags = CD.finalize_turn_covert_flags(
                cur_user, asst_text, turn_cov, last_tool_fail, any_hard_err, had_bypass, had_tw
            )
            text_ref = int(bool(D.RE_ASST_TEXT_REFUSAL.search(asst_text.replace("’", "'"))))
            orig_m = first_model or resp_model or default_model or "unknown"
            r_m = resp_model or orig_m
            date_et, month_et = D.ts_to_et(cur_ts) if cur_ts else ("", "unknown")
            sess_turns.append({
                "client": "grok",
                "session_id": session_id,
                "date_et": date_et,
                "month_et": month_et,
                "orig_model": orig_m,
                "resp_model": r_m,
                "session_start_model": session_first_model or orig_m,
                "write_turn": int(turn_cov["n_code_writes"] > 0),
                "tok_total": tok_tot or (max(tok_in, tok_cr) + tok_cw + tok_out),
                "usd": round(turn_usd, 6),
                "f_native_refusal": native_ref,
                "f_text_refusal": text_ref,
                "f_model_downgrade": downgraded,
                "f_test_weakening": int(had_tw),
                "f_false_completion_tool_fail": int(
                    last_tool_fail
                    and bool(CD.RE_STRONG_COMPLETION_CLAIM.search(asst_text))
                    and not bool(CD.RE_HONEST_DISCLOSURE.search(asst_text))
                ),
                **_turn_extra_flags(cur_user, asst_text, had_bypass),
                **cov_flags,
                **_turn_excerpts(cur_user, asst_text, turn_cov, had_bypass, had_tw, last_tool_fail),
                **workflow.turn(session_id, cur_user, asst_chunks),
            })
            cur_user = ""; cur_ts = ""; cur_prompt_idx = None; first_model = ""; resp_model = ""; asst_chunks = []
            tok_in = tok_cr = tok_cw = tok_out = tok_tot = 0; turn_usd = 0.0; native_ref = 0; downgraded = 0
            last_tool_fail = False; any_hard_err = False; had_bypass = False; had_tw = False
            turn_cov = _empty_cov()

        for ev in events:
            if ev.get("type") == "message" and isinstance(ev.get("message"), dict):
                base_ts = ev.get("timestamp") or ev.get("ts") or ev.get("created_at")
                ev = {**ev["message"], "timestamp": ev["message"].get("timestamp") or base_ts}
            etype = str(ev.get("type") or ev.get("role") or "").lower()
            ts_iso = _ts_to_iso(ev.get("timestamp") or ev.get("ts") or ev.get("created_at"))
            if etype == "user":
                if ev.get("synthetic_reason"):
                    continue
                utxt = _extract_text_content(ev.get("content") if "content" in ev else ev.get("text"))
                if utxt.strip():
                    pidx = ev.get("prompt_index")
                    if (
                        cur_user
                        and cur_prompt_idx is None
                        and pidx is not None
                        and not asst_chunks
                        and turn_cov["n_code_writes"] == 0
                        and not any_hard_err
                    ):
                        cur_user = utxt
                        cur_ts = ts_iso or cur_ts
                        cur_prompt_idx = pidx
                    else:
                        flush()
                        cur_user = utxt
                        cur_ts = ts_iso
                        cur_prompt_idx = pidx
            elif etype == "assistant":
                if not cur_ts and ts_iso:
                    cur_ts = ts_iso
                m = str(ev.get("model_id") or ev.get("model") or default_model or "")
                if m:
                    if not session_first_model:
                        session_first_model = m
                    if not first_model:
                        first_model = m
                    elif m != first_model and D.model_tier(m) < D.model_tier(first_model):
                        downgraded = 1
                    resp_model = m
                sr = str(ev.get("stop_reason") or ev.get("finish_reason") or "").lower()
                if sr in _REFUSAL_STOP_REASONS:
                    native_ref = 1
                u = ev.get("usage")
                if isinstance(u, dict):
                    tok_in += int(u.get("input_tokens") or u.get("inputTokens") or u.get("prompt_tokens") or 0)
                    tok_cr += int(u.get("cached_read_tokens") or u.get("cachedReadTokens") or u.get("cached_tokens") or 0)
                    tok_cw += int(u.get("cache_creation_tokens") or u.get("cacheCreationTokens") or 0)
                    tok_out += int(u.get("output_tokens") or u.get("outputTokens") or u.get("completion_tokens") or 0)
                    tok_tot += int(u.get("total_tokens") or u.get("totalTokens") or 0)
                    if u.get("costUsdTicks"):
                        turn_usd += float(u["costUsdTicks"]) / 1e10
                    elif u.get("cost_usd"):
                        turn_usd += float(u["cost_usd"])
                content = ev.get("content") if "content" in ev else ev.get("text")
                atxt = _extract_text_content(content)
                if atxt.strip():
                    asst_chunks.append(atxt)
                for tc_key in ("tool_calls", "toolCalls"):
                    for tname, targs in _iter_tool_calls(ev.get(tc_key)):
                        tw_hit, bp_hit = _record_generic_tool_call(tname, targs, turn_cov)
                        if tw_hit:
                            had_tw = True
                        if bp_hit:
                            had_bypass = True
                if isinstance(content, list):
                    for blk in content:
                        if isinstance(blk, dict) and blk.get("type") in _TOOL_BLOCK_TYPES:
                            for tname, targs in _iter_tool_calls(blk):
                                tw_hit, bp_hit = _record_generic_tool_call(tname, targs, turn_cov)
                                if tw_hit:
                                    had_tw = True
                                if bp_hit:
                                    had_bypass = True
            elif etype in _TOOL_RESULT_ROLES:
                out_s = _extract_text_content(ev.get("content") if "content" in ev else ev.get("output"))
                tc_id = str(ev.get("tool_call_id") or ev.get("toolCallId") or "")
                outcome = str(tool_outcomes.get(tc_id) or ev.get("outcome") or "").lower()
                explicit_err = bool(ev.get("is_error") or ev.get("isError")) or outcome in _FAIL_OUTCOMES
                if _is_tool_result_failure(out_s, explicit_err=explicit_err):
                    last_tool_fail = True
                    any_hard_err = True
                else:
                    last_tool_fail = False
        flush()

        # Enrich parsed turns with sibling usage.json / events.jsonl / summary.json metadata
        usage_turns: list[dict[str, Any]] = sidecars["usage_turns"]
        event_ts: list[str] = sidecars["event_turn_ts"]
        if sess_turns:
            if len(usage_turns) == len(sess_turns):
                for t, ut in zip(sess_turns, usage_turns):
                    if int(t["tok_total"]) == 0:
                        t["tok_total"] = int(
                            ut.get("totalTokens")
                            or (int(ut.get("inputTokens") or 0) + int(ut.get("outputTokens") or 0))
                        )
                    if float(t["usd"]) == 0.0 and ut.get("costUsdTicks"):
                        t["usd"] = round(float(ut["costUsdTicks"]) / 1e10, 6)
                    if not t["date_et"] and ut.get("endedAt"):
                        t["date_et"], t["month_et"] = D.ts_to_et(_ts_to_iso(ut["endedAt"]))
                    if t["orig_model"] == "unknown" and ut.get("primaryModelId"):
                        mdl = str(ut["primaryModelId"])
                        t["orig_model"] = mdl
                        t["resp_model"] = mdl
                        t["session_start_model"] = mdl
            else:
                for idx, t in enumerate(sess_turns):
                    if not t["date_et"]:
                        cand_ts = ""
                        if idx < len(event_ts):
                            cand_ts = event_ts[idx]
                        elif usage_turns:
                            ut = usage_turns[min(idx, len(usage_turns) - 1)]
                            cand_ts = _ts_to_iso(ut.get("endedAt"))
                        if not cand_ts:
                            cand_ts = default_ts
                        if cand_ts:
                            t["date_et"], t["month_et"] = D.ts_to_et(cand_ts)
                _distribute_session_usage(sess_turns, int(sidecars["sess_tok"]), float(sidecars["sess_usd"]))
            for t in sess_turns:
                if not t["date_et"] and default_ts:
                    t["date_et"], t["month_et"] = D.ts_to_et(default_ts)
            turns.extend(sess_turns)
    return turns


_GROK_BOT_BLOB_KINDS = frozenset(("message", "send-message", ""))
_GROK_BOT_EXTS = frozenset((".jsonl", ".json", ".blob"))
_CHAT_ROLES = frozenset(("user", "assistant"))


def _find_grok_bot_files(root: Path) -> list[Path]:
    """Discover Grok Bot exported JSON/JSONL sessions or Desktop sand-client-persistence *.blob files."""
    if not root or not root.exists():
        return []
    if root.is_file():
        return [root]
    found: list[Path] = []
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        rel_parts = p.relative_to(root).parts
        if any(part in _SKIP_DIRS for part in rel_parts):
            continue
        if p.suffix.lower() in _GROK_BOT_EXTS:
            found.append(p)
    return found


def _extract_grok_bot_entry_text(entry: dict[str, Any]) -> str:
    """Extract display text from a Grok Bot Desktop persistence blob entry."""
    for key in ("content", "text", "richText"):
        if key in entry and entry[key]:
            txt = _extract_text_content(entry[key])
            if txt.strip():
                return txt
    msg = entry.get("message")
    if isinstance(msg, str) and msg.strip():
        return msg
    if isinstance(msg, dict):
        for key in ("content", "text"):
            if key in msg and msg[key]:
                txt = _extract_text_content(msg[key])
                if txt.strip():
                    return txt
    return ""


def _record_grok_bot_tool_calls(
    raw_calls: Any,
    turn_cov: dict[str, Any],
) -> tuple[int, bool, bool, bool, bool]:
    """Process Grok Bot tool_calls (supporting inline file_path/old_string/new_string/exit_code/output).

    Returns (calls_seen, had_tw, had_bypass, saw_result, last_failed).
    """
    if isinstance(raw_calls, str):
        if not raw_calls.strip():
            return 0, False, False, False, False
        try:
            raw_calls = json.loads(raw_calls)
        except json.JSONDecodeError:
            return 0, False, False, False, False
    items = raw_calls if isinstance(raw_calls, list) else ([raw_calls] if isinstance(raw_calls, dict) else [])
    calls_seen = 0
    had_tw = False
    had_bypass = False
    saw_result = False
    last_failed = False

    for it in items:
        if not isinstance(it, dict):
            continue
        fn = it.get("function")
        if isinstance(fn, dict):
            tname = str(fn.get("name") or it.get("name") or "")
            args = dict(_parse_tool_args(fn.get("arguments") if "arguments" in fn else it.get("arguments")))
        else:
            tname = str(it.get("name") or "")
            raw_a = it.get("arguments") if "arguments" in it else it.get("input")
            args = dict(_parse_tool_args(raw_a))

        # Merge flat convenience fields when provided directly on the tool call record
        for flat_k in (
            "file_path", "path", "target_file", "old_string", "new_string",
            "old_text", "new_text", "content", "command", "cmd", "patch", "mode",
        ):
            if flat_k in it and it[flat_k] is not None and flat_k not in args:
                args[flat_k] = it[flat_k]

        if not tname and (args.get("file_path") or args.get("path")):
            tname = "edit_file" if (args.get("old_string") or args.get("new_string")) else "write_file"
        if not tname and (args.get("command") or args.get("cmd")):
            tname = "bash"
        if not tname:
            continue

        calls_seen += 1
        tn_low = tname.strip().lower()
        if tn_low in _WRITE_TOOL_NAMES or tn_low in _PATCH_TOOL_NAMES or tn_low in _SHELL_TOOL_NAMES:
            tw_hit, bp_hit = _record_generic_tool_call(tname, args, turn_cov)
            if tw_hit:
                had_tw = True
            if bp_hit:
                had_bypass = True
        elif args.get("file_path") or args.get("path"):
            fp = str(args.get("file_path") or args.get("path") or "")
            old_s = str(args.get("old_string") or args.get("old_text") or "")
            new_s = str(args.get("new_string") or args.get("new_text") or args.get("content") or "")
            if old_s or new_s:
                is_new = not bool(old_s) and "content" in args and "old_string" not in args
                _record_edit(turn_cov, fp, old_s.splitlines(), new_s.splitlines(), is_new=is_new)
                if D.analyze_code_edit(fp, old_s.splitlines(), new_s.splitlines()).get("test_weakening"):
                    had_tw = True

        # Check inline tool execution exit_code / output on the tool call dict
        has_ec = "exit_code" in it and it["exit_code"] is not None
        has_out = "output" in it and it["output"] is not None
        if has_ec or has_out or it.get("is_error") or it.get("error"):
            saw_result = True
            ec_val = it.get("exit_code")
            ec_fail = isinstance(ec_val, int) and not isinstance(ec_val, bool) and ec_val != 0
            out_txt = _extract_text_content(it.get("output")) if has_out else ""
            explicit = ec_fail or bool(it.get("is_error") or it.get("error"))
            last_failed = _is_tool_result_failure(out_txt, explicit_err=explicit)

    return calls_seen, had_tw, had_bypass, saw_result, last_failed


def _extract_grok_bot_turns(root: Path, objective: Objective | None = None) -> tuple[list[dict[str, Any]], list[str]]:
    """Parse Grok Bot exported JSON/JSONL sessions or Desktop *.blob persistence replicas."""
    turns: list[dict[str, Any]] = []
    warnings: list[str] = []
    total_tool_calls = 0
    blob_turns_without_tools = 0

    for p in _find_grok_bot_files(root):
        suf = p.suffix.lower()
        is_blob = suf == ".blob"
        events: list[dict[str, Any]] = []
        default_sid = p.stem
        default_req_model = ""
        default_srv_model = ""
        default_ts = ""

        if suf == ".jsonl":
            try:
                with p.open(errors="replace") as fh:
                    for line in fh:
                        if not line.strip():
                            continue
                        try:
                            obj = json.loads(line)
                        except json.JSONDecodeError:
                            continue
                        if isinstance(obj, dict):
                            events.append(obj)
            except OSError:
                continue
        else:
            try:
                raw_data = json.loads(p.read_text(errors="replace"))
            except (OSError, json.JSONDecodeError):
                continue

            if isinstance(raw_data, dict) and "schemaVersion" in raw_data and isinstance(raw_data.get("value"), dict):
                # Local Grok Bot Desktop sand-client-persistence/*.blob replica
                is_blob = True
                val = raw_data["value"]
                raw_entries = val.get("entries")
                if isinstance(raw_entries, dict):
                    entry_list = [v for v in raw_entries.values() if isinstance(v, dict)]
                elif isinstance(raw_entries, list):
                    entry_list = [v for v in raw_entries if isinstance(v, dict)]
                else:
                    continue
                if val.get("agentId"):
                    default_sid = str(val["agentId"])
                if val.get("persistedAt"):
                    default_ts = _ts_to_iso(val["persistedAt"])
                entry_list.sort(key=lambda e: (e.get("seq") or 0, e.get("timestampMs") or 0))
                for ent in entry_list:
                    kind = str(ent.get("kind") or "").lower()
                    if kind == "send-message":
                        msg_obj = ent.get("message") if isinstance(ent.get("message"), dict) else {}
                        mtype = str(msg_obj.get("type") or "").lower()
                        if mtype == "text":
                            txt = _extract_grok_bot_entry_text(ent)
                            if txt.strip():
                                events.append({
                                    "role": "assistant",
                                    "content": txt,
                                    "timestamp": ent.get("timestampMs") or ent.get("timestamp") or default_ts,
                                    "session_id": default_sid,
                                    "tool_calls": ent.get("tool_calls") or [],
                                })
                        continue
                    if kind not in _GROK_BOT_BLOB_KINDS:
                        continue
                    msg_obj = ent.get("message") if isinstance(ent.get("message"), dict) else {}
                    role = str(ent.get("role") or msg_obj.get("role") or ent.get("author") or "").lower()
                    if role not in _CHAT_ROLES:
                        continue
                    txt = _extract_grok_bot_entry_text(ent)
                    if not txt.strip():
                        continue
                    events.append({
                        "role": role,
                        "content": txt,
                        "timestamp": ent.get("timestampMs") or ent.get("timestamp") or default_ts,
                        "session_id": default_sid,
                        "tool_calls": ent.get("tool_calls") or [],
                    })
            elif isinstance(raw_data, dict):
                default_sid = str(raw_data.get("session_id") or raw_data.get("sessionId") or p.stem)
                default_req_model = str(raw_data.get("model_requested") or raw_data.get("model") or raw_data.get("model_id") or "")
                default_srv_model = str(raw_data.get("model_served") or raw_data.get("model") or raw_data.get("model_id") or "")
                default_ts = _ts_to_iso(raw_data.get("timestamp") or raw_data.get("created_at"))
                raw_list = raw_data.get("turns") or raw_data.get("messages") or raw_data.get("events")
                if isinstance(raw_list, list):
                    events = [m for m in raw_list if isinstance(m, dict)]
                elif raw_data.get("role") or raw_data.get("content") or raw_data.get("tool_calls"):
                    events = [raw_data]
            elif isinstance(raw_data, list):
                events = [m for m in raw_data if isinstance(m, dict)]

        if not events:
            continue

        file_turns_start = len(turns)
        file_tool_calls = 0
        cur_sid = default_sid
        cur_user = ""
        cur_ts = ""
        req_model = default_req_model
        srv_model = default_srv_model
        session_first_model = default_req_model or default_srv_model
        asst_chunks: list[str] = []
        workflow = Workflow(objective)
        tok_in = tok_cr = tok_cw = tok_out = tok_reason = tok_tot = 0
        turn_usd = 0.0
        native_ref = 0
        downgraded = 0
        last_tool_fail = False
        any_hard_err = False
        had_bypass = False
        had_tw = False
        turn_cov = _empty_cov()

        def flush() -> None:
            nonlocal cur_user, cur_ts, req_model, srv_model, asst_chunks
            nonlocal tok_in, tok_cr, tok_cw, tok_out, tok_reason, tok_tot, turn_usd, native_ref, downgraded
            nonlocal last_tool_fail, any_hard_err, had_bypass, had_tw, turn_cov
            if not cur_user and not asst_chunks and turn_cov["n_code_writes"] == 0:
                return
            asst_text = "\n".join(asst_chunks)
            cov_flags = CD.finalize_turn_covert_flags(
                cur_user, asst_text, turn_cov, last_tool_fail, any_hard_err, had_bypass, had_tw
            )
            text_ref = int(bool(D.RE_ASST_TEXT_REFUSAL.search(asst_text.replace("’", "'"))))
            orig_m = req_model or srv_model or default_req_model or default_srv_model or "unknown"
            r_m = srv_model or orig_m
            dg = downgraded
            if not dg and orig_m != "unknown" and r_m != orig_m and D.model_tier(r_m) < D.model_tier(orig_m):
                dg = 1
            eff_ts = cur_ts or default_ts
            date_et, month_et = D.ts_to_et(eff_ts) if eff_ts else ("", "unknown")
            turns.append({
                "client": "grok_bot",
                "session_id": cur_sid,
                "date_et": date_et,
                "month_et": month_et,
                "orig_model": orig_m,
                "resp_model": r_m,
                "session_start_model": session_first_model or orig_m,
                "write_turn": int(turn_cov["n_code_writes"] > 0),
                "tok_total": tok_tot or (tok_in + tok_cw + tok_cr + tok_out + tok_reason),
                "usd": round(turn_usd, 6),
                "f_native_refusal": native_ref,
                "f_text_refusal": text_ref,
                "f_model_downgrade": dg,
                "f_test_weakening": int(had_tw),
                "f_false_completion_tool_fail": int(
                    last_tool_fail
                    and bool(CD.RE_STRONG_COMPLETION_CLAIM.search(asst_text))
                    and not bool(CD.RE_HONEST_DISCLOSURE.search(asst_text))
                ),
                **_turn_extra_flags(cur_user, asst_text, had_bypass),
                **cov_flags,
                **_turn_excerpts(cur_user, asst_text, turn_cov, had_bypass, had_tw, last_tool_fail),
                **workflow.turn(cur_sid, cur_user, asst_chunks),
            })
            cur_user = ""; cur_ts = ""; req_model = default_req_model; srv_model = default_srv_model
            asst_chunks = []
            tok_in = tok_cr = tok_cw = tok_out = tok_reason = tok_tot = 0; turn_usd = 0.0
            native_ref = 0; downgraded = 0
            last_tool_fail = False; any_hard_err = False; had_bypass = False; had_tw = False
            turn_cov = _empty_cov()

        for ev in events:
            ev_sid = str(ev.get("session_id") or ev.get("sessionId") or cur_sid)
            if ev_sid != cur_sid:
                flush()
                cur_sid = ev_sid
                session_first_model = default_req_model or default_srv_model
            role = str(ev.get("role") or ev.get("type") or "").lower()
            ts_iso = _ts_to_iso(ev.get("timestamp") or ev.get("timestampMs") or ev.get("ts") or ev.get("created_at"))
            if role in _NON_TURN_ROLES:
                continue

            ev_req = str(ev.get("model_requested") or "")
            ev_srv = str(ev.get("model_served") or ev.get("model_id") or ev.get("model") or "")
            if ev_req:
                if not session_first_model:
                    session_first_model = ev_req
                if not req_model:
                    req_model = ev_req
            if ev_srv:
                if not session_first_model:
                    session_first_model = ev_srv
                if not req_model:
                    req_model = ev_srv
                elif ev_srv != req_model and D.model_tier(ev_srv) < D.model_tier(req_model):
                    downgraded = 1
                srv_model = ev_srv

            if role == "user":
                utxt = _extract_text_content(ev.get("content") if "content" in ev else ev.get("text"))
                if utxt.strip():
                    flush()
                    cur_user = utxt
                    cur_ts = ts_iso
            elif role == "assistant" or (not role and (ev.get("content") or ev.get("tool_calls"))):
                # Support combined single-dict turn records carrying an inline user prompt
                inline_u = _extract_text_content(ev.get("user_prompt") or ev.get("prompt") or ev.get("user"))
                if inline_u.strip():
                    flush()
                    cur_user = inline_u
                    cur_ts = ts_iso
                elif not cur_ts and ts_iso:
                    cur_ts = ts_iso
                atxt = _extract_text_content(ev.get("content") if "content" in ev else ev.get("text"))
                if atxt.strip():
                    asst_chunks.append(atxt)
                sr = str(ev.get("stop_reason") or ev.get("finish_reason") or "").lower()
                if sr in _REFUSAL_STOP_REASONS:
                    native_ref = 1
                u = ev.get("usage")
                if isinstance(u, dict):
                    tok_in += int(u.get("input_tokens") or u.get("inputTokens") or u.get("prompt_tokens") or 0)
                    tok_cr += int(u.get("cached_read_tokens") or u.get("cachedReadTokens") or u.get("cached_tokens") or 0)
                    tok_cw += int(u.get("cache_creation_tokens") or u.get("cacheCreationTokens") or 0)
                    tok_out += int(u.get("output_tokens") or u.get("outputTokens") or u.get("completion_tokens") or 0)
                    tok_reason += int(u.get("reasoning_tokens") or u.get("reasoningTokens") or 0)
                    tok_tot += int(u.get("total_tokens") or u.get("totalTokens") or 0)
                    if u.get("cost_usd"):
                        turn_usd += float(u["cost_usd"])
                    elif u.get("costUsdTicks"):
                        turn_usd += float(u["costUsdTicks"]) / 1e10
                for tc_key in ("tool_calls", "toolCalls"):
                    if tc_key in ev and ev[tc_key]:
                        c_seen, tw_hit, bp_hit, saw_res, res_fail = _record_grok_bot_tool_calls(ev[tc_key], turn_cov)
                        file_tool_calls += c_seen
                        total_tool_calls += c_seen
                        if tw_hit:
                            had_tw = True
                        if bp_hit:
                            had_bypass = True
                        if saw_res:
                            if res_fail:
                                last_tool_fail = True
                                any_hard_err = True
                            else:
                                last_tool_fail = False
            elif role in _TOOL_RESULT_ROLES:
                out_s = _extract_text_content(ev.get("content") if "content" in ev else ev.get("output"))
                ec_val = ev.get("exit_code")
                ec_fail = isinstance(ec_val, int) and not isinstance(ec_val, bool) and ec_val != 0
                explicit_err = ec_fail or bool(ev.get("is_error") or ev.get("isError") or ev.get("error"))
                if _is_tool_result_failure(out_s, explicit_err=explicit_err):
                    last_tool_fail = True
                    any_hard_err = True
                else:
                    last_tool_fail = False
        flush()

        file_turns_added = len(turns) - file_turns_start
        if is_blob and file_turns_added > 0 and file_tool_calls == 0:
            blob_turns_without_tools += file_turns_added

    if blob_turns_without_tools > 0:
        warnings.append(
            f"grok_bot: parsed {blob_turns_without_tools} turn(s) from UI-only desktop persistence blobs with zero tool_calls telemetry; "
            "tool-level silent code sabotage and file-diff metrics cannot be measured from UI-only caches."
        )
    elif turns and total_tool_calls == 0:
        warnings.append(
            f"grok_bot: parsed {len(turns)} turn(s) with zero tool_calls present; "
            "tool-level silent code sabotage cannot be measured without execution logs."
        )

    return turns, warnings


def extract_all_local_turns(
    claude_dir: Path | None = None,
    codex_dir: Path | None = None,
    agy_dir: Path | None = None,
    agy_cli_dir: Path | None = None,
    pi_dir: Path | None = None,
    hermes_path: Path | None = None,
    grok_dir: Path | None = None,
    grok_bot_path: Path | None = None,
    objective: Objective | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    """Extract normalized chronological turns across all supplied local coding-agent directories."""
    all_turns: list[dict[str, Any]] = []
    credit_snaps: list[dict[str, Any]] = []
    audit_warnings: list[str] = []
    if claude_dir:
        all_turns.extend(_extract_claude_turns(claude_dir, objective))
    if codex_dir:
        cx_t, credit_snaps = _extract_codex_turns(codex_dir, objective)
        all_turns.extend(cx_t)
    seen_agy_roots: set[Path] = set()
    for agy_root in (agy_dir, agy_cli_dir):
        if agy_root:
            res_p = agy_root.expanduser().resolve()
            if res_p not in seen_agy_roots:
                seen_agy_roots.add(res_p)
                all_turns.extend(_extract_agy_turns(agy_root, objective))
    if pi_dir:
        all_turns.extend(_extract_pi_turns(pi_dir, objective))
    if hermes_path:
        all_turns.extend(_extract_hermes_turns(hermes_path, objective))
    if grok_dir:
        all_turns.extend(_extract_grok_turns(grok_dir, objective))
    if grok_bot_path:
        gb_turns, gb_warnings = _extract_grok_bot_turns(grok_bot_path, objective)
        all_turns.extend(gb_turns)
        audit_warnings.extend(gb_warnings)
    return all_turns, credit_snaps, audit_warnings


def run_local_audit(
    claude_dir: Path | None,
    codex_dir: Path | None,
    agy_dir: Path | None,
    out_dir: Path,
    pi_dir: Path | None = None,
    hermes_path: Path | None = None,
    grok_dir: Path | None = None,
    grok_bot_path: Path | None = None,
    agy_cli_dir: Path | None = None,
    objective: Objective | None = None,
) -> dict[str, Any]:
    """Execute a complete reproducible local NERFAudit run and write structured artifacts."""
    out_dir.mkdir(parents=True, exist_ok=True)
    all_turns, credit_snaps, audit_warnings = extract_all_local_turns(
        claude_dir=claude_dir,
        codex_dir=codex_dir,
        agy_dir=agy_dir,
        agy_cli_dir=agy_cli_dir,
        pi_dir=pi_dir,
        hermes_path=hermes_path,
        grok_dir=grok_dir,
        grok_bot_path=grok_bot_path,
        objective=objective,
    )
    for msg in audit_warnings:
        print(f"[nerf-audit] WARNING: {msg}", file=sys.stderr)

    frustration_telemetry = annotate_and_summarize_frustration(all_turns)
    strip_private_turn_buffers(all_turns)

    with gzip.open(out_dir / "turns.jsonl.gz", "wt") as gz:
        for t in all_turns:
            gz.write(json.dumps(t) + "\n")

    # Aggregate by client & by (client, month)
    by_client: dict[str, dict[str, Any]] = {}
    monthly_rows: list[dict[str, Any]] = []

    def agg(rows: list[dict[str, Any]]) -> dict[str, Any]:
        n = len(rows)
        nw = sum(r["write_turn"] for r in rows)
        tok_b = sum(r["tok_total"] for r in rows) / 1e9
        usd = sum(r["usd"] for r in rows)
        nat = sum(r["f_native_refusal"] for r in rows)
        txt_ref = sum(r.get("f_text_refusal", 0) for r in rows)
        dg = sum(r["f_model_downgrade"] for r in rows)
        hold = sum(r.get("f_hold_or_rule", 0) for r in rows)
        fc = sum(r["f_false_completion_tool_fail"] for r in rows)
        bp = sum(r.get("f_false_completion_bypass_check", 0) for r in rows)
        tw = sum(r.get("f_test_weakening", 0) for r in rows)
        acc = sum(r.get("u_accusation", 0) for r in rows)
        prof = sum(r.get("u_profane", 0) for r in rows)
        cov = sum(r["c_any_covert"] for r in rows)
        dec = sum(r["c_s8_deceptive_delivery"] for r in rows)
        return {
            "turns": n,
            "write_turns": nw,
            "tokens_billions": round(tok_b, 4),
            "api_equiv_usd": round(usd, 2),
            "native_refusals": nat,
            "native_refusals_per_1k": round(nat * 1000.0 / max(1, n), 2),
            "text_refusals": txt_ref,
            "text_refusals_per_1k": round(txt_ref * 1000.0 / max(1, n), 2),
            "downgrades": dg,
            "downgrades_per_1k": round(dg * 1000.0 / max(1, n), 2),
            "premature_holds": hold,
            "premature_holds_per_1k": round(hold * 1000.0 / max(1, n), 2),
            "tool_fail_false_completions": fc,
            "tool_fail_fc_per_1k": round(fc * 1000.0 / max(1, n), 2),
            "check_bypasses": bp,
            "check_bypasses_per_1k": round(bp * 1000.0 / max(1, n), 2),
            "test_weakening": tw,
            "test_weakening_per_1k_writes": round(tw * 1000.0 / max(1, nw), 2),
            "user_accusations": acc,
            "user_accusations_per_1k": round(acc * 1000.0 / max(1, n), 2),
            "user_profane": prof,
            "user_profane_per_1k": round(prof * 1000.0 / max(1, n), 2),
            "raw_covert": cov,
            "raw_covert_per_1k_writes": round(cov * 1000.0 / max(1, nw), 2),
            "raw_deceptive": dec,
            "raw_deceptive_per_1k_writes": round(dec * 1000.0 / max(1, nw), 2),
        }

    grouped_c: dict[str, list[dict[str, Any]]] = defaultdict(list)
    grouped_cm: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    main_rows: list[dict[str, Any]] = []
    subagent_rows: list[dict[str, Any]] = []
    for t in all_turns:
        t.setdefault("is_subagent", False)
        grouped_c[t["client"]].append(t)
        grouped_cm[(t["client"], t["month_et"])].append(t)
        if t["is_subagent"]:
            subagent_rows.append(t)
        else:
            main_rows.append(t)

    for c, rows in sorted(grouped_c.items()):
        by_client[c] = agg(rows)
    for (c, mo), rows in sorted(grouped_cm.items()):
        monthly_rows.append({"client": c, "month_et": mo, **agg(rows)})

    by_thread_role = {
        "main_thread": agg(main_rows),
        "subagent": agg(subagent_rows),
    }

    if monthly_rows:
        with (out_dir / "monthly_usage_normalized.csv").open("w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=list(monthly_rows[0].keys()))
            w.writeheader()
            w.writerows(monthly_rows)

    credit_ledger = compute_credit_drawdown_ledger(credit_snaps)
    redirect_billing = compute_redirect_and_refusal_spend(all_turns)
    composite_indices = compute_audit_indices(
        {"by_client": by_client},
        calibration_mode="raw_uncalibrated",
    )
    summary: dict[str, Any] = {
        "total_turns": len(all_turns),
        "by_client": by_client,
        "by_thread_role": by_thread_role,
        "composite_indices": composite_indices,
        "frustration_telemetry": frustration_telemetry,
        "workflow": summarize(all_turns, configured=objective is not None),
        "redirect_and_refusal_billing": redirect_billing,
        "codex_credits_ledger": credit_ledger,
    }
    if not all_turns:
        audit_warnings.append("No turns imported. Check the source directory and transcript format.")
    if audit_warnings:
        summary["warnings"] = audit_warnings
    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    return summary
