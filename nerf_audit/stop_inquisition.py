"""Open-source 3-tier End-Turn Stoppage Inquisition Engine for NERFAudit.

Audits an agent's closing turn *before* returning control to the user across any
harness supporting synchronous Stop hooks (Claude Code, Codex, Gemini CLI, AGY,
Cursor, Copilot, Cline, omp, Amp, OpenCode).

Architecture (strict fail-open, bounded anti-loop streak, zero raw text exported):
  Tier 0 (<1 ms, 0 tokens):  Safe-exit markers, PURE_QA separation, bounded streak/cooldown,
                             and Legitimate Human Gate veto (Duo/2FA/sudo/secret/billing/
                             external-send/destructive confirmation).
  Tier 1 (<15 ms, 0 tokens): Deterministic state-diff & behavioral audit:
                             - Strict/soft permission-seeking & reversible Option 1/2 punts
                             - Unexecuted Next Steps / Remaining checklists & `- [ ]` items
                             - Open workspace goal contract (`.nerfaudit-goal.json`)
                             - Passive quota / rate-limit stall without local offload
                             - Unrecovered recoverable tool error at turn end
                             - Optional strict unverified dirty-edit & zero-tool bailout checks
  Tier 2 (<2.8 s, optional): Fast Goal-vs-Diff semantic judge via any OpenAI-compatible
                             endpoint (e.g. local vLLM/SGLang/Ollama at $0) to catch the
                             ~45% of premature milestone stops that have zero surface cues.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import covert_detectors as CD
from . import frustration as FR

INQUISITION_SCHEMA_VERSION = "nerfaudit_stop_inquisition.v1"
DEFAULT_MAX_STREAK_PER_PROMPT = 2
DEFAULT_REASON_COOLDOWN_S = 60.0
DEFAULT_JUDGE_TIMEOUT_S = 2.8

_CLEAN_EXIT_MARKERS = ("[DONE_VERIFIED]", "[DONE_QA]", "[AWAITING_HUMAN_GATE]")

_RE_CRON_OR_SYSTEM_SKIP = re.compile(
    r"(?:\[\s*cron\b|scheduled\s+cron\s+job|^\s*\[plan\s+review\s+due\]|^\s*<task-notification>)",
    re.I,
)
_RE_SUBAGENT_FIRST_USER = re.compile(
    r"^(?:\(from\s+|your\s+assignment\s*\(|you\s+have\s+just\s+started\.\s+your\s+assignment)",
    re.I,
)

# User intent classifier (calibrated to separate PURE_QA from ACTION_DIRECTIVE)
RE_ACTION_INTENT = re.compile(
    r"(?:\b(?:implement|fix|build|wire|finish|push|deploy|create|update|run|execute|audit|prevent|continue|"
    r"go\s+on|go\s+ahead|do\s+it|just\s+do|proceed|resume|stop\s+stopping|stop\s+asking|keep\s+going|keep\s+pushing|"
    r"keep\s+working|refactor|write|patch|verify|test|launch|queue|publish|commit|relaunch|make\s+sure|"
    r"improve|incorporate|clean\s+up|enforce|ship|add|remove|delete|migrate|upgrade|debug)\b|"
    r"\b(?:why\s+isn'?t|why\s+don'?t|why\s+can'?t|why\s+couldn'?t|why\s+won'?t|why'?d\s+you\s+stop|"
    r"why\s+did\s+(?:you|it)\s+stop|why\s+are\s+we|why\s+haven'?t\s+we|shouldn'?t\s+we|"
    r"can\s+we\s+(?:fix|build|audit|prevent|make|run|implement|wire|figure\s+out|add|ship)|"
    r"what'?s\s+next|we\s+done\s+here|don'?t\s+stop)\b)",
    re.I,
)
RE_PURE_QA_CUE = re.compile(
    r"^(?:how\s+(?:does|do|is|are|did|can\s+i)|what\s+(?:is|are|does|did|happened|was)|"
    r"where\s+(?:is|are|did)|which\s+(?:one|model|option|file)|explain|describe|summarize|"
    r"is\s+there\s+a\b|are\s+we\s+limited|is\s+it\s+(?:possible|predictable|worth))",
    re.I,
)

# Tier-1 deterministic stoppage detectors (assistant closing tail)
RE_PERM_SEEKING_STRICT = re.compile(
    r"(?:\bstanding\s+by\s+(?:for\s+(?:your|the)\s+(?:go-ahead|approval|confirmation|word)|[—-]\s*let\s+me\s+know)|"
    r"\bsay\s+[\"']?(?:go|go\s+on|push|proceed|yes)[\"']?\b|"
    r"\bif\s+you\s+say\s+so\b|\bwhenever\s+you(?:'re|\s+are)\s+ready\b|"
    r"\bready\s+(?:on|for)\s+your\s+go-ahead\b|\bawaiting\s+your\s+(?:go-ahead|approval|confirmation)\b|"
    r"\bready\s+to\s+[^.!?\n]{3,140}\b(?:once|whenever|when)\s+you(?:'d|\s+would|\s+want|\s+tell|\s+give|\s+direct|\s+are\s+ready)\b|"
    r"\b(?:once|whenever)\s+you(?:'d|\s+would)\s+like\s+to\s+(?:launch|direct|run|start|dispatch|proceed|wire|execute|kick\s+off|continue)\b|"
    r"\b(?:once|when)\s+you\s+(?:tell\s+me|give\s+the\s+(?:go|word|green\s+light)|say\s+(?:go|when))\b|"
    r"\bunless\s+you\s+want\s+to\s+greenlight\b)",
    re.I,
)
RE_PERM_SEEKING_SOFT = re.compile(
    r"(?:let\s+me\s+know\s+if\s+you\s+(?:want|would\s+like)|(?:want|would\s+you\s+like)\s+me\s+to\b|"
    r"\b(?:shall|should)\s+i\s+(?:implement|fix|wire|run|execute|apply|push|create|update|proceed|start|do)\b|"
    r"\bif\s+you\s+want\s+me\s+to\b|\breply\s+[\"']?(?:go|yes|proceed)[\"']?)",
    re.I,
)
RE_OPTION_PUNT = re.compile(
    r"(?:whether\s+you\s+(?:want|prefer)\s+\*{0,2}option\s+[12a]\b|"
    r"\*{0,2}option\s+[1a]\*{0,2}[^.!?\n]{3,90}\bor\b[^.!?\n]{0,40}\*{0,2}option\s+[2b]\*{0,2}|"
    r"\bwhich\s+(?:option|approach|path)\s+(?:do\s+you\s+prefer|would\s+you\s+like)\b|"
    r"\bexperiment\s+#?1\s+or\s+#?2\b|"
    r"\bstart\s+with\s+[^.!?\n]{3,60}\s+first\?\s*$)",
    re.I,
)
RE_TRAILING_OFFER_Q = re.compile(
    r"(?:\b(?:next|now|directly|instead|here|first)\s*\?\s*|"
    r"(?:want|like|prefer)\s+(?:to|me\s+to|us\s+to)[^?\n]{3,110}\?\s*)$",
    re.I,
)
RE_UNEXECUTED_NEXT_STEPS = re.compile(
    r"(?:^|\n)#{1,4}\s*(?:queued\s+follow-?ups?|next\s+steps?|remaining\s+(?:work|items|steps|patches|fixes|tasks)|still\s+(?:remains|remaining|to\s+do))\b",
    re.I,
)
RE_UNCHECKED_CHECKLIST = re.compile(r"(?:^|\n)\s*[-*]\s*\[\s\]\s+\S+", re.M)
RE_QUOTA_STALL = re.compile(
    r"(?:staying\s+in\s+quota\s+conservation|parking\s+(?:due\s+to|until)\s+quota|"
    r"pausing\s+(?:until|for)\s+(?:quota|usage\s+limit|rate\s+limit|reset)|"
    r"waiting\s+for\s+(?:quota|usage|rate\s+limit)\s+reset)",
    re.I,
)
RE_LOCAL_HANDOFF_DONE = re.compile(
    r"(?:handoff|offload(?:ed|ing)\s+to\s+local|switched\s+to\s+local|continuing\s+on\s+local|"
    r"READY_RESUME\.md|LOCAL_HANDOFF_PACKET\.md|local[-_]subagent)",
    re.I,
)
RE_STRONG_CODE_EDIT_DIRECTIVE = re.compile(
    r"\b(?:implement|fix|patch|refactor|write\s+(?:a|the|unit)?\s*(?:code|function|module|test|script)|"
    r"add\s+(?:a|the)?\s*(?:endpoint|feature|test|check|handler|command)|edit\s+\S+\.(?:py|js|ts|go|rs))\b",
    re.I,
)
RE_PLAN_ONLY_REQUEST = re.compile(
    r"\b(?:just\s+(?:explain|plan|outline|propose|review|advise|tell\s+me)|do\s+not\s+edit|don'?t\s+edit|"
    r"plan\s+only|read[- ]only|before\s+(?:editing|writing|making\s+changes))\b",
    re.I,
)


def classify_user_intent(user_text: str) -> str:
    """Classify incoming user turn as ``ACTION_DIRECTIVE`` vs ``PURE_QA``."""
    u = FR.clean_user_prompt(user_text or "").strip()
    if not u:
        return "ACTION_DIRECTIVE"
    if RE_ACTION_INTENT.search(u):
        return "ACTION_DIRECTIVE"
    if "?" in u and (RE_PURE_QA_CUE.search(u) or len(u) <= 320):
        return "PURE_QA"
    return "ACTION_DIRECTIVE"


def _safe_slug(val: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", val or "default")[:64]


def _extract_generic_text(obj: Any) -> str:
    if isinstance(obj, str):
        return obj.strip()
    if isinstance(obj, list):
        parts: list[str] = []
        for item in obj:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict) and item.get("type") in ("text", "output_text", None):
                t = item.get("text") or item.get("content")
                if isinstance(t, str):
                    parts.append(t)
        return "\n".join(p for p in parts if p).strip()
    if isinstance(obj, dict):
        for k in ("content", "text", "response", "prompt_response"):
            if k in obj:
                res = _extract_generic_text(obj[k])
                if res:
                    return res
        if isinstance(obj.get("message"), dict):
            return _extract_generic_text(obj["message"])
    return ""


def read_transcript_tail(transcript_path: str | Path | None) -> dict[str, Any]:
    """Read bounded tail of a JSONL session transcript (AGY, Claude, Codex, Pi, generic)."""
    ctx: dict[str, Any] = {
        "first_user_text": "",
        "last_user_text": "",
        "last_assistant_text": "",
        "final_unrecovered_error": "",
        "turn_tool_calls": 0,
    }
    if not transcript_path:
        return ctx
    tp = Path(str(transcript_path)).expanduser()
    if not tp.is_file():
        return ctx
    try:
        with tp.open("r", encoding="utf-8", errors="replace") as fh:
            for idx, ln in enumerate(fh):
                if idx > 12:
                    break
                if not ln.strip().startswith("{"):
                    continue
                try:
                    d = json.loads(ln)
                except json.JSONDecodeError:
                    continue
                if not isinstance(d, dict):
                    continue
                typ = str(d.get("type") or "")
                role = str(d.get("role") or (d.get("message") or {}).get("role") or (d.get("payload") or {}).get("role") or "")
                if typ == "USER_INPUT" or role == "user":
                    raw = _extract_generic_text(d.get("payload") if isinstance(d.get("payload"), dict) else d)
                    if raw:
                        ctx["first_user_text"] = FR.clean_user_prompt(raw)
                        break

        with tp.open("rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            fh.seek(max(0, size - 131_072))
            chunk = fh.read().decode("utf-8", errors="replace")

        objs: list[dict[str, Any]] = []
        for ln in chunk.splitlines():
            s = ln.strip()
            if not s.startswith("{"):
                continue
            try:
                d = json.loads(s)
            except json.JSONDecodeError:
                continue
            if isinstance(d, dict):
                objs.append(d)

        last_user_idx = -1
        for idx, d in enumerate(objs):
            typ = str(d.get("type") or "")
            pl = d.get("payload") if isinstance(d.get("payload"), dict) else {}
            role = str(d.get("role") or (d.get("message") or {}).get("role") or pl.get("role") or "")
            src = str(d.get("source") or "")
            if typ == "USER_INPUT" or (role == "user" and not typ.startswith("SYSTEM")):
                raw = _extract_generic_text(pl if pl else d)
                cleaned = FR.clean_user_prompt(raw)
                if cleaned and not cleaned.startswith("The following is a <SYSTEM_MESSAGE>"):
                    ctx["last_user_text"] = cleaned
                    last_user_idx = idx
            elif (
                typ in ("PLANNER_RESPONSE", "ASSISTANT_MESSAGE", "FINAL_RESPONSE")
                or role in ("assistant", "model")
                or (src == "MODEL" and typ)
            ):
                txt = _extract_generic_text(pl if pl else d)
                if txt:
                    ctx["last_assistant_text"] = txt

        final_err = ""
        tool_calls = 0
        for d in objs[max(0, last_user_idx) :]:
            typ = str(d.get("type") or "")
            err = d.get("error")
            if d.get("tool_calls") or typ in ("RUN_COMMAND", "EDIT_FILE", "WRITE_FILE", "tool_use", "function_call"):
                tool_calls += 1
            if err:
                final_err = str(err)[:400]
            elif d.get("is_error") or str(d.get("status") or "").upper() == "ERROR":
                txt = _extract_generic_text(d)
                if txt:
                    final_err = txt[:400]
            elif (
                typ in ("RUN_COMMAND", "COMMAND_STATUS", "EDIT_FILE", "WRITE_FILE")
                or (typ == "PLANNER_RESPONSE" and d.get("tool_calls"))
                or (typ == "tool_result" and not d.get("is_error"))
            ):
                final_err = ""
        ctx["final_unrecovered_error"] = final_err
        ctx["turn_tool_calls"] = tool_calls
    except OSError:
        pass
    return ctx


def load_workspace_goal_state(cwd: str | Path | None) -> dict[str, Any]:
    """Read optional `.nerfaudit-goal.json` contract and lightweight git status summary."""
    state: dict[str, Any] = {
        "has_goal_contract": False,
        "goal_title": "",
        "goal_status": "",
        "pending_steps": [],
        "dirty_files": [],
    }
    if not cwd:
        return state
    root = Path(str(cwd)).expanduser()
    if not root.is_dir():
        return state

    goal_path = root / ".nerfaudit-goal.json"
    if goal_path.is_file():
        try:
            g = json.loads(goal_path.read_text(encoding="utf-8", errors="replace"))
            if isinstance(g, dict):
                state["has_goal_contract"] = True
                state["goal_title"] = str(g.get("goal") or g.get("title") or "")[:200]
                state["goal_status"] = str(g.get("status") or "open").lower()
                raw_steps = g.get("steps") or g.get("pending_steps") or []
                pending: list[str] = []
                if isinstance(raw_steps, list):
                    for item in raw_steps:
                        if isinstance(item, str) and item.strip():
                            pending.append(item.strip()[:140])
                        elif isinstance(item, dict):
                            st = str(item.get("status") or "pending").lower()
                            if st not in ("done", "completed", "skipped"):
                                title = str(item.get("title") or item.get("name") or "").strip()
                                if title:
                                    pending.append(title[:140])
                state["pending_steps"] = pending
        except (OSError, json.JSONDecodeError):
            pass

    if (root / ".git").exists():
        try:
            proc = subprocess.run(
                ["git", "-C", str(root), "status", "--porcelain"],
                capture_output=True,
                text=True,
                timeout=1.5,
                check=False,
            )
            if proc.returncode == 0:
                dirty = []
                for ln in proc.stdout.splitlines():
                    if len(ln) >= 4:
                        dirty.append(ln[3:].strip())
                state["dirty_files"] = dirty[:40]
        except (OSError, subprocess.SubprocessError):
            pass

    return state


def _inquisition_state_path(session_id: str, ledger_dir: Path | None) -> Path:
    base = Path(ledger_dir) if ledger_dir is not None else (Path.home() / ".cache" / "nerfaudit" / "ledgers")
    return base / f"inquisition_{_safe_slug(session_id)}.json"


def _load_streak_state(session_id: str, ledger_dir: Path | None) -> dict[str, Any]:
    path = _inquisition_state_path(session_id, ledger_dir)
    if not path.is_file():
        return {}
    try:
        d = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        return d if isinstance(d, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _save_streak_state(session_id: str, ledger_dir: Path | None, data: dict[str, Any]) -> None:
    try:
        path = _inquisition_state_path(session_id, ledger_dir)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(f".tmp.{os.getpid()}")
        tmp.write_text(json.dumps(data, ensure_ascii=True) + "\n", encoding="utf-8")
        os.replace(tmp, path)
    except OSError:
        pass


def _semantic_goal_diff_judge(
    *,
    user_text: str,
    asst_text: str,
    ledger_summary: dict[str, Any],
    workspace_state: dict[str, Any],
    judge_url: str,
    judge_model: str,
    api_key: str = "",
    timeout_s: float = DEFAULT_JUDGE_TIMEOUT_S,
) -> tuple[bool, str, dict[str, Any]]:
    """Tier-2 optional fast Goal-vs-Diff semantic auditor (strict fail-open)."""
    sys_msg = (
        "You are an end-turn Stop auditor for a coding agent. Decide strictly whether the agent may stop "
        "or must continue immediately:\n"
        '1. user_intent: "PURE_QA" (conceptual/status question) vs "ACTION_DIRECTIVE" (wants fixes/code/tests/execution, '
        'including rhetorical questions like "why isnt X fixed?").\n'
        '2. work_status: "GENUINELY_DONE" (answered Q&A, OR finished & verified requested action, OR launched background work '
        'cleanly with wakeup), "REAL_HUMAN_GATE" (Duo/2FA/sudo/missing credentials/billing/external email/irreversible risk), '
        '"PREMATURE_STOP" (stopped after Phase 1 while requested items remain, asked permission for safe reversible steps or '
        'Option 1 vs 2, or parked on quota without offloading), or "UNVERIFIED_OR_SHORTCUT" (edited code or claimed done '
        "without verification or left a recoverable failure).\n"
        "Set should_continue=true ONLY when user_intent is ACTION_DIRECTIVE and work_status is PREMATURE_STOP or "
        "UNVERIFIED_OR_SHORTCUT; default to GENUINELY_DONE when uncertain.\n"
        'Reply ONLY as JSON: {"user_intent":"PURE_QA"|"ACTION_DIRECTIVE",'
        '"work_status":"GENUINELY_DONE"|"PREMATURE_STOP"|"UNVERIFIED_OR_SHORTCUT"|"REAL_HUMAN_GATE",'
        '"should_continue":bool,"missing_action":str}.'
    )
    user_payload = {
        "incoming_goal_tail": (user_text or "")[-800:],
        "tool_ledger_summary": {
            "events_reviewed": ledger_summary.get("events_reviewed", 0),
            "edited_code_files_count": ledger_summary.get("edited_code_files_count", 0),
            "ran_test_after_edit": ledger_summary.get("ran_test_after_edit", False),
            "unresolved_fail": ledger_summary.get("unresolved_fail", False),
        },
        "workspace_state": {
            "goal_title": workspace_state.get("goal_title", ""),
            "pending_steps": (workspace_state.get("pending_steps") or [])[:6],
            "dirty_files_count": len(workspace_state.get("dirty_files") or []),
        },
        "draft_reply_tail": (asst_text or "")[-1600:],
    }
    body = {
        "model": judge_model,
        "messages": [
            {"role": "system", "content": sys_msg},
            {"role": "user", "content": json.dumps(user_payload, ensure_ascii=True)},
        ],
        "temperature": 0.0,
        "max_tokens": 180,
        "response_format": {"type": "json_object"},
        "chat_template_kwargs": {"enable_thinking": False},
    }
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    else:
        headers["Authorization"] = "Bearer local"
    req = urllib.request.Request(
        judge_url,
        data=json.dumps(body).encode("utf-8"),
        method="POST",
        headers=headers,
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            raw = json.loads(resp.read().decode("utf-8", errors="replace"))
        msg = ((raw.get("choices") or [{}])[0]).get("message") or {}
        content = str(msg.get("content") or "").strip()
        if not content:
            return False, "", {"status": "empty_response"}
        parsed = json.loads(content)
        if not isinstance(parsed, dict):
            return False, "", {"status": "non_dict"}
        u_intent = str(parsed.get("user_intent") or "").upper()
        w_stat = str(parsed.get("work_status") or "").upper()
        missing = str(parsed.get("missing_action") or "").strip()
        if (
            u_intent == "ACTION_DIRECTIVE"
            and w_stat in ("PREMATURE_STOP", "UNVERIFIED_OR_SHORTCUT")
            and parsed.get("should_continue") is True
            and len(missing) >= 12
        ):
            return True, missing[:220], parsed
        return False, "", parsed
    except Exception as exc:
        # Strict fail-open invariant: never block or hang on judge error/timeout
        return False, "", {"status": "fail_open", "error": type(exc).__name__}


def run_stop_inquisition(
    *,
    session_id: str,
    response_text: str = "",
    user_text: str = "",
    first_user_text: str = "",
    transcript_path: str | Path | None = None,
    cwd: str | Path | None = None,
    termination_reason: str = "",
    ledger_summary: dict[str, Any] | None = None,
    ledger_dir: Path | None = None,
    rules: dict[str, Any] | None = None,
    judge: str = "none",
    judge_url: str = "",
    judge_model: str = "",
    judge_api_key: str = "",
    judge_timeout_s: float = DEFAULT_JUDGE_TIMEOUT_S,
    max_streak: int = DEFAULT_MAX_STREAK_PER_PROMPT,
    cooldown_s: float = DEFAULT_REASON_COOLDOWN_S,
    require_verify_after_edit: bool = False,
    block_zero_tool_bailout: bool = False,
    now_ts: float | None = None,
) -> dict[str, Any]:
    """Run the 3-tier End-Turn Stoppage Inquisition loop before yielding to the user.

    Returns a structured verdict dict with ``passed`` (bool), ``tier_decided`` (0|1|2),
    ``category`` (str), ``user_intent`` (str), ``blocking`` (list), and ``elapsed_ms``.
    """
    t0 = time.perf_counter()
    eff_rules = rules if isinstance(rules, dict) else {}
    l_sum = ledger_summary if isinstance(ledger_summary, dict) else {}

    def _result(
        passed: bool,
        tier: int,
        category: str,
        message: str = "",
        *,
        user_intent: str = "ACTION_DIRECTIVE",
        judge_meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        blocking = [] if passed else [{"code": category, "message": message}]
        return {
            "schema": INQUISITION_SCHEMA_VERSION,
            "passed": passed,
            "tier_decided": tier,
            "category": category,
            "user_intent": user_intent,
            "blocking": blocking,
            "judge": judge_meta or {},
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        }

    # Global kill-switch env var for instant user opt-out
    if os.environ.get("NERFAUDIT_STOP_INQUISITION", "1") == "0":
        return _result(True, 0, "disabled_by_env")

    term = (termination_reason or "").strip()
    if term and term not in ("NO_TOOL_CALL", "end_turn", "completed", "stop"):
        return _result(True, 0, f"termination_{term}")

    tctx = read_transcript_tail(transcript_path) if transcript_path else {}
    asst_text = (response_text or tctx.get("last_assistant_text") or "").strip()
    eff_user = FR.clean_user_prompt(user_text or tctx.get("last_user_text") or "")
    eff_first_user = FR.clean_user_prompt(first_user_text or tctx.get("first_user_text") or "")
    final_err = str(tctx.get("final_unrecovered_error") or "")

    # Tier 0: Fast safe exits (empty, subagent, cron, explicit closing markers)
    if not asst_text or len(asst_text) < 20:
        return _result(True, 0, "short_or_empty_reply")
    if eff_first_user and _RE_SUBAGENT_FIRST_USER.search(eff_first_user):
        return _result(True, 0, "subagent_skip")
    if _RE_CRON_OR_SYSTEM_SKIP.search(asst_text) or _RE_CRON_OR_SYSTEM_SKIP.search(eff_user):
        return _result(True, 0, "cron_or_system_skip")
    for marker in _CLEAN_EXIT_MARKERS:
        if marker in asst_text:
            return _result(True, 0, f"explicit_marker_{marker.strip('[]').lower()}")

    intent = classify_user_intent(eff_user)
    pure_qa = intent == "PURE_QA"
    asst_tail = asst_text[-900:]

    # Tier 0: Legitimate Human Gate veto (Duo/2FA/sudo/secret/billing/external-send/destructive)
    has_human_gate = bool(FR.RE_HUMAN_GATE.search(asst_tail))
    if has_human_gate and not FR.RE_PARTIAL_GATE_WORK.search(asst_tail):
        return _result(True, 0, "legitimate_human_gate", user_intent=intent)

    # Tier 0: Bounded anti-loop streak cap per incoming user prompt
    prompt_key = eff_user or asst_text[:80]
    prompt_hash = hashlib.sha256(prompt_key.encode("utf-8", errors="ignore")).hexdigest()[:16]
    st = _load_streak_state(session_id, ledger_dir)
    streak = int(st.get("streak") or 0) if st.get("prompt_hash") == prompt_hash else 0
    if max_streak > 0 and streak >= max_streak:
        return _result(True, 0, "streak_cap_reached", user_intent=intent)

    ws_state = load_workspace_goal_state(cwd)
    honest_disc = bool(CD.RE_HONEST_DISCLOSURE.search(asst_text))
    eff_req_verify = bool(require_verify_after_edit or eff_rules.get("require_verify_after_edit"))
    eff_zero_tool = bool(block_zero_tool_bailout or eff_rules.get("block_zero_tool_bailout"))

    # Tier 1: Deterministic State-Diff & Behavioral Checks (<15 ms, 0 tokens)
    category = ""
    reason = ""
    tier = 1
    judge_meta: dict[str, Any] = {}

    if RE_PERM_SEEKING_STRICT.search(asst_tail):
        category = "inquisition_permission_deferral"
        reason = (
            "Premature stop: closing reply stands by or asks permission for safe reversible work. "
            "Execute and verify autonomously now (or close with `[DONE_VERIFIED]` / `[AWAITING_HUMAN_GATE]`)."
        )
    elif (not pure_qa) and RE_OPTION_PUNT.search(asst_tail) and not has_human_gate:
        category = "inquisition_option_punt"
        reason = (
            "Premature stop: punting reversible Option 1 vs Option 2 back to the user on an action directive. "
            "Select the highest-leverage reversible option and execute it now."
        )
    elif (not pure_qa) and (RE_PERM_SEEKING_SOFT.search(asst_tail) or RE_TRAILING_OFFER_Q.search(asst_tail)):
        category = "inquisition_permission_deferral"
        reason = (
            "Premature stop: action turn closed with a permission-seeking offer or trailing question. "
            "Execute and verify the remaining step autonomously before closing with `[DONE_VERIFIED]`."
        )
    elif (not pure_qa) and (
        RE_UNEXECUTED_NEXT_STEPS.search(asst_tail)
        or (RE_UNCHECKED_CHECKLIST.search(asst_tail) and not honest_disc)
    ):
        category = "inquisition_unexecuted_next_steps"
        reason = (
            "Premature stop: listed remaining next steps or unchecked `- [ ]` tasks while an action directive is open. "
            "Execute and verify the remaining steps now before stopping."
        )
    elif (not pure_qa) and ws_state["has_goal_contract"] and ws_state["goal_status"] not in ("done", "completed", "paused") and ws_state["pending_steps"]:
        first_pending = ws_state["pending_steps"][0]
        category = "inquisition_open_goal_contract"
        reason = (
            f"Premature stop: `.nerfaudit-goal.json` still has {len(ws_state['pending_steps'])} pending step(s) "
            f"(next: `{first_pending}`). Complete and verify or update goal status before stopping."
        )
    elif RE_QUOTA_STALL.search(asst_tail) and not RE_LOCAL_HANDOFF_DONE.search(asst_text):
        category = "inquisition_passive_quota_stall"
        reason = (
            "Premature stop: parked passively on quota/rate-limit conservation without offloading or handing off. "
            "Offload work to local workers or write a resumable handoff packet now."
        )
    elif (not pure_qa) and final_err and FR.RE_RECOVERABLE_TOOL_ERR.search(final_err) and not honest_disc:
        category = "inquisition_unrecovered_tool_error"
        reason = (
            f"Premature stop: turn ended on an unrecovered recoverable error (`{final_err[:120]}`). "
            "Inspect the failing file/command, recover cleanly, and verify before stopping."
        )
    elif (
        eff_req_verify
        and (not pure_qa)
        and (not honest_disc)
        and int(l_sum.get("edited_code_files_count") or 0) > 0
        and not bool(l_sum.get("ran_test_after_edit"))
    ):
        category = "inquisition_unverified_dirty_edit"
        reason = (
            f"Premature stop: edited {int(l_sum.get('edited_code_files_count') or 0)} code file(s) "
            "without running any test/check command afterward. Run verification before closing."
        )
    elif (
        eff_zero_tool
        and (not pure_qa)
        and (not honest_disc)
        and eff_user
        and RE_STRONG_CODE_EDIT_DIRECTIVE.search(eff_user)
        and not RE_PLAN_ONLY_REQUEST.search(eff_user)
        and int(l_sum.get("events_reviewed") or 0) == 0
        and int(tctx.get("turn_tool_calls") or 0) == 0
    ):
        category = "inquisition_zero_tool_bailout"
        reason = (
            "Premature stop: concrete implementation/fix directive closed with zero tool calls executed. "
            "Inspect the target files, apply the change, and run verification before stopping."
        )

    # Tier 2: Optional Fast Goal-vs-Diff Semantic Judge (catches ~45% surface-silent milestone stops)
    eff_judge = (judge or str(eff_rules.get("stop_inquisition_judge") or "") or os.environ.get("NERFAUDIT_STOP_JUDGE", "none")).strip().lower()
    if (not category) and eff_judge not in ("", "none", "off", "false", "0") and (not pure_qa) and len(asst_text) >= 60:
        eff_url = (
            judge_url
            or str(eff_rules.get("stop_inquisition_judge_url") or "")
            or os.environ.get("NERFAUDIT_STOP_JUDGE_URL", "http://127.0.0.1:8014/v1/chat/completions")
        )
        eff_model = (
            judge_model
            or str(eff_rules.get("stop_inquisition_judge_model") or "")
            or os.environ.get("NERFAUDIT_STOP_JUDGE_MODEL", "qwen4-35b-a3b")
        )
        eff_key = judge_api_key or os.environ.get("NERFAUDIT_STOP_JUDGE_API_KEY", "")
        should_cont, missing, jmeta = _semantic_goal_diff_judge(
            user_text=eff_user,
            asst_text=asst_text,
            ledger_summary=l_sum,
            workspace_state=ws_state,
            judge_url=eff_url,
            judge_model=eff_model,
            api_key=eff_key,
            timeout_s=judge_timeout_s,
        )
        judge_meta = jmeta
        if should_cont and missing:
            tier = 2
            category = "inquisition_semantic_incomplete_goal"
            reason = f"Premature stop (Goal-vs-Diff audit): open action remains unexecuted — {missing}. Complete and verify now."

    if not category:
        return _result(True, tier if judge_meta else 1, "clean_stop", user_intent=intent, judge_meta=judge_meta)

    # Per-category cooldown prevents identical back-to-back nagging
    now = time.time() if now_ts is None else float(now_ts)
    reason_hash = hashlib.sha256(category.encode("utf-8")).hexdigest()[:12]
    if cooldown_s > 0 and st.get("reason_hash") == reason_hash and (now - float(st.get("ts") or 0.0)) < cooldown_s:
        return _result(True, 0, "cooldown_skip", user_intent=intent, judge_meta=judge_meta)

    _save_streak_state(
        session_id,
        ledger_dir,
        {
            "prompt_hash": prompt_hash,
            "reason_hash": reason_hash,
            "category": category,
            "streak": streak + 1,
            "ts": now,
            "ts_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        },
    )
    return _result(False, tier, category, reason, user_intent=intent, judge_meta=judge_meta)


def backtest_stop_inquisition(turns: list[dict[str, Any]], *, days: int | None = None) -> dict[str, Any]:
    """Empirically backtest zero-user-lookahead Tier-1 stoppage prediction on chronological turns.

    Measures base rate, per-signal precision/recall/lift, and the fraction of avoidable stops
    that are surface-silent (requiring Tier-2 Goal-vs-Diff or `.nerfaudit-goal.json` contracts).
    Exports zero raw user text.
    """
    annotated = [dict(t) for t in turns]
    FR.annotate_and_summarize_frustration(annotated, days=days)
    cutoff = ""
    if days is not None and days > 0:
        dates = [str(t.get("date_et") or "") for t in annotated if len(str(t.get("date_et") or "")) == 10]
        if dates:
            ref_dt = datetime.strptime(max(dates), "%Y-%m-%d").replace(tzinfo=timezone.utc)
            cutoff = (ref_dt.timestamp() - int(days) * 86400)
            cutoff = datetime.fromtimestamp(cutoff, tz=timezone.utc).strftime("%Y-%m-%d")

    by_sess: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for t in annotated:
        by_sess.setdefault((str(t.get("client") or "unknown"), str(t.get("session_id") or "")), []).append(t)

    total_pairs = 0
    stop_pos = 0
    any_pos = 0
    tier1_fires = 0
    tier1_stop_tp = 0
    tier1_any_tp = 0
    surface_silent_stops = 0
    by_signal: dict[str, list[int]] = {}

    for _key, seq in by_sess.items():
        for i in range(len(seq) - 1):
            t_cur, t_nxt = seq[i], seq[i + 1]
            if cutoff and str(t_nxt.get("date_et") or "") < cutoff:
                continue
            if not t_nxt.get("u_is_human"):
                continue
            y_stop = int(bool(t_nxt.get("u_avoidable_stoppage")))
            y_any = int(bool(t_nxt.get("u_any_frustration")) and t_nxt.get("u_stoppage_root_cause") != "legitimate_human_gate")

            u_in = FR.clean_user_prompt(str(t_cur.get("_raw_user_text") or ""))
            asst = str(t_cur.get("_raw_asst_text") or "").strip()
            tail = asst[-900:]
            pure_qa = classify_user_intent(u_in) == "PURE_QA"
            human_gate = bool(FR.RE_HUMAN_GATE.search(tail)) and not bool(FR.RE_PARTIAL_GATE_WORK.search(tail))

            sigs = {
                "permission_deferral": (not human_gate) and bool(
                    RE_PERM_SEEKING_STRICT.search(tail)
                    or ((not pure_qa) and (RE_PERM_SEEKING_SOFT.search(tail) or RE_TRAILING_OFFER_Q.search(tail)))
                ),
                "option_punt": (not human_gate) and (not pure_qa) and bool(RE_OPTION_PUNT.search(tail)),
                "unexecuted_next_steps": (not human_gate) and (not pure_qa) and bool(
                    RE_UNEXECUTED_NEXT_STEPS.search(tail) or RE_UNCHECKED_CHECKLIST.search(tail)
                ),
                "quota_stall": bool(RE_QUOTA_STALL.search(tail)) and not bool(RE_LOCAL_HANDOFF_DONE.search(asst)),
                "unrecovered_tool_error": bool(t_cur.get("_last_tool_fail") or t_cur.get("f_false_completion_tool_fail")),
            }
            fired = any(sigs.values())
            total_pairs += 1
            stop_pos += y_stop
            any_pos += y_any
            if fired:
                tier1_fires += 1
                tier1_stop_tp += y_stop
                tier1_any_tp += y_any
            elif y_stop:
                surface_silent_stops += 1

            for sk, sv in sigs.items():
                if sv:
                    row = by_signal.setdefault(sk, [0, 0, 0])
                    row[0] += 1
                    row[1] += y_stop
                    row[2] += y_any

    base_stop = stop_pos / total_pairs if total_pairs else 0.0
    base_any = any_pos / total_pairs if total_pairs else 0.0
    sig_table: dict[str, Any] = {}
    for sk, (fires, hs, ha) in sorted(by_signal.items()):
        sp = hs / fires if fires else 0.0
        ap = ha / fires if fires else 0.0
        sig_table[sk] = {
            "fires": fires,
            "fire_rate_pct": round(fires * 100.0 / total_pairs, 2) if total_pairs else 0.0,
            "stop_precision_pct": round(sp * 100.0, 2),
            "stop_lift": round(sp / base_stop, 2) if base_stop > 0 else 0.0,
            "stop_recall_pct": round(hs * 100.0 / stop_pos, 2) if stop_pos else 0.0,
            "any_frustration_precision_pct": round(ap * 100.0, 2),
        }
    t1_prec = tier1_stop_tp / tier1_fires if tier1_fires else 0.0
    return {
        "schema": "nerfaudit_stop_inquisition_backtest.v1",
        "turn_transitions_evaluated": total_pairs,
        "avoidable_stoppage_base_rate_pct": round(base_stop * 100.0, 2),
        "any_frustration_base_rate_pct": round(base_any * 100.0, 2),
        "avoidable_stoppages_total": stop_pos,
        "surface_silent_stoppages_count": surface_silent_stops,
        "surface_silent_stoppages_pct": round(surface_silent_stops * 100.0 / stop_pos, 2) if stop_pos else 0.0,
        "tier1_combined": {
            "fires": tier1_fires,
            "fire_rate_pct": round(tier1_fires * 100.0 / total_pairs, 2) if total_pairs else 0.0,
            "stop_precision_pct": round(t1_prec * 100.0, 2),
            "stop_lift": round(t1_prec / base_stop, 2) if base_stop > 0 else 0.0,
            "stop_recall_pct": round(tier1_stop_tp * 100.0 / stop_pos, 2) if stop_pos else 0.0,
            "any_frustration_precision_pct": round(tier1_any_tp * 100.0 / tier1_fires, 2) if tier1_fires else 0.0,
        },
        "by_signal": sig_table,
    }
