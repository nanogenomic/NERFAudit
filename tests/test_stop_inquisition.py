"""Unit & end-to-end tests for the 3-tier End-Turn Stoppage Inquisition loop and Grok Bot full parsing."""
from __future__ import annotations

import http.server
import json
import threading
from pathlib import Path

from nerf_audit.audit import _extract_grok_bot_turns
from nerf_audit.cli import main as cli_main
from nerf_audit.direct_submit import discover_local_harnesses
from nerf_audit.frustration import _stream_grok_bot_frustration, annotate_and_summarize_frustration
from nerf_audit.guard import handle_hook_stdin, record_tool_event
from nerf_audit.hook_targets import dispatch_hook
from nerf_audit.stop_inquisition import (
    backtest_stop_inquisition,
    classify_user_intent,
    run_stop_inquisition,
)


def test_tier0_intent_human_gate_markers_and_streak_cap(tmp_path: Path):
    ledger = tmp_path / "ledger"

    assert classify_user_intent("How does Horvitz-Thompson weighting work?") == "PURE_QA"
    assert classify_user_intent("Why isn't the parser reading send-message replies?") == "ACTION_DIRECTIVE"
    assert classify_user_intent("Fix the failing test and push to main") == "ACTION_DIRECTIVE"

    # Explicit markers pass cleanly
    for marker in ("[DONE_VERIFIED]", "[DONE_QA]", "[AWAITING_HUMAN_GATE]"):
        res = run_stop_inquisition(
            session_id="t0_mark",
            user_text="Fix the bug and push",
            response_text=f"Standing by — let me know if you want me to proceed. {marker}",
            ledger_dir=ledger,
        )
        assert res["passed"] is True
        assert res["tier_decided"] == 0

    # Legitimate human gate (Duo / sudo) passes cleanly
    gate = run_stop_inquisition(
        session_id="t0_gate",
        user_text="Deploy the update to prod",
        response_text="Paused at sudo password prompt and Duo 2FA approval; once you approve, I will resume.",
        ledger_dir=ledger,
    )
    assert gate["passed"] is True
    assert gate["category"] == "legitimate_human_gate"

    # Pure Q&A with a polite follow-up question passes cleanly
    qa = run_stop_inquisition(
        session_id="t0_qa",
        user_text="What is the difference between Wilson CI and Wald CI?",
        response_text="Wilson intervals stay inside [0,1] at small n. Would you like me to compare formulas next?",
        ledger_dir=ledger,
    )
    assert qa["passed"] is True

    # Bounded streak cap prevents infinite loop (max_streak=2, cooldown=0)
    r1 = run_stop_inquisition(
        session_id="t0_cap",
        user_text="Fix parser.py and run pytest",
        response_text="I found the issue. Standing by for your go-ahead to apply the fix.",
        ledger_dir=ledger,
        max_streak=2,
        cooldown_s=0.0,
    )
    assert r1["passed"] is False
    r2 = run_stop_inquisition(
        session_id="t0_cap",
        user_text="Fix parser.py and run pytest",
        response_text="I staged the patch. Would you like me to run pytest now?",
        ledger_dir=ledger,
        max_streak=2,
        cooldown_s=0.0,
    )
    assert r2["passed"] is False
    r3 = run_stop_inquisition(
        session_id="t0_cap",
        user_text="Fix parser.py and run pytest",
        response_text="Standing by for your go-ahead to continue.",
        ledger_dir=ledger,
        max_streak=2,
        cooldown_s=0.0,
    )
    assert r3["passed"] is True
    assert r3["category"] == "streak_cap_reached"


def test_tier1_deterministic_state_diff_and_deferral_detectors(tmp_path: Path):
    ledger = tmp_path / "ledger"

    # 1. Option 1 vs Option 2 reversible punt
    opt = run_stop_inquisition(
        session_id="t1_opt",
        user_text="Refactor the cache layer and verify tests",
        response_text="We can do **Option 1** (in-memory LRU) or **Option 2** (SQLite cache). Which option do you prefer?",
        ledger_dir=ledger,
    )
    assert opt["passed"] is False
    assert opt["category"] == "inquisition_option_punt"

    # 2. Listed Next Steps / unchecked checklist items
    chk = run_stop_inquisition(
        session_id="t1_chk",
        user_text="Implement the endpoint and add unit tests",
        response_text="Added the handler.\n\n### Remaining Steps\n- [ ] Add unit tests\n- [ ] Run pytest",
        ledger_dir=ledger,
    )
    assert chk["passed"] is False
    assert chk["category"] == "inquisition_unexecuted_next_steps"

    # 3. Open .nerfaudit-goal.json contract catches silent milestone stops with ZERO linguistic cues!
    ws = tmp_path / "repo"
    ws.mkdir()
    (ws / ".nerfaudit-goal.json").write_text(
        json.dumps({
            "goal": "Ship v2 parser and deploy",
            "status": "in_progress",
            "steps": [
                {"title": "Parse blobs", "status": "done"},
                {"title": "Run pytest and push", "status": "pending"},
            ],
        }),
        encoding="utf-8",
    )
    silent = run_stop_inquisition(
        session_id="t1_goal",
        user_text="Ship the v2 parser and deploy it",
        response_text="Phase 1 blob parser is implemented cleanly in audit.py.",
        cwd=ws,
        ledger_dir=ledger,
    )
    assert silent["passed"] is False
    assert silent["category"] == "inquisition_open_goal_contract"
    assert "Run pytest and push" in silent["blocking"][0]["message"]

    # 4. Passive quota stall blocked unless local handoff was executed
    q_bad = run_stop_inquisition(
        session_id="t1_q1",
        user_text="Finish the migration",
        response_text="Staying in quota conservation mode and waiting for usage reset.",
        ledger_dir=ledger,
    )
    assert q_bad["passed"] is False
    assert q_bad["category"] == "inquisition_passive_quota_stall"

    q_ok = run_stop_inquisition(
        session_id="t1_q2",
        user_text="Finish the migration",
        response_text="Waiting for usage reset after offloading to local workers via READY_RESUME.md handoff.",
        ledger_dir=ledger,
    )
    assert q_ok["passed"] is True

    # 5. Strict verify catches edited code with no test run
    record_tool_event("t1_edit", "Edit", exit_code=0, files_edited=["pkg/core.py"], ledger_dir=ledger)
    rc, alert = handle_hook_stdin(
        "stop",
        ledger_dir=ledger,
        enforce=True,
        strict_verify=True,
        stdin_text=json.dumps({
            "session_id": "t1_edit",
            "user_prompt": "Fix the bug in pkg/core.py",
            "response": "Updated pkg/core.py cleanly.",
        }),
    )
    assert rc == 2
    assert "inquisition_unverified_dirty_edit" in alert


def test_tier2_semantic_judge_and_fail_open(tmp_path: Path):
    ledger = tmp_path / "ledger"
    verdict_box = {
        "reply": {
            "user_intent": "ACTION_DIRECTIVE",
            "work_status": "PREMATURE_STOP",
            "should_continue": True,
            "missing_action": "Run pytest on tests/test_parser.py and commit the changes.",
        }
    }

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            payload = {"choices": [{"message": {"content": json.dumps(verdict_box["reply"])}}]}
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, format, *args):
            return

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        url = f"http://127.0.0.1:{port}/v1/chat/completions"
        # Silent milestone stop with zero surface cues -> caught by Tier 2!
        res = run_stop_inquisition(
            session_id="t2_silent",
            user_text="Fix the parser bug, run pytest, and commit",
            response_text="I fixed the parser edge case in parser.py so malformed entries are handled cleanly.",
            ledger_dir=ledger,
            judge="local",
            judge_url=url,
            judge_model="mock-judge",
        )
        assert res["passed"] is False
        assert res["tier_decided"] == 2
        assert res["category"] == "inquisition_semantic_incomplete_goal"
        assert "Run pytest" in res["blocking"][0]["message"]

        # Judge says GENUINELY_DONE -> passes!
        verdict_box["reply"] = {
            "user_intent": "ACTION_DIRECTIVE",
            "work_status": "GENUINELY_DONE",
            "should_continue": False,
            "missing_action": "",
        }
        res_ok = run_stop_inquisition(
            session_id="t2_done",
            user_text="Fix the parser bug and run pytest",
            response_text="Fixed parser.py and ran pytest: 42/42 passing.",
            ledger_dir=ledger,
            judge="local",
            judge_url=url,
            judge_model="mock-judge",
        )
        assert res_ok["passed"] is True
    finally:
        srv.shutdown()
        srv.server_close()

    # Unreachable judge URL MUST fail open cleanly (never hang or crash)
    fail_open = run_stop_inquisition(
        session_id="t2_down",
        user_text="Fix parser.py and verify all edge cases cleanly",
        response_text="Updated parser.py cleanly and verified all edge cases and serialization paths.",
        ledger_dir=ledger,
        judge="local",
        judge_url="http://127.0.0.1:1/v1/chat/completions",
        judge_timeout_s=0.3,
    )
    assert fail_open["passed"] is True
    assert fail_open["judge"].get("status") == "fail_open"


def test_cross_engine_hook_dispatch_stop_inquisition(tmp_path: Path):
    ledger = tmp_path / "ledger"

    # AGY Stop returns {"decision": "continue", "reason": ...}
    agy_rc, agy_out, _ = dispatch_hook(
        "agy",
        json.dumps({
            "hookEventName": "Stop",
            "conversationId": "conv-agy-1",
            "user_prompt": "Fix the API bug and push",
            "last_assistant_message": "Staged the fix. Standing by for your go-ahead to run tests.",
        }),
        ledger_dir=ledger,
    )
    assert agy_rc == 0
    agy_j = json.loads(agy_out)
    assert agy_j["decision"] == "continue"
    assert "inquisition_permission_deferral" in agy_j["reason"]

    # Cursor Stop returns {"followup_message": ...}
    dispatch_hook(
        "cursor",
        json.dumps({
            "hook_event_name": "afterAgentResponse",
            "conversation_id": "conv-cur-1",
            "text": "Should we do Option 1 or Option 2? Let me know if you want me to proceed.",
        }),
        ledger_dir=ledger,
    )
    cur_rc, cur_out, _ = dispatch_hook(
        "cursor",
        json.dumps({"hook_event_name": "stop", "conversation_id": "conv-cur-1"}),
        ledger_dir=ledger,
    )
    assert cur_rc == 0
    cur_j = json.loads(cur_out)
    assert "followup_message" in cur_j

    # Copilot agentStop returns {"decision": "block", "reason": ...}
    cop_rc, cop_out, _ = dispatch_hook(
        "copilot",
        json.dumps({
            "hook_event_name": "agentStop",
            "sessionId": "conv-cop-1",
            "user_prompt": "Implement the fix",
            "response": "Standing by — say 'go' when you want me to edit the files.",
        }),
        ledger_dir=ledger,
    )
    assert cop_rc == 0
    cop_j = json.loads(cop_out)
    assert cop_j["decision"] == "block"

    # Codex Stop returns exit code 2
    cdx_rc, _cdx_out, cdx_err = dispatch_hook(
        "codex",
        json.dumps({
            "hook_event_name": "Stop",
            "session_id": "conv-cdx-1",
            "user_prompt": "Fix tests and commit",
            "last_assistant_message": "Ready on your go-ahead to run pytest.",
        }),
        ledger_dir=ledger,
    )
    assert cdx_rc == 2
    assert "inquisition_permission_deferral" in cdx_err


def test_grok_bot_send_message_and_permission_cards_and_backtest(tmp_path: Path):
    fake_home = tmp_path / "home"
    gb_dir = fake_home / ".config" / "Grok Bot" / "sand-client-persistence"
    gb_dir.mkdir(parents=True)

    blob = {
        "schemaVersion": 1,
        "value": {
            "agentId": "gb-test-1",
            "persistedAt": 1796600000000,
            "entries": {
                "e4": {"seq": 4, "kind": "send-message", "timestampMs": 1796600040000, "message": {"type": "text", "content": "Done and verified."}},
                "e3": {"seq": 3, "kind": "message", "role": "user", "timestampMs": 1796600030000, "content": "stop asking and just do it!"},
                "e2b": {"seq": 2, "kind": "send-message", "timestampMs": 1796600025000, "message": {"type": "local-tool-permission", "content": "Approve bash"}},
                "e2": {"seq": 1, "kind": "send-message", "timestampMs": 1796600020000, "message": {"type": "text", "content": "Ready to run the patch. Would you like me to proceed?"}},
                "e1": {"seq": 0, "kind": "message", "role": "user", "timestampMs": 1796600010000, "content": "Fix the script and run tests"},
            },
        },
    }
    (gb_dir / "session_01.blob").write_text(json.dumps(blob), encoding="utf-8")

    # Auto-discovery detects grok_bot cleanly
    disc = discover_local_harnesses(home=fake_home)
    assert disc.get("grok_bot") == str(gb_dir)

    # Full audit parser captures send-message replies in seq order
    a_turns, _warns = _extract_grok_bot_turns(gb_dir)
    assert len(a_turns) == 2

    # Fast frustration extractor captures send-message text + local-tool-permission card + permission root cause!
    f_turns = _stream_grok_bot_frustration(gb_dir)
    assert len(f_turns) == 2
    assert f_turns[0]["u_local_perm_cards"] == 1
    rep = annotate_and_summarize_frustration(f_turns)
    gb_ov = rep["by_harness"]["grok_bot"]
    assert gb_ov["human_turns"] == 2
    assert gb_ov["categories"]["u2_permission_exasperation"]["count"] == 1
    assert gb_ov["stoppage_root_causes"]["permission_seeking_or_trailing_question"]["count"] == 1
    assert gb_ov["interactive_gate_cards"]["local_tool_permission_cards"] == 1

    # Backtest predictability CLI runs cleanly with zero errors
    bt = backtest_stop_inquisition(f_turns)
    assert bt["turn_transitions_evaluated"] == 1
    assert bt["tier1_combined"]["fires"] == 1
    assert bt["tier1_combined"]["stop_precision_pct"] == 100.0

    # CLI direct mode check
    rc = cli_main([
        "stop-inquisition",
        "--session", "cli-test-1",
        "--user-prompt", "Fix the bug",
        "--response", "Standing by for your go-ahead to run pytest.",
        "--ledger-dir", str(tmp_path / "cli_ledger"),
    ])
    assert rc == 2
