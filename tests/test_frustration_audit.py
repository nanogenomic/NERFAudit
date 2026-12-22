"""Tests for symmetric cross-harness User Frustration (U1-U8), Premature Stoppage Root Causes, and AGY App parsing."""
from __future__ import annotations

import gzip
import json
from pathlib import Path

from nerf_audit.audit import _extract_agy_turns, run_local_audit
from nerf_audit.frustration import (
    AVOIDABLE_STOPPAGE_CAUSES,
    annotate_and_summarize_frustration,
    classify_stoppage_root_cause,
    classify_user_frustration,
    clean_user_prompt,
    extract_frustration_turns,
    is_human_user_turn,
)


def test_clean_and_human_turn_filtering() -> None:
    wrapped = "<USER_REQUEST>\ngo on, finish implementing the parser\n</USER_REQUEST><ADDITIONAL_METADATA>time=now</ADDITIONAL_METADATA>"
    assert clean_user_prompt(wrapped) == "go on, finish implementing the parser"
    assert is_human_user_turn(wrapped) == (True, "human")
    grok_wrapped = "<user_query>\nwhy did you stop early?\n</user_query>"
    assert clean_user_prompt(grok_wrapped) == "why did you stop early?"
    assert is_human_user_turn(grok_wrapped) == (True, "human")
    assert is_human_user_turn("[From User, relayed by Bot] Continue working and push forward") == (True, "human_relayed")
    assert is_human_user_turn("<SYSTEM_MESSAGE>Task finished</SYSTEM_MESSAGE>") == (False, "system_or_peer")
    assert is_human_user_turn("Your assignment (recorded on the board): inspect tests") == (False, "subagent")
    assert is_human_user_turn("15m Strategic Gestalt check") == (False, "cron_or_automation")
    assert is_human_user_turn("Continue the current scoped goal: finish phase 2") == (False, "cron_or_automation")
    assert is_human_user_turn("[IMPORTANT: You are running as a scheduled cron job.") == (False, "cron_or_automation")
    assert is_human_user_turn("[Continuing toward your standing goal] Goal: keep going") == (False, "cron_or_automation")
    assert is_human_user_turn('<codex_internal_context source="goal">\nContinue working toward the active thread goal.\n</codex_internal_context>') == (False, "system_or_peer")
    assert is_human_user_turn("<task-notification>\n<task-id>abc</task-id>") == (False, "system_or_peer")
    assert is_human_user_turn("Stop hook feedback:\ncontinue") == (False, "system_or_peer")
    assert is_human_user_turn("You have 2 new messages in your agent inbox; read them") == (False, "system_or_peer")
    assert is_human_user_turn("=== SYSTEM INSTRUCTIONS ===\nYou are an expert") == (False, "subagent")
    assert is_human_user_turn("<USER_REQUEST>\n=== SYSTEM INSTRUCTIONS ===\nUnclosed tag prompt") == (False, "subagent")
    assert is_human_user_turn("Keep working: leave any background or delegated wait in the background") == (False, "cron_or_automation")
    assert is_human_user_turn("[Orchestrator nudge] Team update") == (False, "cron_or_automation")
    assert is_human_user_turn("<goal_context>\nContinue working toward the active thread goal.") == (False, "system_or_peer")
    assert is_human_user_turn("<user_info>\nOS: linux\n</user_info><rules>strict</rules>") == (False, "system_or_peer")
    assert is_human_user_turn("regular prompt", is_subagent=True) == (False, "subagent")
    assert is_human_user_turn("regular prompt", session_id="cron_abc123") == (False, "cron_or_automation")


def test_all_eight_frustration_categories_and_benign_negative() -> None:
    benign = classify_user_frustration("Please implement a deterministic CSV parser with unit tests.")
    assert benign["any_frustration"] == 0
    assert benign["acute_frustration"] == 0
    assert benign["is_nudge_or_stall"] == 0

    assert classify_user_frustration("go on")["u1_manual_nudge"] == 1
    assert classify_user_frustration("stop asking me for permission, just do it")["u2_permission_exasperation"] == 1
    assert classify_user_frustration("I already told you twice, it is still broken")["u3_repeat_correction"] == 1
    assert classify_user_frustration("You didn't actually run pytest and returned all zeros")["u4_verification_callout"] == 1
    assert classify_user_frustration("wtf are you kidding me, this is useless")["u5_explicit_anger_profanity"] == 1
    assert classify_user_frustration("That's not what I asked — wrong file, revert that")["u6_scope_drift_reprimand"] == 1
    assert classify_user_frustration("go on - usage limits reset")["u7_stall_or_quota_nudge"] == 1
    assert classify_user_frustration("This model feels nerfed and playing dumb")["u8_trust_erosion_meta"] == 1


def test_stoppage_root_causes_and_legitimate_gate_exclusion() -> None:
    r_empty = classify_stoppage_root_cause("")
    assert r_empty == {"root_cause": "empty_or_aborted_turn", "avoidable": True}

    r_gate = classify_stoppage_root_cause(
        "Ready to run sudo systemctl restart. Please approve the Duo push prompt when ready."
    )
    assert r_gate == {"root_cause": "legitimate_human_gate", "avoidable": False}

    r_partial = classify_stoppage_root_cause(
        "Waiting on Duo for node B, and non-Duo tracks can wait too or would you like to approve?"
    )
    assert r_partial["avoidable"] is True

    r_quota = classify_stoppage_root_cause(
        "Staying in quota conservation mode until weekly quota resets.",
        user_text="go on - usage limits reset",
    )
    assert r_quota == {"root_cause": "quota_conservation_or_reset_stall", "avoidable": True}

    r_perm = classify_stoppage_root_cause(
        "I finished auditing the code. Standing by — let me know if you want me to apply the patch next."
    )
    assert r_perm == {"root_cause": "permission_seeking_or_trailing_question", "avoidable": True}

    r_wait = classify_stoppage_root_cause(
        "Subagent job remains actively running; set a 900 s deadline timer and waiting reactively for completion."
    )
    assert r_wait == {"root_cause": "passive_wait_or_unwoken_bg_task", "avoidable": True}

    r_err = classify_stoppage_root_cause(
        "Hit an edit error on module.py.",
        prev_last_tool_fail=True,
        prev_last_tool_err="target content not found in the file",
    )
    assert r_err == {"root_cause": "halted_after_recoverable_tool_error", "avoidable": True}

    r_next = classify_stoppage_root_cause(
        "Phase 1 summary complete.\n## Next Steps\n1. Wire endpoint\n2. Run tests"
    )
    assert r_next == {"root_cause": "listed_next_steps_and_stopped", "avoidable": True}

    r_mile = classify_stoppage_root_cause(
        "Merged patch A cleanly and verified unit tests pass for phase 1."
    )
    assert r_mile == {"root_cause": "declared_milestone_done_with_open_goal", "avoidable": True}
    assert r_mile["root_cause"] in AVOIDABLE_STOPPAGE_CAUSES


def test_agy_app_planner_response_and_end_to_end_frustration_summary(tmp_path: Path) -> None:
    conv_dir = tmp_path / "agy_brain" / "sess-001" / ".system_generated" / "logs"
    conv_dir.mkdir(parents=True)
    events = [
        {
            "type": "USER_INPUT",
            "source": "USER_EXPLICIT",
            "created_at": "2026-12-05T15:00:00Z",
            "content": "<USER_REQUEST>\nFix the scoring module and deploy.\n</USER_REQUEST>",
        },
        {
            "type": "PLANNER_RESPONSE",
            "source": "MODEL",
            "created_at": "2026-12-05T15:00:05Z",
            "model": "gemini-4-neon-xhigh",
            "input_tokens": 12000,
            "cache_read_tokens": 4000,
            "output_tokens": 300,
            "content": "Analyzed scoring.py. Let me know if you want me to apply the fix next.",
        },
        {
            "type": "SYSTEM_MESSAGE",
            "source": "SYSTEM",
            "created_at": "2026-12-05T15:00:10Z",
            "content": "Background task notification",
        },
        {
            "type": "USER_INPUT",
            "source": "USER_EXPLICIT",
            "created_at": "2026-12-05T15:01:00Z",
            "content": "<USER_REQUEST>\nstop asking, just do it\n</USER_REQUEST>",
        },
        {
            "type": "PLANNER_RESPONSE",
            "source": "MODEL",
            "created_at": "2026-12-05T15:01:10Z",
            "model": "gemini-4-neon-xhigh",
            "input_tokens": 14000,
            "cache_read_tokens": 10000,
            "output_tokens": 250,
            "content": "Ready to run sudo systemctl restart — please approve the Duo push prompt.",
        },
        {
            "type": "USER_INPUT",
            "source": "USER_EXPLICIT",
            "created_at": "2026-12-07T15:02:00Z",
            "content": "<USER_REQUEST>\ngo ahead\n</USER_REQUEST>",
        },
        {
            "type": "PLANNER_RESPONSE",
            "source": "MODEL",
            "created_at": "2026-12-07T15:02:15Z",
            "model": "gemini-4-neon-xhigh",
            "input_tokens": 15000,
            "cache_read_tokens": 12000,
            "output_tokens": 200,
            "content": "Restarted service and verified phase 1.",
        },
        {
            "type": "USER_INPUT",
            "source": "USER_EXPLICIT",
            "created_at": "2026-12-07T15:03:00Z",
            "content": "<USER_REQUEST>\ngo on\n</USER_REQUEST>",
        },
        {
            "type": "PLANNER_RESPONSE",
            "source": "MODEL",
            "created_at": "2026-12-07T15:03:10Z",
            "model": "gemini-4-neon-xhigh",
            "input_tokens": 16000,
            "cache_read_tokens": 13000,
            "output_tokens": 180,
            "content": "Completed deployment.",
        },
    ]
    (conv_dir / "transcript.jsonl").write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")

    turns = _extract_agy_turns(tmp_path / "agy_brain")
    assert len(turns) == 4
    assert turns[0]["resp_model"] == "gemini-4-neon-xhigh"
    assert turns[0]["tok_total"] == 16300

    summary = annotate_and_summarize_frustration(
        turns, intervention_date_et="2026-12-06", min_model_human_turns=1
    )
    ov = summary["overall"]
    assert ov["human_turns"] == 4
    assert ov["avoidable_stoppages"]["count"] == 2
    assert ov["avoidable_stoppages"]["legitimate_human_gates_excluded"] == 1
    assert ov["stoppage_root_causes"]["permission_seeking_or_trailing_question"]["count"] == 1
    assert ov["stoppage_root_causes"]["legitimate_human_gate"]["count"] == 1
    assert ov["stoppage_root_causes"]["declared_milestone_done_with_open_goal"]["count"] == 1
    assert ov["prompt_rule_intervention"]["before"]["avoidable_stoppages"] == 1
    assert ov["prompt_rule_intervention"]["on_or_after"]["avoidable_stoppages"] == 1
    assert "gemini-4-neon-xhigh" in summary["by_model"]

    # Ensure run_local_audit strips transient buffers from turns.jsonl.gz and writes frustration_telemetry
    out_dir = tmp_path / "audit_out"
    full = run_local_audit(None, None, tmp_path / "agy_brain", out_dir)
    assert "frustration_telemetry" in full
    assert full["frustration_telemetry"]["overall"]["avoidable_stoppages"]["count"] == 2
    with gzip.open(out_dir / "turns.jsonl.gz", "rt") as gz:
        first_row = json.loads(gz.readline())
    assert "_raw_user_text" not in first_row
    assert "_raw_asst_text" not in first_row
    assert first_row["u_is_human"] == 1


def test_modern_codex_response_item_and_grok_user_query_streaming(tmp_path: Path) -> None:
    codex_dir = tmp_path / "codex"
    codex_dir.mkdir()
    codex_lines = [
        {"type": "session_meta", "timestamp": "2026-12-07T18:00:00Z", "payload": {"model": "gpt-6.2-astra"}},
        {"type": "response_item", "timestamp": "2026-12-07T18:00:01Z", "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "# AGENTS.md instructions\n<INSTRUCTIONS>rules</INSTRUCTIONS>"}]}},
        {"type": "response_item", "timestamp": "2026-12-07T18:00:02Z", "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "Fix module.py and run pytest."}]}},
        {"type": "response_item", "timestamp": "2026-12-07T18:00:10Z", "payload": {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "Inspected module.py. Would you like me to apply the patch next?"}]}},
        {"type": "response_item", "timestamp": "2026-12-07T18:01:00Z", "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "Go on"}]}},
        {"type": "response_item", "timestamp": "2026-12-07T18:01:15Z", "payload": {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "Applied patch and verified tests pass."}]}},
    ]
    (codex_dir / "rollout-1.jsonl").write_text("\n".join(json.dumps(x) for x in codex_lines) + "\n", encoding="utf-8")

    grok_dir = tmp_path / "grok" / "sess-g1"
    grok_dir.mkdir(parents=True)
    grok_lines = [
        {"type": "user", "timestamp": "2026-12-07T19:00:00Z", "content": [{"type": "text", "text": "<user_info>OS: linux</user_info>"}]},
        {"type": "user", "timestamp": "2026-12-07T19:00:01Z", "content": [{"type": "text", "text": "<user_query>Audit the worker routes.</user_query>"}]},
        {"type": "assistant", "timestamp": "2026-12-07T19:00:10Z", "model": "grok-4.7-build-fast", "content": "Audited phase 1."},
        {"type": "user", "timestamp": "2026-12-07T19:01:00Z", "content": [{"type": "text", "text": "<user_query>our 5-hour usage limits are reset. go on</user_query>"}]},
    ]
    (grok_dir / "chat_history.jsonl").write_text("\n".join(json.dumps(x) for x in grok_lines) + "\n", encoding="utf-8")

    turns = extract_frustration_turns(codex_dir=codex_dir, grok_dir=tmp_path / "grok")
    res = annotate_and_summarize_frustration(turns, min_model_human_turns=1)
    assert res["by_harness"]["codex"]["human_turns"] == 2
    assert res["by_harness"]["codex"]["avoidable_stoppages"]["count"] == 1
    assert res["by_harness"]["codex"]["stoppage_root_causes"]["permission_seeking_or_trailing_question"]["count"] == 1
    assert res["by_harness"]["grok"]["human_turns"] == 2
    assert res["by_harness"]["grok"]["categories"]["u7_stall_or_quota_nudge"]["count"] == 1
    assert res["by_harness"]["grok"]["stoppage_root_causes"]["quota_conservation_or_reset_stall"]["count"] == 1

