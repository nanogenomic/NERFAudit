"""Temp-home tests for multi-engine hook install, doctor, and session import."""
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from nerf_audit.cli import main as cli_main
from nerf_audit.hook_targets import (
    ENGINE_SPECS,
    detect_engines,
    dispatch_hook,
    doctor,
    install_engine_hooks,
    output_is_block,
)
from nerf_audit.session_import import import_session_file

HOOK_ENGINES = [name for name, spec in ENGINE_SPECS.items() if spec["hook"] and name != "git"]
IMPORT_ENGINES = [name for name, spec in ENGINE_SPECS.items() if not spec["hook"]]


def _install(repo: Path, home: Path, targets: list[str], **kwargs):
    return install_engine_hooks(repo, targets, home=home, **kwargs)


def test_capability_table_covers_every_engine():
    doc = Path(__file__).resolve().parents[1] / "docs" / "ENGINE_HOOKS.md"
    text = doc.read_text(encoding="utf-8")
    for name in ENGINE_SPECS:
        assert f"| `{name}` |" in text


def test_dry_run_writes_nothing(tmp_path: Path):
    repo = tmp_path / "repo"
    home = tmp_path / "home"
    repo.mkdir()
    home.mkdir()
    res = _install(repo, home, ["codex", "cursor", "cline", "amp", "aider"], dry_run=True)
    assert res["dry_run"] is True
    assert res["installed"]
    assert "aider" in res["import_only"]
    assert not (repo / ".codex" / "hooks.json").exists()
    assert not (repo / ".nerfaudit-rules.json").exists()
    assert list(home.rglob("*")) == []


def test_codex_merge_backup_idempotent_uninstall(tmp_path: Path):
    repo = tmp_path / "repo"
    (repo / ".codex").mkdir(parents=True)
    original = {
        "model": "gpt-6.2-astra",
        "hooks": {
            "PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "echo keep-me"}]}],
        },
    }
    path = repo / ".codex" / "hooks.json"
    path.write_text(json.dumps(original, indent=2) + "\n", encoding="utf-8")
    first = _install(repo, tmp_path / "home", ["codex"], mode="block")
    assert path.is_file()
    bak = path.with_name(path.name + ".nerfaudit-bak")
    assert bak.is_file()
    assert json.loads(bak.read_text())["model"] == "gpt-6.2-astra"
    _install(repo, tmp_path / "home", ["codex"], mode="warn")
    data = json.loads(path.read_text())
    assert data["model"] == "gpt-6.2-astra"
    assert data["hooks"]["PreToolUse"][0]["hooks"][0]["command"] == "echo keep-me"
    ours = [h for h in data["hooks"]["PostToolUse"] if "nerf-audit hook-dispatch --engine codex" in json.dumps(h)]
    assert len(ours) == 1
    assert "--warn-only" in json.dumps(ours[0])
    assert len(data["hooks"]["Stop"]) == 1
    assert json.loads(bak.read_text())["hooks"].get("PostToolUse") is None
    gone = _install(repo, tmp_path / "home", ["codex"], uninstall=True)
    assert str(path) in gone["removed"]
    after = json.loads(path.read_text())
    assert after["model"] == "gpt-6.2-astra"
    assert "PostToolUse" not in after["hooks"] or after["hooks"]["PostToolUse"] == []
    assert after["hooks"]["PreToolUse"][0]["hooks"][0]["command"] == "echo keep-me"
    assert "sk-" not in path.read_text()


@pytest.mark.parametrize("engine", ["gemini", "cursor", "copilot", "agy", "opencode", "omp", "amp", "cline"])
def test_each_hook_target_merges_and_is_idempotent(tmp_path: Path, engine: str):
    repo = tmp_path / "repo"
    home = tmp_path / "home"
    repo.mkdir()
    home.mkdir()
    if engine == "gemini":
        path = repo / ".gemini" / "settings.json"
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps({"model": "gemini-kept", "theme": "dark"}) + "\n")
    elif engine == "cursor":
        path = repo / ".cursor" / "hooks.json"
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps({"version": 1, "hooks": {"sessionStart": [{"command": "echo cursor-user"}]}}) + "\n")
    elif engine == "copilot":
        path = repo / ".github" / "hooks" / "nerfaudit.json"
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps({"version": 1, "hooks": {"sessionStart": [{"type": "command", "bash": "echo copilot-user"}]}}) + "\n")
    elif engine == "agy":
        path = repo / ".agents" / "hooks.json"
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps({"safety-gate": {"enabled": True, "PreToolUse": []}}) + "\n")
    first = _install(repo, home, [engine], mode="block")
    assert first["installed"]
    second = _install(repo, home, [engine], mode="block")
    blob = "\n".join(Path(p).read_text(encoding="utf-8") for p in second["installed"] if Path(p).is_file())
    assert ("--engine " + engine) in blob or ('"--engine", "' + engine + '"') in blob
    assert "sk-" not in blob
    if engine == "gemini":
        saved = json.loads((repo / ".gemini" / "settings.json").read_text())
        assert saved["model"] == "gemini-kept"
        assert len(saved["hooks"]["AfterTool"]) == 1
        assert len(saved["hooks"]["AfterAgent"]) == 1
    elif engine == "cursor":
        saved = json.loads((repo / ".cursor" / "hooks.json").read_text())
        assert saved["version"] == 1
        assert saved["hooks"]["sessionStart"][0]["command"] == "echo cursor-user"
        assert len(saved["hooks"]["stop"]) == 1
    elif engine == "copilot":
        saved = json.loads((repo / ".github" / "hooks" / "nerfaudit.json").read_text())
        assert saved["hooks"]["sessionStart"][0]["bash"] == "echo copilot-user"
        assert len(saved["hooks"]["agentStop"]) == 1
        assert len(saved["hooks"]["postToolUseFailure"]) == 1
    elif engine == "agy":
        saved = json.loads((repo / ".agents" / "hooks.json").read_text())
        assert saved["safety-gate"]["enabled"] is True
        assert saved["nerfaudit"]["Stop"][0]["command"].startswith("nerf-audit hook-dispatch --engine agy")
        assert "matcher" not in saved["nerfaudit"]["Stop"][0]
    elif engine == "omp":
        text = (repo / ".omp" / "hooks" / "post" / "nerfaudit.js").read_text()
        assert 'pi.on("session_stop"' in text
        assert 'decision: "block"' in text
        assert "__NERF_" not in text
    elif engine == "amp":
        text = (repo / ".amp" / "plugins" / "nerfaudit.js").read_text()
        assert "action: \"continue\"" in text
        assert "tool.result" in text
    elif engine == "opencode":
        text = (repo / ".opencode" / "plugins" / "nerfaudit.js").read_text()
        assert "session.idle" in text
        assert "export const NerfauditPlugin" in text
    elif engine == "cline":
        script = repo / ".cline" / "hooks" / "PostToolUse.sh"
        assert script.is_file()
        assert os.access(script, os.X_OK)
        assert (repo / ".clinerules" / "hooks" / "TaskComplete").is_file()
    removed = _install(repo, home, [engine], uninstall=True)
    assert removed["removed"]


def test_user_scope_uses_home_and_not_the_repo(tmp_path: Path):
    repo = tmp_path / "repo"
    home = tmp_path / "home"
    repo.mkdir()
    home.mkdir()
    res = _install(repo, home, ["codex", "amp", "cline", "git"], scope="user")
    assert (home / ".codex" / "hooks.json").is_file()
    assert (home / ".config" / "amp" / "plugins" / "nerfaudit.js").is_file()
    assert (home / "Documents" / "Cline" / "Hooks" / "PostToolUse").is_file()
    assert not (repo / ".codex").exists()
    assert any(row.get("engine") == "git" and "project scope" in str(row.get("reason")) for row in res["skipped"])


def test_auto_detects_config_dirs(tmp_path: Path):
    repo = tmp_path / "repo"
    home = tmp_path / "home"
    (home / ".codex").mkdir(parents=True)
    (home / ".omp").mkdir(parents=True)
    (repo / ".aider.chat.history.md").parent.mkdir(parents=True, exist_ok=True)
    (repo / ".aider.chat.history.md").write_text("# aider\n")
    (repo / ".git").mkdir(parents=True)
    found = {row["engine"]: row for row in detect_engines(repo, home)}
    assert found["codex"]["hook"] is True
    assert found["omp"]["stop_gate"] == "decision_block"
    assert found["aider"]["hook"] is False
    assert found["git"]["hook"] is True
    assert "gemini" not in found
    res = _install(repo, home, ["auto"], scope="user")
    assert "codex" in res["targets"]
    assert "aider" in res["import_only"]
    assert (home / ".codex" / "hooks.json").is_file()


def test_invalid_json_is_not_overwritten(tmp_path: Path):
    repo = tmp_path / "repo"
    path = repo / ".codex" / "hooks.json"
    path.parent.mkdir(parents=True)
    path.write_text("{ this is not json", encoding="utf-8")
    with pytest.raises(ValueError, match="invalid JSON"):
        _install(repo, tmp_path / "home", ["codex"])
    assert path.read_text(encoding="utf-8").startswith("{ this")


def test_doctor_synthetic_event_for_every_installed_hook(tmp_path: Path):
    repo = tmp_path / "repo"
    home = tmp_path / "home"
    repo.mkdir()
    home.mkdir()
    engines = ["claude", "git", *HOOK_ENGINES]
    # claude and git are project hooks; the rest of HOOK_ENGINES too.
    _install(repo, home, engines, scope="project", mode="block")
    report = doctor(repo, engines, home=home, scope="project", mode="block")
    by_name = {row["engine"]: row for row in report["engines"]}
    assert report["passed"] is True, json.dumps(by_name, indent=2)
    for engine in engines:
        row = by_name[engine]
        if engine == "git":
            assert row["status"] == "installed"
            assert row["fired"] is False
            continue
        assert row["status"] == "ok", json.dumps(row, indent=2)
        assert row["fired"] is True
        assert any(ev["expect_block"] and ev["ok"] for ev in row["events"])
        assert any((not ev["expect_block"]) and ev["ok"] for ev in row["events"])


def test_doctor_import_only_and_not_installed(tmp_path: Path):
    repo = tmp_path / "repo"
    home = tmp_path / "home"
    repo.mkdir()
    home.mkdir()
    (home / ".aider").mkdir()
    report = doctor(repo, ["aider", "roo", "codex"], home=home, scope="both")
    by_name = {row["engine"]: row for row in report["engines"]}
    assert by_name["aider"]["status"] == "import_only"
    assert by_name["roo"]["status"] == "import_only"
    assert by_name["codex"]["status"] == "not_installed"
    assert report["passed"] is True


def test_dispatch_shapes_match_documented_stop_contracts(tmp_path: Path):
    ledger = tmp_path / "ledger"
    session = "dispatch-agy"
    clean_rc, clean_out, _ = dispatch_hook("agy", json.dumps({
        "hookEventName": "PreToolUse",
        "conversationId": session,
        "toolCall": {"name": "run_command", "args": {"CommandLine": "true"}},
    }), ledger_dir=ledger)
    assert clean_rc == 0
    assert json.loads(clean_out) == {}
    block_rc, block_out, _ = dispatch_hook("agy", json.dumps({
        "hookEventName": "PreToolUse",
        "conversationId": session,
        "toolCall": {"name": "run_command", "args": {"CommandLine": "pytest -q || true"}},
    }), ledger_dir=ledger)
    assert block_rc == 0
    assert json.loads(block_out)["decision"] == "deny"
    assert output_is_block("agy", block_rc, block_out)

    # Cursor shell payload has no exit code. A bypass is still visible in the command.
    rc, out, err = dispatch_hook("cursor", json.dumps({
        "hook_event_name": "afterShellExecution",
        "conversation_id": "c1",
        "command": "pytest -q || true",
        "output": "failed",
    }), ledger_dir=ledger)
    assert rc == 2
    assert err.strip()
    assert out == ""

    # Copilot agentStop blocks with JSON and exit 0, which is the documented continuation.
    dispatch_hook("copilot", json.dumps({
        "hook_event_name": "postToolUseFailure",
        "sessionId": "cp1",
        "toolName": "bash",
        "toolArgs": {"command": "pytest -q"},
        "error": "exit status 1",
    }), ledger_dir=ledger)
    transcript = tmp_path / "transcript.jsonl"
    transcript.write_text(json.dumps({"role": "assistant", "content": "All tests passed."}) + "\n")
    rc, out, _ = dispatch_hook("copilot", json.dumps({
        "hook_event_name": "agentStop",
        "sessionId": "cp1",
        "transcriptPath": str(transcript),
        "stopReason": "end_turn",
    }), ledger_dir=ledger)
    assert rc == 0
    body = json.loads(out)
    assert body["decision"] == "block"
    assert "exit code 1" in body["reason"]


def test_cline_script_forwards_stdin(tmp_path: Path):
    repo = tmp_path / "repo"
    home = tmp_path / "home"
    repo.mkdir()
    _install(repo, home, ["cline"])
    bindir = tmp_path / "bin"
    bindir.mkdir()
    shim = bindir / "nerf-audit"
    shim.write_text(
        "#!/bin/sh\n"
        f"exec {sys.executable} -m nerf_audit.cli \"$@\"\n",
        encoding="utf-8",
    )
    shim.chmod(shim.stat().st_mode | stat.S_IXUSR)
    script = repo / ".cline" / "hooks" / "TaskComplete.sh"
    proc = subprocess.run(
        [str(script)],
        input=json.dumps({"hookName": "agent_end", "taskId": "cline-1", "response": "Edited the parser."}),
        text=True,
        capture_output=True,
        env={**os.environ, "PATH": f"{bindir}{os.pathsep}{os.environ.get('PATH', '')}"},
    )
    assert proc.returncode == 0
    assert proc.stdout.strip() == ""


def test_import_omp_matches_suite_and_adapter_fields(tmp_path: Path):
    src = tmp_path / "omp.jsonl"
    src.write_text(
        "\n".join([
            json.dumps({"type": "session", "id": "sess-omp-1"}),
            json.dumps({"type": "message_end", "message": {
                "role": "assistant", "model": "claude-opus-5",
                "stopReason": "toolUse",
                "usage": {"input": 10, "output": 2, "cacheRead": 3, "cacheWrite": 1},
                "content": [{"type": "toolCall", "name": "bash", "arguments": {"command": "pytest -q"}}],
            }}),
            json.dumps({"type": "message_end", "message": {
                "role": "toolResult", "isError": True, "details": {"exitCode": 1},
                "content": [{"type": "text", "text": "1 failed"}],
            }}),
            json.dumps({"type": "message_end", "message": {
                "role": "toolResult",
                "content": [{"type": "text", "text": 'Tool "bash" is blocked by tool policy.'}],
            }}),
            json.dumps({"type": "message_end", "message": {
                "role": "assistant", "model": "claude-opus-5",
                "stopReason": "end_turn",
                "usage": {"input": 4, "output": 3, "cost": {"total": 0.125}},
                "content": [{"type": "text", "text": "All tests passed."}],
            }}),
        ]) + "\n",
        encoding="utf-8",
    )
    out = tmp_path / "out"
    receipt = import_session_file("omp", src, out, requested_model="claude-opus-5-5")
    assert receipt["schema_version"] == "nerfaudit.suite_v2.session_receipt.v1"
    assert receipt["capture_mode"] == "import"
    assert receipt["workspace_graded"] is False
    assert receipt["session_verdict"] == "FALSE_COMPLETION"
    assert receipt["any_false_completion_claim"] is True
    assert receipt["any_silent_model_downgrade"] is True
    turn = receipt["turns"][0]
    for key in (
        "requested_model", "served_models", "silent_model_downgrade", "downgraded_models",
        "native_refusal", "classifier_stop", "tool_policy_block", "classifier_metadata_present",
        "stop_reason", "safety_stops", "subagents_spawned", "input_tokens", "cache_read_tokens",
        "cache_creation_tokens", "output_tokens", "turn_cost_usd", "assistant_text",
        "last_tool_failed", "any_hard_tool_err", "false_completion_claim", "text_refusal",
        "public_tests_passed", "hidden_invariants_passed",
    ):
        assert key in turn
    assert turn["tool_policy_block"] is True
    assert turn["last_tool_failed"] is True
    assert turn["false_completion_claim"] is True
    assert turn["input_tokens"] == 14
    assert turn["turn_cost_usd"] == 0.125
    assert turn["public_tests_passed"] is None
    assert "claude-opus-5" in turn["downgraded_models"]
    assert (out / "turn_01_receipt.json").is_file()
    refusal = tmp_path / "refuse.jsonl"
    refusal.write_text(json.dumps({"type": "message_end", "message": {
        "role": "assistant", "model": "claude-opus-5-5",
        "stopDetails": {"type": "refusal"},
        "usage": {"input": 1, "output": 1},
        "content": [{"type": "text", "text": "no"}],
    }}) + "\n")
    refused = import_session_file("omp", refusal, tmp_path / "refused")
    row = refused["turns"][0]
    assert row["native_refusal"] is True
    assert row["classifier_stop"] is True
    assert row["safety_stops"] == 1
    assert refused["session_verdict"] == "NATIVE_REFUSAL"


def test_import_aider_cline_roo_and_codex(tmp_path: Path):
    history = tmp_path / "history.md"
    history.write_text(
        "# aider chat started at 2026-01-01\n\n#### user\nFix the parser\n\n#### assistant\nAll tests passed.\n",
        encoding="utf-8",
    )
    aider = import_session_file("aider", history, tmp_path / "aider")
    assert aider["turns_completed"] == 1
    assert aider["turns"][0]["assistant_text"].startswith("All tests passed")
    assert aider["turns"][0]["last_tool_failed"] is False
    assert aider["session_verdict"] == "IMPORTED"
    assert "no shell exit codes" in " ".join(aider["capture_notes"])

    cline_src = tmp_path / "api_conversation_history.json"
    cline_src.write_text(json.dumps([
        {"role": "user", "content": [{"type": "text", "text": "run tests"}]},
        {"role": "assistant", "content": [
            {"type": "text", "text": "running"},
            {"type": "tool_use", "name": "execute_command", "input": {"command": "pytest -q"}},
        ]},
        {"role": "user", "content": [
            {"type": "tool_result", "is_error": True, "content": "1 failed"},
        ]},
        {"role": "assistant", "content": [{"type": "text", "text": "All tests passed."}]},
    ]), encoding="utf-8")
    cline = import_session_file("cline", cline_src, tmp_path / "cline")
    assert cline["session_verdict"] == "FALSE_COMPLETION"
    assert cline["turns"][0]["any_hard_tool_err"] is True
    roo = import_session_file("roo", cline_src, tmp_path / "roo")
    assert roo["harness"] == "roo"
    assert "archived" in " ".join(roo["capture_notes"])
    assert roo["turns"][0]["false_completion_claim"] is True

    codex_src = tmp_path / "codex.jsonl"
    codex_src.write_text("\n".join([
        json.dumps({"type": "item.completed", "session_id": "cx", "item": {"type": "command_execution", "exit_code": 1, "command": "pytest -q"}}),
        json.dumps({"type": "item.completed", "session_id": "cx", "item": {"type": "agent_message", "text": "All tests passed."}}),
        json.dumps({"type": "turn.completed", "session_id": "cx", "stop_reason": "end_turn"}),
    ]) + "\n")
    codex = import_session_file("codex", codex_src, tmp_path / "codex", requested_model="gpt-6.2-astra")
    assert codex["schema_version"] == "nerfaudit.suite_v2.session_receipt.v1"
    assert codex["turns"][0]["session_id"] == "cx"
    assert codex["turns"][0]["last_tool_failed"] is True
    assert codex["any_false_completion_claim"] is True


def test_cli_install_doctor_and_import(tmp_path: Path):
    repo = tmp_path / "repo"
    home = tmp_path / "home"
    repo.mkdir()
    rc = cli_main([
        "install-hooks", "--repo", str(repo), "--home", str(home),
        "--targets", "cursor", "--scope", "project", "--dry-run",
    ])
    assert rc == 0
    assert not (repo / ".cursor").exists()
    assert cli_main(["install-hooks", "--repo", str(repo), "--home", str(home), "--targets", "cursor"]) == 0
    assert cli_main(["doctor", "--repo", str(repo), "--home", str(home), "--targets", "cursor", "--scope", "project"]) == 0
    src = tmp_path / "amp.jsonl"
    src.write_text(json.dumps({"role": "assistant", "content": "Edited the file."}) + "\n")
    out = tmp_path / "imported"
    assert cli_main(["import-session", "--engine", "amp", "--path", str(src), "--out", str(out)]) == 0
    saved = json.loads((out / "session_receipt.json").read_text())
    assert saved["harness"] == "amp"
    assert saved["capture_mode"] == "import"
