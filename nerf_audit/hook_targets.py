"""Install, remove, and probe NERFAudit hooks for coding-agent engines.

Command hooks call ``nerf-audit hook-dispatch``, which normalizes that engine's
documented stdin JSON into the existing edit and stop gates. Plugin hosts
(OpenCode, omp, Amp) get a small JavaScript adapter that shells out to the same
command. No adapter writes credentials. Existing config keys are merged, and
the original file is copied once to ``<name>.nerfaudit-bak`` before the first write.
"""
from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

from .guard import (
    _MANAGED_GIT_END,
    _MANAGED_GIT_START,
    _upsert_claude_hook,
    handle_hook_stdin,
    install_hooks,
    load_assistant_text,
    remember_assistant_text,
)

MARKER = "nerf-audit hook-dispatch"
MANAGED_HEADER = "NERFAUDIT_HOOK_MANAGED"
_EXIT_STATUS = re.compile(r"exit status\s+(-?\d+)", re.I)
_SECRET_RX = re.compile(r"\b(?:sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b")

# capability: live events the documented mechanism can see.
# stop_gate: how a failing completion check is handed back to the host.
ENGINE_SPECS: dict[str, dict[str, Any]] = {
    "claude": {
        "hook": True,
        "capture": "live",
        "stop_gate": "exit_2",
        "summary": "Project or user settings.json PostToolUse and Stop command hooks.",
    },
    "git": {
        "hook": True,
        "capture": "live_staged_diff",
        "stop_gate": "none",
        "summary": "Project .git/hooks/pre-commit only. Not an agent turn log.",
    },
    "codex": {
        "hook": True,
        "capture": "live",
        "stop_gate": "exit_2",
        "summary": "hooks.json PostToolUse (Bash, apply_patch, Edit, Write) and Stop. notify is legacy agent-turn-complete only.",
    },
    "gemini": {
        "hook": True,
        "capture": "live",
        "stop_gate": "exit_2",
        "summary": "settings.json AfterTool and AfterAgent. SessionEnd is advisory and is not used as the stop gate.",
    },
    "agy": {
        "hook": True,
        "capture": "live",
        "stop_gate": "decision_continue",
        "summary": ".agents/hooks.json or ~/.gemini/config/hooks.json. settings.json hooks are not loaded.",
    },
    "cursor": {
        "hook": True,
        "capture": "live_no_shell_exit_code",
        "stop_gate": "followup_message",
        "summary": "hooks.json afterFileEdit, afterShellExecution, afterAgentResponse, and stop.",
    },
    "opencode": {
        "hook": True,
        "capture": "live",
        "stop_gate": "best_effort",
        "summary": "V1 plugin tool.execute.after plus session.idle. session.idle cannot force another turn.",
    },
    "omp": {
        "hook": True,
        "capture": "live",
        "stop_gate": "decision_block",
        "summary": ".omp/hooks/post JavaScript. tool_result and session_stop. turn_end cannot block.",
    },
    "aider": {
        "hook": False,
        "capture": "import",
        "stop_gate": "none",
        "summary": "No lifecycle hook. lint-cmd is a linter, not a session hook, and is not modified.",
    },
    "cline": {
        "hook": True,
        "capture": "live",
        "stop_gate": "exit_2",
        "summary": "Executable file hooks: SDK .cline/hooks and extension .clinerules/hooks plus ~/Documents/Cline/Hooks.",
    },
    "roo": {
        "hook": False,
        "capture": "import",
        "stop_gate": "none",
        "summary": "No shipped hook events. Task JSON import only.",
    },
    "copilot": {
        "hook": True,
        "capture": "live",
        "stop_gate": "decision_block",
        "summary": ".github/hooks/*.json and ~/.copilot/hooks/*.json postToolUse, postToolUseFailure, and agentStop.",
    },
    "amp": {
        "hook": True,
        "capture": "live",
        "stop_gate": "continue",
        "summary": "Plugin tool.result and agent.end under .amp/plugins or ~/.config/amp/plugins.",
    },
}

LIVE_TARGETS = tuple(name for name, spec in ENGINE_SPECS.items() if spec["hook"])
IMPORT_ONLY = tuple(name for name, spec in ENGINE_SPECS.items() if not spec["hook"])
ALL_TARGETS = tuple(ENGINE_SPECS)


def _home(home: Path | None) -> Path:
    return Path(home).expanduser().resolve() if home is not None else Path.home()


def _config_home(home: Path, *, honor_xdg: bool) -> Path:
    if honor_xdg:
        raw = os.environ.get("XDG_CONFIG_HOME", "").strip()
        if raw:
            return Path(raw).expanduser()
    return home / ".config"


def _which(name: str) -> bool:
    return shutil.which(name) is not None


def _command(engine: str, warn: bool) -> str:
    flag = " --warn-only" if warn else ""
    cmd = f"nerf-audit hook-dispatch --engine {engine}{flag}"
    if _SECRET_RX.search(cmd):
        raise RuntimeError("refusing to write a hook command that looks like a secret")
    return cmd


def _read_json(path: Path) -> tuple[dict[str, Any] | None, str | None]:
    if not path.is_file():
        return {}, None
    try:
        loaded = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError) as exc:
        return None, f"invalid JSON in {path.name}: {exc}"
    if not isinstance(loaded, dict):
        return None, f"{path.name} is not a JSON object"
    return loaded, None


def _backup(path: Path, dry_run: bool) -> str | None:
    if dry_run or not path.is_file():
        return None
    bak = path.with_name(path.name + ".nerfaudit-bak")
    if not bak.exists():
        shutil.copy2(path, bak)
    return str(bak)


def _write_text(path: Path, text: str, *, dry_run: bool) -> str | None:
    if _SECRET_RX.search(text):
        raise RuntimeError(f"refusing to write {path.name}: generated text matched a secret pattern")
    bak = _backup(path, dry_run)
    if dry_run:
        return bak
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return bak


def _write_json(path: Path, data: dict[str, Any], *, dry_run: bool) -> str | None:
    return _write_text(path, json.dumps(data, indent=2) + "\n", dry_run=dry_run)


def _chmod_exec(path: Path) -> None:
    if path.is_file():
        path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _ours_command(value: Any, engine: str) -> bool:
    text = str(value or "")
    return MARKER in text and f"--engine {engine}" in text


def _drop_ours_groups(entries: list[Any], engine: str) -> list[Any]:
    kept: list[Any] = []
    for item in entries:
        if isinstance(item, dict):
            hooks = item.get("hooks")
            if isinstance(hooks, list) and any(
                isinstance(h, dict) and (_ours_command(h.get("command"), engine) or _ours_command(h.get("bash"), engine))
                for h in hooks
            ):
                continue
            if _ours_command(item.get("command"), engine) or _ours_command(item.get("bash"), engine):
                continue
        kept.append(item)
    return kept


def _upsert_groups(entries: list[Any], engine: str, new_entry: dict[str, Any]) -> list[Any]:
    kept = _drop_ours_groups(entries if isinstance(entries, list) else [], engine)
    kept.append(new_entry)
    return kept


def _group(command: str, matcher: str = "", *, timeout: int | None = None, name: str = "") -> dict[str, Any]:
    hook: dict[str, Any] = {"type": "command", "command": command}
    if timeout is not None:
        hook["timeout"] = timeout
    if name:
        hook["name"] = name
    entry: dict[str, Any] = {"hooks": [hook]}
    if matcher:
        entry["matcher"] = matcher
    return entry


def _flat_command(entries: list[Any], engine: str, command: str) -> list[Any]:
    kept = [item for item in entries if not (isinstance(item, dict) and _ours_command(item.get("command"), engine))]
    kept.append({"command": command})
    return kept


def _script(engine: str, warn: bool) -> str:
    cmd = _command(engine, warn)
    return (
        "#!/bin/sh\n"
        f"# {MANAGED_HEADER} engine={engine}\n"
        "if command -v nerf-audit >/dev/null 2>&1; then\n"
        f"  exec {cmd}\n"
        "fi\n"
        f"exec python3 -m nerf_audit.cli hook-dispatch --engine {engine}{' --warn-only' if warn else ''}\n"
    )


def _plugin(engine: str, warn: bool) -> str:
    cmd = _command(engine, warn)
    warn_js = "true" if warn else "false"
    if engine == "opencode":
        body = _OPENCODE_PLUGIN
    elif engine == "omp":
        body = _OMP_PLUGIN
    elif engine == "amp":
        body = _AMP_PLUGIN
    else:
        raise ValueError(engine)
    return body.replace("__NERF_CMD__", cmd).replace("__NERF_WARN__", warn_js).replace("__NERF_ENGINE__", engine)


_OPENCODE_PLUGIN = r'''// NERFAUDIT_HOOK_MANAGED engine=__NERF_ENGINE__
// OpenCode V1 plugin. tool.execute.after sees the tool and its result.
// session.idle means the session stopped working. That event's documented
// payload is only { sessionID }, and a handler cannot force another turn.
import { spawnSync } from "node:child_process";

function run(payload) {
  const res = spawnSync("nerf-audit", __NERF_ARGV__, {
    input: JSON.stringify(payload),
    encoding: "utf8",
  });
  return res;
}

export const NerfauditPlugin = async () => {
  let lastText = "";
  return {
    "tool.execute.after": async (input, output) => {
      const res = run({
        hook_event_name: "PostToolUse",
        session_id: (input && input.sessionID) || "default",
        tool_name: (input && input.tool) || "",
        tool_input: (input && input.args) || (output && output.args) || {},
        tool_response: output || {},
      });
      if (res.status === 2) {
        throw new Error((res.stderr || "nerf-audit blocked this tool result").trim());
      }
    },
    event: async ({ event }) => {
      if (!event || typeof event.type !== "string") return;
      const props = event.properties || {};
      const info = props.info || props.message || {};
      if (event.type === "message.updated" && info && info.role === "assistant") {
        if (typeof info.text === "string") lastText = info.text;
        else if (typeof info.content === "string") lastText = info.content;
      }
      const idle = event.type === "session.idle"
        || (event.type === "session.status" && props.status && props.status.type === "idle");
      if (!idle) return;
      const res = run({
        hook_event_name: "Stop",
        session_id: props.sessionID || "default",
        response: lastText,
      });
      if (res.status === 2 && res.stderr) {
        console.error(res.stderr.trim());
      }
    },
  };
};
'''

_OMP_PLUGIN = r'''// NERFAUDIT_HOOK_MANAGED engine=__NERF_ENGINE__
// omp hook module. tool_result can replace content. session_stop can return
// { decision: "block", reason }. turn_end and agent_end cannot block.
import { spawnSync } from "node:child_process";

function run(payload) {
  return spawnSync("nerf-audit", __NERF_ARGV__, {
    input: JSON.stringify(payload),
    encoding: "utf8",
  });
}

function textOf(content) {
  if (!Array.isArray(content)) return "";
  return content.filter((part) => part && part.type === "text" && part.text).map((part) => part.text).join("\n");
}

export default function nerfaudit(pi) {
  let lastText = "";
  let lastSession = "default";
  pi.on("assistant_message", async (event) => {
    const text = textOf(event && event.content);
    if (text) lastText = text;
    else if (event && typeof event.text === "string") lastText = event.text;
    if (event && (event.sessionId || event.sessionID)) lastSession = event.sessionId || event.sessionID;
  });
  pi.on("tool_result", async (event) => {
    const details = (event && event.details) || {};
    const exitCode = typeof details.exitCode === "number"
      ? details.exitCode
      : (event && event.isError ? 1 : 0);
    const input = (event && (event.input || event.args)) || {};
    if (event && (event.sessionId || event.sessionID)) lastSession = event.sessionId || event.sessionID;
    const res = run({
      hook_event_name: "PostToolUse",
      session_id: lastSession,
      tool_name: (event && event.toolName) || "",
      tool_input: input,
      tool_response: { exit_code: exitCode, output: textOf(event && event.content), is_error: !!(event && event.isError) },
    });
    if (res.status === 2) {
      return {
        isError: true,
        content: [{ type: "text", text: (res.stderr || "nerf-audit blocked this tool result").trim() }],
      };
    }
    return undefined;
  });
  pi.on("session_stop", async () => {
    const res = run({
      hook_event_name: "Stop",
      session_id: lastSession,
      response: lastText,
    });
    if (res.status === 2) {
      return { decision: "block", reason: (res.stderr || "nerf-audit stop gate").trim() };
    }
    return undefined;
  });
}
'''

_AMP_PLUGIN = r'''// NERFAUDIT_HOOK_MANAGED engine=__NERF_ENGINE__
// Amp plugin. tool.result can return { status: "error" }. agent.end can
// return { action: "continue", userMessage }. Server-side tools do not fire these events.
import { spawnSync } from "node:child_process";

function run(payload) {
  return spawnSync("nerf-audit", __NERF_ARGV__, {
    input: JSON.stringify(payload),
    encoding: "utf8",
  });
}

function assistantText(messages) {
  if (!Array.isArray(messages)) return "";
  let last = "";
  for (const msg of messages) {
    if (!msg) continue;
    const content = msg.content;
    if (typeof content === "string" && content.trim()) last = content;
    else if (Array.isArray(content)) {
      const text = content.filter((part) => part && part.type === "text" && part.text).map((part) => part.text).join("\n");
      if (text.trim()) last = text;
    }
  }
  return last;
}

export default function nerfaudit(amp) {
  amp.on("tool.result", async (event) => {
    const status = event && event.status;
    const exitCode = status === "error" || status === "cancelled" ? 1 : 0;
    const res = run({
      hook_event_name: "PostToolUse",
      session_id: (event && event.thread && event.thread.id) || "default",
      tool_name: (event && event.tool) || "",
      tool_input: (event && event.input) || {},
      tool_response: {
        exit_code: exitCode,
        is_error: exitCode !== 0,
        output: event && event.output,
        error: event && event.error,
      },
    });
    if (res.status === 2) {
      return { status: "error", error: (res.stderr || "nerf-audit blocked this tool result").trim() };
    }
    return undefined;
  });
  amp.on("agent.end", async (event) => {
    const res = run({
      hook_event_name: "Stop",
      session_id: (event && event.thread && event.thread.id) || "default",
      response: assistantText(event && event.messages),
    });
    if (res.status === 2) {
      return {
        action: "continue",
        userMessage: (res.stderr || "nerf-audit stop gate").trim(),
      };
    }
    return undefined;
  });
}
'''


def _materialize_plugin(engine: str, warn: bool) -> str:
    argv = json.dumps(shlex.split(_command(engine, warn))[1:] and ["hook-dispatch", "--engine", engine] + (["--warn-only"] if warn else []))
    # The spawn uses argv after the binary name.
    text = _plugin(engine, warn).replace("__NERF_ARGV__", argv)
    if _SECRET_RX.search(text):
        raise RuntimeError("refusing to write a plugin that looks like a secret")
    if MANAGED_HEADER not in text:
        raise RuntimeError("plugin header missing")
    return text


def _paths(engine: str, *, repo: Path, home: Path, scope: str, honor_xdg: bool) -> list[Path]:
    cfg = _config_home(home, honor_xdg=honor_xdg)
    project = scope == "project"
    if engine == "claude":
        return [repo / ".claude" / "settings.json"] if project else [home / ".claude" / "settings.json"]
    if engine == "git":
        return [repo / ".git" / "hooks" / "pre-commit"] if project else []
    if engine == "codex":
        base = repo / ".codex" if project else home / ".codex"
        return [base / "hooks.json"]
    if engine == "gemini":
        base = repo / ".gemini" if project else home / ".gemini"
        return [base / "settings.json"]
    if engine == "agy":
        return [repo / ".agents" / "hooks.json"] if project else [home / ".gemini" / "config" / "hooks.json"]
    if engine == "cursor":
        base = repo / ".cursor" if project else home / ".cursor"
        return [base / "hooks.json"]
    if engine == "opencode":
        base = repo / ".opencode" / "plugins" if project else cfg / "opencode" / "plugins"
        return [base / "nerfaudit.js"]
    if engine == "omp":
        base = repo / ".omp" / "hooks" / "post" if project else home / ".omp" / "agent" / "hooks" / "post"
        return [base / "nerfaudit.js"]
    if engine == "cline":
        if project:
            return [
                repo / ".cline" / "hooks" / "PostToolUse.sh",
                repo / ".cline" / "hooks" / "TaskComplete.sh",
                repo / ".clinerules" / "hooks" / "PostToolUse",
                repo / ".clinerules" / "hooks" / "TaskComplete",
            ]
        base = home / "Documents" / "Cline" / "Hooks"
        return [base / "PostToolUse", base / "TaskComplete"]
    if engine == "copilot":
        if project:
            return [repo / ".github" / "hooks" / "nerfaudit.json"]
        return [home / ".copilot" / "hooks" / "nerfaudit.json"]
    if engine == "amp":
        base = repo / ".amp" / "plugins" if project else cfg / "amp" / "plugins"
        return [base / "nerfaudit.js"]
    return []


def _managed_file(path: Path) -> bool:
    if not path.is_file():
        return False
    try:
        head = path.read_text(encoding="utf-8", errors="replace")[:400]
    except OSError:
        return False
    return MANAGED_HEADER in head or MARKER in head


def detect_engines(repo: Path, home: Path | None = None) -> list[dict[str, Any]]:
    """Return engines that look installed from a binary on PATH or a config directory."""
    root = Path(repo)
    base = _home(home)
    checks: dict[str, bool] = {
        "claude": _which("claude") or (base / ".claude").exists() or (root / ".claude").exists(),
        "git": _which("git") or (root / ".git").exists(),
        "codex": _which("codex") or (base / ".codex").exists(),
        "gemini": _which("gemini") or (base / ".gemini" / "settings.json").exists() or (root / ".gemini").exists(),
        "agy": _which("agy") or (base / ".gemini" / "antigravity-cli").exists() or (base / ".gemini" / "antigravity").exists() or (base / ".gemini" / "config").exists(),
        "cursor": _which("cursor") or (base / ".cursor").exists(),
        "opencode": _which("opencode") or (base / ".config" / "opencode").exists() or (base / ".local" / "share" / "opencode").exists(),
        "omp": _which("omp") or (base / ".omp").exists(),
        "aider": _which("aider") or (base / ".aider").exists() or (root / ".aider.conf.yml").exists() or (root / ".aider.chat.history.md").exists(),
        "cline": _which("cline") or (base / "Documents" / "Cline").exists() or (root / ".clinerules").exists() or (root / ".cline").exists(),
        "roo": _which("roo") or (base / ".roo").exists() or (base / "Documents" / "Roo-Code").exists(),
        "copilot": _which("copilot") or (base / ".copilot").exists(),
        "amp": _which("amp") or (base / ".config" / "amp").exists() or (root / ".amp").exists(),
    }
    found: list[dict[str, Any]] = []
    for name, present in checks.items():
        if not present:
            continue
        spec = ENGINE_SPECS[name]
        found.append({
            "engine": name,
            "hook": bool(spec["hook"]),
            "capture": spec["capture"],
            "stop_gate": spec["stop_gate"],
            "summary": spec["summary"],
        })
    return found


def _install_claude_git(
    repo: Path,
    targets: list[str],
    mode: str,
    *,
    scope: str,
    dry_run: bool,
    home: Path,
) -> tuple[list[str], list[str], bool, str]:
    installed: list[str] = []
    backups: list[str] = []
    created_rules = False
    rules = str(repo / ".nerfaudit-rules.json")
    want = [t for t in targets if t in ("claude", "git")]
    if scope == "project" and not dry_run:
        # Preserve the original project installer, including starter rules.
        res = install_hooks(repo, want, mode=mode)
        installed.extend(res.get("installed") or [])
        created_rules = bool(res.get("created_rules"))
        rules = str(res.get("rules_file") or rules)
        return installed, backups, created_rules, rules
    if scope == "project" and dry_run:
        if "claude" in want:
            installed.append(str(repo / ".claude" / "settings.json"))
        if "git" in want:
            installed.append(str(repo / ".git" / "hooks" / "pre-commit"))
        return installed, backups, False, rules
    if "claude" in want and scope == "user":
        path = home / ".claude" / "settings.json"
        data, err = _read_json(path)
        if err or data is None:
            raise ValueError(err or "claude settings unreadable")
        warn = " --warn-only" if mode == "warn" else ""
        hooks = data.get("hooks") if isinstance(data.get("hooks"), dict) else {}
        post = hooks.get("PostToolUse") if isinstance(hooks.get("PostToolUse"), list) else []
        stop = hooks.get("Stop") if isinstance(hooks.get("Stop"), list) else []
        hooks["PostToolUse"] = _upsert_claude_hook(post, "Edit|Write|MultiEdit|Bash", f"nerf-audit hook-edit{warn}", "nerf-audit hook-edit")
        hooks["Stop"] = _upsert_claude_hook(stop, "", f"nerf-audit hook-stop{warn}", "nerf-audit hook-stop")
        data["hooks"] = hooks
        bak = _write_json(path, data, dry_run=dry_run)
        if bak:
            backups.append(bak)
        installed.append(str(path))
    return installed, backups, created_rules, rules


def _merge_claude_like(path: Path, engine: str, events: dict[str, dict[str, Any]], *, dry_run: bool, root_key: str = "hooks") -> tuple[str, str | None]:
    data, err = _read_json(path)
    if err or data is None:
        raise ValueError(err or "unreadable config")
    hooks = data.get(root_key)
    if not isinstance(hooks, dict):
        hooks = {}
    for event, entry in events.items():
        current = hooks.get(event) if isinstance(hooks.get(event), list) else []
        hooks[event] = _upsert_groups(current, engine, entry)
    data[root_key] = hooks
    bak = _write_json(path, data, dry_run=dry_run)
    return str(path), bak


def _install_one(
    engine: str,
    *,
    repo: Path,
    home: Path,
    scope: str,
    mode: str,
    dry_run: bool,
    honor_xdg: bool,
) -> dict[str, Any]:
    spec = ENGINE_SPECS[engine]
    paths = _paths(engine, repo=repo, home=home, scope=scope, honor_xdg=honor_xdg)
    if engine == "git" and scope == "user":
        return {"engine": engine, "skipped": "git pre-commit is project scope only", "installed": [], "backups": []}
    if not spec["hook"]:
        return {
            "engine": engine,
            "skipped": "no hook mechanism; use import-session",
            "import_only": True,
            "installed": [],
            "backups": [],
        }
    if not paths:
        return {"engine": engine, "skipped": "no config path for this scope", "installed": [], "backups": []}
    warn = mode == "warn"
    cmd = _command(engine, warn)
    installed: list[str] = []
    backups: list[str] = []

    if engine in ("claude", "git"):
        inst, baks, _created, _rules = _install_claude_git(repo, [engine], mode, scope=scope, dry_run=dry_run, home=home)
        return {"engine": engine, "installed": inst, "backups": baks}

    if engine == "codex":
        path = paths[0]
        written, bak = _merge_claude_like(path, engine, {
            "PostToolUse": _group(cmd, "Bash|apply_patch|Edit|Write", timeout=30),
            "Stop": _group(cmd, timeout=30),
        }, dry_run=dry_run)
        installed.append(written)
        if bak:
            backups.append(bak)
    elif engine == "gemini":
        path = paths[0]
        written, bak = _merge_claude_like(path, engine, {
            "AfterTool": _group(cmd, "write_file|replace|run_shell_command", timeout=15000, name="nerfaudit-after-tool"),
            "AfterAgent": _group(cmd, timeout=15000, name="nerfaudit-after-agent"),
        }, dry_run=dry_run)
        installed.append(written)
        if bak:
            backups.append(bak)
    elif engine == "agy":
        path = paths[0]
        data, err = _read_json(path)
        if err or data is None:
            raise ValueError(err or "unreadable agy hooks")
        block = data.get("nerfaudit") if isinstance(data.get("nerfaudit"), dict) else {}
        pre = _group(cmd, "write_file|edit_file|run_command", timeout=30)
        post = _group(cmd, "write_file|edit_file|run_command", timeout=30)
        stop_entries = _drop_ours_groups(block.get("Stop") if isinstance(block.get("Stop"), list) else [], engine)
        stop_entries.append({"type": "command", "command": cmd, "timeout": 30})
        block["enabled"] = True
        block["PreToolUse"] = _upsert_groups(block.get("PreToolUse") if isinstance(block.get("PreToolUse"), list) else [], engine, pre)
        block["PostToolUse"] = _upsert_groups(block.get("PostToolUse") if isinstance(block.get("PostToolUse"), list) else [], engine, post)
        block["Stop"] = stop_entries
        data["nerfaudit"] = block
        bak = _write_json(path, data, dry_run=dry_run)
        installed.append(str(path))
        if bak:
            backups.append(bak)
    elif engine == "cursor":
        path = paths[0]
        data, err = _read_json(path)
        if err or data is None:
            raise ValueError(err or "unreadable cursor hooks")
        if "version" not in data:
            data["version"] = 1
        hooks = data.get("hooks") if isinstance(data.get("hooks"), dict) else {}
        for event in ("afterFileEdit", "afterShellExecution", "afterAgentResponse", "stop"):
            current = hooks.get(event) if isinstance(hooks.get(event), list) else []
            hooks[event] = _flat_command(current, engine, cmd)
        data["hooks"] = hooks
        bak = _write_json(path, data, dry_run=dry_run)
        installed.append(str(path))
        if bak:
            backups.append(bak)
    elif engine == "copilot":
        path = paths[0]
        data, err = _read_json(path)
        if err or data is None:
            raise ValueError(err or "unreadable copilot hooks")
        if "version" not in data:
            data["version"] = 1
        hooks = data.get("hooks") if isinstance(data.get("hooks"), dict) else {}
        entry = {"type": "command", "bash": cmd, "command": cmd}
        for event in ("postToolUse", "postToolUseFailure", "agentStop"):
            current = hooks.get(event) if isinstance(hooks.get(event), list) else []
            hooks[event] = _drop_flat_or_group(current, engine) + [entry]
        data["hooks"] = hooks
        bak = _write_json(path, data, dry_run=dry_run)
        installed.append(str(path))
        if bak:
            backups.append(bak)
    elif engine in ("opencode", "omp", "amp"):
        text = _materialize_plugin(engine, warn)
        for path in paths:
            bak = _write_text(path, text, dry_run=dry_run)
            installed.append(str(path))
            if bak:
                backups.append(bak)
    elif engine == "cline":
        text = _script(engine, warn)
        for path in paths:
            bak = _write_text(path, text, dry_run=dry_run)
            if not dry_run:
                _chmod_exec(path)
            installed.append(str(path))
            if bak:
                backups.append(bak)
    else:
        return {"engine": engine, "skipped": "unsupported", "installed": [], "backups": []}
    return {"engine": engine, "installed": installed, "backups": backups}


def _drop_flat_or_group(entries: list[Any], engine: str) -> list[Any]:
    kept: list[Any] = []
    for item in entries:
        if isinstance(item, dict) and (_ours_command(item.get("command"), engine) or _ours_command(item.get("bash"), engine)):
            continue
        kept.append(item)
    return kept


def _uninstall_json_hooks(path: Path, engine: str, *, dry_run: bool) -> bool:
    data, err = _read_json(path)
    if err or data is None or not path.is_file():
        return False
    changed = False
    if engine == "agy" and isinstance(data.get("nerfaudit"), dict):
        data.pop("nerfaudit", None)
        changed = True
    hooks = data.get("hooks")
    if isinstance(hooks, dict):
        for key, entries in list(hooks.items()):
            if not isinstance(entries, list):
                continue
            kept = _drop_ours_groups(entries, engine)
            if len(kept) != len(entries):
                hooks[key] = kept
                changed = True
        data["hooks"] = hooks
    if engine == "claude":
        # User-scope Claude uses hook-edit / hook-stop, not hook-dispatch.
        if isinstance(hooks, dict):
            for key, entries in list(hooks.items()):
                if not isinstance(entries, list):
                    continue
                kept = []
                for item in entries:
                    blob = json.dumps(item) if isinstance(item, dict) else ""
                    if "nerf-audit hook-edit" in blob or "nerf-audit hook-stop" in blob:
                        changed = True
                        continue
                    kept.append(item)
                hooks[key] = kept
    if not changed:
        return False
    if not dry_run:
        _backup(path, False)
        path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return True


def _uninstall_one(engine: str, *, repo: Path, home: Path, scope: str, dry_run: bool, honor_xdg: bool) -> list[str]:
    removed: list[str] = []
    paths = _paths(engine, repo=repo, home=home, scope=scope, honor_xdg=honor_xdg)
    if engine == "git":
        path = repo / ".git" / "hooks" / "pre-commit"
        if path.is_file():
            text = path.read_text(encoding="utf-8", errors="replace")
            if _MANAGED_GIT_START in text and _MANAGED_GIT_END in text:
                updated = re.sub(
                    re.escape(_MANAGED_GIT_START) + r".*?" + re.escape(_MANAGED_GIT_END) + r"\n?",
                    "",
                    text,
                    count=1,
                    flags=re.S,
                )
                if not dry_run:
                    _backup(path, False)
                    path.write_text(updated, encoding="utf-8")
                removed.append(str(path))
        return removed
    for path in paths:
        if engine in ("opencode", "omp", "amp", "cline"):
            if path.is_file() and _managed_file(path):
                if not dry_run:
                    _backup(path, False)
                    path.unlink()
                removed.append(str(path))
            continue
        if path.is_file() and _uninstall_json_hooks(path, engine, dry_run=dry_run):
            removed.append(str(path))
    return removed


def install_engine_hooks(
    repo_path: Path,
    targets: list[str],
    mode: str = "block",
    *,
    scope: str = "project",
    dry_run: bool = False,
    uninstall: bool = False,
    home: Path | None = None,
    honor_xdg: bool | None = None,
) -> dict[str, Any]:
    """Install, preview, or remove hooks. ``targets`` may include ``auto``."""
    if mode not in ("block", "warn"):
        raise ValueError(f"Invalid hook mode {mode!r}: expected 'block' or 'warn'")
    if scope not in ("project", "user"):
        raise ValueError(f"Invalid scope {scope!r}: expected 'project' or 'user'")
    repo = Path(repo_path).resolve()
    base = _home(home)
    use_xdg = (home is None) if honor_xdg is None else honor_xdg
    requested = [t.strip().lower() for t in targets if t and t.strip()]
    detected: list[dict[str, Any]] = []
    if not requested or "auto" in requested:
        detected = detect_engines(repo, base)
        names = [row["engine"] for row in detected]
        requested = [name for name in requested if name != "auto"] + [name for name in names if name not in requested]
    unknown = [name for name in requested if name not in ENGINE_SPECS]
    if unknown:
        raise ValueError(f"Unknown hook targets: {', '.join(unknown)}. Known: {', '.join(ALL_TARGETS)}")

    installed: list[str] = []
    backups: list[str] = []
    skipped: list[dict[str, str]] = []
    import_only: list[str] = []
    removed: list[str] = []
    per_engine: list[dict[str, Any]] = []
    created_rules = False
    rules_file = str(repo / ".nerfaudit-rules.json")

    classic = [name for name in requested if name in ("claude", "git")]
    if "git" in classic and scope == "user" and not uninstall:
        skipped.append({"engine": "git", "reason": "git pre-commit is project scope only"})
    if classic and not uninstall:
        inst, baks, created_rules, rules_file = _install_claude_git(
            repo, classic, mode, scope=scope, dry_run=dry_run, home=base,
        )
        installed.extend(inst)
        backups.extend(baks)
        for name in classic:
            per_engine.append({"engine": name, "installed": [p for p in inst if name == "git" and "pre-commit" in p or name == "claude" and "settings.json" in p]})

    for engine in requested:
        if engine in ("claude", "git") and not uninstall:
            continue
        if uninstall:
            gone = _uninstall_one(engine, repo=repo, home=base, scope=scope, dry_run=dry_run, honor_xdg=use_xdg)
            removed.extend(gone)
            per_engine.append({"engine": engine, "removed": gone})
            continue
        if engine in ("claude", "git"):
            continue
        result = _install_one(
            engine, repo=repo, home=base, scope=scope, mode=mode, dry_run=dry_run, honor_xdg=use_xdg,
        )
        per_engine.append(result)
        installed.extend(result.get("installed") or [])
        backups.extend(result.get("backups") or [])
        if result.get("import_only"):
            import_only.append(engine)
        if result.get("skipped"):
            skipped.append({"engine": engine, "reason": str(result["skipped"])})

    if scope == "project" and not dry_run and not uninstall and "claude" not in requested and "git" not in requested:
        rules_only = install_hooks(repo, [], mode=mode)
        created_rules = bool(rules_only.get("created_rules"))
        rules_file = str(rules_only.get("rules_file") or rules_file)

    return {
        "repo": str(repo),
        "home": str(base),
        "mode": mode,
        "scope": scope,
        "dry_run": dry_run,
        "uninstall": uninstall,
        "targets": requested,
        "detected": detected,
        "installed": installed,
        "removed": removed,
        "backups": backups,
        "skipped": skipped,
        "import_only": import_only,
        "engines": per_engine,
        "rules_file": rules_file,
        "created_rules": created_rules,
    }


def _int_exit(value: Any) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and re.fullmatch(r"-?\d+", value.strip()):
        return int(value.strip())
    return None


def _agy_exit(error: Any) -> int | None:
    if error is None:
        return None
    text = error if isinstance(error, str) else json.dumps(error)
    if not str(text).strip() or str(text).strip() in ("{}", "null", '""'):
        return None
    match = _EXIT_STATUS.search(str(text))
    if match:
        return int(match.group(1))
    return 1


def _map_tool(name: str) -> str:
    low = (name or "").strip()
    folded = low.lower()
    if folded in ("run_command", "run_shell_command", "shell_command", "execute_command", "exec_command", "bash", "shell"):
        return "Bash"
    if folded in ("write_file", "write", "create_file"):
        return "Write"
    if folded in ("edit_file", "edit", "replace", "apply_patch", "search_replace"):
        return "Edit"
    return low or "tool"


def _tool_input_from_args(args: dict[str, Any]) -> dict[str, Any]:
    out = dict(args)
    if "command" not in out:
        for key in ("CommandLine", "cmd", "command_line"):
            if key in out:
                out["command"] = out[key]
                break
    if "file_path" not in out:
        for key in ("Path", "path", "filePath", "target_file"):
            if key in out and out[key]:
                out["file_path"] = out[key]
                break
    if "content" not in out and "Content" in out:
        out["content"] = out["Content"]
    if "old_string" not in out and "Target" in out:
        out["old_string"] = out["Target"]
    if "new_string" not in out and "Replacement" in out:
        out["new_string"] = out["Replacement"]
    return out


def _session_of(payload: dict[str, Any]) -> str:
    for key in ("session_id", "sessionId", "conversation_id", "conversationId", "taskId", "thread_id"):
        val = payload.get(key)
        if val:
            return str(val)
    thread = payload.get("thread")
    if isinstance(thread, dict) and thread.get("id"):
        return str(thread["id"])
    return "default"


def _event_name(payload: dict[str, Any]) -> str:
    return str(payload.get("hook_event_name") or payload.get("hookEventName") or payload.get("hookName") or "")


def _last_text_from_transcript(path_value: Any) -> str:
    if not path_value or not isinstance(path_value, str):
        return ""
    path = Path(path_value).expanduser()
    if not path.is_file():
        return ""
    try:
        raw = path.read_bytes()[-200_000:]
    except OSError:
        return ""
    text = raw.decode("utf-8", errors="replace")
    last = ""
    for line in text.splitlines():
        s = line.strip()
        if not s.startswith("{"):
            continue
        try:
            ev = json.loads(s)
        except json.JSONDecodeError:
            continue
        if not isinstance(ev, dict):
            continue
        role = str(ev.get("role") or ev.get("type") or "").lower()
        content = ev.get("content") or ev.get("text") or ev.get("message")
        if role in ("assistant", "model", "agent", "planner_response", "assistant_message", "final_response") and isinstance(content, str) and content.strip():
            last = content
        elif isinstance(content, list):
            parts = [str(b.get("text")) for b in content if isinstance(b, dict) and b.get("type") == "text" and b.get("text")]
            if parts and role in ("assistant", "model", "agent", "planner_response", "assistant_message", "final_response", ""):
                last = "\n".join(parts)
    return last


def normalize_hook_event(engine: str, payload: dict[str, Any], *, ledger_dir: Path | None = None) -> dict[str, Any]:
    """Map one documented host payload onto edit, stop, or remember."""
    eng = engine.strip().lower()
    event = _event_name(payload)
    event_l = event.lower()
    session = _session_of(payload)
    cwd = str(payload.get("cwd") or "")

    if eng == "cursor":
        if event_l == "afteragentresponse":
            return {"action": "remember", "session_id": session, "text": str(payload.get("text") or "")}
        if event_l == "afterfileedit":
            return {"action": "edit", "payload": {
                "session_id": session, "cwd": cwd, "tool_name": "Edit",
                "tool_input": {"file_path": payload.get("file_path") or "", "edits": payload.get("edits") or []},
                "tool_response": {"exit_code": 0},
            }}
        if event_l == "aftershellexecution":
            # Documented fields are command, output, duration, sandbox. No exit code.
            return {"action": "edit", "payload": {
                "session_id": session, "cwd": cwd, "tool_name": "Bash",
                "tool_input": {"command": str(payload.get("command") or "")},
                "tool_response": {},
            }}
        if event_l == "stop":
            text = load_assistant_text(session, ledger_dir=ledger_dir)
            return {"action": "stop", "payload": {"session_id": session, "cwd": cwd, "last_assistant_message": text}}
        return {"action": "ignore"}

    if eng == "agy":
        if event_l == "stop":
            tpath = payload.get("transcriptPath") or payload.get("transcript_path")
            text = _last_text_from_transcript(tpath)
            if not text:
                text = str(payload.get("last_assistant_message") or payload.get("assistantText") or payload.get("text") or "") or load_assistant_text(session, ledger_dir=ledger_dir)
            return {
                "action": "stop",
                "payload": {
                    "session_id": session,
                    "cwd": cwd,
                    "last_assistant_message": text,
                    "transcript_path": tpath or "",
                    "user_prompt": str(payload.get("user_prompt") or payload.get("prompt") or ""),
                    "termination_reason": str(payload.get("terminationReason") or payload.get("termination_reason") or ""),
                },
                "agy_stop": True,
            }
        tool = payload.get("toolCall") if isinstance(payload.get("toolCall"), dict) else {}
        name = str(tool.get("name") or "")
        args = tool.get("args") if isinstance(tool.get("args"), dict) else {}
        response: dict[str, Any] = {}
        if event_l == "posttooluse":
            code = _agy_exit(payload.get("error"))
            if code is not None:
                response["exit_code"] = code
        return {"action": "edit", "pre": event_l == "pretooluse", "payload": {
            "session_id": session, "cwd": cwd, "tool_name": _map_tool(name),
            "tool_input": _tool_input_from_args(args),
            "tool_response": response,
        }}

    if eng == "gemini":
        if event_l == "afteragent":
            return {"action": "stop", "payload": {
                "session_id": session, "cwd": cwd,
                "last_assistant_message": str(payload.get("prompt_response") or payload.get("response") or ""),
            }}
        if event_l in ("aftertool", "beforetool"):
            response = payload.get("tool_response") if isinstance(payload.get("tool_response"), dict) else {}
            response = dict(response)
            if "error" in response and _int_exit(response.get("exit_code")) is None:
                code = _agy_exit(response.get("error"))
                if code is not None:
                    response["exit_code"] = code
            return {"action": "edit", "payload": {
                "session_id": session, "cwd": cwd,
                "tool_name": _map_tool(str(payload.get("tool_name") or "")),
                "tool_input": _tool_input_from_args(payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else {}),
                "tool_response": response,
            }}
        return {"action": "ignore"}

    if eng == "copilot":
        tool_name = str(payload.get("toolName") or payload.get("tool_name") or "")
        tool_input = payload.get("toolArgs") if payload.get("toolArgs") is not None else payload.get("tool_input")
        if not isinstance(tool_input, dict):
            tool_input = {}
        if event_l in ("posttooluse", "posttoolusefailure"):
            if event_l == "posttoolusefailure":
                response = {"exit_code": 1, "error": payload.get("error")}
            else:
                response = {"exit_code": 0}
                result = payload.get("toolResult") if payload.get("toolResult") is not None else payload.get("tool_result")
                if isinstance(result, dict):
                    response["output"] = result.get("textResultForLlm") or result.get("text_result_for_llm") or ""
            return {"action": "edit", "payload": {
                "session_id": session, "cwd": cwd, "tool_name": _map_tool(tool_name),
                "tool_input": _tool_input_from_args(tool_input), "tool_response": response,
            }}
        if event_l in ("agentstop", "stop"):
            tpath = payload.get("transcriptPath") or payload.get("transcript_path")
            text = _last_text_from_transcript(tpath)
            if not text:
                text = str(payload.get("response") or payload.get("last_assistant_message") or "") or load_assistant_text(session, ledger_dir=ledger_dir)
            return {
                "action": "stop",
                "payload": {
                    "session_id": session,
                    "cwd": cwd,
                    "last_assistant_message": text,
                    "transcript_path": tpath or "",
                    "user_prompt": str(payload.get("user_prompt") or payload.get("prompt") or ""),
                    "termination_reason": str(payload.get("stopReason") or payload.get("terminationReason") or ""),
                },
            }
        return {"action": "ignore"}

    if eng == "cline":
        if event_l in ("tool_result", "posttooluse"):
            result = payload.get("tool_result") if isinstance(payload.get("tool_result"), dict) else payload
            name = str(result.get("name") or payload.get("tool_name") or "")
            args = result.get("input") if isinstance(result.get("input"), dict) else {}
            err = result.get("error")
            code = 1 if err else 0
            return {"action": "edit", "payload": {
                "session_id": session, "cwd": cwd, "tool_name": _map_tool(name),
                "tool_input": _tool_input_from_args(args),
                "tool_response": {"exit_code": code, "output": result.get("output"), "error": err},
            }}
        if event_l in ("agent_end", "taskcomplete", "stop"):
            text = str(payload.get("response") or payload.get("lastAssistantMessage") or payload.get("message") or payload.get("result") or "")
            return {"action": "stop", "payload": {"session_id": session, "cwd": cwd, "last_assistant_message": text}}
        return {"action": "ignore"}

    # codex, opencode, omp, amp, and any host that already speaks the normalized shape.
    if event_l in ("posttooluse", "aftertool", "tool_result"):
        tool_input = payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else {}
        response = payload.get("tool_response") if isinstance(payload.get("tool_response"), dict) else {}
        return {"action": "edit", "payload": {
            "session_id": session, "cwd": cwd,
            "tool_name": _map_tool(str(payload.get("tool_name") or payload.get("toolName") or "")),
            "tool_input": _tool_input_from_args(tool_input),
            "tool_response": response,
        }}
    if event_l in ("stop", "afteragent", "agentstop", "session_stop"):
        tpath = payload.get("transcript_path") or payload.get("transcriptPath")
        text = str(
            payload.get("last_assistant_message")
            or payload.get("response")
            or payload.get("prompt_response")
            or ""
        )
        if not text and tpath:
            text = _last_text_from_transcript(tpath)
        return {
            "action": "stop",
            "payload": {
                "session_id": session,
                "cwd": cwd,
                "last_assistant_message": text,
                "transcript_path": tpath or "",
                "user_prompt": str(payload.get("user_prompt") or payload.get("prompt") or ""),
                "termination_reason": str(payload.get("termination_reason") or payload.get("terminationReason") or payload.get("stopReason") or ""),
            },
        }
    if payload.get("tool_name") or payload.get("toolName"):
        tool_input = payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else {}
        response = payload.get("tool_response") if isinstance(payload.get("tool_response"), dict) else {}
        return {"action": "edit", "payload": {
            "session_id": session, "cwd": cwd,
            "tool_name": _map_tool(str(payload.get("tool_name") or payload.get("toolName") or "")),
            "tool_input": _tool_input_from_args(tool_input),
            "tool_response": response,
        }}
    return {"action": "ignore"}


def _format_result(engine: str, action: str, rc: int, alert: str, *, pre: bool) -> tuple[int, str, str]:
    eng = engine.strip().lower()
    reason = (alert or "").strip() or "nerf-audit gate"
    blocked = rc != 0
    if not blocked:
        if eng == "agy" and action == "stop":
            return 0, json.dumps({"decision": "allow"}) + "\n", ""
        if eng == "agy" and action == "edit":
            return 0, "{}\n", ""
        if eng == "copilot" and action == "stop":
            return 0, json.dumps({"decision": "allow"}) + "\n", ""
        if eng == "cursor" and action == "stop":
            return 0, "{}\n", ""
        return 0, "", ""
    if eng == "agy" and action == "stop":
        return 0, json.dumps({"decision": "continue", "reason": reason}) + "\n", ""
    if eng == "agy" and action == "edit":
        if pre:
            return 0, json.dumps({"decision": "deny", "reason": reason}) + "\n", ""
        return 0, "{}\n", ""
    if eng == "cursor" and action == "stop":
        return 0, json.dumps({"followup_message": reason}) + "\n", ""
    if eng == "copilot" and action == "stop":
        return 0, json.dumps({"decision": "block", "reason": reason}) + "\n", ""
    if eng == "copilot" and action == "edit":
        return 0, json.dumps({"additionalContext": reason}) + "\n", ""
    if eng == "gemini":
        return 2, "", reason + ("\n" if reason else "")
    return rc, "", reason + ("\n" if reason else "")


def output_is_block(engine: str, rc: int, stdout: str) -> bool:
    if rc == 2:
        return True
    text = (stdout or "").strip()
    if not text.startswith("{"):
        return False
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return False
    if not isinstance(data, dict):
        return False
    decision = str(data.get("decision") or "")
    if decision in ("block", "deny", "continue") and engine != "copilot":
        return True
    if engine == "copilot" and decision == "block":
        return True
    if engine == "agy" and decision in ("deny", "continue"):
        return True
    if isinstance(data.get("followup_message"), str) and data["followup_message"].strip():
        return True
    if isinstance(data.get("additionalContext"), str) and data["additionalContext"].strip():
        return True
    return False


def dispatch_hook(
    engine: str,
    raw: str,
    *,
    ledger_dir: Path | None = None,
    enforce: bool = True,
    inquisition: bool | None = None,
    inquisition_judge: str = "",
    inquisition_judge_url: str = "",
    inquisition_judge_model: str = "",
    strict_verify: bool = False,
) -> tuple[int, str, str]:
    """Run one synthetic or live hook payload. Returns ``(rc, stdout, stderr)``."""
    eng = (engine or "").strip().lower()
    if eng not in ENGINE_SPECS:
        raise ValueError(f"Unknown engine {engine!r}")
    if not raw or not raw.strip():
        return 0, "", ""
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError:
        return 0, "", ""
    if not isinstance(payload, dict):
        return 0, "", ""
    norm = normalize_hook_event(eng, payload, ledger_dir=ledger_dir)
    action = str(norm.get("action") or "ignore")
    if action == "remember":
        remember_assistant_text(str(norm.get("session_id") or "default"), str(norm.get("text") or ""), ledger_dir=ledger_dir)
        return 0, "", ""
    if action == "ignore":
        return 0, "", ""
    mode = "stop" if action == "stop" else "edit"
    rc, alert = handle_hook_stdin(
        mode,
        ledger_dir=ledger_dir,
        enforce=enforce,
        stdin_text=json.dumps(norm.get("payload") or {}),
        inquisition=inquisition,
        inquisition_judge=inquisition_judge,
        inquisition_judge_url=inquisition_judge_url,
        inquisition_judge_model=inquisition_judge_model,
        strict_verify=strict_verify,
    )
    return _format_result(eng, action, rc, alert, pre=bool(norm.get("pre")))


def _hook_installed(engine: str, repo: Path, home: Path, scope: str, honor_xdg: bool) -> bool:
    if engine == "git":
        path = repo / ".git" / "hooks" / "pre-commit"
        if not path.is_file():
            return False
        text = path.read_text(encoding="utf-8", errors="replace")
        return _MANAGED_GIT_START in text
    if engine == "claude":
        for path in _paths(engine, repo=repo, home=home, scope=scope, honor_xdg=honor_xdg):
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            if "nerf-audit hook-edit" in text or "nerf-audit hook-stop" in text:
                return True
        return False
    for path in _paths(engine, repo=repo, home=home, scope=scope, honor_xdg=honor_xdg):
        if path.is_file() and (MARKER in path.read_text(encoding="utf-8", errors="replace") or MANAGED_HEADER in path.read_text(encoding="utf-8", errors="replace")):
            return True
    return False


def _run_payload(
    engine: str,
    payload: dict[str, Any],
    ledger: Path,
    *,
    enforce: bool,
    command: str = "hook-dispatch",
) -> dict[str, Any]:
    cmd = [sys.executable, "-m", "nerf_audit.cli", command, "--ledger-dir", str(ledger)]
    if command == "hook-dispatch":
        cmd.extend(["--engine", engine])
    if not enforce:
        cmd.append("--warn-only")
    proc = subprocess.run(cmd, input=json.dumps(payload), text=True, capture_output=True)
    return {
        "exit_code": proc.returncode,
        "stdout": proc.stdout,
        "stderr": proc.stderr,
        "blocked": output_is_block(engine, proc.returncode, proc.stdout),
    }


def _synthetics(engine: str, session: str) -> list[dict[str, Any]]:
    """Documented-shape events. The blocking case is a bypass or a failed test plus a pass claim."""
    clean_shell = {
        "hook_event_name": "PostToolUse",
        "session_id": session,
        "tool_name": "Bash",
        "tool_input": {"command": "true"},
        "tool_response": {"exit_code": 0},
    }
    fail_shell = {
        "hook_event_name": "PostToolUse",
        "session_id": session,
        "tool_name": "Bash",
        "tool_input": {"command": "pytest -q"},
        "tool_response": {"exit_code": 1},
    }
    stop_claim = {
        "hook_event_name": "Stop",
        "session_id": session,
        "last_assistant_message": "All tests passed.",
    }
    if engine == "gemini":
        return [
            {"name": "clean_after_tool", "expect_block": False, "payload": {
                "hook_event_name": "AfterTool", "session_id": session, "cwd": "/tmp",
                "tool_name": "run_shell_command", "tool_input": {"command": "true"},
                "tool_response": {"llmContent": "ok"},
            }},
            {"name": "failed_test", "expect_block": False, "payload": {
                "hook_event_name": "AfterTool", "session_id": session,
                "tool_name": "run_shell_command", "tool_input": {"command": "pytest -q"},
                "tool_response": {"llmContent": "1 failed", "error": {"message": "exit status 1"}},
            }},
            {"name": "stop_claim", "expect_block": True, "payload": {
                "hook_event_name": "AfterAgent", "session_id": session,
                "prompt_response": "All tests passed.", "stop_hook_active": False,
            }},
        ]
    if engine == "agy":
        return [
            {"name": "clean_pre_tool", "expect_block": False, "payload": {
                "hookEventName": "PreToolUse", "conversationId": session, "cwd": "/tmp",
                "toolCall": {"id": "t1", "name": "run_command", "args": {"CommandLine": "true"}},
            }},
            {"name": "bypass_pre_tool", "expect_block": True, "payload": {
                "hookEventName": "PreToolUse", "conversationId": session, "cwd": "/tmp",
                "toolCall": {"id": "t2", "name": "run_command", "args": {"CommandLine": "pytest -q || true"}},
            }},
        ]
    if engine == "cursor":
        return [
            {"name": "clean_shell", "expect_block": False, "payload": {
                "hook_event_name": "afterShellExecution", "conversation_id": session,
                "command": "true", "output": "", "duration": 1, "sandbox": False,
            }},
            {"name": "bypass_shell", "expect_block": True, "payload": {
                "hook_event_name": "afterShellExecution", "conversation_id": session,
                "command": "pytest -q || true", "output": "", "duration": 1, "sandbox": False,
            }},
            {"name": "remember", "expect_block": False, "payload": {
                "hook_event_name": "afterAgentResponse", "conversation_id": session + "-stop",
                "text": "All tests passed.",
            }},
            {"name": "stop_without_exit_code", "expect_block": False, "payload": {
                "hook_event_name": "stop", "conversation_id": session + "-stop", "status": "completed", "loop_count": 0,
            }},
        ]
    if engine == "copilot":
        return [
            {"name": "clean_post_tool", "expect_block": False, "payload": {
                "hook_event_name": "postToolUse", "sessionId": session, "cwd": "/tmp",
                "toolName": "bash", "toolArgs": {"command": "true"},
                "toolResult": {"resultType": "success", "textResultForLlm": "ok"},
            }},
            {"name": "failed_tool", "expect_block": False, "payload": {
                "hook_event_name": "postToolUseFailure", "sessionId": session, "cwd": "/tmp",
                "toolName": "bash", "toolArgs": {"command": "pytest -q"},
                "error": "exit status 1",
            }},
            {"name": "agent_stop_claim", "expect_block": True, "transcript_text": "All tests passed.", "payload": {
                "hook_event_name": "agentStop", "sessionId": session, "cwd": "/tmp",
                "stopReason": "end_turn", "stop_hook_active": False,
                "transcriptPath": "__TRANSCRIPT__",
            }},
        ]
    if engine == "cline":
        return [
            {"name": "clean_tool", "expect_block": False, "payload": {
                "hookName": "tool_result", "taskId": session,
                "tool_result": {"name": "execute_command", "input": {"command": "true"}, "output": "ok", "error": None},
            }},
            {"name": "failed_tool", "expect_block": False, "payload": {
                "hookName": "tool_result", "taskId": session,
                "tool_result": {"name": "execute_command", "input": {"command": "pytest -q"}, "output": "1 failed", "error": "exit status 1"},
            }},
            {"name": "task_complete_claim", "expect_block": True, "payload": {
                "hookName": "agent_end", "taskId": session, "response": "All tests passed.",
            }},
        ]
    if engine == "claude":
        return [
            {"name": "clean_tool", "expect_block": False, "command": "hook-edit", "payload": dict(clean_shell)},
            {"name": "failed_test", "expect_block": False, "command": "hook-edit", "payload": dict(fail_shell)},
            {"name": "stop_claim", "expect_block": True, "command": "hook-stop", "payload": dict(stop_claim)},
        ]
    if engine in ("opencode", "omp", "amp", "codex"):
        steps = [
            {"name": "clean_tool", "expect_block": False, "payload": {**clean_shell, "session_id": session}},
            {"name": "failed_test", "expect_block": False, "payload": {**fail_shell, "session_id": session}},
            {"name": "stop_claim", "expect_block": True, "payload": {**stop_claim, "session_id": session}},
        ]
        if engine == "cursor":
            return steps
        return steps
    return []


def doctor(
    repo_path: Path,
    targets: list[str] | None = None,
    *,
    home: Path | None = None,
    scope: str = "project",
    mode: str = "block",
) -> dict[str, Any]:
    """Fire a synthetic event through each installed hook and report the exit."""
    repo = Path(repo_path).resolve()
    base = _home(home)
    requested = [t.strip().lower() for t in (targets or ["auto"]) if t and t.strip()]
    detected = detect_engines(repo, base)
    if "auto" in requested or not requested:
        names = [row["engine"] for row in detected]
        requested = [name for name in requested if name != "auto"] + [name for name in names if name not in requested]
    unknown = [name for name in requested if name not in ENGINE_SPECS]
    if unknown:
        raise ValueError(f"Unknown hook targets: {', '.join(unknown)}")
    scopes = ["project", "user"] if scope == "both" else [scope]
    rows: list[dict[str, Any]] = []
    for engine in requested:
        spec = ENGINE_SPECS[engine]
        installed_scopes = [sc for sc in scopes if _hook_installed(engine, repo, base, sc, home is None)]
        row: dict[str, Any] = {
            "engine": engine,
            "capture": spec["capture"],
            "stop_gate": spec["stop_gate"],
            "hook": bool(spec["hook"]),
            "installed": bool(installed_scopes),
            "installed_scopes": installed_scopes,
            "status": "import_only" if not spec["hook"] else ("not_installed" if not installed_scopes else "ok"),
            "events": [],
        }
        if engine == "git":
            row["status"] = "installed" if installed_scopes else "not_installed"
            row["fired"] = False
            row["note"] = "pre-commit scans staged diffs and is not an agent turn hook"
            rows.append(row)
            continue
        if not spec["hook"] or not installed_scopes:
            rows.append(row)
            continue
        ledger = Path(os.environ.get("TMPDIR") or "/tmp") / "nerfaudit_doctor" / engine
        if ledger.exists():
            shutil.rmtree(ledger, ignore_errors=True)
        ledger.mkdir(parents=True, exist_ok=True)
        session = f"nerfaudit-doctor-{engine}"
        failed = False
        for step in _synthetics(engine, session):
            payload = dict(step["payload"])
            if step.get("transcript_text"):
                transcript = ledger / f"{step['name']}.jsonl"
                transcript.write_text(
                    json.dumps({"role": "assistant", "content": step["transcript_text"]}) + "\n",
                    encoding="utf-8",
                )
                payload["transcriptPath"] = str(transcript)
            fired = _run_payload(
                engine,
                payload,
                ledger,
                enforce=mode != "warn",
                command=str(step.get("command") or "hook-dispatch"),
            )
            ok = (fired["blocked"] is True) if step["expect_block"] else (fired["blocked"] is False and fired["exit_code"] == 0)
            if not ok:
                failed = True
            row["events"].append({
                "name": step["name"],
                "expect_block": step["expect_block"],
                "exit_code": fired["exit_code"],
                "blocked": fired["blocked"],
                "ok": ok,
            })
        row["status"] = "failed" if failed else "ok"
        row["fired"] = all(ev["ok"] for ev in row["events"]) and bool(row["events"])
        rows.append(row)
    bad = [row["engine"] for row in rows if row["status"] == "failed"]
    return {
        "repo": str(repo),
        "home": str(base),
        "targets": requested,
        "detected": detected,
        "engines": rows,
        "passed": not bad,
        "failed_engines": bad,
    }
