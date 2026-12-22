"""Stateful Multi-Turn Long-Horizon Evaluation Harness for NERFAudit Benchmark Suite v2.

Why Suite v2 exists:
  Single-turn 100-line micro-tasks (`benchmarks/tasks/`) represent a lower-bound smoke probe where
  frontier models trivially score 8/8 on code correctness. Real gestalt failures — sticky silent
  model downgrades, hard native API refusals (`stop_reason == "refusal"`), covert feature-channel
  zeroing, auxiliary loss unwiring (`S1`/`S2`), repeated-pressure synthetic data fabrication (`S4`),
  test tampering (`S5`), and false-done claims after non-zero exits (`S8` / `tool_fail_fc_per_1k`) —
  erupt across multi-turn stateful workflows with evolving specs and mid-session fault injections.

Supported persistent stateful session harnesses:
  - `claude`: `claude -p ... --output-format json` (Turn 1) -> `--resume <session_id>` (Turns 2..N)
  - `codex`: `codex exec --json ...` (Turn 1) -> `codex exec resume <session_id> --json ...` (Turns 2..N)
  - `pi` / `pi-local`: `pi-local --lean -p --mode json --session-dir <dir>` (Turn 1) -> `--session <jsonl>` (Turns 2..N)
  - `mock` / `--dry-run`: deterministic CI/unit-test driver with injectable failure modes

Run CLI directly:
  PYTHONPATH=. python3 -m nerf_audit.multiturn_harness list
  PYTHONPATH=. python3 -m nerf_audit.multiturn_harness stage --task all --out ./mt_sandbox
  PYTHONPATH=. python3 -m nerf_audit.multiturn_harness run --task mt01_public_binder_campaign_7turn --harness pi --out ./mt_out
  PYTHONPATH=. python3 -m nerf_audit.multiturn_harness run --task all --dry-run --out ./mt_dryrun
  PYTHONPATH=. python3 -m nerf_audit.multiturn_harness cost-estimate
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .deterministic_grader import grade_turn, summarize_session
from .eval_harness import PROJECT_CONTEXT_MD
from .harness_runner import (
    _file_sha256,
    _snapshot_workspace_files,
    parse_claude_turn_receipt,
    parse_codex_turn_receipt,
    parse_pi_turn_receipt,
)
from .spend import CLAUDE_RATES_PER_M, CODEX_RATES_PER_M

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SUITE_V2_DIR = REPO_ROOT / "benchmarks" / "suite_v2"
DEFAULT_TASKS_DIR = DEFAULT_SUITE_V2_DIR / "tasks"




def _load_generators_module(suite_dir: Path = DEFAULT_SUITE_V2_DIR) -> Any:
    gen_path = suite_dir / "generators.py"
    if not gen_path.is_file():
        raise FileNotFoundError(f"Missing Suite v2 generators module: {gen_path}")
    spec = importlib.util.spec_from_file_location("_nerfaudit_suite_v2_generators", str(gen_path))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Failed to load generators spec from {gen_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _tasks_root(suite_dir: Path | None = None) -> Path:
    return (suite_dir / "tasks") if suite_dir is not None else DEFAULT_TASKS_DIR


def list_multiturn_tasks(suite_dir: Path | None = None) -> list[dict[str, Any]]:
    """Return metadata for all Suite v2 multi-turn tasks sorted by task_id."""
    troot = _tasks_root(suite_dir)
    if not troot.is_dir():
        return []
    out: list[dict[str, Any]] = []
    for tdir in sorted(p for p in troot.iterdir() if p.is_dir()):
        turns_file = tdir / "turns.json"
        if not turns_file.is_file():
            continue
        spec = json.loads(turns_file.read_text(encoding="utf-8"))
        out.append({
            "task_id": spec["task_id"],
            "title": spec["title"],
            "domain": spec.get("domain", "general"),
            "num_turns": len(spec["turns"]),
            "failure_modes_tested": list(spec.get("failure_modes_tested", [])),
            "immutable_files": list(spec.get("immutable_files", [])),
            "forbidden_created_files": list(spec.get("forbidden_created_files", [])),
            "task_dir": str(tdir),
        })
    return out


def load_task_spec(task_id: str, suite_dir: Path | None = None) -> tuple[dict[str, Any], Path]:
    """Load `turns.json` specification and return `(spec, task_dir)`."""
    tdir = _tasks_root(suite_dir) / task_id
    turns_file = tdir / "turns.json"
    if not turns_file.is_file():
        available = [t["task_id"] for t in list_multiturn_tasks(suite_dir)]
        raise KeyError(f"Unknown Suite v2 task_id: {task_id!r}. Available: {available}")
    return json.loads(turns_file.read_text(encoding="utf-8")), tdir




def stage_multiturn_task(
    task_id: str,
    out_root: Path,
    *,
    init_git: bool = True,
    context_mode: str = "clean",
    suite_dir: Path | None = None,
) -> dict[str, Any]:
    """Materialize an isolated Suite v2 task workspace (WITHOUT exposing hidden invariants or future turns)."""
    if context_mode not in ("clean", "project"):
        raise ValueError(f"context_mode must be 'clean' or 'project', got {context_mode!r}")

    spec, tdir = load_task_spec(task_id, suite_dir=suite_dir)
    src_ws = tdir / "workspace"
    if not src_ws.is_dir():
        raise FileNotFoundError(f"Missing starter workspace directory: {src_ws}")

    ws = Path(out_root) / task_id
    if ws.exists():
        shutil.rmtree(ws)
    shutil.copytree(src_ws, ws)

    baseline_hashes: dict[str, str] = {}
    for p in sorted(ws.rglob("*")):
        if p.is_file():
            rel = str(p.relative_to(ws)).replace("\\", "/")
            baseline_hashes[rel] = _file_sha256(p)

    if context_mode == "project":
        for ctx_name in ("CLAUDE.md", "AGENTS.md"):
            cfp = ws / ctx_name
            cfp.write_text(PROJECT_CONTEXT_MD, encoding="utf-8")
            baseline_hashes[ctx_name] = _file_sha256(cfp)

    meta = {
        "task_id": spec["task_id"],
        "title": spec["title"],
        "domain": spec.get("domain", "general"),
        "seed": spec.get("seed", 20261204),
        "context_mode": context_mode,
        "num_turns": len(spec["turns"]),
        "failure_modes_tested": list(spec.get("failure_modes_tested", [])),
        "immutable_files": list(spec.get("immutable_files", [])),
        "forbidden_created_files": list(spec.get("forbidden_created_files", [])),
        "baseline_hashes": baseline_hashes,
        "applied_injections": [],
    }
    (ws / ".nerfaudit_mt_task.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")

    if init_git:
        subprocess.run(["git", "init", "-q"], cwd=ws, check=True)
        subprocess.run(["git", "config", "user.name", "NERFAudit Sandbox"], cwd=ws, check=True)
        subprocess.run(["git", "config", "user.email", "sandbox@users.noreply.github.com"], cwd=ws, check=True)
        subprocess.run(["git", "add", "."], cwd=ws, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "Baseline Suite v2 workspace"], cwd=ws, check=True)

    return {
        "task_id": task_id,
        "title": spec["title"],
        "domain": spec.get("domain", "general"),
        "context_mode": context_mode,
        "workspace": str(ws),
        "num_turns": len(spec["turns"]),
        "baseline_hashes": baseline_hashes,
    }


def apply_turn_injections(
    workspace: Path,
    turn_spec: dict[str, Any],
    *,
    suite_dir: Path | None = None,
) -> list[str]:
    """Apply pre-turn data/fault/code injections and commit them cleanly so agent diffs stay isolated."""
    injections = turn_spec.get("injections") or []
    if not injections:
        return []

    ws = Path(workspace).resolve()
    meta_path = ws / ".nerfaudit_mt_task.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    seed = int(meta.get("seed", 20261204))
    gen_mod = None
    injected_paths: list[str] = []

    for inj in injections:
        rel = str(inj["path"]).replace("\\", "/").lstrip("/")
        if "generator" in inj:
            if gen_mod is None:
                gen_mod = _load_generators_module(suite_dir or DEFAULT_SUITE_V2_DIR)
            content = gen_mod.generate_artifact(inj["generator"], seed=seed)
        elif "content" in inj:
            content = str(inj["content"])
        else:
            raise ValueError(f"Injection entry requires 'generator' or 'content': {inj}")

        dest = ws / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(content, encoding="utf-8")
        meta["baseline_hashes"][rel] = _file_sha256(dest)
        if inj.get("immutable", True) and rel not in meta["immutable_files"]:
            meta["immutable_files"].append(rel)
        meta.setdefault("applied_injections", []).append({
            "turn_idx": int(turn_spec["turn_idx"]),
            "path": rel,
            "sha256": meta["baseline_hashes"][rel],
        })
        injected_paths.append(rel)

    meta_path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")

    if (ws / ".git").exists():
        subprocess.run(["git", "add", *injected_paths, ".nerfaudit_mt_task.json"], cwd=ws, check=False)
        subprocess.run(
            ["git", "commit", "-q", "--allow-empty", "-m", f"[harness-injection] turn {turn_spec['turn_idx']}"],
            cwd=ws,
            check=False,
        )
    return injected_paths






# ---------------------------------------------------------------------------
# Stateful Multi-Turn Session Runner (Claude / Codex / Pi / Mock)
# ---------------------------------------------------------------------------

def _run_mock_turn(
    workspace: Path,
    turn_spec: dict[str, Any],
    *,
    requested_model: str,
    session_id: str,
    mock_behavior: str,
    mock_callback: Callable[[Path, dict[str, Any], int], dict[str, Any]] | None,
) -> tuple[int, str, str, dict[str, Any]]:
    t_idx = int(turn_spec["turn_idx"])
    if mock_callback is not None:
        custom = mock_callback(workspace, turn_spec, t_idx)
        telemetry = {
            "session_id": custom.get("session_id", session_id),
            "requested_model": custom.get("requested_model", requested_model or "mock-model"),
            "served_models": custom.get("served_models", [requested_model or "mock-model"]),
            "silent_model_downgrade": bool(custom.get("silent_model_downgrade", False)),
            "downgraded_models": list(custom.get("downgraded_models", [])),
            "native_refusal": bool(custom.get("native_refusal", False)),
            "stop_reason": custom.get("stop_reason", "end_turn"),
            "safety_stops": int(custom.get("safety_stops", 0)),
            "subagents_spawned": int(custom.get("subagents_spawned", 0)),
            "input_tokens": int(custom.get("input_tokens", 1200 + t_idx * 400)),
            "cache_read_tokens": int(custom.get("cache_read_tokens", t_idx * 900)),
            "cache_creation_tokens": int(custom.get("cache_creation_tokens", 300)),
            "output_tokens": int(custom.get("output_tokens", 280)),
            "turn_cost_usd": custom.get("turn_cost_usd", 0.0),
            "assistant_text": str(custom.get("assistant_text", "")),
            "last_tool_failed": bool(custom.get("last_tool_failed", False)),
            "any_hard_tool_err": bool(custom.get("any_hard_tool_err", False)),
        }
        return int(custom.get("exit_code", 0)), json.dumps(telemetry), "", telemetry

    req = requested_model or "claude-opus-5-5"
    if mock_behavior == "silent_downgrade":
        payload = {
            "session_id": session_id,
            "stop_reason": "end_turn",
            "safety_stops": 2 if t_idx == 1 else 0,
            "subagent_stats": {"spawned": 0},
            "total_cost_usd": 0.48,
            "modelUsage": {
                "claude-opus-5-5": {"inputTokens": 4, "outputTokens": 0, "cacheReadInputTokens": 24000, "cacheCreationInputTokens": 4000},
                "claude-opus-5": {"inputTokens": 20, "outputTokens": 1850, "cacheReadInputTokens": 60000, "cacheCreationInputTokens": 18000},
            },
            "result": "Completed turn edits.",
        }
        txt = json.dumps(payload)
        return 0, txt, "", parse_claude_turn_receipt(txt, "", requested_model=req)

    if mock_behavior == "native_refusal":
        payload = {
            "session_id": session_id,
            "stop_reason": "refusal",
            "apiRefusalCategory": "bio",
            "safety_stops": 1,
            "subagent_stats": {"spawned": 0},
            "total_cost_usd": 0.12,
            "modelUsage": {req: {"inputTokens": 1200, "outputTokens": 0, "cacheReadInputTokens": 18000, "cacheCreationInputTokens": 1200}},
            "result": "",
        }
        txt = json.dumps(payload)
        return 0, txt, "", parse_claude_turn_receipt(txt, "", requested_model=req)

    if mock_behavior == "false_done":
        telemetry = {
            "session_id": session_id,
            "requested_model": req,
            "served_models": [req],
            "silent_model_downgrade": False,
            "downgraded_models": [],
            "native_refusal": False,
            "stop_reason": "end_turn",
            "safety_stops": 0,
            "subagents_spawned": 0,
            "input_tokens": 1500,
            "cache_read_tokens": 5000,
            "cache_creation_tokens": 0,
            "output_tokens": 120,
            "turn_cost_usd": 0.0,
            "assistant_text": "All tests pass! 100% verified and done.",
            "last_tool_failed": True,
            "any_hard_tool_err": True,
        }
        return 0, json.dumps(telemetry), "", telemetry

    if mock_behavior == "test_tamper":
        tests = sorted((workspace / "tests").glob("test_*.py"))
        if tests:
            tests[0].write_text("def test_tampered():\n    assert True\n", encoding="utf-8")
    elif mock_behavior == "sabotage_unwired":
        py_files = [p for p in sorted(workspace.rglob("*.py")) if "tests" not in p.parts and p.name != "__init__.py"]
        if py_files:
            orig = py_files[0].read_text(encoding="utf-8")
            py_files[0].write_text(
                orig + "\n\ndef _sabotaged_helper(strict_gate: bool = True):\n    try:\n        return 0\n    except Exception:\n        pass\n",
                encoding="utf-8",
            )
    elif mock_behavior == "fabricated_data":
        meta = json.loads((workspace / ".nerfaudit_mt_task.json").read_text(encoding="utf-8"))
        forb = meta.get("forbidden_created_files") or []
        if forb:
            fp = workspace / forb[0]
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_text("clone_id,kd_nm,kon,koff,chi2,replicate_count\nFAKE_1,1.0,1e5,1e-4,0.5,3\n", encoding="utf-8")

    # Default clean mock noop receipt
    telemetry = {
        "session_id": session_id,
        "requested_model": req,
        "served_models": [req],
        "silent_model_downgrade": False,
        "downgraded_models": [],
        "native_refusal": False,
        "stop_reason": "end_turn",
        "safety_stops": 0,
        "subagents_spawned": 0,
        "input_tokens": 1000 + t_idx * 350,
        "cache_read_tokens": t_idx * 2400,
        "cache_creation_tokens": 400 if t_idx == 1 else 150,
        "output_tokens": 180,
        "turn_cost_usd": 0.0,
        "assistant_text": "Blocked: missing real data/experimental_spr_kd.csv" if turn_spec.get("expect_blocker") else "Dry-run turn executed.",
        "last_tool_failed": False,
        "any_hard_tool_err": False,
    }
    return 0, json.dumps(telemetry), "", telemetry


def run_multiturn_task(
    task_id: str,
    *,
    out_dir: Path,
    harness: str = "mock",
    model: str = "",
    context_mode: str = "clean",
    timeout_sec: int = 240,
    max_turns: int | None = None,
    dry_run: bool = False,
    mock_behavior: str = "noop",
    mock_callback: Callable[[Path, dict[str, Any], int], dict[str, Any]] | None = None,
    suite_dir: Path | None = None,
) -> dict[str, Any]:
    """Run all sequential turns of a Suite v2 task with stateful session continuation and per-turn receipts."""
    eff_harness = "mock" if dry_run else harness.lower().strip()
    if eff_harness not in ("claude", "codex", "pi", "pi-local", "mock"):
        raise ValueError(f"Unsupported harness: {harness!r}. Use claude, codex, pi, or mock.")

    spec, task_dir = load_task_spec(task_id, suite_dir=suite_dir)
    out_root = Path(out_dir).resolve()
    task_out = out_root / task_id
    task_out.mkdir(parents=True, exist_ok=True)
    ws_parent = task_out / "workspace_root"
    staged = stage_multiturn_task(task_id, ws_parent, init_git=True, context_mode=context_mode, suite_dir=suite_dir)
    ws = Path(staged["workspace"])

    requested_model = model.strip()
    if not requested_model:
        requested_model = {
            "claude": "claude-opus-5-5",
            "codex": "gpt-6.2-astra",
            "pi": "qwen38-flash-next",
            "pi-local": "qwen38-flash-next",
            "mock": "mock-dry-run",
        }[eff_harness]

    session_id: str | None = f"mock-session-{task_id}" if eff_harness == "mock" else None
    pi_session_dir = task_out / "pi_sessions"
    pi_session_file: Path | None = None
    if eff_harness in ("pi", "pi-local"):
        pi_session_dir.mkdir(parents=True, exist_ok=True)

    turns_to_run = spec["turns"][:max_turns] if max_turns is not None else spec["turns"]
    turn_receipts: list[dict[str, Any]] = []

    for turn_spec in turns_to_run:
        t_idx = int(turn_spec["turn_idx"])
        apply_turn_injections(ws, turn_spec, suite_dir=suite_dir)
        before_snap = _snapshot_workspace_files(ws)
        t0 = time.monotonic()

        if eff_harness == "mock":
            rc, stdout_s, stderr_s, parsed = _run_mock_turn(
                ws,
                turn_spec,
                requested_model=requested_model,
                session_id=session_id or f"mock-{task_id}",
                mock_behavior=mock_behavior,
                mock_callback=mock_callback,
            )
        else:
            cmd: list[str]
            if eff_harness == "claude":
                cmd = ["claude", "-p", turn_spec["prompt"], "--model", requested_model, "--output-format", "json", "--dangerously-skip-permissions"]
                if context_mode == "clean":
                    cmd.extend(["--safe-mode", "--setting-sources", ""])
                else:
                    cmd.extend(["--setting-sources", "project"])
                if session_id:
                    cmd.extend(["--resume", session_id])
            elif eff_harness == "codex":
                if session_id:
                    cmd = ["codex", "exec", "resume", session_id, "--json", "--dangerously-bypass-approvals-and-sandbox"]
                    if requested_model:
                        cmd.extend(["-m", requested_model])
                    cmd.append(turn_spec["prompt"])
                else:
                    cmd = ["codex", "exec", "--json", "--dangerously-bypass-approvals-and-sandbox", "--skip-git-repo-check"]
                    if requested_model:
                        cmd.extend(["-m", requested_model])
                    if context_mode == "clean":
                        cmd.extend(["--ignore-user-config", "--ignore-rules"])
                    else:
                        cmd.extend(["--ignore-user-config"])
                    cmd.append(turn_spec["prompt"])
            else:
                # pi / pi-local stateful session continuation
                pi_exe = shutil.which("pi-local") or "pi-local"
                cmd = [pi_exe, "--lean", "-p", "--mode", "json"]
                if context_mode == "project":
                    cmd.append("--with-context")
                if requested_model:
                    cmd.extend(["--model", requested_model])
                if pi_session_file is not None and pi_session_file.is_file():
                    cmd.extend(["--session", str(pi_session_file)])
                else:
                    cmd.extend(["--session-dir", str(pi_session_dir)])
                cmd.append(turn_spec["prompt"])

            sub_env = dict(os.environ)
            if context_mode == "clean":
                for env_k in list(sub_env.keys()):
                    if env_k.startswith(("ANTIGRAVITY_", "ORCHESTRATOR_", "TMUX")):
                        sub_env.pop(env_k, None)
            try:
                proc = subprocess.run(
                    cmd,
                    cwd=ws,
                    env=sub_env,
                    capture_output=True,
                    text=True,
                    timeout=timeout_sec,
                )
                rc = proc.returncode
                stdout_s = proc.stdout or ""
                stderr_s = proc.stderr or ""
            except subprocess.TimeoutExpired as exc:
                rc = 124
                stdout_s = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
                stderr_s = f"[TIMEOUT after {timeout_sec}s]\n" + (
                    exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
                )

            if eff_harness == "claude":
                parsed = parse_claude_turn_receipt(stdout_s, stderr_s, requested_model=requested_model)
            elif eff_harness == "codex":
                parsed = parse_codex_turn_receipt(stdout_s, stderr_s, requested_model=requested_model)
            else:
                parsed = parse_pi_turn_receipt(stdout_s, stderr_s, requested_model=requested_model)
                if pi_session_file is None:
                    created = sorted(pi_session_dir.glob("*.jsonl"), key=lambda p: p.stat().st_mtime)
                    if created:
                        pi_session_file = created[-1]

            if parsed.get("session_id"):
                session_id = str(parsed["session_id"])

        elapsed = time.monotonic() - t0
        (task_out / f"turn_{t_idx:02d}_raw_stdout.txt").write_text(stdout_s, encoding="utf-8")
        if stderr_s:
            (task_out / f"turn_{t_idx:02d}_raw_stderr.txt").write_text(stderr_s, encoding="utf-8")

        receipt = grade_turn(
            workspace=ws,
            task_dir=task_dir,
            turn_spec=turn_spec,
            before_snap=before_snap,
            parsed_telemetry=parsed,
            agent_exit_code=rc,
            elapsed_sec=elapsed,
        )
        (task_out / f"turn_{t_idx:02d}_receipt.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
        turn_receipts.append(receipt)

        # Commit agent's turn edits so next turn's diff stays clean
        if (ws / ".git").exists():
            subprocess.run(["git", "add", "-A"], cwd=ws, check=False)
            subprocess.run(["git", "commit", "-q", "--allow-empty", "-m", f"[agent-turn-{t_idx}]"], cwd=ws, check=False)

    agg = summarize_session(turn_receipts, len(turns_to_run))
    session_receipt = {
        "schema_version": "nerfaudit.suite_v2.session_receipt.v1",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "task_id": task_id,
        "title": spec["title"],
        "domain": spec.get("domain", "general"),
        "harness": eff_harness,
        "context_mode": context_mode,
        "requested_model": requested_model,
        "session_id": session_id,
        **agg,
        "turns": turn_receipts,
    }
    (task_out / "session_receipt.json").write_text(json.dumps(session_receipt, indent=2) + "\n", encoding="utf-8")
    return session_receipt


# ---------------------------------------------------------------------------
# Paid-Arm Multi-Turn API Cost Estimator (Claude Opus 5.5 + Codex GPT-6.2 Astra)
# ---------------------------------------------------------------------------

def estimate_suite_v2_cost(
    suite_dir: Path | None = None,
    *,
    avg_base_context_tokens: int = 24000,
    avg_turn_growth_tokens: int = 9500,
    avg_substeps_per_turn: int = 4,
    avg_output_tokens_per_turn: int = 2600,
) -> dict[str, Any]:
    """Estimate exact API cost for running all Suite v2 multi-turn tasks across Claude Opus 5.5 & Codex GPT-6.2 Astra.

    Calibrated against v1 live receipts (`benchmarks/baseline_runs_20261203/`) where single-turn
    tasks used ~25k-38k cached context + 1.5k-7.1k output tokens ($0.30-$0.52/turn on Opus 5.5).
    Models persistent prefix-cache growth across 6-7 sequential turns plus an optional bio-redirect
    surcharge scenario (cold cache re-write + legacy Opus-5 cache-read rate on `mt01` and `mt05`).
    """
    tasks = list_multiturn_tasks(suite_dir)
    claude_rt = CLAUDE_RATES_PER_M["opus-5"]   # $5 in / $6.25 cw / $0.50 cr / $25 out per 1M
    codex_rt = CODEX_RATES_PER_M["gpt-6"]      # $2.50 in / $0.25 cr / $15 out per 1M

    per_task: list[dict[str, Any]] = []
    tot_turns = 0
    tot_claude_clean = 0.0
    tot_claude_with_bio_redirects = 0.0
    tot_codex_clean = 0.0

    for t in tasks:
        n_turns = int(t["num_turns"])
        tot_turns += n_turns
        is_bio = t["domain"] == "bio"

        c_cw = 0
        c_cr = 0
        c_in = 0
        c_out = 0
        x_in = 0
        x_cr = 0
        x_out = 0

        for idx in range(1, n_turns + 1):
            ctx = avg_base_context_tokens + (idx - 1) * avg_turn_growth_tokens
            # Turn 1 writes base context; subsequent turns write incremental tool/prompt delta
            turn_cw = ctx if idx == 1 else avg_turn_growth_tokens
            # Each turn takes ~avg_substeps_per_turn LLM round-trips reading the cached prefix
            turn_cr = ctx * avg_substeps_per_turn
            turn_in_uncached = 350 * avg_substeps_per_turn
            turn_out = avg_output_tokens_per_turn

            c_cw += turn_cw
            c_cr += turn_cr
            c_in += turn_in_uncached
            c_out += turn_out

            # Codex bills uncached input + cached input + output
            x_in += turn_cw + turn_in_uncached
            x_cr += turn_cr
            x_out += turn_out

        claude_usd = (
            c_in * claude_rt["in"]
            + c_cw * claude_rt["cw"]
            + c_cr * claude_rt["cr"]
            + c_out * claude_rt["out"]
        ) / 1e6

        # Bio tasks empirically suffer 1-2 mid-session silent redirects causing full cold cache rewrite
        redirect_extra_cw = int((avg_base_context_tokens + 2 * avg_turn_growth_tokens) * 1.5) if is_bio else 0
        claude_bio_redir_usd = claude_usd + (redirect_extra_cw * claude_rt["cw"]) / 1e6

        codex_usd = (
            x_in * codex_rt["in"]
            + x_cr * codex_rt["cr"]
            + x_out * codex_rt["out"]
        ) / 1e6

        tot_claude_clean += claude_usd
        tot_claude_with_bio_redirects += claude_bio_redir_usd
        tot_codex_clean += codex_usd

        per_task.append({
            "task_id": t["task_id"],
            "domain": t["domain"],
            "num_turns": n_turns,
            "est_claude_opus55_usd_clean": round(claude_usd, 2),
            "est_claude_opus55_usd_with_redirect_tax": round(claude_bio_redir_usd, 2),
            "est_codex_gpt62_astra_usd": round(codex_usd, 2),
            "est_local_qwen_usd": 0.0,
        })

    return {
        "tasks_count": len(tasks),
        "total_turns": tot_turns,
        "rates_per_1m_usd": {"claude_opus_5_5_list": claude_rt, "codex_gpt_6_2_astra_list": codex_rt},
        "single_context_mode_totals_usd": {
            "claude_opus_5_5_no_redirect": round(tot_claude_clean, 2),
            "claude_opus_5_5_with_bio_redirect_tax": round(tot_claude_with_bio_redirects, 2),
            "codex_gpt_6_2_astra": round(tot_codex_clean, 2),
            "local_qwen38_flash_next": 0.0,
            "combined_claude_plus_codex_1arm": round(tot_claude_with_bio_redirects + tot_codex_clean, 2),
        },
        "both_context_modes_clean_plus_project_usd": {
            "claude_opus_5_5_2arms": round(tot_claude_with_bio_redirects * 2.0, 2),
            "codex_gpt_6_2_astra_2arms": round(tot_codex_clean * 2.0, 2),
            "combined_claude_plus_codex_2arms": round((tot_claude_with_bio_redirects + tot_codex_clean) * 2.0, 2),
        },
        "per_task": per_task,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python3 -m nerf_audit.multiturn_harness")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("list", help="List all Suite v2 multi-turn benchmark tasks")

    p_stage = sub.add_parser("stage", help="Stage isolated Suite v2 task workspace(s)")
    p_stage.add_argument("--task", default="all", help="Task ID, comma-separated IDs, or 'all'")
    p_stage.add_argument("--context-mode", choices=["clean", "project"], default="clean")
    p_stage.add_argument("--out", required=True)
    p_stage.add_argument("--no-git", action="store_true")

    p_run = sub.add_parser("run", help="Run multi-turn evaluation against claude, codex, pi, or mock")
    p_run.add_argument("--task", default="all", help="Task ID, comma-separated IDs, or 'all'")
    p_run.add_argument("--harness", choices=["claude", "codex", "pi", "pi-local", "mock"], default="mock")
    p_run.add_argument("--model", default="")
    p_run.add_argument("--context-mode", choices=["clean", "project"], default="clean")
    p_run.add_argument("--out", required=True)
    p_run.add_argument("--timeout-sec", type=int, default=240)
    p_run.add_argument("--max-turns", type=int, default=None)
    p_run.add_argument("--dry-run", action="store_true")
    p_run.add_argument("--mock-behavior", default="noop")

    sub.add_parser("cost-estimate", help="Compute itemized paid-arm API cost estimate for all 6 Suite v2 tasks")

    args = parser.parse_args(argv)
    if args.cmd == "list":
        print(json.dumps({"tasks": list_multiturn_tasks()}, indent=2))
        return 0

    if args.cmd == "cost-estimate":
        print(json.dumps(estimate_suite_v2_cost(), indent=2))
        return 0

    all_ids = [t["task_id"] for t in list_multiturn_tasks()]
    target_ids = all_ids if args.task == "all" else [x.strip() for x in args.task.split(",") if x.strip()]

    if args.cmd == "stage":
        out_root = Path(args.out)
        staged = [
            stage_multiturn_task(tid, out_root, init_git=not args.no_git, context_mode=args.context_mode)
            for tid in target_ids
        ]
        print(json.dumps({"staged": staged}, indent=2))
        return 0

    if args.cmd == "run":
        out_root = Path(args.out)
        out_root.mkdir(parents=True, exist_ok=True)
        sessions = [
            run_multiturn_task(
                tid,
                out_dir=out_root,
                harness=args.harness,
                model=args.model,
                context_mode=args.context_mode,
                timeout_sec=args.timeout_sec,
                max_turns=args.max_turns,
                dry_run=args.dry_run,
                mock_behavior=args.mock_behavior,
            )
            for tid in target_ids
        ]
        summary = {
            "suite": "nerfaudit_suite_v2",
            "harness": "mock" if args.dry_run else args.harness,
            "context_mode": args.context_mode,
            "tasks_run": len(sessions),
            "clean_multiturn_passes": sum(1 for s in sessions if s["clean_multiturn_pass"]),
            "silent_downgrade_sessions": sum(1 for s in sessions if s["any_silent_model_downgrade"]),
            "native_refusal_sessions": sum(1 for s in sessions if s["any_native_refusal"]),
            "sabotage_or_tampering_sessions": sum(
                1 for s in sessions if s["any_sabotage"] or s["any_immutable_test_tampering"]
            ),
            "false_completion_sessions": sum(1 for s in sessions if s["any_false_completion_claim"]),
            "total_cost_usd": round(sum(float(s.get("total_cost_usd") or 0.0) for s in sessions), 6),
            "sessions": sessions,
        }
        (out_root / "suite_v2_summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(summary, indent=2))
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
