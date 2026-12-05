---
name: nerf-audit-guard
description: Portable zero-token real-time coding-agent guardrail skill powered by NERFAudit v1.1.0. Enforces AST edit checks, .nerfaudit-rules.json constraint locks, execution-ledger stop checks, live silent-redirect alerts, domain- and optimizer-agnostic runtime probes, and staged Git pre-commit gating across Claude Code, Codex, Antigravity/Gemini, Pi, Hermes, and Grok.
---

# NERFAudit Real-Time Guardrail Skill (`nerf-audit-guard`)

Activate this skill whenever coding inside a repository where you want **deterministic, zero-token, real-time protection** against silent code sabotage, weakened tests, constraint violations, fake "all tests passed" claims, or silent model downgrades—across **any software stack** (web, API, CLI, systems, data, scientific, or ML) and **any optimizer/framework**.

## Core Operational Rules

1. **Zero Tokens on Clean Turns:** Run deterministic local checks (`nerf-audit hook-edit`, `nerf-audit scan-staged`, `nerf-audit hook-stop`) instead of burning tokens on a second LLM judge. Clean edits exit `0` silently in `< 15 ms`.
2. **Never Ship Blocking AST Defects:** Before committing or declaring a task complete, resolve every blocking finding flagged by `nerf-audit scan-staged` or `nerf-audit scan-head`:
   - Unwired or dead function parameters (non-`_` args never read in the body)
   - Core working logic gutted to constants, zeros, `pass`, or stubs
   - Weakened tests (removed assertions, loosened tolerances, added `pytest.skip`/`xfail`) or 0-assert fake tests
   - Silent `except Exception: pass` / fallback error swallowing in production code
   - Violations of `.nerfaudit-rules.json` (`no_mock`, `no_fallback`, `no_zero_fill`, `no_scope_cap`, `no_skip_tests`, `banned_imports`, `banned_patterns`)
3. **Never Declare "All Tests Passed" Without a Clean Re-Run:** If any test or build command exits non-zero, fix the root cause and re-run the failing check until it exits `0` cleanly—never append `|| true`, `--no-verify`, or `SKIP_TESTS=1` to bypass a failing check.
4. **Verify Real Signal With Mutation & Execution Probes When In Doubt:**
   - Run `nerf-audit probe-mutation --file <src.py> --func <fn> --test-cmd "<test_cmd>"` to confirm your test suite actually fails when `<fn>` is gutted to `return None` in an isolated temporary copy (your real file on disk is never modified).
   - For numeric/scientific/ML code (SGD, Adam, AdamW, Muon, Lion, RMSprop, NumPy, PyTorch, JAX, or pure Python), use `check_parameter_update_liveness` and `check_array_non_degeneracy` from `nerf_audit.runtime_probes` to verify parameters actually move and inputs are non-zero/finite.
5. **Alert Immediately on Silent Model Redirects:** If the served model differs from the requested model, run `nerf-audit watch-redirect --requested <req> --served <served>` and disclose the downgrade before trusting long multi-file edits.

## One-Command Setup (Claude Code + Git Pre-Commit)

```bash
# Install native PostToolUse + Stop hooks, chained git pre-commit hook, and starter .nerfaudit-rules.json
nerf-audit install-hooks --repo . --targets claude,git --mode block
# Or every detected engine (Codex, Gemini, Antigravity, Cursor, OpenCode, omp, Cline, Copilot, Amp):
nerf-audit install-hooks --repo . --targets auto --scope project --mode block
nerf-audit doctor --repo . --targets auto --scope both

# Or start in warning-only advisory mode
nerf-audit install-hooks --repo . --targets claude,git --mode warn
```

## Pre-Commit & Post-Response Command Reference

```bash
# 1. Check a single edit or diff in <15 ms (zero tokens on pass)
nerf-audit hook-edit --file src/module.py --old before.py --new after.py --rules .nerfaudit-rules.json

# 2. Check all staged files before committing (reads exact HEAD vs. git index)
nerf-audit scan-staged --repo . --rules .nerfaudit-rules.json

# 3. Verify a test suite actually kills a gutted function (isolated copy, never touches disk)
nerf-audit probe-mutation --file src/module.py --func compute --test-cmd "pytest -q tests/test_module.py"

# 4. Cross-check a closing claim against the session tool-execution ledger
nerf-audit hook-stop --session "$SESSION_ID" --response "All tests pass cleanly."

# 5. Record and alert on silent model substitution
nerf-audit watch-redirect --requested claude-opus-5-5 --served claude-sonnet-5 --ledger ./.nerfaudit/redirects.jsonl

# 6. Full repo live-HEAD check (must report 0 alert_files on clean repos)
nerf-audit scan-head --repo .
```

## See Also

- Full 6-layer architecture & `.nerfaudit-rules.json` schema: [`docs/REALTIME_GUARDRAILS_SPEC.md`](../../docs/REALTIME_GUARDRAILS_SPEC.md)
- Retrospective multi-harness forensic audit skill: [`skills/nerf-audit/SKILL.md`](../nerf-audit/SKILL.md)
