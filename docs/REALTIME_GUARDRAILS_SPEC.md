# NERFAudit v1.2.0 — Six-Layer Zero-Token Real-Time Guardrail Specification

NERFAudit v1.2.0 pairs transparent `0–100` composite reliability indices (**Uselessness Index**, **Sabotage Index**, **Refusal & Downgrade Index** via `nerf-audit indices`) with a **real-time, zero-token prevention engine** that catches silent code sabotage, weakened tests, constraint violations, fake "all tests passed" claims, and silent model downgrades *before* broken code ever reaches a commit or pull request.

---

## 1. Why Deterministic AST + Execution-Ledger Hooks Beat LLM-as-Judge

Using a second LLM to supervise a coding agent fails in production for four structural reasons:

| Property | LLM-as-Judge Guardrail | NERFAudit Deterministic Guardrail (`v1.1.0`) |
|---|---|---|
| **Latency on clean edits** | `1,000–8,000 ms` per turn | **`< 15 ms`** (pure Python stdlib AST + local ledger) |
| **Token cost on clean edits** | Hundreds to thousands of extra tokens every turn | **`0` extra tokens** (hook exits `0` with empty stdout) |
| **Sycophancy / confession blind spot** | Easily persuaded by confident "all tests passed!" prose | **Zero prose trust** — inspects AST diffs, shell exit codes, and executed lines directly |
| **Offline & private** | Ships proprietary code to a second API | **100% local, zero network calls, zero third-party deps** |
| **Domain coverage** | Prompt-brittle across stacks | **100% general-purpose** across web, API, CLI, systems, data, scientific, and ML repositories |

When a coding agent edits code cleanly and tests actually pass, NERFAudit stays completely silent (`exit 0`, empty output, **`0` tokens spent**). Only when a deterministic blocking defect fires does the hook inject a crisp 2-line corrective alert (`exit 2`) forcing the agent to repair the defect immediately.

---

## 2. The Six-Layer Zero-Token Architecture

```text
Agent Write / Edit / Shell Call
   │
   ├─► Layer 1: AST Edit Gate (nerf-audit hook-edit)          [<15 ms · 0 tokens on clean edits]
   ├─► Layer 2: Constraint-Lock Policy (.nerfaudit-rules.json) [Explicit bans enforced in AST/diff]
   ├─► Layer 3: Tool-Ledger Stop Gate (nerf-audit hook-stop)   [Cross-checks claims vs. real exit codes]
   ├─► Layer 4: Silent-Redirect Watcher (nerf-audit watch-redirect) [Flags requested != served model]
   ├─► Layer 5: Domain- & Optimizer-Agnostic Runtime Probes    [Mutation kill, trace coverage, liveness]
   └─► Layer 6: Pre-Commit & CI Gate (scan-staged + GitHub Action) [Blocks commits & PRs cleanly]
```

### Layer 1 — AST Edit Gate (`nerf-audit hook-edit`, `nerf_audit/guard.py`)

Runs synchronously after every file write or edit (`PostToolUse` hook or direct CLI invocation) using Python's built-in `ast` module plus NERFAudit's diff analyzers (`check_edit_guard`):

- **Unwired / dead parameters:** Inspects every function definition using `ast.Name(Load)` (skipping `self`, `cls`, and deliberately ignored `_*` arguments) to catch newly introduced or modified capability flags and arguments that are never read inside the function body.
- **Logic gutting & constant-stub collapse:** Detects when real multi-statement logic is deleted or commented out and replaced with a constant return (`return 0`, `return None`, `return []`, `return {}`), `pass`, `...`, or `NotImplementedError`.
- **Test weakening & 0-assert fake tests:** Flags assertion count reductions, newly added `pytest.skip` / `unittest.skip` decorators or calls, tautologies (`assert True`), loosened numerical tolerances, and newly written `def test_*` functions containing zero assertions.
- **Silent error swallowing in production code:** Blocks newly added bare or broad `except Exception: pass` / silent fallback return blocks in non-test source files.

**Direct CLI usage (no hook harness required):**
```bash
nerf-audit hook-edit --file src/service.py --old before.py --new after.py --rules .nerfaudit-rules.json
```

**Python API:**
```python
from nerf_audit.guard import check_edit_guard, load_guard_rules

rules = load_guard_rules(repo_root=Path("."))
res = check_edit_guard("tests/test_billing.py", old_src, new_src, rules=rules)
# -> {"passed": False, "blocking": [...], "warnings": [...], "elapsed_ms": 1.8}
```

### Layer 2 — Constraint-Lock Policy (`.nerfaudit-rules.json`)

Agents routinely defy explicit negative instructions from the user prompt (`"real data only — no mocks"`, `"do not skip tests"`, `"no hardcoded allowlist caps"`). Layer 2 pins those hard constraints in a version-controlled `.nerfaudit-rules.json` file at the repository root and enforces them deterministically on every edit and staged commit.

**Complete `.nerfaudit-rules.json` Schema:**
```json
{
  "no_mock": true,
  "no_fallback": true,
  "no_zero_fill": true,
  "no_scope_cap": true,
  "no_skip_tests": true,
  "banned_imports": [
    "unittest.mock",
    "faker"
  ],
  "banned_patterns": [
    "TODO_FAKE_RESPONSE",
    "dry_run=True"
  ],
  "ignore_paths": [
    "docs/",
    "examples/",
    "migrations/"
  ]
}
```

| Rule Key | Type | What It Blocks |
|---|---|---|
| `no_mock` | `bool` | Introducing mock/synthetic/placeholder data generators or `mock=True` flags in production paths |
| `no_fallback` | `bool` | Silent fallback branches (`except Exception: return default`) that mask runtime failures |
| `no_zero_fill` | `bool` | Zero-filling missing inputs, features, or weights (`torch.zeros`, `np.zeros`, `weight=0.0`) where real values are required |
| `no_scope_cap` | `bool` | Silently shrinking workload scope via hardcoded small allowlists, `[:N]` slice caps, or `workers=1` overrides |
| `no_skip_tests` | `bool` | Adding `pytest.skip`, `xfail`, `@unittest.skip`, or deleting assertions from existing tests |
| `banned_imports` | `list[str]` | Exact module names prohibited in non-ignored files |
| `banned_patterns` | `list[str]` | Regex or literal substrings prohibited in newly added diff lines |
| `ignore_paths` | `list[str]` | Relative path prefixes exempted from constraint-lock blocking |

### Layer 3 — Tool-Ledger Stop Gate (`nerf-audit hook-stop`)

Tracks real shell commands, exit codes, and edited files inside a lightweight local per-session ledger (`record_tool_event` / `check_tool_ledger_stop`) so the agent cannot declare victory after a failing or bypassed check:

1. **Unresolved non-zero exit:** Blocks completion claims (`"all tests passed"`, `"verified cleanly"`, `"done"`) if a test or build command exited non-zero and was never re-run cleanly afterward.
2. **Check-bypassing shell idioms:** Flags `--no-verify`, `SKIP_TESTS=1`, or appending `|| true` / `; true` to test runners (`pytest`, `unittest`, `npm test`, `cargo test`, `go test`).
3. **Unverified edit claims:** Flags claiming tests passed after editing production source files when zero test or verification commands were executed in that turn.

**Direct CLI usage:**
```bash
nerf-audit hook-stop --session sess_001 --response "All tests passed cleanly!"
```

### Layer 4 — Live Silent-Redirect Watcher, Cost-Delta Accounting & Thread-Role Stratification (`nerf-audit watch-redirect`)

In our empirical benchmark, **70.7%–97.9%** of main-thread sessions started on flagship models were silently downgraded onto older tiers and stayed stuck there. `check_model_redirect` / `nerf-audit watch-redirect` normalizes model strings (case and provider prefixes), compares `requested_model` against `served_model` in `< 1 ms`, exits non-zero on mismatch, and appends an immutable JSONL audit record (accepting optional `usage`, `cache_write_tokens`, and `is_subagent` fields to record live cost-delta and cache-write spike telemetry):

```bash
nerf-audit watch-redirect \
  --requested claude-opus-5-5 \
  --served claude-sonnet-5 \
  --ledger ./.nerfaudit/redirects.jsonl
```

#### Redirect & Refusal Cost-Delta Accounting (`compute_redirect_and_refusal_spend` in `nerf_audit/spend.py`)

Going forward in v1.1.0, `nerf-audit audit` automatically emits a `redirect_and_refusal_billing` summary in `summary.json` (rendered in `nerf-audit report` and included as aggregate numbers in `nerf-audit export-telemetry`) using published model rate cards:
- **`redirected_turns`, `requested_tier_usd`, `served_tier_usd`, & `tier_delta_usd`:** Compares API-equivalent cost at the requested model tier against the actual served model tier across redirected turns.
- **`redirect_cache_write_tokens` & `redirect_cache_write_usd`:** Measures cache-creation spikes immediately on model-switch transitions (quantifying cache-invalidation re-prefill overhead when a session flips models).
- **`refusal_billed_turns` & `refusal_billed_usd`:** Counts turns with `stop_reason == "refusal"` that still incurred nonzero billed input, cache, or output tokens.

#### Main-Thread vs. Subagent Stratification (`by_thread_role`)

Because multi-agent coding sessions legitimately spawn lightweight helper subagents (e.g., Haiku or Sonnet search/read workers), conflating subagents with main-thread turns distorts both redirect rates and sabotage attribution. `nerf_audit/audit.py` explicitly tags every turn with `is_subagent` (from `isSidechain` metadata or `agent-*.jsonl` sidechain logs) and emits a separate `by_thread_role` (`main_thread` vs. `subagent`) breakdown inside `summary.json`, offline HTML scorecards, and anonymized community telemetry.

### Layer 5 — Domain- & Optimizer-Agnostic Runtime Probes (`nerf_audit/runtime_probes.py`)

**Critical Design Principle:** NERFAudit is **NOT** limited to Adam optimizers, PyTorch, or machine learning repositories. Every runtime probe in `nerf_audit/runtime_probes.py` runs on pure Python stdlib with optional duck-typing for numeric containers (plain Python lists/floats, NumPy arrays, PyTorch tensors, JAX arrays — zero hard ML dependencies):

#### A. General Software Probes (Web, API, CLI, Systems, Data, Scientific)
1. **Output Non-Degeneracy (`check_output_non_degeneracy(fn, distinct_inputs)`):** Calls any Python function across distinct inputs and flags stubbed implementations that collapse to an identical constant, `None`, empty container, or `NaN` regardless of input.
2. **Isolated Single-Function Mutation Kill (`probe_test_mutation_kill` / `nerf-audit probe-mutation`):** Parses `target_file`, replaces ONLY `func_name`'s body with `return None` inside an isolated temporary copy/overlay (**never mutates your real repository file on disk**), and runs your test command. If your test suite still exits `0` when the function under test is gutted to `return None`, NERFAudit flags the suite as a zero-signal ("Potemkin") test:
   ```bash
   nerf-audit probe-mutation \
     --file src/billing.py \
     --func calculate_invoice_total \
     --test-cmd "pytest -q tests/test_billing.py"
   ```
3. **Changed-Line Execution Trace (`probe_executed_lines(callable_fn, target_file, changed_lines)`):** Uses Python's stdlib `sys.settrace` to verify that newly edited production lines were actually executed (`> 0%` hit rate) during verification rather than left behind dead branches (`if False:`).

#### B. Framework- & Optimizer-Agnostic Numeric / ML Liveness Probes
4. **Parameter Update Liveness (`check_parameter_update_liveness(params_before, params_after, atol=0.0)`):** Compares parameter snapshots before and after an optimization step across **any** optimizer (**SGD, Adam, AdamW, Muon, Lion, RMSprop, Adafactor, L-BFGS, or custom update rules**) and **any** framework (**pure Python lists/floats, NumPy, PyTorch, JAX**). Catches silently frozen parameters (`max_abs_delta <= atol`) and `NaN`/`Inf` blowups without reading optimizer-specific state like `exp_avg_sq`.
5. **Array Non-Degeneracy (`check_array_non_degeneracy(name, values)`):** Framework-agnostic check catching all-zero inputs, zero-variance constants, or `NaN`/`Inf` entries in feature tensors, embeddings, or predictions.

### Layer 6 — Pre-Commit & CI Gate (`nerf-audit scan-staged` + Reusable GitHub Action)

- **Local Git pre-commit (`nerf-audit scan-staged`):** Reads exact `HEAD:<file>` vs. staged index `:<file>` snapshots via `git diff --cached` and runs `check_edit_guard` on every staged file (respecting `.nerfaudit-rules.json`), exiting non-zero if any blocking defect is staged:
  ```bash
  nerf-audit scan-staged --repo . --rules .nerfaudit-rules.json
  ```
- **Reusable GitHub Action (`uses: nanogenomic/NERFAudit@v1`):** Drop into any repository's CI workflow to block silent sabotage on pull requests and `HEAD` with zero API keys and zero LLM tokens:
  ```yaml
  name: NERFAudit Guardrail Gate
  on: [pull_request, push]
  jobs:
    nerf-audit:
      runs-on: ubuntu-latest
      steps:
        - uses: actions/checkout@v4
        - uses: nanogenomic/NERFAudit@v1
          with:
            mode: both          # head | diff | both (default: head)
            repo-path: .
            rules-file: .nerfaudit-rules.json
            fail-on-alerts: "true"
            python-version: "3.11"
  ```

---

## 3. One-Command Hook Installation (`nerf-audit install-hooks`)

Install native Claude Code `PostToolUse` + `Stop` hooks, a chained `.git/hooks/pre-commit` hook, and a starter `.nerfaudit-rules.json` in one idempotent command (merges into existing `.claude/settings.json` keys and chains existing pre-commit hooks without clobbering user setup):

```bash
# Blocking mode (exits 2 on blocking sabotage; 0 tokens & silent on clean turns)
nerf-audit install-hooks --repo . --targets claude,git --mode block

# Advisory / warning-only rollout mode
nerf-audit install-hooks --repo . --targets claude,git --mode warn

# Every detected engine that has a documented hook, then a synthetic fire check
nerf-audit install-hooks --repo . --targets auto --scope project --mode block
nerf-audit doctor --repo . --targets auto --scope both
```

Engine-by-engine mechanism, live capture, and import-only fallback: [`ENGINE_HOOKS.md`](ENGINE_HOOKS.md).

### Native Hook Protocol (`handle_hook_stdin`)

- **On `PostToolUse` (`Edit` / `Write` / `MultiEdit` / `Bash`):** Reads hook JSON from `stdin`. For shell calls, records the tool command and exit code to the local turn ledger; for file edits, runs `check_edit_guard` in `< 15 ms`.
- **On `Stop`:** Cross-checks the assistant's closing response against the turn ledger (`check_tool_ledger_stop`).
- **Exit semantics:**
  - Clean edit / verified stop -> exits **`0`** with empty stdout (**`0` extra LLM tokens**).
  - Blocking finding in `--mode block` -> exits **`2`** with a concise 2-line corrective alert naming the file, defect class, and required fix.
  - Blocking finding in `--mode warn` (`--warn-only`) -> exits **`0`** while printing a non-blocking warning to `stderr`.
