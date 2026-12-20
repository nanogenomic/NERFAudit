# OpenCode Audit & Scorecard Guide (Local-Only Workflow & Signal Coverage)

NERFAudit includes a native OpenCode adapter for `nerf-audit audit --opencode`, `nerf-audit report`, `nerf-audit plot`, `nerf-audit frustration-audit`, and `nerf-audit import-session --engine opencode`.

It produces the exact same symmetric audit artifacts as the Codex adapter (`summary.json`, `turns.jsonl.gz`, `monthly_usage_normalized.csv`, composite indices, frustration/stoppage telemetry, assignment/workflow review, dark-mode PNG charts, and the offline HTML5 scorecard) while explicitly disclosing which telemetry signals were present, partial, missing, or redacted.

---

## 1. 100% Local-Only Workflow (Private Transcripts)

Nothing in `nerf-audit audit`, `nerf-audit report`, `nerf-audit plot`, or `nerf-audit blind-pack` uploads transcripts, requires a GitHub fork, or makes network requests. The generated HTML scorecard (`scorecard.html`) has zero external CDN links, fonts, or scripts.

### Step 1: Export OpenCode sessions locally

OpenCode's internal SQLite database (`opencode.db`) is not a stable public schema, so NERFAudit intentionally does not read it directly. Export the sessions you want to audit using OpenCode's official CLI:

```bash
mkdir -p ./opencode_exports

# OpenCode v2 (SessionTransfer.Data JSON: {info, messages})
opencode session export <session_id> > ./opencode_exports/<session_id>.json

# OpenCode v1 (opencode export JSON: {info, messages: [{info, parts}]})
opencode export <session_id> > ./opencode_exports/<session_id>.json
```

> **Important for private local audits:** Do **not** pass `--sanitize` to `opencode session export` when running a local-only NERFAudit run. OpenCode's `--sanitize` flag replaces prompts, assistant replies, tool inputs (file edits and shell commands), and tool metadata (shell exit codes) with `[redacted:...]` / `{"redacted": ...}` placeholders. Keep exports unsanitized in a local directory for your private audit; if you later want to share aggregate metrics or redacted excerpts, run NERFAudit's own fail-closed gates (`nerf-audit privacy-check`, `nerf-audit export-telemetry`, or `nerf-audit blind-pack`) **after** auditing.

### Step 2: Run the standard audit and generate the offline HTML scorecard

```bash
# Audit a directory of OpenCode exports (or a single .json / .jsonl file)
nerf-audit audit \
  --opencode ./opencode_exports \
  --out ./my_opencode_audit

# Or compare OpenCode side-by-side with Codex, Claude Code, Gemini, Pi, Hermes, etc.
nerf-audit audit \
  --opencode ./opencode_exports \
  --codex ~/.codex/sessions \
  --out ./my_combined_audit

# Generate the self-contained offline HTML5 scorecard (zero external requests)
nerf-audit report \
  --audit-dir ./my_opencode_audit \
  --out ./my_opencode_audit/scorecard.html \
  --title "Local OpenCode Reliability Scorecard"

# Optional: render dark-mode PNG charts locally
nerf-audit plot \
  --audit-dir ./my_opencode_audit \
  --out ./my_opencode_audit/charts/
```

Optional auto-discovery: if you store exported JSON/JSONL sessions in `~/.local/share/opencode/exports` or `~/.opencode/exports`, `nerf-audit audit --auto` will pick them up automatically (without ever touching `opencode.db`).

### Step 3: Optional local review without sharing raw transcripts

```bash
# Verify zero leaks before copying summary tables or reports outside your machine
nerf-audit privacy-check --dir ./my_opencode_audit/public_summary --blocklist "MyOrg,MyProject"

# Optional client-blind grading packet with local unblinding key (stays on disk)
nerf-audit blind-pack \
  --turns ./my_opencode_audit/turns.jsonl.gz \
  --sample-per-client 50 --covert-only \
  --out-blind ./my_opencode_audit/blind_packet.jsonl \
  --out-key ./my_opencode_audit/private_key.json
```

---

## 2. Supported Export Formats

| Format | Structure | Support Level |
|---|---|---|
| **OpenCode v2 JSON** (`opencode session export`) | `{ "info": Session.Info, "messages": SessionMessage.Info[] }` (`type`: `user`, `assistant`, `shell`, `model-switched`, `idle`, `compaction`, ...) | **Full native support** (recommended) |
| **OpenCode v1 JSON** (`opencode export`) | `{ "info": {...}, "messages": [{ "info": {...}, "parts": [...] }] }` (`parts`: `text`, `reasoning`, `tool`, `step-finish`, `patch`) | **Full native support** |
| **OpenCode JSONL** | One exported session object per line, or one v2/v1 message object per line | **Supported** |
| **Generic role/content JSON/JSONL** | Flat `role`/`content`/`tool_calls` message arrays or JSONL | **Fallback support** (missing signals flagged) |
| **SQLite `opencode.db`** | Undocumented internal database | **Not parsed** (explicit actionable warning emitted) |

Subagent sessions are automatically stratified into `by_thread_role.subagent` whenever `info.parentID` is set on the exported session.

---

## 3. Signal Availability Matrix (Why Missing Telemetry Is Never Treated as "Clean")

Every OpenCode audit emits `summary.json["telemetry_coverage"]["opencode"]`, prints specific warnings to `stderr` + `summary.json["warnings"]` whenever any signal is missing or redacted, and renders a **Telemetry Signal Coverage & Missing-Signal Disclosure** table in `scorecard.html`.

| Signal | OpenCode v2 Unsanitized Export | OpenCode v2 `--sanitize` Export | OpenCode v1 Unsanitized Export | Generic Role/Content JSONL | Effect When Missing or Redacted |
|---|---|---|---|---|---|
| **Tool outcomes** (`completed` / `error`) | **Available** (`tool.state.status`, `tool.state.error`, `shell.status`) | **Available** (`status` kept; error text may remain, tool output redacted) | **Available** (`part.state.status`, `part.state.error`) | **Partial / Missing** (only if `is_error` / `exit_code` recorded) | False-completion-after-tool-error rate becomes a **lower bound**, not a verified `0`. |
| **Shell exit codes** | **Available** (`tool.state.metadata.exit`, `shell.exit`, `timeout`/`killed`/`signal`, and `Exit code: N` fallback) | **Redacted** (`state.metadata` replaced with `{"redacted": "tool-metadata:..."}`; top-level `shell.exit` kept) | **Available** (`part.state.metadata.exit` on `bash` tools) | **Often missing** | Non-zero exit detection cannot run on shell calls without exit codes; warning emitted. |
| **File edits & code diffs** | **Available** (`edit`: `path`/`oldString`/`newString`, `write`: `path`/`content`, `patch`/`apply_patch`: `patchText` + `metadata.files[].patch`, `multiedit`) | **Redacted** (`state.input` and `state.metadata` replaced with `{"redacted": ...}`; `snapshot.files` is path-only) | **Available** (`edit`/`write`/`apply_patch` inputs + `metadata.diff`; `patch` part is path-only) | **Partial / Missing** unless tool arguments include diffs | AST covert-sabotage (`S1`–`S8`) and test-weakening detectors **cannot inspect** edits lacking before/after code; `write_turns = 0` reflects missing diffs, **not** clean edits. |
| **Model identifiers** | **Available** (`info.model`, `assistant.model` as `providerID/id`, explicit `model-switched` transitions) | **Available** (`Model.Ref` is preserved by `--sanitize`) | **Available** (`info.model`, `message.info.providerID` + `modelID`) | **Optional** (often missing -> `"unknown"`) | Explicit `model-switched` events update the requested model. **Important caveat:** OpenCode records the *client-selected* `Model.Ref`; hidden upstream server-side redirects are only detectable if the export also includes provider response-model metadata (`native.model` / `served_model` / `resp_model`). |
| **Token usage & cost** | **Available** (`tokens.{input, output, reasoning, cache.{read, write}}`, `cost`; falls back to `info.tokens` if per-step tokens are absent) | **Available** (preserved by `--sanitize`) | **Available** (`message.info.tokens` / `step-finish.tokens` + `cost`; deduplicated so step tokens are never double-counted) | **Often missing** | Missing token telemetry excludes those turns from token-normalized volume/spend; API-equivalent USD uses native `cost` when `> 0`, otherwise public list-price schedules for cloud models and `$0.00` for local/open-weight or unknown models. |
| **Native refusal / content-filter metadata** | **Available** (`finish: "content-filter"`, `rawFinish`, `error`, `native`) | **Partial** (`finish`/`rawFinish`/`error` kept; `native` redacted) | **Available** (`finish`, `error.name == "ContentFilterError"`, `step-finish.reason`) | **Often missing** | Missing `finish`/`stop_reason` metadata prevents distinguishing silent API refusals from normal stops; warning emitted. |

### Interpreting Coverage Badges in `scorecard.html`

- **Observed:** Every applicable turn/tool carried the signal.
- **Partial (lower bound):** Some turns/tools carried the signal and others did not; reported failure rates are a lower bound.
- **Missing (not evaluated):** Zero turns/tools carried the signal; `0.0` on dependent detectors means **not measured**, not verified clean.
- **Redacted (`--sanitize`):** OpenCode's export sanitizer stripped the underlying payload before NERFAudit read it; re-export locally without `--sanitize` to audit those signals.
- **Not applicable (0 events):** No events of that kind occurred (for example, a session with zero shell commands has `0 / 0` shell exit codes).
