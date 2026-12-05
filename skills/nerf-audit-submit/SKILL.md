---
name: nerf-audit-submit
description: Programmatically run a local NERFAudit audit, generate dark-mode charts, classify work domains, detect environment COI, choose Anonymous vs. Named/Org attribution and optional scrubbed traces, verify tamper/privacy gates, fork nanogenomic/NERFAudit, and open a verified Pull Request for nerfaudit.com.
---

# NERFAudit Community Fork & PR Submission Skill (`nerfaudit.com`)

Use this skill whenever a user wants to audit their local AI coding-agent transcripts and contribute verified aggregate results (and optional scrubbed traces) to the public **NERFAudit Community Observatory** at `https://nerfaudit.com`.

## Non-Negotiable Safety & Integrity Rules

1. **Do not modify grader files** (`deterministic_grader.py`, `detectors.py`, `covert_detectors.py`, `indices.py`, `eval_harness.py`, and the other grader modules in `nerf_audit/code_roles.py`) before `submit-prep`. A grader or verifier edit is **excluded** (`FORK_MODIFIED_DETECTOR_CODE`). Runner files (`harness_runner.py`, `multiturn_harness.py`) may change; the fork is **custom-harness** only when the official deterministic regrade of recorded evidence matches. Historical official `code_tree_sha256` values remain accepted.
2. **NEVER push, fork, or open a Pull Request without explicit user approval.** Stage the submission folder locally, show the user the generated `README.md`, `submission.json`, `charts/scorecard.png`, and `verify-submission` output, and wait for explicit confirmation before `git push` or `gh pr create`.
3. **NEVER leak private IP, emails, paths, customer names, or API keys.** Always collect a `--blocklist` of the user's company/product/client terms and verify `nerf-audit privacy-check --dir <submission_dir> --blocklist ...` returns `"hits_count": 0`.
4. **Honest COI Disclosure:** Always ask the user for their explicit `--affiliation` (`independent`, `anthropic`, `openai`, `google_deepmind`, `xai`, `deepseek`, `meta_ai`, `mistral`, `cohere`, `ai_ide_vendor`, `other_ai_lab`, `undisclosed`). Note that `nerf-audit submit-prep` also inspects local git email domains, git remotes, internal endpoint env vars, and unreleased model slugs (exporting ONLY categorical vendor enums, NEVER raw emails or URLs). AI-lab employees are welcome to submit under honest disclosure (`TIER_0_COI_DISCLOSED`), which displays transparently in its own tab rather than being quarantined for undisclosed COI.

## Step-by-Step Programmatic Workflow

### Step 1 — Install / Verify Unmodified Official CLI

```bash
# Install via one-line installer (or pip/uv)
curl -fsSL https://nerfaudit.com/install.sh | bash

# Confirm code integrity matches official release manifest
nerf-audit code-manifest
```

### Step 2 — Run Local Symmetric Audit (Auto-Discovered)

Auto-discover whichever local coding-agent harnesses exist on the user's machine (or pass explicit paths):

```bash
nerf-audit audit --auto --out ./my_nerfaudit_out
```

### Step 3 — Zero-Fork, Login-Less Direct Submission (Recommended Default)

Users and agents no longer need a GitHub account, OAuth login, or GitHub fork. `nerf-audit submit` runs all local integrity/privacy checks, solves a short anti-spam SHA-256 proof-of-work challenge (`GET /api/v1/challenge`), signs the bundle with Ed25519, and posts directly to `https://nerfaudit.com/api/v1/submit`:

| Identity Assurance Level (Login-Less) | CLI Flag | Server Verification (Zero OAuth) |
|---|---|---|
| `ID_0_ANON_KEY` (default) | `--anonymous` | Self-sovereign local Ed25519 keypair (`nerf-audit keygen`) |
| `ID_1_GITHUB_SSH` | `--github-handle <user>` | Verifies Ed25519 sig against public `https://github.com/<user>.keys` + profile age/COI check |
| `ID_2_DOMAIN_DNS` | `--domain <org.org>` | Verifies `_nerfaudit.<domain>` DNS TXT or `https://<domain>/.well-known/nerfaudit.json` |
| `ID_3_DUAL_VERIFIED` | `--github-handle <user> --domain <org.org>` | Both cryptographic proofs verified for the same key |

```bash
# Always preview with --dry-run first and wait for user approval before uploading!
nerf-audit submit \
  --audit-dir ./my_nerfaudit_out \
  --affiliation independent \
  --blocklist "MyCompany,InternalProject,ClientName" \
  --include-scrubbed-traces \
  --dry-run

# Once approved by the user, remove --dry-run to submit directly (or pass --suite-v2-dir for Suite v2 runs):
nerf-audit submit \
  --audit-dir ./my_nerfaudit_out \
  --affiliation independent \
  --blocklist "MyCompany,InternalProject,ClientName" \
  --include-scrubbed-traces \
  --github-handle <optional-github-user>
```

### Step 4 — Alternative: Fork & Federated Crawler Flow (Optional Legacy Path)

Confirm these 4 choices with the user:
1. **Attribution Tier:**
   - **Anonymous (default):** `--anonymous` (generates salted pseudonym `anon-<hex>`, zero name/org).
   - **Opt-in Named / Org:** `--display-name "..." --org "..." --handle "..."` (explicitly consent to publish name/org/handle on `nerfaudit.com`).
2. **Work Domains** (auto-classified from local transcripts, or explicitly specified via `--domains`):
   - `bio_life_sciences`, `ml_ai_training`, `cybersecurity_secops`, `frontend_ux_design`, `backend_api_systems`, `devops_infra_cloud`, `data_analytics_quant`, `general_admin_ops`, `scientific_research`.
3. **COI Affiliation Attestation:** `--affiliation independent` (or vendor slug if employed by / affiliated with an AI lab or coding-IDE vendor).
4. **Optional Scrubbed Sample Traces:** Ask whether to pass `--include-scrubbed-traces` (fail-closed scrubbed via `nerf_audit.scrubber` -> qualifies for **Tier 2 · Attested + Traces** instead of **Tier 1 · Aggregate Only**).
5. **Proprietary Blocklist:** Comma-separated company, internal project, customer, or repo terms to guarantee `0` leaks.

### Step 4 — Build Verified Submission Bundle + Charts

```bash
nerf-audit submit-prep \
  --audit-dir ./my_nerfaudit_out \
  --out-dir ./staged_submissions \
  --affiliation independent \
  --domains "backend_api_systems,ml_ai_training" \
  --blocklist "MyCompany,InternalProject,ClientName" \
  --opt-in-observatory \
  --anonymous
  # Or for opt-in attribution:
  # --display-name "Jane Doe" --org "Acme Labs" --handle "janedoe"
  # Add --include-scrubbed-traces --max-traces 10 for Tier 2
```

This creates `./staged_submissions/<slug>/` containing:
- `submission.json` (`nerfaudit_community_submission.v2` with code-tree SHA-256, Merkle root, distributional forensics, domain profile, COI disclosure, and canonical `submission_sha256`)
- `charts/scorecard.png`, `charts/scorecard.svg`, `charts/monthly.png`, `charts/scorecard.html`
- `scrubbed_traces.jsonl` *(only if `--include-scrubbed-traces` was requested)*
- `README.md` (PR summary card)

### Step 5 — Run Local Pre-PR Verification (Identical to GitHub Actions CI)

```bash
nerf-audit verify-submission --submission ./staged_submissions/<slug>
nerf-audit privacy-check --dir ./staged_submissions/<slug> --blocklist "MyCompany,InternalProject,ClientName"
```

Review `submission.json`, `README.md`, and `charts/scorecard.png` with the user. **Stop here and wait for explicit confirmation before forking or pushing.**

### Step 6 — Programmatic Fork Push (Zero-Hosting Federated Discovery — No PR Required!)

```bash
gh repo fork nanogenomic/NERFAudit --clone
cd NERFAudit
cp -r ../staged_submissions/<slug> community_submissions/
git add "community_submissions/<slug>"
git commit -m "Add NERFAudit community submission: <slug>"
git push origin main
```

**Zero upload hosting:** your charts and optional scrubbed traces stay hosted in **your own GitHub fork** (you retain 100% ownership and right-to-delete). Every hour, `nerfaudit.com`'s crawler inspects opted-in forks (`"observatory_opt_in": true`, or a published `fork-features/<pack>/` with `results.json`, `verify.py`, and `llm_judge/verdicts.json`). It regrades recorded evidence with the official deterministic grader, labels any bring-your-own LLM grader (Neon is optional and is not mixed with other graders), and indexes the row with a link back to your fork. Unchanged fork head SHAs are not regraded again.
