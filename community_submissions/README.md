# NERFAudit Community Observatory Submissions (`nerfaudit.com`)

Each subdirectory under `community_submissions/<slug>/` is a self-contained, tamper-checked, privacy-gated community audit submission contributed via GitHub Fork + Pull Request and aggregated automatically onto **[https://nerfaudit.com](https://nerfaudit.com)**.

## Directory Structure per Submission

```text
community_submissions/<YYYY-MM>_<slug>/
├── submission.json          # nerfaudit_community_submission.v2 (canonical SHA-256 + code-tree SHA-256 + COI + domains)
├── README.md                # Auto-generated PR summary card
├── charts/                  # Auto-generated scorecard.png, scorecard.svg, monthly.png, scorecard.html
└── scrubbed_traces.jsonl    # Optional fail-closed scrubbed sample traces (upgrades to Tier 2)
```

## Fork tiers

The site lists three display tiers. `verified` is the official runner and grader. `custom-harness` is a fork that changed harness arms or receipt parsers and whose recorded evidence matches an official deterministic regrade (no LLM call). `excluded` is a grader/scoring change or a regrade mismatch. Opt-in forks in `verified` and `custom-harness` both count. A pack under `fork-features/<name>/` with `results.json`, `verify.py`, and `llm_judge/verdicts.json` is opted in, or point at it from `submission.json`:

```json
{
  "observatory_opt_in": true,
  "evidence_pack": "fork-features/omp-suite-v2-audit",
  "llm_grader": {
    "model": "devin/swe-2-1:high",
    "version": "swe-2-1:high",
    "rubric_sha256": "<64 hex of RUBRIC.md>"
  }
}
```

LLM verdicts stay labeled by grader. Do not combine Neon with another grader into one score.

## How to Submit Your Own Run

See [`skills/nerf-audit-submit/SKILL.md`](../skills/nerf-audit-submit/SKILL.md) or [`docs/COMMUNITY_OBSERVATORY.md`](../docs/COMMUNITY_OBSERVATORY.md), or run:

```bash
nerf-audit submit-prep \
  --audit-dir ./my_nerfaudit_out \
  --out-dir ./community_submissions \
  --affiliation independent \
  --blocklist "MyCompany,SecretProject" \
  --anonymous
```
