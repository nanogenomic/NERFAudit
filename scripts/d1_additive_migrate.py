"""Idempotent additive columns for the live D1 submissions table.

`worker/schema.sql` creates the full table for a new database. An existing
database already has `submissions` without the tier/harness/grader columns, and
`CREATE TABLE IF NOT EXISTS` will not add them. This script emits only the
ALTER statements that are still missing. Re-running it is a no-op.
"""
from __future__ import annotations

import argparse
import json
import sys
from typing import Any

ADDITIVE_COLUMNS: tuple[tuple[str, str], ...] = (
    ("display_tier", "ALTER TABLE submissions ADD COLUMN display_tier TEXT NOT NULL DEFAULT 'verified'"),
    ("harness", "ALTER TABLE submissions ADD COLUMN harness TEXT NOT NULL DEFAULT ''"),
    ("model", "ALTER TABLE submissions ADD COLUMN model TEXT NOT NULL DEFAULT ''"),
    ("llm_grader_id", "ALTER TABLE submissions ADD COLUMN llm_grader_id TEXT NOT NULL DEFAULT ''"),
    ("llm_grader_json", "ALTER TABLE submissions ADD COLUMN llm_grader_json TEXT NOT NULL DEFAULT '{}'"),
    ("refusal_split_json", "ALTER TABLE submissions ADD COLUMN refusal_split_json TEXT NOT NULL DEFAULT '{}'"),
)


def columns_from_pragma(payload: Any) -> set[str]:
    """Accept wrangler d1 --json output or a bare list of PRAGMA rows."""
    rows: list[Any]
    if isinstance(payload, list) and payload and isinstance(payload[0], dict) and "results" in payload[0]:
        rows = list(payload[0].get("results") or [])
    elif isinstance(payload, dict) and "results" in payload:
        rows = list(payload.get("results") or [])
    elif isinstance(payload, list):
        rows = payload
    else:
        rows = []
    names: set[str] = set()
    for row in rows:
        if isinstance(row, dict) and row.get("name"):
            names.add(str(row["name"]))
    return names


def pending_statements(existing: set[str]) -> list[str]:
    return [sql for name, sql in ADDITIVE_COLUMNS if name not in existing]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pragma-json", default="", help="wrangler d1 execute --json output, or '-' for stdin")
    args = parser.parse_args(argv)
    raw = sys.stdin.read() if args.pragma_json in ("", "-") else args.pragma_json
    if not raw.strip():
        existing: set[str] = set()
    else:
        existing = columns_from_pragma(json.loads(raw))
    stmts = pending_statements(existing)
    json.dump({"pending": stmts, "existing": sorted(existing)}, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
