"""Open, update, or close the deploy-failure issue for a deploy-site run.

The workflow passes DEPLOY_RESULT, CRAWL_STALE, RUN_URL, and HEAD_SHA.
`gh` must already be authenticated (GitHub Actions sets GH_TOKEN).
A failed run, or a successful run whose fork crawl is stale, updates one open
issue labeled deploy-failure. The next fresh success closes it.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

LABEL = "deploy-failure"
TITLE = "deploy-site failed"


def decide(result: str, stale: bool) -> str:
    """Return close, upsert, or noop."""
    result = (result or "").strip().lower()
    if result == "success" and not stale:
        return "close"
    if result == "failure" or stale:
        return "upsert"
    return "noop"


def issue_body(result: str, stale: bool, run_url: str, sha: str) -> str:
    if (result or "").strip().lower() == "failure":
        lead = "The deploy-site workflow failed."
    else:
        lead = (
            "deploy-site finished, but the fork crawl is stale. "
            "A listing error found 0 forks, so the previous fork registry was kept."
        )
    return (
        f"{lead}\n\n"
        f"- Result: {(result or '').strip().lower() or 'unknown'}\n"
        f"- Crawl stale: {str(bool(stale)).lower()}\n"
        f"- Run: {run_url}\n"
        f"- SHA: {sha}\n\n"
        "This issue is maintained by `.github/workflows/deploy-site.yml`. "
        "It closes on the next deploy whose crawl is fresh."
    )


def build_operations(action: str, numbers: list[int], body: str) -> list[list[str]]:
    """gh argv tails, without the leading `gh`."""
    if action == "close":
        return [["issue", "close", str(n), "--comment", body] for n in numbers]
    if action != "upsert":
        return []
    if numbers:
        return [["issue", "comment", str(numbers[0]), "--body", body]]
    return [["issue", "create", "--label", LABEL, "--title", TITLE, "--body", body]]


def _gh(args: list[str], *, check: bool) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["gh", *args], check=check, capture_output=True, text=True)


def ensure_label() -> None:
    _gh(
        [
            "label", "create", LABEL,
            "--color", "B60205",
            "--description", "deploy-site workflow failed or the fork crawl is stale",
        ],
        check=False,
    )


def open_issue_numbers() -> list[int]:
    proc = _gh(
        ["issue", "list", "--label", LABEL, "--state", "open", "--limit", "20", "--json", "number"],
        check=False,
    )
    if proc.returncode != 0:
        return []
    try:
        data = json.loads(proc.stdout or "[]")
    except json.JSONDecodeError:
        return []
    numbers: list[int] = []
    if isinstance(data, list):
        for item in data:
            if isinstance(item, dict) and isinstance(item.get("number"), int):
                numbers.append(item["number"])
    return numbers


def main(argv: list[str] | None = None) -> int:
    del argv
    result = os.environ.get("DEPLOY_RESULT", "")
    stale = os.environ.get("CRAWL_STALE", "").strip().lower() == "true"
    action = decide(result, stale)
    if action == "noop":
        print(f"deploy-failure issue unchanged (result={result!r}, stale={stale})")
        return 0
    body = issue_body(
        result,
        stale,
        os.environ.get("RUN_URL", ""),
        os.environ.get("HEAD_SHA", ""),
    )
    if action == "upsert":
        ensure_label()
    numbers = open_issue_numbers()
    ops = build_operations(action, numbers, body)
    if not ops:
        print("no open deploy-failure issue")
        return 0
    for op in ops:
        subprocess.check_call(["gh", *op])
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
