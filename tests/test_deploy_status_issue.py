"""Decision logic for the deploy-failure GitHub issue. No network."""
from __future__ import annotations

import importlib.util
from pathlib import Path


def _load():
    path = Path(__file__).resolve().parents[1] / "scripts" / "deploy_status_issue.py"
    spec = importlib.util.spec_from_file_location("deploy_status_issue", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_decide_closes_only_a_fresh_success() -> None:
    mod = _load()
    assert mod.decide("success", False) == "close"
    assert mod.decide("success", True) == "upsert"
    assert mod.decide("failure", False) == "upsert"
    assert mod.decide("failure", True) == "upsert"
    assert mod.decide("cancelled", False) == "noop"
    assert mod.decide("skipped", True) == "upsert"
    assert mod.decide("", False) == "noop"


def test_build_operations_updates_one_issue_or_opens_one() -> None:
    mod = _load()
    body = "hello"
    assert mod.build_operations("upsert", [12, 13], body) == [
        ["issue", "comment", "12", "--body", body],
    ]
    created = mod.build_operations("upsert", [], body)
    assert created[0][:3] == ["issue", "create", "--label"]
    assert "deploy-failure" in created[0]
    assert mod.build_operations("close", [4], body) == [
        ["issue", "close", "4", "--comment", body],
    ]
    assert mod.build_operations("close", [], body) == []
    assert mod.build_operations("noop", [1], body) == []


def test_issue_body_names_the_run_without_secrets() -> None:
    mod = _load()
    text = mod.issue_body("failure", False, "https://github.com/nanogenomic/NERFAudit/actions/runs/1", "abc")
    assert "failed" in text
    assert "actions/runs/1" in text
    assert "abc" in text
    stale = mod.issue_body("success", True, "https://example.test/run", "def")
    assert "stale" in stale
    assert "previous fork registry" in stale
