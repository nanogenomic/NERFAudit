"""Runner vs grader vs verifier file roles for fork tamper classification.

Forks may change runner files (harness arms and receipt parsers). Changing grader
files (grade_turn, hidden checks, detectors, index math) or verifier files
excludes the fork. Neutral files (CLI, plots, reports) do not change the tier.
"""
from __future__ import annotations

import ast
import hashlib
from typing import Any

# Receipt parsers and arm orchestration. Forks may edit these.
RUNNER_FILES: frozenset[str] = frozenset({
    "harness_runner.py",
    "multiturn_harness.py",
})

# Deterministic scoring. Any change excludes the fork.
GRADER_FILES: frozenset[str] = frozenset({
    "deterministic_grader.py",
    "refusal_split.py",
    "detectors.py",
    "covert_detectors.py",
    "frustration.py",
    "codex_events.py",
    "opencode_events.py",
    "workflow.py",
    "workflow_events.py",
    "indices.py",
    "calibrate.py",
    "audit.py",
    "spend.py",
    "eval_harness.py",
})

# Observatory integrity, privacy, and submission verification.
VERIFIER_FILES: frozenset[str] = frozenset({
    "observatory.py",
    "fork_crawler.py",
    "community.py",
    "privacy.py",
    "direct_submit.py",
    "scrubber.py",
    "code_roles.py",
    "omp_pack_adapter.py",
    "coverage.py",
})

# CLI, plots, reports, and engine hook installers. Edits here do not change a fork's display tier.
NEUTRAL_FILES: frozenset[str] = frozenset({
    "__init__.py",
    "cli.py",
    "plot.py",
    "report.py",
    "guard.py",
    "hook_targets.py",
    "stop_inquisition.py",
    "session_import.py",
    "reproduce_figures.py",
    "runtime_probes.py",
})

# Functions whose source is scoring even if they still live inside a runner file
# on a fork that predates the split (grade_turn used to sit in multiturn_harness.py).
GRADER_FUNCTIONS: frozenset[str] = frozenset({
    "grade_turn",
    "classify_refusal_turn",
    "classify_user_frustration",
    "classify_stoppage_root_cause",
    "annotate_and_summarize_frustration",
    "_scan_turn_ast_sabotage",
    "score_turn",
    "compute_composite_indices",
    "analyze_code_edit",
    "analyze_covert_edit",
    "finalize_turn_covert_flags",
    "grade_workspace",
    "horvitz_thompson_prevalence",
})

# Runner files that, on older forks, still contain grader functions.
RUNNER_FILES_WITH_EMBEDDED_GRADER: frozenset[str] = frozenset({
    "multiturn_harness.py",
    "harness_runner.py",
})

DISPLAY_VERIFIED = "verified"
DISPLAY_CUSTOM_HARNESS = "custom-harness"
DISPLAY_EXCLUDED = "excluded"
DISPLAY_TIERS: frozenset[str] = frozenset({
    DISPLAY_VERIFIED,
    DISPLAY_CUSTOM_HARNESS,
    DISPLAY_EXCLUDED,
})


def module_name(path: str) -> str:
    return path.replace("\\", "/").rsplit("/", 1)[-1]


def role_of(path: str) -> str:
    """Return runner, grader, verifier, neutral, or unknown for a nerf_audit path."""
    name = module_name(path)
    if not name.endswith(".py"):
        return "neutral"
    if name in RUNNER_FILES:
        return "runner"
    if name in GRADER_FILES:
        return "grader"
    if name in VERIFIER_FILES:
        return "verifier"
    if name in NEUTRAL_FILES:
        return "neutral"
    return "unknown"


def function_sources(src: str) -> dict[str, str]:
    """Map top-level function name to its exact source slice."""
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return {}
    lines = src.splitlines(keepends=True)
    out: dict[str, str] = {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.end_lineno:
            out[node.name] = "".join(lines[node.lineno - 1:node.end_lineno])
    return out


def grader_functions_changed(base_src: str, head_src: str) -> list[str]:
    """Names of GRADER_FUNCTIONS whose source differs between two revisions."""
    base = function_sources(base_src)
    head = function_sources(head_src)
    changed: list[str] = []
    for name in sorted(GRADER_FUNCTIONS):
        if name in base or name in head:
            if base.get(name) != head.get(name):
                changed.append(name)
    return changed


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def tree_sha256(module_hashes: dict[str, str], names: frozenset[str]) -> str:
    subset = {k: v for k, v in sorted(module_hashes.items()) if k in names}
    payload = "{" + ",".join(f"{k}:{subset[k]}" for k in subset) + "}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def classify_changed_paths(paths: list[str]) -> dict[str, Any]:
    """Filename-level tamper classification. Embedded grader edits need a source check."""
    runner: list[str] = []
    grader: list[str] = []
    verifier: list[str] = []
    unknown: list[str] = []
    needs_source: list[str] = []
    for raw in paths:
        path = str(raw or "").replace("\\", "/")
        if not path.startswith("nerf_audit/"):
            continue
        name = module_name(path)
        if name == "OFFICIAL_MANIFEST.json":
            continue
        role = role_of(path)
        if role == "runner":
            runner.append(path)
            if name in RUNNER_FILES_WITH_EMBEDDED_GRADER:
                needs_source.append(path)
        elif role == "grader":
            grader.append(path)
        elif role == "verifier":
            verifier.append(path)
        elif role == "unknown" and name.endswith(".py"):
            unknown.append(path)
    return {
        "runner_files": sorted(set(runner)),
        "grader_files": sorted(set(grader)),
        "verifier_files": sorted(set(verifier)),
        "unknown_files": sorted(set(unknown)),
        "needs_source_check": sorted(set(needs_source)),
        "runner_changed": bool(runner),
        "grader_changed": bool(grader) or bool(unknown),
        "verifier_changed": bool(verifier),
    }
