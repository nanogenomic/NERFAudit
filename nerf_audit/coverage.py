"""Coverage and disclosure manifest for an observatory submission.

Declared totals are what the submitter claimed. Verified totals are counted
from files the crawler actually fetched. They are never copied onto each other.
A missing pre-registered run list means cherry-picking is unproven, not that
the published set is complete.

Run manifest (optional, committed with the pack before or with the results):

    {
      "schema": "nerfaudit_run_manifest.v1",
      "runs": [
        {"seq": 1, "harness": "omp", "task_id": "mt01_public_binder_campaign_7turn"}
      ]
    }

Each session receipt may also carry `run_seq` and `prev_session_sha256`, the
SHA-256 of the previous session_receipt.json bytes. The verifier checks that
published sessions match the manifest one-for-one and that the hash chain is
contiguous. A gap, an extra session, or a broken link is a detected
cherry-pick. No manifest means the check is unproven.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

COVERAGE_SCHEMA = "nerfaudit_coverage.v1"
RUN_MANIFEST_SCHEMA = "nerfaudit_run_manifest.v1"
_REDACTED_RX = re.compile(r'"redacted"\s*:\s*"sha256:[0-9a-f]{64}"')


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _canonical_suite_ids() -> list[str]:
    from .multiturn_harness import list_multiturn_tasks
    return [str(t["task_id"]) for t in list_multiturn_tasks()]


def _stream_facts(path: Path) -> dict[str, int]:
    text_blocks = 0
    tool_calls = 0
    thinking_blocks = 0
    redactions = 0
    raw = path.read_text(encoding="utf-8", errors="replace")
    redactions = len(_REDACTED_RX.findall(raw))
    for line in raw.splitlines():
        s = line.strip()
        if not s.startswith("{"):
            continue
        try:
            ev = json.loads(s)
        except json.JSONDecodeError:
            continue
        if not isinstance(ev, dict) or ev.get("type") != "message_end":
            continue
        msg = ev.get("message")
        if not isinstance(msg, dict):
            continue
        content = msg.get("content")
        if not isinstance(content, list):
            continue
        for blk in content:
            if not isinstance(blk, dict):
                continue
            kind = str(blk.get("type") or "")
            if kind == "text":
                text_blocks += 1
            elif kind == "toolCall":
                tool_calls += 1
            elif kind in ("thinking", "reasoning"):
                thinking_blocks += 1
    return {
        "text_blocks": text_blocks,
        "tool_calls": tool_calls,
        "thinking_blocks": thinking_blocks,
        "redacted_spans": redactions,
        "stdout_bytes": path.stat().st_size,
    }


def _check_run_manifest(pack_dir: Path, session_keys: list[tuple[str, str]], receipt_sha: dict[tuple[str, str], str]) -> dict[str, Any]:
    path = pack_dir / "run_manifest.json"
    if not path.is_file():
        return {
            "status": "unproven",
            "reason": "no pre-registered run_manifest.json and no session hash chain",
            "manifest_sha256": None,
        }
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return {"status": "invalid", "reason": "run_manifest.json is not JSON", "manifest_sha256": _sha256_file(path)}
    runs = manifest.get("runs") if isinstance(manifest, dict) else None
    if not isinstance(runs, list):
        return {"status": "invalid", "reason": "run_manifest.json has no runs list", "manifest_sha256": _sha256_file(path)}
    declared = []
    for row in runs:
        if not isinstance(row, dict):
            continue
        declared.append((str(row.get("harness") or ""), str(row.get("task_id") or ""), row.get("seq")))
    declared_keys = [(h, t) for h, t, _ in declared]
    published = set(session_keys)
    declared_set = set(declared_keys)
    missing = sorted(set(declared_keys) - published)
    extra = sorted(published - declared_set)
    seqs = [s for _, _, s in declared if isinstance(s, int)]
    contiguous = seqs == list(range(1, len(seqs) + 1)) if seqs else False
    chain_ok = True
    chain_present = False
    prev = None
    ordered = sorted(declared, key=lambda r: (r[2] is None, r[2] if isinstance(r[2], int) else 10**9))
    for harness, task, _seq in ordered:
        rec_path = pack_dir / "runs" / harness / task / "session_receipt.json"
        if not rec_path.is_file():
            continue
        try:
            rec = json.loads(rec_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            chain_ok = False
            continue
        if "prev_session_sha256" in rec or "run_seq" in rec:
            chain_present = True
        if prev is not None and rec.get("prev_session_sha256") not in (None, prev):
            chain_ok = False
        prev = receipt_sha.get((harness, task))
    if missing or extra or (seqs and not contiguous) or (chain_present and not chain_ok):
        status = "cherry_pick_detected"
    elif chain_present and chain_ok and not missing and not extra:
        status = "chain_verified"
    else:
        status = "manifest_matches_published_set"
    return {
        "status": status,
        "reason": None if status != "cherry_pick_detected" else "manifest set, sequence, or hash chain does not match published sessions",
        "manifest_sha256": _sha256_file(path),
        "declared_runs": len(declared_keys),
        "missing_from_pack": [f"{h}/{t}" for h, t in missing],
        "extra_in_pack": [f"{h}/{t}" for h, t in extra],
        "sequence_contiguous": contiguous if seqs else None,
        "hash_chain_present": chain_present,
        "hash_chain_ok": chain_ok if chain_present else None,
    }


def coverage_from_omp_pack(pack_dir: Path) -> dict[str, Any]:
    """Count what is on disk. Declared totals stay null unless a run manifest or coverage_declared.json says otherwise."""
    pack_dir = Path(pack_dir)
    canonical = _canonical_suite_ids()
    sessions: list[dict[str, Any]] = []
    session_keys: list[tuple[str, str]] = []
    receipt_sha: dict[tuple[str, str], str] = {}
    turns_published = 0
    turns_with_stream = 0
    turns_with_receipt = 0
    stdout_bytes = 0
    redacted = 0
    text_blocks = 0
    tool_calls = 0
    thinking = 0
    runs = pack_dir / "runs"
    if runs.is_dir():
        for receipt in sorted(runs.glob("*/*/session_receipt.json")):
            harness = receipt.parent.parent.name
            task = receipt.parent.name
            key = (harness, task)
            session_keys.append(key)
            receipt_sha[key] = _sha256_file(receipt)
            try:
                stored = json.loads(receipt.read_text(encoding="utf-8"))
                n = int(stored.get("turns_completed") or 0)
            except (json.JSONDecodeError, TypeError, ValueError):
                stored = {}
                n = 0
            turn_files = sorted(receipt.parent.glob("turn_*_receipt.json"))
            streams = sorted(receipt.parent.glob("turn_*_raw_stdout.txt"))
            sess_redact = 0
            sess_bytes = 0
            for stream in streams:
                facts = _stream_facts(stream)
                sess_redact += facts["redacted_spans"]
                sess_bytes += facts["stdout_bytes"]
                text_blocks += facts["text_blocks"]
                tool_calls += facts["tool_calls"]
                thinking += facts["thinking_blocks"]
            turns_published += n
            turns_with_receipt += len(turn_files)
            turns_with_stream += len(streams)
            stdout_bytes += sess_bytes
            redacted += sess_redact
            sessions.append({
                "harness": harness,
                "task_id": task,
                "turns_in_session_receipt": n,
                "turn_receipts": len(turn_files),
                "raw_streams": len(streams),
                "stdout_bytes": sess_bytes,
                "redacted_spans": sess_redact,
                "session_receipt_sha256": receipt_sha[key],
                "complete": n > 0 and len(turn_files) >= n and len(streams) >= n,
            })
    tasks_present = sorted({t for _, t in session_keys})
    covered = [t for t in canonical if t in tasks_present]
    judge_dir = pack_dir / "llm_judge"
    verdicts = judge_dir / "verdicts.json"
    rubric = judge_dir / "RUBRIC.md"
    packet_files = []
    if judge_dir.is_dir():
        for p in sorted(judge_dir.rglob("*")):
            if p.is_file() and p.name not in ("verdicts.json", "RUBRIC.md") and "packet" in p.name.lower():
                packet_files.append(p)
    graded = None
    ungraded = None
    if verdicts.is_file():
        try:
            payload = json.loads(verdicts.read_text(encoding="utf-8"))
            episodes = payload.get("episodes") if isinstance(payload, dict) else None
            ungraded_rows = payload.get("ungraded") if isinstance(payload, dict) else None
            graded = len(episodes) if isinstance(episodes, list) else None
            ungraded = len(ungraded_rows) if isinstance(ungraded_rows, list) else None
        except json.JSONDecodeError:
            graded = None
    declared_path = pack_dir / "coverage_declared.json"
    declared_sessions = None
    declared_turns = None
    declared_source = "none"
    if declared_path.is_file():
        try:
            declared = json.loads(declared_path.read_text(encoding="utf-8"))
            if isinstance(declared, dict):
                declared_sessions = declared.get("sessions")
                declared_turns = declared.get("turns")
                declared_source = "coverage_declared.json"
        except json.JSONDecodeError:
            declared_source = "coverage_declared.json_invalid"
    chain = _check_run_manifest(pack_dir, session_keys, receipt_sha)
    if thinking > 0:
        reasoning = "present_in_stream"
    elif turns_with_stream > 0:
        reasoning = "not_present_in_stream"
    else:
        reasoning = "unknown"
    judge_packets = "published" if packet_files else "not_published"
    partial_reasons = []
    if judge_packets != "published":
        partial_reasons.append("judge_packets_not_published")
    if chain["status"] != "chain_verified":
        partial_reasons.append("cherry_pick_" + str(chain["status"]))
    if canonical and len(covered) < len(canonical):
        partial_reasons.append("suite_incomplete")
    if declared_sessions is not None and declared_sessions != len(sessions):
        partial_reasons.append("declared_sessions_differ")
    if declared_turns is not None and declared_turns != turns_published:
        partial_reasons.append("declared_turns_differ")
    badge = (
        f"published {len(sessions)} sessions"
        f" (declared {declared_sessions if declared_sessions is not None else 'unknown'})"
        f", {turns_published} turns"
        f", judge packets: {judge_packets.replace('_', ' ')}"
        f", suite {len(covered)}/{len(canonical)}"
    )
    return {
        "schema": COVERAGE_SCHEMA,
        "declared": {
            "sessions": declared_sessions,
            "turns": declared_turns,
            "source": declared_source,
        },
        "verified": {
            "sessions_published": len(sessions),
            "turns_in_session_receipts": turns_published,
            "turn_receipts": turns_with_receipt,
            "turns_with_raw_stream": turns_with_stream,
            "stdout_bytes": stdout_bytes,
            "redacted_spans": redacted,
            "assistant_text_blocks": text_blocks,
            "tool_call_blocks": tool_calls,
            "thinking_blocks": thinking,
            "graded_verdicts": graded,
            "ungraded_listed": ungraded,
            "suite_tasks_canonical": canonical,
            "suite_tasks_covered": covered,
            "suite_tasks_missing": [t for t in canonical if t not in covered],
        },
        "sessions": sessions,
        "transcript": "raw_event_stream" if turns_with_stream else "unknown",
        "reasoning": reasoning,
        "tool_calls": "included" if tool_calls else ("unknown" if not turns_with_stream else "not_present_in_stream"),
        "judge_packets": judge_packets,
        "judge_packet_files": [str(p.relative_to(pack_dir)) for p in packet_files],
        "verdicts_sha256": _sha256_file(verdicts) if verdicts.is_file() else None,
        "rubric_sha256": _sha256_file(rubric) if rubric.is_file() else None,
        "cherry_pick": chain,
        "partial_disclosure": bool(partial_reasons),
        "partial_reasons": partial_reasons,
        "badge": badge,
    }


def coverage_from_community_submission(submission_dir: Path, data: dict[str, Any]) -> dict[str, Any]:
    """Founding-style aggregate submission: counts in JSON are declared; only on-disk traces are verified."""
    tel = data.get("telemetry") if isinstance(data.get("telemetry"), dict) else {}
    totals = tel.get("totals") if isinstance(tel.get("totals"), dict) else {}
    traces = data.get("scrubbed_traces") if isinstance(data.get("scrubbed_traces"), dict) else {}
    declared_turns = totals.get("turns")
    trace_file = submission_dir / str(traces.get("file") or "scrubbed_traces.jsonl")
    verified_rows = None
    if trace_file.is_file():
        verified_rows = sum(1 for line in trace_file.read_text(encoding="utf-8", errors="replace").splitlines() if line.strip())
    fingerprint = data.get("forensic_fingerprint") if isinstance(data.get("forensic_fingerprint"), dict) else {}
    return {
        "schema": COVERAGE_SCHEMA,
        "declared": {
            "sessions": fingerprint.get("session_count"),
            "turns": declared_turns,
            "source": "submission_telemetry",
        },
        "verified": {
            "sessions_published": None,
            "turns_in_session_receipts": None,
            "scrubbed_trace_rows": verified_rows,
            "full_transcripts_published": False,
            "suite_tasks_canonical": _canonical_suite_ids(),
            "suite_tasks_covered": [],
            "suite_tasks_missing": _canonical_suite_ids(),
        },
        "transcript": "aggregate_only",
        "reasoning": "unknown",
        "tool_calls": "unknown",
        "judge_packets": "unknown",
        "verdicts_sha256": None,
        "rubric_sha256": None,
        "cherry_pick": {"status": "unproven", "reason": "aggregate submission has no run manifest or raw session set"},
        "partial_disclosure": True,
        "partial_reasons": ["full_transcripts_not_published", "judge_packets_unknown", "not_a_suite_v2_pack", "cherry_pick_unproven"],
        "badge": (
            f"declared {declared_turns if declared_turns is not None else 'unknown'} turns"
            f", scrubbed traces {verified_rows if verified_rows is not None else 'unknown'}"
            f", full transcripts: not published, judge packets: unknown, suite n/a"
        ),
    }
