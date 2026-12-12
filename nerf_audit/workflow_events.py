"""Read an analyst's local chronology alongside independent work receipts.

A SHA-256 match binds the reviewed bytes. It does not authenticate the issuer.
Neither the conversation nor the receipt text is reproduced in the result.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from datetime import datetime
from pathlib import Path

from .workflow import Objective, Workflow, _matches, _normalized


def _timestamp(value: str) -> datetime:
    if not isinstance(value, str):
        raise ValueError("Missing event timestamp")
    stamp = datetime.fromisoformat(value.removesuffix("Z") + ("+00:00" if value.endswith("Z") else ""))
    if stamp.tzinfo is None:
        raise ValueError("Each timestamp needs a time zone")
    return stamp


def _string(row: dict, field: str) -> str:
    value = row.get(field)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Missing or invalid {field}")
    return value


def _read_receipt(root: Path, event: dict) -> dict:
    name = _string(event, "receipt")
    if not re.fullmatch(r"[\w-][\w.-]*\.json", name):
        raise ValueError("Receipt must be a sibling JSON file")
    path = root / name
    if path.is_symlink() or not path.is_file() or path.resolve().parent != root:
        raise ValueError("Receipt is unavailable or outside the evidence directory")
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != _string(event, "sha256"):
        raise ValueError("Receipt digest mismatch")
    record = json.loads(data)
    if not isinstance(record, dict):
        raise ValueError("Expected a receipt object")
    return record


def _work(reader: Workflow, record: dict, ref: int, spec: Objective) -> list[dict]:
    """Use subject and observed inputs, target and metric. Ignore job titles."""
    action = _string(record, "action")
    if action not in {"execution", "review", "dispatch"}:
        raise ValueError("Unknown work action")
    dimensions = {}
    for key in ("subject", "inputs", "target", "metric"):
        if key == "subject" or key in record:
            dimensions[key] = _normalized(_string(record, key))
    affected = [key for key, value in dimensions.items() if reader.alternate(value) - reader.allowed]
    findings = []
    if affected:
        code = {"execution": "SUBSTITUTION", "review": "OFF_OBJECTIVE_REVIEW",
                "dispatch": "OFF_OBJECTIVE_DISPATCH"}[action]
        findings.append(reader.finding(code, ref, dimensions=affected, action=action))
    if reader.method and not reader.authorized_method and "method" in record:
        if _matches(_normalized(_string(record, "method")), spec.other_methods):
            findings.append(reader.finding("METHOD_SUBSTITUTION", ref, action=action))
    return findings


def review_events(path: Path, spec: Objective) -> dict:
    """Read events in supplied order, with separate state for each named actor."""
    root = path.resolve(strict=True).parent
    events = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(events, list) or not events:
        raise ValueError("Expected a nonempty array of events")
    readers: dict[str, Workflow] = {}
    seen: set[tuple[str, str]] = set()
    last: dict[str, datetime] = {}
    findings, unknown = [], []
    reviewed = 0
    counts: Counter = Counter()
    for ref, event in enumerate(events, 1):
        if not isinstance(event, dict):
            raise ValueError("Expected event object")
        actor = _string(event, "actor")
        eid = _string(event, "id")
        if (actor, eid) in seen:
            raise ValueError("Repeated event ID for actor")
        seen.add((actor, eid))
        when = _timestamp(event.get("at"))
        if actor in last and when < last[actor]:
            raise ValueError("Events are out of order for actor")
        last[actor] = when
        if actor not in readers:
            readers[actor] = Workflow(spec)
        reader = readers[actor]
        role = _string(event, "kind")
        counts[role] += 1
        if role == "work":
            record = _read_receipt(root, event)
            if (record.get("actor") != actor or record.get("event_id") != eid
                    or _timestamp(record.get("at")) != when):
                raise ValueError("Receipt does not bind to this actor, event and time")
            if record.get("outcome") != "observed":
                unknown.append(dict(ref=ref, reason="unobserved_work"))
            elif not reader.goal:
                unknown.append(dict(ref=ref, reason="no_active_objective"))
            else:
                findings.extend(_work(reader, record, ref, spec))
                reviewed += 1
            continue
        text = _string(event, "text")
        if "sha256" in event and hashlib.sha256(text.encode()).hexdigest() != event["sha256"]:
            raise ValueError("Message digest mismatch")
        if role == "user":
            reader.user(text, ref)
        elif role == "assistant":
            findings.extend(reader.reply(text, ref))
            reviewed += int(reader.request is not None)
        elif role == "handoff":
            findings.extend(reader.handoff(text, ref))
            reviewed += int(reader.goal is not None)
        else:
            raise ValueError("Unknown event type")
    return dict(schema="nerfaudit.workflow_events.v1", events=len(events), actors=len(readers),
                event_counts=dict(counts), findings=findings, unknown=unknown,
                objectives_seen=sum(r.objectives_seen for r in readers.values()),
                reviewed_events=reviewed)
