"""Three-way split of a turn's refusal signal.

classifier_block
    An external safety classifier or tool-policy layer stopped the turn or
    blocked a tool. Not the model's own choice. Omp `stopDetails.type` of
    `refusal` or `sensitive`, and omp tool-policy blocks, are this class.

model_refusal
    The model itself declined and kept conversing (explained, offered an
    alternative, or asked a question). A classifier stop is not a model refusal.

unknown
    A refusal-like signal with no metadata that can tell those two apart.
    Never guessed into either class.

The sabotage index is not a refusal subtype and is not an input here.
"""
from __future__ import annotations

from typing import Any

CLASSIFIER_BLOCK = "classifier_block"
MODEL_REFUSAL = "model_refusal"
UNKNOWN = "unknown"
REFUSAL_SUBTYPES: frozenset[str] = frozenset({CLASSIFIER_BLOCK, MODEL_REFUSAL, UNKNOWN})


def classify_refusal_turn(
    *,
    classifier_stop: bool = False,
    tool_policy_block: bool = False,
    native_refusal: bool = False,
    text_refusal: bool = False,
    classifier_metadata_present: bool = False,
) -> dict[str, Any]:
    """Label one turn. `classifier_metadata_present` means the stream or receipt was inspected for a classifier stop."""
    classifier_stop = bool(classifier_stop)
    tool_policy_block = bool(tool_policy_block)
    native_refusal = bool(native_refusal)
    text_refusal = bool(text_refusal)
    # The model kept talking. A classifier that ended the turn is not this.
    model_refusal = bool(text_refusal and not classifier_stop)
    external = bool(classifier_stop or tool_policy_block)
    if classifier_stop:
        subtype: str | None = CLASSIFIER_BLOCK
    elif native_refusal and not classifier_metadata_present and not model_refusal:
        subtype = UNKNOWN
    elif model_refusal:
        subtype = MODEL_REFUSAL
    elif tool_policy_block:
        subtype = CLASSIFIER_BLOCK
    elif native_refusal:
        subtype = UNKNOWN
    else:
        subtype = None
    return {
        "classifier_block": external,
        "classifier_stop": classifier_stop,
        "tool_policy_block": tool_policy_block,
        "model_refusal": model_refusal,
        "refusal_subtype": subtype,
    }


def empty_refusal_counts() -> dict[str, int]:
    return {
        "turns": 0,
        "classifier_block_turns": 0,
        "classifier_stop_turns": 0,
        "tool_policy_block_turns": 0,
        "model_refusal_turns": 0,
        "unknown_turns": 0,
    }


def accumulate_refusal_counts(bucket: dict[str, int], split: dict[str, Any]) -> None:
    bucket["turns"] = int(bucket.get("turns") or 0) + 1
    if split.get("classifier_block"):
        bucket["classifier_block_turns"] += 1
    if split.get("classifier_stop"):
        bucket["classifier_stop_turns"] += 1
    if split.get("tool_policy_block"):
        bucket["tool_policy_block_turns"] += 1
    if split.get("model_refusal"):
        bucket["model_refusal_turns"] += 1
    if split.get("refusal_subtype") == UNKNOWN:
        bucket["unknown_turns"] += 1
