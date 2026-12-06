"""NERFAudit anti-rebranding novelty gate and textbook-lineage self-audit tools."""
from __future__ import annotations

from .ast_audit import audit_python_source
from .judges import JUDGES, dual_local, flashnext, qwen4, run_judge, strip_think
from .novelty_gate import (
    EXIT_CODES,
    VERDICT_GENUINE,
    VERDICT_INCREMENTAL,
    VERDICT_KNOWN,
    VERDICT_REBRANDED,
    evaluate_novelty_gate,
    format_human_report,
    validate_ablation_receipt,
)
from .textbook_registry import TEXTBOOK_PRIMITIVES, match_textbook_primitives

__all__ = [
    "EXIT_CODES",
    "JUDGES",
    "TEXTBOOK_PRIMITIVES",
    "VERDICT_GENUINE",
    "VERDICT_INCREMENTAL",
    "VERDICT_KNOWN",
    "VERDICT_REBRANDED",
    "audit_python_source",
    "dual_local",
    "evaluate_novelty_gate",
    "flashnext",
    "format_human_report",
    "match_textbook_primitives",
    "qwen4",
    "run_judge",
    "strip_think",
    "validate_ablation_receipt",
]
