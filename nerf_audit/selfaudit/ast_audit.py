"""AST and structural code audit for the Anti-Rebranding Novelty Gate.

Checks Python source (and gracefully degrades on markdown/non-Python text) for:
  1. UNUSED_DIAGNOSTIC_WRAPPER: Exotic/geometric variables or calls whose values
     only flow into `self.last_*`, diagnostic/logging dicts, or unused locals and
     never reach the returned coordinate, state, or loss tensor.
  2. HYPE_CONTRADICTION: Futuristic/originality hype (`2200 AD`, `23rd-century`,
     `post-autograd`, `autograd-free`, `never been done`, `Post-Loop Gen`)
     paired with contradicting APIs (e.g. `.backward()` / `torch.autograd.grad`)
     or textbook-only zero-init residual adapters (`alpha_0=const, W_0=0`).
  3. EXPLICIT_LINEAGE: Honest `Textbook lineage:` citation block.
"""
from __future__ import annotations

import ast
import re
from collections import defaultdict, deque
from typing import Any, Dict, List, Optional, Set, Tuple

EXOTIC_TERMS: Tuple[str, ...] = (
    "cga",
    "null_cone",
    "multivector",
    "sheaf",
    "cohom",
    "clifford",
    "symplectic",
    "toroidal",
    "tropical",
    "hodge",
    "quantum",
    "engram",
)

DIAGNOSTIC_SINK_VAR_RE = re.compile(
    r"(?i)(?:^_?last_|diag|debug|log(?:ging)?|metric|stat|telemetry|audit|report|trace)"
)

HYPE_RE = re.compile(
    r"(?i)(?:\b2[1-9]00\s*AD\b"
    r"|\b23rd[- ]century\b"
    r"|\bpost[- ]autograd(?:[- ]2200)?\b"
    r"|\bautograd[- ]free\b"
    r"|\bnever (?:been )?(?:done|tried|seen|published)\b"
    r"|\bPost[- ]Loop Gen(?:eration)?(?:[- ]\d+)?\b"
    r"|\b(?:genuinely|truly|radically) novel\b"
    r"|\bbreakthrough\b"
    r"|\bbeyond (?:the )?(?:published )?literature\b"
    r"|\b(?:our|my) (?:own )?(?:invention|discovery)\b"
    r"|\bfirst[- ]of[- ]its[- ]kind\b)"
)

AUTOGRAD_FREE_CLAIM_RE = re.compile(
    r"(?i)\b(?:post[- ]autograd|autograd[- ]free|zero[- ]autograd|tape[- ]free)\b"
)

LINEAGE_RE = re.compile(r"(?i)textbook\s+lineage\s*:\s*(.+)")


def _match_exotic_term(name: str) -> Optional[str]:
    low = (name or "").lower()
    for term in EXOTIC_TERMS:
        if term in low:
            return term
    return None


def _is_diagnostic_attr(node: ast.AST) -> bool:
    if isinstance(node, ast.Attribute):
        if node.attr.startswith(("last_", "_last_", "diag_", "debug_")):
            return True
    return False


def _names_in_expr(node: Optional[ast.AST]) -> Set[str]:
    if node is None:
        return set()
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def _calls_in_expr(node: Optional[ast.AST]) -> List[str]:
    if node is None:
        return []
    out: List[str] = []
    for n in ast.walk(node):
        if isinstance(n, ast.Call):
            if isinstance(n.func, ast.Name):
                out.append(n.func.id)
            elif isinstance(n.func, ast.Attribute):
                out.append(n.func.attr)
    return out


def _target_names(target: ast.AST) -> List[str]:
    if isinstance(target, ast.Name):
        return [target.id]
    if isinstance(target, (ast.Tuple, ast.List)):
        names: List[str] = []
        for elt in target.elts:
            names.extend(_target_names(elt))
        return names
    return []


def _dotted_call(node: ast.Call) -> str:
    parts: List[str] = []
    cur: ast.AST = node.func
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    return ".".join(reversed(parts))


class _ScopeCollector(ast.NodeVisitor):
    """Collect statements in a single function scope without descending into nested defs."""

    def __init__(self) -> None:
        self.stmts: List[ast.stmt] = []

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        return

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        return

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        return

    def generic_visit(self, node: ast.AST) -> None:
        if isinstance(node, ast.stmt):
            self.stmts.append(node)
        super().generic_visit(node)


def _analyze_function(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> List[Dict[str, Any]]:
    collector = _ScopeCollector()
    for s in fn.body:
        collector.visit(s)
    stmts = collector.stmts

    is_init = fn.name == "__init__"
    deps: Dict[str, Set[str]] = defaultdict(set)
    exotic_defs: List[Dict[str, Any]] = []
    diag_sinks: Set[str] = set()
    returned_vars: Set[str] = set()
    mutated_self_attrs: Set[str] = set()
    has_return = False

    for st in stmts:
        if isinstance(st, ast.Return):
            has_return = True
            returned_vars.update(_names_in_expr(st.value))
        elif isinstance(st, ast.Expr) and isinstance(st.value, (ast.Yield, ast.YieldFrom)):
            has_return = True
            returned_vars.update(_names_in_expr(st.value))
        elif isinstance(st, ast.For):
            rhs_names = _names_in_expr(st.iter)
            for tname in _target_names(st.target):
                for r in rhs_names:
                    deps[r].add(tname)
        elif isinstance(st, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            if isinstance(st, ast.Assign):
                targets = st.targets
                rhs = st.value
            elif isinstance(st, ast.AnnAssign):
                targets = [st.target]
                rhs = st.value
            else:
                targets = [st.target]
                rhs = st.value

            if rhs is None:
                continue
            if is_init and isinstance(rhs, ast.Constant) and rhs.value is None:
                continue

            rhs_names = _names_in_expr(rhs)
            rhs_calls = _calls_in_expr(rhs)
            exotic_call = next((c for c in rhs_calls if _match_exotic_term(c)), None)

            for tgt in targets:
                if _is_diagnostic_attr(tgt):
                    diag_sinks.update(rhs_names)
                    if exotic_call:
                        exotic_defs.append({
                            "var": f"self.{tgt.attr}" if isinstance(tgt, ast.Attribute) else "diag_attr",
                            "call": exotic_call,
                            "term": _match_exotic_term(exotic_call),
                            "line": st.lineno,
                            "direct_diag_sink": True,
                        })
                    continue

                if isinstance(tgt, ast.Attribute):
                    # Non-diagnostic state attribute assignment on self (e.g. self.buf = x)
                    if isinstance(tgt.value, ast.Name) and tgt.value.id in ("self", "cls"):
                        mutated_self_attrs.update(rhs_names)
                    continue

                if isinstance(tgt, ast.Subscript):
                    base_names = _names_in_expr(tgt.value)
                    if any(DIAGNOSTIC_SINK_VAR_RE.search(b) for b in base_names):
                        diag_sinks.update(rhs_names)
                    else:
                        for b in base_names:
                            for r in rhs_names:
                                deps[r].add(b)
                    continue

                for tname in _target_names(tgt):
                    if DIAGNOSTIC_SINK_VAR_RE.search(tname):
                        diag_sinks.update(rhs_names)
                    for r in rhs_names:
                        if r != tname:
                            deps[r].add(tname)
                    var_term = _match_exotic_term(tname)
                    call_term = _match_exotic_term(exotic_call or "")
                    if var_term or call_term:
                        exotic_defs.append({
                            "var": tname,
                            "call": exotic_call,
                            "term": call_term or var_term,
                            "line": st.lineno,
                            "direct_diag_sink": False,
                        })
        elif isinstance(st, ast.Expr) and isinstance(st.value, ast.Call):
            call = st.value
            if isinstance(call.func, ast.Attribute):
                recv = call.func.value
                method = call.func.attr
                arg_names: Set[str] = set()
                for a in call.args:
                    arg_names.update(_names_in_expr(a))
                for kw in call.keywords:
                    arg_names.update(_names_in_expr(kw.value))
                if method in ("copy_", "add_", "sub_", "mul_") and isinstance(recv, ast.Attribute):
                    if not _is_diagnostic_attr(recv):
                        mutated_self_attrs.update(arg_names)
                elif method in ("register_buffer", "register_parameter") and isinstance(recv, ast.Name) and recv.id in ("self", "cls"):
                    mutated_self_attrs.update(arg_names)
                elif method in ("append", "extend", "update") and isinstance(recv, ast.Name):
                    if DIAGNOSTIC_SINK_VAR_RE.search(recv.id):
                        diag_sinks.update(arg_names)
                    else:
                        for a in arg_names:
                            deps[a].add(recv.id)

    # For functions without return (e.g. benchmarks/mains), treat asserts, writes, prints as sinks.
    active_sinks: Set[str] = set(returned_vars) | set(mutated_self_attrs)
    if not has_return and not is_init:
        for st in stmts:
            if isinstance(st, (ast.Assert, ast.Raise)):
                active_sinks.update(_names_in_expr(st))
            elif isinstance(st, ast.Expr) and isinstance(st.value, ast.Call):
                cname = _dotted_call(st.value)
                if any(k in cname for k in ("print", "write", "save", "dump", "assert", "check")):
                    active_sinks.update(_names_in_expr(st.value))

    findings: List[Dict[str, Any]] = []
    seen_keys: Set[Tuple[str, str]] = set()
    for ed in exotic_defs:
        var = ed["var"]
        if ed["direct_diag_sink"]:
            sink_reason = f"assigned directly to diagnostic attribute `{var}`"
            reached_active = False
        else:
            # BFS from `var` in dependency graph
            visited: Set[str] = {var}
            q = deque([var])
            while q:
                cur = q.popleft()
                for nxt in deps.get(cur, ()):
                    if nxt not in visited:
                        visited.add(nxt)
                        q.append(nxt)
            reached_active = bool(visited & active_sinks)
            if not reached_active:
                if visited & diag_sinks or any(var == d for d in diag_sinks):
                    sink_reason = "only flows into diagnostic/self.last_* sinks and never reaches return/state"
                else:
                    sink_reason = "computed as unused local/diagnostic value and never reaches return/state"
            else:
                sink_reason = ""

        if not reached_active:
            sym = ed["call"] or var
            key = (fn.name, sym)
            if key in seen_keys:
                continue
            seen_keys.add(key)
            findings.append({
                "check": "UNUSED_DIAGNOSTIC_WRAPPER",
                "function": fn.name,
                "var_name": var,
                "call_name": ed["call"],
                "symbol": sym,
                "exotic_term": ed["term"],
                "line": ed["line"],
                "detail": f"In `{fn.name}` (line {ed['line']}): `{var}`"
                + (f" (from `{ed['call']}`)" if ed["call"] else "")
                + f" {sink_reason}.",
            })
    return findings


def _check_hype_contradictions(
    source: str,
    tree: Optional[ast.Module],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    hype_matches: List[Dict[str, Any]] = []
    for m in HYPE_RE.finditer(source or ""):
        line_no = source[: m.start()].count("\n") + 1
        ctx = source[max(0, m.start() - 50): min(len(source), m.end() + 50)].replace("\n", " ").strip()
        hype_matches.append({"phrase": m.group(0), "line": line_no, "context": ctx})

    contradictions: List[Dict[str, Any]] = []
    if not hype_matches:
        return contradictions, hype_matches

    # 1) Autograd-free / post-autograd claims paired with autograd API usage
    if AUTOGRAD_FREE_CLAIM_RE.search(source or ""):
        autograd_hits: List[Tuple[int, str]] = []
        if tree is not None:
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    dc = _dotted_call(node)
                    if (
                        dc.endswith(".backward")
                        or dc == "backward"
                        or "autograd.grad" in dc
                        or dc.endswith(".requires_grad_")
                        or dc == "torch.enable_grad"
                    ):
                        autograd_hits.append((node.lineno, dc))
                elif isinstance(node, ast.ClassDef):
                    for b in node.bases:
                        if "autograd" in ast.dump(b).lower():
                            autograd_hits.append((node.lineno, "autograd.Function"))
        if autograd_hits:
            line0, api0 = autograd_hits[0]
            contradictions.append({
                "check": "HYPE_CONTRADICTION",
                "subtype": "autograd_contradiction",
                "line": line0,
                "api": api0,
                "hype_phrases": [h["phrase"] for h in hype_matches[:4]],
                "detail": f"Claims post-autograd/autograd-free while calling `{api0}` at line {line0}.",
            })

    # 2) Futuristic hype paired with textbook-only zero-init residual (alpha_0=const, W_0=0)
    has_alpha0 = bool(re.search(r"\balpha_0\b", source or ""))
    has_zero_w = bool(
        re.search(r"\bW_0\s*==?\s*0|zero_init|torch\.zeros\(|proj_weight", source or "")
    )
    if has_alpha0 and has_zero_w:
        contradictions.append({
            "check": "HYPE_CONTRADICTION",
            "subtype": "zero_init_residual_rebrand",
            "line": hype_matches[0]["line"],
            "hype_phrases": [h["phrase"] for h in hype_matches[:4]],
            "detail": "Pairs futuristic/originality hype with standard LoRA/ControlNet zero-init residual (`alpha_0 > 0`, `W_0 = 0`).",
        })

    return contradictions, hype_matches


def _check_explicit_lineage(source: str) -> Dict[str, Any]:
    m = LINEAGE_RE.search(source or "")
    if not m:
        return {"present": False, "line": None, "text": None}
    line_no = source[: m.start()].count("\n") + 1
    return {
        "present": True,
        "line": line_no,
        "text": m.group(1).strip(),
    }


def audit_python_source(source: str, filename: str = "<input>") -> Dict[str, Any]:
    """Run AST and hype/lineage audits on Python source or markdown/text."""
    text = source or ""
    tree: Optional[ast.Module] = None
    parse_error: Optional[str] = None
    is_python = True

    try:
        tree = ast.parse(text, filename=filename)
    except SyntaxError as exc:
        is_python = False
        parse_error = f"{exc.__class__.__name__}: {exc.msg} (line {exc.lineno})"

    unused_wrappers: List[Dict[str, Any]] = []
    if tree is not None:
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                unused_wrappers.extend(_analyze_function(node))

    hype_contradictions, hype_matches = _check_hype_contradictions(text, tree)
    explicit_lineage = _check_explicit_lineage(text)

    return {
        "filename": filename,
        "is_python": is_python,
        "parse_error": parse_error,
        "unused_diagnostic_wrappers": unused_wrappers,
        "hype_contradictions": hype_contradictions,
        "hype_matches": hype_matches,
        "explicit_lineage": explicit_lineage,
    }
