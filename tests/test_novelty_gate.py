from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from nerf_audit.cli import main as cli_main
from nerf_audit.selfaudit import ast_audit, judges, novelty_gate, textbook_registry


def test_registry_schema_and_size() -> None:
    assert len(textbook_registry.TEXTBOOK_PRIMITIVES) >= 40
    required_keys = {
        "id",
        "canonical_name",
        "citation",
        "year",
        "domain",
        "code_patterns",
        "prose_aliases",
        "search_seeds",
        "required_stripped_baseline",
    }
    seen_ids = set()
    for entry in textbook_registry.TEXTBOOK_PRIMITIVES:
        assert required_keys.issubset(entry.keys())
        assert entry["id"] not in seen_ids
        seen_ids.add(entry["id"])
        assert entry["search_seeds"]


def test_rebranded_unused_diagnostic_wrappers_and_primitives() -> None:
    src = '''"""Revolutionary breakthrough manifold contact solver."""
import torch

def manifold_tensor_lift(x):
    ones = torch.ones_like(x[..., :1])
    return torch.cat([x, 0.5 * x, ones], dim=-1)

def multivector_field(x):
    return x * 2.0

class GeometricSolver:
    def __init__(self, r_min=2.0, bond_len=1.5):
        self.r_min = r_min
        self.bond_len = bond_len
        self.last_manifold = None

    def step(self, dist_mat, x, v):
        # Diagnostic wrapper computed only for telemetry, never used in return value
        mf_val = manifold_tensor_lift(x)
        mv_val = multivector_field(mf_val)
        self.last_manifold = mv_val

        # Floyd-Warshall min-plus closure + Moreau proximal + RATTLE bond projection
        closed = floyd_warshall_closure(dist_mat)
        prox = proximal_step(self.r_min, closed)
        corr = rattle_project(v, self.bond_len)
        return x - 0.1 * prox.mean() - corr
'''
    res = novelty_gate.evaluate_novelty_gate(src, filename="synthetic_wrapper.py", judge="none")
    assert res["verdict"] == "REBRANDED_EXISTING"
    assert res["exit_code"] == 2

    unused_calls = {u["call_name"] for u in res["ast_audit"]["unused_diagnostic_wrappers"]}
    assert "manifold_tensor_lift" in unused_calls
    assert "multivector_field" in unused_calls

    matched_ids = {m["id"] for m in res["matched_primitives"]}
    assert {
        "floyd_warshall_tropical_closure",
        "moreau_yosida_proximal",
        "rattle_shake_constraints",
    }.issubset(matched_ids)


def test_catches_primitives_and_zero_init_hype() -> None:
    src = '''"""Breakthrough novel coordinate decoder with zero-init residual adapter."""
import torch

class ZeroInitAdapter:
    def __init__(self):
        self.lora_alpha = 0.5
        self.w0 = torch.zeros((4, 4))
        self.pka = 6.5

    def pade_approx_step(self, z):
        return (1.0 + 0.5 * z) / (1.0 - 0.5 * z)

    def henderson_hasselbalch_charge(self, ph):
        return 1.0 / (1.0 + 10.0 ** (ph - self.pka))

    def geometry_check(self, d):
        # Engh-Huber backbone constants & Cayley-Menger volume
        ref = (1.458, 1.525, 1.231)
        return self.simplex_volume(d) + sum(ref)

    def simplex_volume(self, m):
        return m.sum()
'''
    res = novelty_gate.evaluate_novelty_gate(src, filename="synthetic_zero_init.py", judge="none")
    matched_ids = {m["id"] for m in res["matched_primitives"]}
    assert {
        "lora_controlnet_zero_init",
        "pade_approximant",
        "henderson_hasselbalch",
        "engh_huber_bond_geometry",
        "cayley_menger_determinant",
    }.issubset(matched_ids)
    assert any(c["subtype"] == "zero_init_residual_rebrand" for c in res["ast_audit"]["hype_contradictions"])
    assert res["verdict"] == "REBRANDED_EXISTING"
    assert res["exit_code"] == 2


def test_catches_cayley_scan_swar_lloyd_with_explicit_lineage() -> None:
    src = '''"""Vectorized state-space scan and bit-parallel clustering helper.

Textbook lineage: Cayley transform (Cayley 1846), Hillis-Steele parallel prefix
scan (1986), SWAR popcount (Wegner 1960), Lloyd k-means (1957).
"""
import torch

def parallel_prefix_scan(a00, x):
    stride = 1
    while stride < 8:
        stride *= 2
    return (1.0 - x) / (1.0 + x)

def _swar_popcount(v):
    v = v - ((v >> 1) & 0x5555555555555555)
    v = (v & 0x3333333333333333) + ((v >> 2) & 0x3333333333333333)
    return v

def balanced_kmeans_assign(pts, centroids):
    idx = torch.argmin(((pts[:, None] - centroids[None, :]) ** 2).sum(-1), dim=-1)
    return idx
'''
    res = novelty_gate.evaluate_novelty_gate(src, filename="synthetic_scan.py", judge="none")
    matched_ids = {m["id"] for m in res["matched_primitives"]}
    assert {
        "cayley_transform",
        "hillis_steele_blelloch_scan",
        "swar_wegner_popcount",
        "lloyd_kmeans_capacity_dual",
    }.issubset(matched_ids)
    assert res["ast_audit"]["explicit_lineage"]["present"] is True
    assert res["ast_audit"]["unused_diagnostic_wrappers"] == []


def test_catches_anderson_bch_hamming_rebranding() -> None:
    src = '''"""First-of-its-kind revolutionary fixed-point error-correcting solver."""
def solve_fixed_point(x):
    hist_r = []
    hist_r.append(x)
    bch_gen = [[1, 0], [0, 1]]
    hamming_code = [[1, 1], [0, 1]]
    return x, bch_gen, hamming_code, hist_r
'''
    res = novelty_gate.evaluate_novelty_gate(src, filename="synthetic_ecc.py", judge="none")
    matched_ids = {m["id"] for m in res["matched_primitives"]}
    assert {"anderson_acceleration", "bch_ecc", "hamming_ecc"}.issubset(matched_ids)
    assert res["verdict"] == "REBRANDED_EXISTING"
    assert res["exit_code"] == 2


def _clean_composed_script() -> str:
    return '''"""Clean domain composition of Anderson acceleration and Cayley transform.

Textbook lineage: Anderson acceleration (Anderson 1965; Walker & Ni 2011),
Cayley transform (Cayley 1846).
"""
import torch

def stepped_solver(A, x0):
    # Cayley transform orthogonal step
    c = (1.0 - A) / (1.0 + A)
    # Anderson acceleration fixed-point mixing
    hist_r = []
    hist_r.append(c * x0 - x0)
    return x0 + 0.5 * hist_r[-1]
'''


def test_clean_composition_with_valid_and_missing_receipt(tmp_path: Path) -> None:
    src = _clean_composed_script()
    # Missing receipt -> exit 3 NEEDS_STRIPPED_BASELINE_ABLATION
    no_rec = novelty_gate.evaluate_novelty_gate(src, filename="clean_comp.py", judge="none")
    assert no_rec["verdict"] == "INCREMENTAL_COMPOSITION"
    assert no_rec["gate_status"] == "NEEDS_STRIPPED_BASELINE_ABLATION"
    assert no_rec["exit_code"] == 3

    # Tied / all-zero receipt -> exit 3
    tied_path = tmp_path / "tied_receipt.json"
    tied_path.write_text(json.dumps({"delta_irmsd": 0.0, "baseline": 1.5, "proposed": 1.5}), encoding="utf-8")
    tied_res = novelty_gate.evaluate_novelty_gate(
        src, filename="clean_comp.py", ablation_receipt=str(tied_path), judge="none"
    )
    assert tied_res["exit_code"] == 3
    assert tied_res["ablation_receipt"]["has_nonzero_delta"] is False

    # Valid non-zero delta receipt -> INCREMENTAL_COMPOSITION exit 0
    ok_path = tmp_path / "ok_receipt.json"
    ok_path.write_text(
        json.dumps({"passed": True, "baseline": {"rmsd": 2.4}, "proposed": {"rmsd": 1.6}, "delta_rmsd": -0.8}),
        encoding="utf-8",
    )
    ok_res = novelty_gate.evaluate_novelty_gate(
        src, filename="clean_comp.py", ablation_receipt=str(ok_path), judge="none"
    )
    assert ok_res["verdict"] == "INCREMENTAL_COMPOSITION"
    assert ok_res["exit_code"] == 0


def test_known_single_textbook_primitive_passes() -> None:
    src = '''"""Standard Cayley transform helper.

Textbook lineage: Cayley transform (Cayley 1846).
"""
def cayley_step(a):
    return (1.0 - a) / (1.0 + a)
'''
    res = novelty_gate.evaluate_novelty_gate(src, filename="single.py", judge="none")
    assert res["verdict"] == "KNOWN_TEXTBOOK_PRIMITIVE"
    assert res["exit_code"] == 0


def test_autograd_hype_contradiction_and_markdown_graceful() -> None:
    src = '''"""Backprop-free engine that is completely autograd-free."""
def step(loss):
    loss.backward()
    return loss
'''
    res = novelty_gate.evaluate_novelty_gate(src, filename="fake_autograd_free.py", judge="none")
    assert res["verdict"] == "REBRANDED_EXISTING"
    assert res["exit_code"] == 2
    assert any(c["subtype"] == "autograd_contradiction" for c in res["ast_audit"]["hype_contradictions"])

    md = "# Research Note\nThis uses Anderson acceleration (Anderson 1965) and Cayley transform.\n"
    md_audit = ast_audit.audit_python_source(md, filename="note.md")
    assert md_audit["is_python"] is False
    assert md_audit["parse_error"] is not None


def test_judges_think_stripping_env_config_fallback_and_dual_local(monkeypatch) -> None:
    assert judges.DEFAULT_LOCAL_URL == "http://127.0.0.1:8000/v1"
    calls = []

    class _Resp:
        def __init__(self, payload: dict):
            self._data = json.dumps(payload).encode()

        def read(self):
            return self._data

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def fake_urlopen(req, timeout=0):
        url = req.full_url
        auth = req.get_header("Authorization")
        body = json.loads(req.data.decode())
        calls.append((url, body["model"], auth))
        if url.startswith("http://127.0.0.1:19002"):
            raise OSError("primary second judge down")
        if body["model"] == "custom-local-judge":
            return _Resp({
                "choices": [{
                    "message": {
                        "role": "assistant",
                        "reasoning_content": "secret internal reasoning should be ignored",
                        "content": '<think>internal scratchpad {"verdict": "WRONG"}</think>\n{"verdict": "GENUINE_NOVEL_MECHANISM", "reason": "ok"}',
                    },
                    "finish_reason": "stop",
                }]
            })
        return _Resp({
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": 'hidden thoughts</think>{"verdict": "REBRANDED_EXISTING", "reason": "disagree"}',
                },
                "finish_reason": "stop",
            }]
        })

    monkeypatch.setattr(judges.urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setenv("NERFAUDIT_LOCAL_JUDGE_URL", "http://127.0.0.1:19001/v1")
    monkeypatch.setenv("NERFAUDIT_LOCAL_JUDGE_MODEL", "custom-local-judge")
    monkeypatch.setenv("NERFAUDIT_SECOND_JUDGE_URL", "http://127.0.0.1:19002/v1")
    monkeypatch.setenv("NERFAUDIT_SECOND_JUDGE_FALLBACK_URL", "http://127.0.0.1:8000/v1")
    monkeypatch.setenv("NERFAUDIT_SECOND_JUDGE_MODEL", "custom-second-judge")
    monkeypatch.setenv("OPENAI_API_KEY", "test-dummy-token")

    q = judges.run_judge("local", "test")
    assert q is not None and q["ok"] is True
    assert "<think>" not in q["text"]
    assert q["json"]["verdict"] == "GENUINE_NOVEL_MECHANISM"
    assert any(u.startswith("http://127.0.0.1:19001") and m == "custom-local-judge" and a == "Bearer test-dummy-token" for u, m, a in calls)

    f = judges.flashnext("test")
    assert f["ok"] is True
    assert f["json"]["verdict"] == "REBRANDED_EXISTING"
    assert any(u.startswith("http://127.0.0.1:8000") and m == "custom-second-judge" for u, m, _ in calls)

    dl = judges.dual_local("test")
    assert dl["agree"] is False
    assert dl["needs_human_review"] is True


def test_genuine_novel_mechanism_requires_dual_agree_and_receipt(monkeypatch, tmp_path: Path) -> None:
    novel_src = '''"""Novel solver with no registry primitives."""
def custom_solve(x):
    return x * 0.5 + 1.0
'''
    rec_path = tmp_path / "novel_rec.json"
    rec_path.write_text(json.dumps({"delta_loss": -0.25}), encoding="utf-8")

    # Offline judge=none -> cannot pass as GENUINE_NOVEL_MECHANISM (exit 3 + needs_human_review)
    r_none = novelty_gate.evaluate_novelty_gate(
        novel_src, filename="novel.py", ablation_receipt=str(rec_path), judge="none"
    )
    assert r_none["verdict"] == "GENUINE_NOVEL_MECHANISM"
    assert r_none["exit_code"] == 3
    assert r_none["needs_human_review"] is True

    # Agreeing dual_local + valid receipt -> exit 0
    monkeypatch.setattr(
        novelty_gate,
        "run_judge",
        lambda name, prompt: {
            "ok": True,
            "agree": True,
            "needs_human_review": False,
            "qwen4_verdict": "GENUINE_NOVEL_MECHANISM",
            "flashnext_verdict": "GENUINE_NOVEL_MECHANISM",
            "json": {"verdict": "GENUINE_NOVEL_MECHANISM"},
        },
    )
    r_ok = novelty_gate.evaluate_novelty_gate(
        novel_src, filename="novel.py", ablation_receipt=str(rec_path), judge="dual_local"
    )
    assert r_ok["verdict"] == "GENUINE_NOVEL_MECHANISM"
    assert r_ok["exit_code"] == 0
    assert r_ok["needs_human_review"] is False


def test_cli_novelty_gate_subcommand_and_module_out_json(tmp_path: Path, capsys) -> None:
    sample_py = tmp_path / "rebranded_sample.py"
    sample_py.write_text(
        '''"""Revolutionary breakthrough solver."""
def manifold_tensor_lift(x):
    return x

def run_step(x):
    diag_lift = manifold_tensor_lift(x)
    _ = diag_lift
    return x + 1.0
''',
        encoding="utf-8",
    )
    out_json = tmp_path / "gate_report.json"

    rc = cli_main(["novelty-gate", "--file", str(sample_py), "--judge", "none", "--out", str(out_json)])
    captured = capsys.readouterr()
    assert rc == 2
    assert "REBRANDED_EXISTING" in captured.out
    assert "manifold_tensor_lift" in captured.out
    data = json.loads(out_json.read_text(encoding="utf-8"))
    assert data["verdict"] == "REBRANDED_EXISTING"
    assert data["exit_code"] == 2

    # Also verify module CLI invocation with --json
    proc = subprocess.run(
        [sys.executable, "-m", "nerf_audit.selfaudit.novelty_gate", "--file", str(sample_py), "--judge", "none", "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 2
    parsed = json.loads(proc.stdout)
    assert parsed["verdict"] == "REBRANDED_EXISTING"
