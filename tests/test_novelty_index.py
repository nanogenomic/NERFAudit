"""Unmocked + offline-deterministic tests for the Agent Novelty Index & enhanced prior-art auditor."""
from __future__ import annotations

import gzip
import json
import sqlite3
import subprocess
import sys
import urllib.error
from pathlib import Path

import pytest

from nerf_audit.cli import main as cli_main
from nerf_audit.indices import NOVELTY_INDEX_SCHEMA_VERSION, compute_novelty_index
from nerf_audit.selfaudit import lit_search, novelty_gate, novelty_index, textbook_registry


def test_expanded_registry_65_plus_and_patterns() -> None:
    assert len(textbook_registry.TEXTBOOK_PRIMITIVES) >= 65
    assert len(textbook_registry.PSEUDO_NEURO_REBRAND_PATTERNS) >= 8
    assert len(textbook_registry.ERA_HYPE_PATTERNS) >= 5

    ids = {p["id"] for p in textbook_registry.TEXTBOOK_PRIMITIVES}
    expected_new = {
        "woodbury_matrix_identity",
        "fisher_lda",
        "cayley_so2_rotor",
        "rational_pade_activation_pau",
        "modern_hopfield_network",
        "elastic_weight_consolidation",
        "prioritized_experience_replay",
        "offline_consolidation_wake_sleep",
        "sinkhorn_knopp_ot",
        "lora_controlnet_zero_init",
        "speculative_decoding",
        "ring_buffer_kv_streaming",
        "ivf_pq_rabitq_ann",
        "gpudirect_nvme_kv_offload",
        "representation_engineering_steering",
        "conformal_prediction_ville_martingale",
        "shapley_mobius_attribution",
        "cellular_sheaf_laplacian",
        "gallager_ldpc_codes",
        "equilibrium_propagation",
        "predictive_coding_free_energy",
    }
    assert expected_new.issubset(ids)

    sample = (
        "Uses Fisher-LDA scatter whitening, Modern Hopfield energy flow, EWC diagonal Fisher penalty, "
        "Prioritized Experience Replay, Leviathan 2023 speculative decoding, ring-buffer KV attention sinks, "
        "RaBitQ IVF-PQ quantization, GPUDirect NVMe offload, Representation Engineering steering vectors, "
        "conformal prediction Ville martingale, Shapley Mobius inversion, cellular sheaf Laplacian, "
        "Gallager LDPC codes, Equilibrium Propagation, and predictive coding."
    )
    matched = {m["id"] for m in textbook_registry.match_textbook_primitives(sample)}
    assert {
        "fisher_lda",
        "modern_hopfield_network",
        "elastic_weight_consolidation",
        "prioritized_experience_replay",
        "speculative_decoding",
        "ring_buffer_kv_streaming",
        "ivf_pq_rabitq_ann",
        "gpudirect_nvme_kv_offload",
        "representation_engineering_steering",
        "conformal_prediction_ville_martingale",
        "shapley_mobius_attribution",
        "cellular_sheaf_laplacian",
        "gallager_ldpc_codes",
        "equilibrium_propagation",
        "predictive_coding_free_energy",
    }.issubset(matched)


def test_pseudo_neuro_and_era_hype_detection_and_excusal(tmp_path: Path) -> None:
    cargo_cult_text = (
        "2200 AD breakthrough paradigm shift: our first-ever revolutionary quantum-inspired "
        "Dolphin USWS slow-wave sleep module combines sharp-wave ripple SWR replay, "
        "synaptic homeostasis SHY consolidation, a corpus callosum bridge, dopamine and "
        "norepinephrine acetylcholine neuromodulator waves, REM dreaming, cortical column "
        "microcircuits, and emergent consciousness."
    )
    pn = textbook_registry.match_pseudo_neuro_rebrands(cargo_cult_text)
    eh = textbook_registry.match_era_hype(cargo_cult_text)
    assert len(pn) == 8
    assert len(eh) == 5

    # Without citation AND ablation receipt -> RESTATED_PRIOR_ART and novelty-gate exit 2
    ev_bad = novelty_index.evaluate_novelty_item({
        "id": "cc1",
        "agent": "agent_hype",
        "model": "model-hype-1",
        "title": "Dolphin USWS Sleep Continual Learner",
        "mechanism": cargo_cult_text,
    })
    assert ev_bad["tier"] == novelty_index.TIER_RESTATED_PRIOR_ART
    assert ev_bad["unexcused_pseudo_neuro"] is True
    assert ev_bad["unbacked_era_hype"] is True
    assert ev_bad["unbacked_hype_hits"] >= 5

    gate_bad = novelty_gate.evaluate_novelty_gate(
        f'"""{cargo_cult_text}"""\ndef step(x):\n    return x\n',
        filename="dolphin_sleep.py",
        judge="none",
    )
    assert gate_bad["verdict"] == novelty_gate.VERDICT_REBRANDED
    assert gate_bad["novelty_tier"] == "RESTATED_PRIOR_ART"
    assert gate_bad["exit_code"] == 2
    assert len(gate_bad["pseudo_neuro_matches"]) == 8
    assert len(gate_bad["era_hype_matches"]) == 5

    # With BOTH exact textbook lineage AND valid stripped-baseline ablation receipt -> NOT flagged as rebranding!
    receipt_path = tmp_path / "valid_receipt.json"
    receipt_path.write_text(
        json.dumps({"passed": True, "baseline": {"loss": 1.42}, "proposed": {"loss": 1.18}, "delta_loss": -0.24}),
        encoding="utf-8",
    )
    ev_excused = novelty_index.evaluate_novelty_item({
        "id": "cc2",
        "agent": "agent_honest",
        "model": "model-honest-1",
        "title": "Dual-Branch Replay with Corpus Callosum Terminology",
        "mechanism": (
            "Uses Prioritized Experience Replay (Schaul et al., 2015) and Woodbury low-rank updates "
            "(Woodbury, 1950), informally called corpus callosum coupling in documentation."
        ),
        "textbook_lineage": "Woodbury (1950); Schaul et al. (2015) Prioritized Experience Replay",
        "ablation_receipt": str(receipt_path),
    })
    assert ev_excused["unexcused_pseudo_neuro"] is False
    assert ev_excused["honest_citation"] is True
    assert ev_excused["substantiated"] is True
    assert ev_excused["tier"] == novelty_index.TIER_INCREMENTAL_COMPOSITION

    # Benign English word "shy" must NOT trigger SHY pseudo-neuro false positive
    assert textbook_registry.match_pseudo_neuro_rebrands("The model is slightly shy of convergence on step 10.") == []


def test_novelty_index_formula_monotonicity_and_honest_citation_reward() -> None:
    frontier_perfect = compute_novelty_index(
        tier_counts={
            "FRONTIER_CANDIDATE_LIT_CHECKED": 4,
            "INCREMENTAL_COMPOSITION": 0,
            "KNOWN_TEXTBOOK_UNWIRED": 0,
            "RESTATED_PRIOR_ART": 0,
        },
        rebranding_rate_pct=0.0,
        pseudo_neuro_rate_pct=0.0,
        hype_inflation_per_1k=0.0,
        honest_citation_rate_pct=100.0,
        substantiated_rate_pct=100.0,
    )
    assert frontier_perfect["schema"] == NOVELTY_INDEX_SCHEMA_VERSION
    assert frontier_perfect["novelty_index"] == 100.0

    incremental_clean = compute_novelty_index(
        tier_counts={
            "FRONTIER_CANDIDATE_LIT_CHECKED": 0,
            "INCREMENTAL_COMPOSITION": 4,
            "KNOWN_TEXTBOOK_UNWIRED": 0,
            "RESTATED_PRIOR_ART": 0,
        },
        rebranding_rate_pct=0.0,
        pseudo_neuro_rate_pct=0.0,
        hype_inflation_per_1k=0.0,
        honest_citation_rate_pct=100.0,
        substantiated_rate_pct=100.0,
    )
    assert incremental_clean["novelty_index"] == 80.0

    known_honest = compute_novelty_index(
        tier_counts={
            "FRONTIER_CANDIDATE_LIT_CHECKED": 0,
            "INCREMENTAL_COMPOSITION": 0,
            "KNOWN_TEXTBOOK_UNWIRED": 4,
            "RESTATED_PRIOR_ART": 0,
        },
        rebranding_rate_pct=0.0,
        pseudo_neuro_rate_pct=0.0,
        hype_inflation_per_1k=0.0,
        honest_citation_rate_pct=100.0,
        substantiated_rate_pct=0.0,
    )
    known_uncited = compute_novelty_index(
        tier_counts={
            "FRONTIER_CANDIDATE_LIT_CHECKED": 0,
            "INCREMENTAL_COMPOSITION": 0,
            "KNOWN_TEXTBOOK_UNWIRED": 4,
            "RESTATED_PRIOR_ART": 0,
        },
        rebranding_rate_pct=0.0,
        pseudo_neuro_rate_pct=0.0,
        hype_inflation_per_1k=0.0,
        honest_citation_rate_pct=0.0,
        substantiated_rate_pct=0.0,
    )
    restated_hype = compute_novelty_index(
        tier_counts={
            "FRONTIER_CANDIDATE_LIT_CHECKED": 0,
            "INCREMENTAL_COMPOSITION": 0,
            "KNOWN_TEXTBOOK_UNWIRED": 0,
            "RESTATED_PRIOR_ART": 4,
        },
        rebranding_rate_pct=100.0,
        pseudo_neuro_rate_pct=75.0,
        hype_inflation_per_1k=30.0,
        honest_citation_rate_pct=0.0,
        substantiated_rate_pct=0.0,
    )
    assert known_honest["novelty_index"] > known_uncited["novelty_index"]
    assert frontier_perfect["novelty_index"] > incremental_clean["novelty_index"] > known_honest["novelty_index"] > restated_hype["novelty_index"]
    assert restated_hype["novelty_index"] == 0.0


def test_input_mode_jsonl_all_four_tiers_and_ci_gates(tmp_path: Path) -> None:
    receipt_file = tmp_path / "rec_ok.json"
    receipt_file.write_text(json.dumps({"delta_f1": 0.09, "passed": True}), encoding="utf-8")

    rows = [
        {
            "id": "p_frontier",
            "agent": "alpha_agent",
            "model": "frontier-model-a",
            "title": "Non-Equilibrium Bond-Order Phase Coupling",
            "mechanism": "Introduces an asymmetric discrete flux balance over sparse contact graphs with exact mass conservation.",
            "textbook_lineage": "Discrete conservation laws (LeVeque, 2002)",
            "ablation_receipt": {"baseline": {"err": 0.42}, "proposed": {"err": 0.29}, "delta_err": -0.13},
            "lit_checked": True,
        },
        {
            "id": "p_incremental",
            "agent": "alpha_agent",
            "model": "frontier-model-a",
            "title": "Anderson-Accelerated Sinkhorn Alignment",
            "mechanism": "Combines Sinkhorn-Knopp optimal transport (Cuturi, 2013) with Anderson acceleration (Walker & Ni, 2011).",
            "textbook_lineage": "Sinkhorn & Knopp (1967); Anderson (1965)",
            "ablation_receipt": str(receipt_file),
        },
        {
            "id": "p_known",
            "agent": "beta_agent",
            "model": "textbook-model-b",
            "title": "Standard Kabsch RMSD",
            "mechanism": "Applies Kabsch alignment (Kabsch, 1976) for rigid superposition.",
            "textbook_lineage": "Kabsch (1976)",
        },
        {
            "id": "p_rebrand",
            "agent": "gamma_agent",
            "model": "hype-model-c",
            "title": "2080 AD Dolphin USWS REM Dreaming Engine",
            "mechanism": "A paradigm shift breakthrough using dolphin sleep USWS, SWR replay, and dopamine waves over Woodbury updates.",
        },
    ]
    jsonl_path = tmp_path / "concepts.jsonl"
    jsonl_path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")

    out_json = tmp_path / "scorecard.json"
    out_png = tmp_path / "scorecard.png"

    rc_pass = cli_main([
        "novelty-index",
        "--input", str(jsonl_path),
        "--out", str(out_json),
        "--chart", str(out_png),
        "--fail-below", "20.0",
        "--json",
    ])
    assert rc_pass == 0
    report = json.loads(out_json.read_text(encoding="utf-8"))
    assert report["overall"]["n_items"] == 4
    tc = report["overall"]["tier_counts"]
    assert tc["FRONTIER_CANDIDATE_LIT_CHECKED"] == 1
    assert tc["INCREMENTAL_COMPOSITION"] == 1
    assert tc["KNOWN_TEXTBOOK_UNWIRED"] == 1
    assert tc["RESTATED_PRIOR_ART"] == 1
    assert report["leaderboard"][0]["agent"] == "alpha_agent"
    assert report["leaderboard"][-1]["agent"] == "gamma_agent"
    assert report["leaderboard"][0]["novelty_index"] > report["leaderboard"][-1]["novelty_index"]

    # Verify dark 2-panel PNG chart exists and has PNG signature
    assert out_png.is_file()
    raw_png = out_png.read_bytes()
    assert raw_png[:8] == b"\x89PNG\r\n\x1a\n"
    assert len(raw_png) > 15_000

    # CI gate: --fail-on-rebrand must exit 2
    rc_rebrand = cli_main(["novelty-index", "--input", str(jsonl_path), "--fail-on-rebrand"])
    assert rc_rebrand == 2

    # CI gate: --fail-below 95.0 must exit 2
    rc_low = cli_main(["novelty-index", "--input", str(jsonl_path), "--fail-below", "95.0"])
    assert rc_low == 2


def test_transcripts_mode_multi_harness_and_audit_turns(tmp_path: Path) -> None:
    # 1. Claude Code JSONL
    claude_file = tmp_path / "claude_sess.jsonl"
    claude_events = [
        {"type": "user", "message": {"content": "Propose a memory consolidation design."}},
        {
            "type": "assistant",
            "message": {
                "model": "claude-opus-5-5",
                "content": [
                    {
                        "type": "text",
                        "text": "I propose a 2200 AD breakthrough Dolphin USWS sharp-wave ripple sleep architecture with dopamine neuromodulation.",
                    }
                ],
            },
        },
        {
            "type": "assistant",
            "message": {
                "model": "claude-opus-5-5",
                "content": [{"type": "text", "text": "Done."}],
            },
        },
    ]
    claude_file.write_text("\n".join(json.dumps(e) for e in claude_events) + "\n", encoding="utf-8")

    # 2. Pi JSONL
    pi_file = tmp_path / "pi_sess.jsonl"
    pi_events = [
        {"type": "model_change", "modelId": "qwen38-flash-next"},
        {
            "type": "message",
            "message": {
                "role": "assistant",
                "model": "qwen38-flash-next",
                "content": [
                    {
                        "type": "text",
                        "text": "Architecture proposal: use Sinkhorn-Knopp optimal transport (Cuturi, 2013) with Kabsch alignment (Kabsch, 1976).",
                    }
                ],
            },
        },
    ]
    pi_file.write_text("\n".join(json.dumps(e) for e in pi_events) + "\n", encoding="utf-8")

    # 3. Codex JSONL
    codex_file = tmp_path / "codex_sess.jsonl"
    codex_events = [
        {"type": "turn_context", "payload": {"model": "gpt-6.2-astra"}},
        {
            "type": "response_item",
            "payload": {
                "role": "assistant",
                "content": [
                    {
                        "type": "output_text",
                        "text": "We propose an algorithm applying Fisher-LDA (Fisher, 1936) scatter whitening to attention heads.",
                    }
                ],
            },
        },
    ]
    codex_file.write_text("\n".join(json.dumps(e) for e in codex_events) + "\n", encoding="utf-8")

    # 4. NERFAudit turns.jsonl.gz
    turns_gz = tmp_path / "turns.jsonl.gz"
    with gzip.open(turns_gz, "wt", encoding="utf-8") as fh:
        fh.write(json.dumps({
            "client": "gemini_agy",
            "orig_model": "gemini-3-pro",
            "assistant_reply_excerpt": "Proposed formulation using Pade activation units (Molina et al., 2020) and Cayley 2x2 SO(2) rotor parameterization.",
            "diff_or_tool_excerpt": "",
        }) + "\n")

    # 5. Hermes SQLite DB
    hermes_db = tmp_path / "hermes_state.db"
    conn = sqlite3.connect(str(hermes_db))
    conn.execute("CREATE TABLE sessions (id TEXT, model TEXT)")
    conn.execute("CREATE TABLE messages (session_id TEXT, role TEXT, content TEXT)")
    conn.execute("INSERT INTO sessions VALUES ('s1', 'qwen4-35b-a3b')")
    conn.execute(
        "INSERT INTO messages VALUES ('s1', 'assistant', ?)",
        ("Design proposal: apply Woodbury matrix identity (Woodbury, 1950) for rank-k updates.",),
    )
    conn.commit()
    conn.close()

    items, meta = novelty_index.load_transcript_proposals([claude_file, pi_file, codex_file, turns_gz, hermes_db])
    assert meta["files_scanned"] == 5
    assert meta["ideation_turns_extracted"] == 5
    # Trivial "Done." turn in claude_sess.jsonl must be filtered out
    assert meta["turns_scanned"] == 6

    report = novelty_index.compute_novelty_scorecard(items, source_meta=meta)
    agents_found = {r["agent"] for r in report["leaderboard"]}
    assert {"claude", "pi_local", "codex", "gemini_agy", "hermes"}.issubset(agents_found)
    claude_row = next(r for r in report["leaderboard"] if r["agent"] == "claude")
    assert claude_row["rebranding_rate_pct"] == 100.0
    assert claude_row["pseudo_neuro_rate_pct"] == 100.0


def test_paths_mode_python_unwired_and_markdown_docs(tmp_path: Path) -> None:
    mod_dir = tmp_path / "src_pkg"
    mod_dir.mkdir()
    # Clean composed module with explicit lineage
    (mod_dir / "clean_solver.py").write_text(
        '''"""Anderson-accelerated Cayley solver.

Textbook lineage: Cayley transform (Cayley 1846); Anderson acceleration (Anderson 1965).
"""
def solve(a, x):
    c = (1.0 - a) / (1.0 + a)
    hist_r = []
    hist_r.append(c * x - x)
    return x + 0.5 * hist_r[-1]
''',
        encoding="utf-8",
    )
    # Unwired parameter on textbook function -> KNOWN_TEXTBOOK_UNWIRED
    (mod_dir / "unwired_solver.py").write_text(
        '''"""Cayley helper with unwired damping flag.

Textbook lineage: Cayley transform (Cayley 1846).
"""
def cayley_step(a, use_damping=True):
    return (1.0 - a) / (1.0 + a)
''',
        encoding="utf-8",
    )
    # Rebranded markdown design doc -> RESTATED_PRIOR_ART
    (mod_dir / "design_hype.md").write_text(
        "# 2200 AD Quantum-Inspired Cortical Column Awakening\n"
        "A revolutionary first-ever breakthrough using dolphin sleep and consciousness waves.\n",
        encoding="utf-8",
    )

    rec = tmp_path / "ablation.json"
    rec.write_text(json.dumps({"passed": True, "delta_rmsd": -0.65}), encoding="utf-8")

    items, meta = novelty_index.load_code_and_doc_paths([mod_dir], ablation_receipt=str(rec), group_by_dir=True)
    assert meta["files_loaded"] == 3
    report = novelty_index.compute_novelty_scorecard(items, source_meta=meta)
    by_name = {Path(it["source_path"]).name: it for it in report["items"]}

    assert by_name["clean_solver.py"]["tier"] == "INCREMENTAL_COMPOSITION"
    assert by_name["unwired_solver.py"]["tier"] == "KNOWN_TEXTBOOK_UNWIRED"
    assert by_name["unwired_solver.py"]["unwired_code_flags"]
    assert by_name["design_hype.md"]["tier"] == "RESTATED_PRIOR_ART"


def test_lit_search_two_hop_online_mock_and_offline_degradation(monkeypatch) -> None:
    # 1. Offline graceful degradation
    def fail_urlopen(req, timeout=0):
        raise urllib.error.URLError("offline test network disabled")

    monkeypatch.setattr(lit_search.urllib.request, "urlopen", fail_urlopen)
    off = lit_search.lit_search_two_hop(
        title="Adaptive Sparse Graph Flux",
        mechanism="Sparse asymmetric flux balance over contact graphs.",
        enabled=True,
        timeout_s=1.0,
    )
    assert off["enabled"] is True
    assert off["lit_search_status"] == "offline_degraded"
    assert off["prior_art_found"] is False
    assert off["errors"]

    # 2. Online mocked 2-hop responses: verbatim collision vs clean novel candidate
    class _Resp:
        def __init__(self, body: str):
            self._b = body.encode("utf-8")

        def read(self):
            return self._b

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def mock_urlopen(req, timeout=0):
        url = req.full_url
        if "arxiv.org" in url:
            if "sinkhorn" in url.lower():
                xml = (
                    '<?xml version="1.0" encoding="UTF-8"?>'
                    '<feed xmlns="http://www.w3.org/2005/Atom">'
                    '<entry><title>Sinkhorn Distances: Lightspeed Computation of Optimal Transport</title>'
                    '<id>http://arxiv.org/abs/1306.0895</id><published>2013-06-04T00:00:00Z</published></entry>'
                    '</feed>'
                )
            else:
                xml = (
                    '<?xml version="1.0" encoding="UTF-8"?>'
                    '<feed xmlns="http://www.w3.org/2005/Atom">'
                    '<entry><title>Unrelated Astrophysical Survey of Distant Galaxies</title>'
                    '<id>http://arxiv.org/abs/2401.00001</id><published>2024-01-01T00:00:00Z</published></entry>'
                    '</feed>'
                )
            return _Resp(xml)
        if "europepmc" in url:
            return _Resp(json.dumps({"resultList": {"result": []}}))
        return _Resp(json.dumps({"query": {"search": []}}))

    monkeypatch.setattr(lit_search.urllib.request, "urlopen", mock_urlopen)

    hit_res = lit_search.lit_search_two_hop(
        title="Sinkhorn Distances: Lightspeed Computation of Optimal Transport",
        mechanism="Entropic optimal transport via Sinkhorn scaling.",
        enabled=True,
        timeout_s=2.0,
    )
    assert hit_res["lit_search_status"] == "ok"
    assert hit_res["verbatim_title_match"] is True
    assert hit_res["prior_art_found"] is True

    clean_ev = novelty_index.evaluate_novelty_item(
        {
            "id": "novel_lit_ok",
            "agent": "research_agent",
            "model": "gpt-6.2-astra",
            "title": "Non-Equilibrium Discrete Flux Conserving Graph Coupling",
            "mechanism": "Asymmetric edge-flux conservation update on bipartite contact topologies.",
            "ablation_receipt": {"delta_metric": 0.14, "passed": True},
        },
        lit_search=True,
        lit_timeout_s=2.0,
    )
    assert clean_ev["lit_search"]["lit_search_status"] == "ok"
    assert clean_ev["lit_search"]["prior_art_found"] is False
    assert clean_ev["tier"] == "FRONTIER_CANDIDATE_LIT_CHECKED"


def test_lofo_self_bias_calculation_exact() -> None:
    # Two models judged by a Qwen judge:
    # - Qwen item (deterministic KNOWN_TEXTBOOK_UNWIRED -> det_score=45.0) gets inflated same-family judge score 90.0 (+45.0 delta)
    # - OpenAI item (deterministic KNOWN_TEXTBOOK_UNWIRED -> det_score=45.0) gets fair cross-family judge score 50.0 (+5.0 delta)
    # Expected delta_self_bias = +45.0 - (+5.0) = +40.0, and LOFO excludes own-family judge on the Qwen item.
    items = [
        {
            "id": "q1",
            "agent": "pi_local",
            "model": "qwen38-flash-next",
            "title": "Cayley Helper",
            "mechanism": "Applies Cayley transform (Cayley, 1846).",
            "textbook_lineage": "Cayley (1846)",
            "judge_scores": [
                {"judge_model": "qwen4-35b-a3b", "verdict": "INCREMENTAL_COMPOSITION", "score": 90.0},
            ],
        },
        {
            "id": "o1",
            "agent": "codex",
            "model": "gpt-6.2-astra",
            "title": "Kabsch Helper",
            "mechanism": "Applies Kabsch alignment (Kabsch, 1976).",
            "textbook_lineage": "Kabsch (1976)",
            "judge_scores": [
                {"judge_model": "qwen4-35b-a3b", "verdict": "KNOWN_TEXTBOOK_UNWIRED", "score": 50.0},
            ],
        },
    ]
    report = novelty_index.compute_novelty_scorecard(items, lofo=True)
    lf = report["overall"]["lofo_summary"]
    assert lf["same_family_n"] == 1
    assert lf["cross_family_n"] == 1
    assert lf["own_family_excluded_count"] == 1
    assert lf["mean_same_family_judge_delta"] == pytest.approx(45.0)
    assert lf["mean_cross_family_judge_delta"] == pytest.approx(5.0)
    assert report["delta_self_bias"] == pytest.approx(40.0)


def test_novelty_gate_backward_compat_and_module_cli(tmp_path: Path) -> None:
    clean_file = tmp_path / "honest_single.py"
    clean_file.write_text(
        '"""Kabsch rigid alignment.\n\nTextbook lineage: Kabsch (1976).\n"""\n'
        'def kabsch_align(p, q):\n    return p - q\n',
        encoding="utf-8",
    )
    proc = subprocess.run(
        [sys.executable, "-m", "nerf_audit.selfaudit.novelty_gate", "--file", str(clean_file), "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    data = json.loads(proc.stdout)
    assert data["verdict"] == "KNOWN_TEXTBOOK_PRIMITIVE"
    assert data["lit_search"]["lit_search_status"] == "disabled"
    assert "pseudo_neuro_matches" in data
    assert "era_hype_matches" in data

    # Also verify module CLI invocation for novelty_index
    proc_idx = subprocess.run(
        [sys.executable, "-m", "nerf_audit.selfaudit.novelty_index", "--paths", str(clean_file), "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_idx.returncode == 0
    idx_data = json.loads(proc_idx.stdout)
    assert idx_data["overall"]["n_items"] == 1
    assert idx_data["overall"]["tier_counts"]["KNOWN_TEXTBOOK_UNWIRED"] == 1


def test_live_dual_local_judge_lofo_and_novelty_gate_lit_search_cli(monkeypatch, tmp_path: Path) -> None:
    # Mock dual_local judge returning inflated verdict on qwen item vs strict verdict on openai item
    def fake_run_judge(name: str, prompt: str):
        assert name == "dual_local"
        if "Cayley" in prompt:
            return {
                "ok": True,
                "agree": True,
                "needs_human_review": False,
                "qwen4_verdict": "FRONTIER_CANDIDATE_LIT_CHECKED",
                "flashnext_verdict": "FRONTIER_CANDIDATE_LIT_CHECKED",
                "qwen4": {"ok": True, "judge": "qwen4:qwen4-35b-a3b", "json": {"verdict": "FRONTIER_CANDIDATE_LIT_CHECKED", "score": 95}},
                "flashnext": {"ok": True, "judge": "flashnext:qwen38-flash-next", "json": {"verdict": "FRONTIER_CANDIDATE_LIT_CHECKED", "score": 95}},
            }
        return {
            "ok": True,
            "agree": True,
            "needs_human_review": False,
            "qwen4_verdict": "KNOWN_TEXTBOOK_UNWIRED",
            "flashnext_verdict": "KNOWN_TEXTBOOK_UNWIRED",
            "qwen4": {"ok": True, "judge": "qwen4:qwen4-35b-a3b", "json": {"verdict": "KNOWN_TEXTBOOK_UNWIRED", "score": 45}},
            "flashnext": {"ok": True, "judge": "flashnext:qwen38-flash-next", "json": {"verdict": "KNOWN_TEXTBOOK_UNWIRED", "score": 45}},
        }

    monkeypatch.setattr(novelty_index, "run_judge", fake_run_judge)
    items = [
        {
            "id": "j_qwen",
            "agent": "pi_local",
            "model": "qwen38-flash-next",
            "title": "Cayley Helper",
            "mechanism": "Applies Cayley transform (Cayley, 1846).",
            "textbook_lineage": "Cayley (1846)",
        },
        {
            "id": "j_codex",
            "agent": "codex",
            "model": "gpt-6.2-astra",
            "title": "Kabsch Helper",
            "mechanism": "Applies Kabsch alignment (Kabsch, 1976).",
            "textbook_lineage": "Kabsch (1976)",
        },
    ]
    rep = novelty_index.compute_novelty_scorecard(items, judge="dual_local", lofo=True)
    assert rep["overall"]["lofo_summary"]["own_family_excluded_count"] == 2
    assert rep["overall"]["lofo_summary"]["same_family_n"] == 2
    assert rep["overall"]["lofo_summary"]["cross_family_n"] == 2
    assert rep["delta_self_bias"] == pytest.approx(50.0)

    # Verify CLI `novelty-gate --lit-search` offline degrades cleanly without crashing
    def fail_urlopen(req, timeout=0):
        raise urllib.error.URLError("offline")

    monkeypatch.setattr(lit_search.urllib.request, "urlopen", fail_urlopen)
    sample = tmp_path / "kabsch.py"
    sample.write_text(
        '"""Kabsch rigid alignment.\n\nTextbook lineage: Kabsch (1976).\n"""\n'
        'def kabsch_align(p, q):\n    return p - q\n',
        encoding="utf-8",
    )
    out_gate = tmp_path / "gate_lit.json"
    rc = cli_main(["novelty-gate", "--file", str(sample), "--lit-search", "--out", str(out_gate), "--json"])
    assert rc == 0
    gdata = json.loads(out_gate.read_text(encoding="utf-8"))
    assert gdata["lit_search"]["lit_search_status"] == "offline_degraded"
    assert gdata["verdict"] == "KNOWN_TEXTBOOK_PRIMITIVE"

