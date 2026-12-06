"""Comprehensive test suite for Research Frontier Engine 1.0 (12 modules & 10 Acceptance Criteria)."""
from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from dashboard.app import app as dashboard_app
from mcp_server.sec_research_mcp import mcp
from sec_research.frontier.abc_benchmark import run_abc_benchmark
from sec_research.frontier.contradiction import ContradictionMiner
from sec_research.frontier.counterfactual import CounterfactualResearchEngine
from sec_research.frontier.differential import DifferentialResearchEngine
from sec_research.frontier.experiment_designer import ExperimentDesigner
from sec_research.frontier.gap_evaluator import ResearchGapEvaluator, dominates
from sec_research.frontier.hypothesis_engine import FrontierHypothesisEngine
from sec_research.frontier.invariant_miner import SecurityInvariantMiner
from sec_research.frontier.negative_kb import NegativeKnowledgeEngine
from sec_research.frontier.non_sec_intel import NonSecurityKnowledgeIngestor
from sec_research.frontier.novelty import NoveltySearchEngine
from sec_research.frontier.patch_lineage import PatchLineageAnalyzer
from sec_research.frontier.prior_art import PriorArtMapper
from sec_research.kb.hybrid_search import HybridKnowledgeSearch
from sec_research.kb.seed_importer import import_all_seeds
from sec_research.skills.manager import build_and_sync_skills
from sec_research.storage.db import ResearchDB


@pytest.fixture
def frontier_db(tmp_path: Path) -> ResearchDB:
    db = ResearchDB(tmp_path / "frontier_test.db")
    import_all_seeds(db)
    NonSecurityKnowledgeIngestor(db).seed_authoritative_standards()
    HybridKnowledgeSearch(db).build_embeddings()
    return db


def test_prior_art_and_contradiction_miner(frontier_db: ResearchDB):
    pam = PriorArtMapper(frontier_db).build_prior_art_map("API Security", "GraphQL multi-tenant")
    assert pam["map_id"].startswith("pam:")
    assert all(g["status"] == "Potential Research Gap" for g in pam["potential_gaps"])

    cm = ContradictionMiner(frontier_db)
    rec = cm.record_contradiction(
        conflict_type="Architecture Conflict",
        source_a_type="non_security", source_a_id="nonsec:rfc9700_oauth2_bcp",
        source_b_type="architecture", source_b_id="arch:modern_api_gateway",
        conflicting_claims="RFC 9700 requires per-service audience checks; internal microservice trusts gateway header.",
        original_context="Federated OAuth2 behind reverse proxy",
        different_assumptions="End-to-end audience validation vs perimeter-only validation",
        evidence=["nonsec:rfc9700_oauth2_bcp", "arch:modern_api_gateway"],
        possible_explanation="Split responsibility between gateway and backend teams",
        research_opportunity="Test cross-service token replay and header spoofing",
        falsification_conditions="Downstream verifies aud claim cryptographically and rejects mismatched headers",
        verification_plan="Isolated local two-service differential replay",
    )
    assert rec["conflict_id"].startswith("con:")


def test_synthesizer_anti_keyword_stitching_and_counterfactual(frontier_db: ResearchDB):
    from sec_research.frontier.synthesizer import CrossDomainSynthesizer

    syn = CrossDomainSynthesizer(frontier_db)
    # Superficial keyword stitching MUST be rejected!
    with pytest.raises(ValueError, match="Anti-keyword-stitching"):
        syn.create_synthesis({
            "method": "Pairwise Synthesis",
            "domains": ["CDN", "AI"],
            "mechanism_a": "CDN",
            "mechanism_b": "AI",
            "interaction_logic": "combine them",
            "potential_conflict": "maybe bug",
            "security_impact": "bad",
            "verifiable_conditions": "test",
        })
    generated = syn.generate_candidates(["OAuth/OIDC", "GraphQL"])
    assert len(generated) >= 2

    cfs = CounterfactualResearchEngine(frontier_db).run_counterfactuals("OSS Multi-Tenant FastAPI Service")
    assert len(cfs) == 8
    assert all(c["counter_evidence"] and c["validation_method"] for c in cfs)


def test_negative_kb_scoped_suppression_and_reactivation(frontier_db: ResearchDB):
    nkb = NegativeKnowledgeEngine(frontier_db)
    nkb.record(
        category="Rejected Hypothesis",
        original_hypothesis="Cross-account BOLA read via numeric user_id on v2 REST API",
        research_context="Target X v2 REST",
        rejection_reason="Centralized ORM ownership filter enforced on all v2 routes",
        applicable_scope="fastapi_rest_v2_orm",
    )
    # Same architecture -> suppressed
    s_same = nkb.evaluate_suppression("Cross-account BOLA read via numeric user_id on v2 REST API", "fastapi_rest_v2_orm")
    assert s_same["suppressed"] is True and s_same["priority_penalty"] > 0

    # Different architecture -> NOT suppressed; reactivated!
    s_new = nkb.evaluate_suppression("Cross-account BOLA read via numeric user_id on v2 REST API", "graphql_async_microservice")
    assert s_new["suppressed"] is False
    assert len(s_new["reactivated_under_new_architecture"]) >= 1


def test_pareto_frontier_qd_novelty_and_oss_invariant_scanner(frontier_db: ResearchDB, tmp_path: Path):
    # Pareto dominance unit check
    strong = {"novelty": 0.9, "evidence": 0.8, "research_gap": 0.9, "falsifiability": 0.9, "security_impact": 0.9, "testability": 0.9, "generalization_potential": 0.9, "practical_relevance": 0.9, "cost": 0.2, "prior_art_risk": 0.1}
    weak = {"novelty": 0.4, "evidence": 0.5, "research_gap": 0.4, "falsifiability": 0.5, "security_impact": 0.5, "testability": 0.5, "generalization_potential": 0.5, "practical_relevance": 0.5, "cost": 0.8, "prior_art_risk": 0.7}
    assert dominates(strong, weak) is True and dominates(weak, strong) is False

    # OSS source code cross-route invariant scanner
    repo = tmp_path / "sample_oss_app"
    repo.mkdir()
    (repo / "routes.py").write_text(
        "@app.get('/api/v2/items/{item_id}')\ndef get_item(item_id: int, user=Depends(current_user)):\n    return check_owner(user, item_id)\n\n"
        "@app.post('/api/v1/items/{item_id}/export')\ndef export_item(item_id: int):\n    return dump_raw(item_id)\n",
        encoding="utf-8",
    )
    scan = SecurityInvariantMiner(frontier_db).scan_oss_source_inconsistency(repo)
    assert scan["guarded_routes_count"] == 1 and scan["unguarded_routes_count"] == 1
    assert len(scan["candidate_inconsistencies"]) == 1

    # Full Frontier Discovery + QD Portfolio + Pareto
    out = FrontierHypothesisEngine(frontier_db).run_frontier_discovery("API Security", "OSS FastAPI Backend")
    assert out["pareto_frontier"]["pareto_optimal_count"] >= 1
    assert out["qd_portfolio"]["unique_niches"] >= 4
    assert out["qd_portfolio"]["diversity_ratio"] == 1.0


def test_differential_experiment_feedback_and_abc_benchmark(frontier_db: ResearchDB):
    diff = DifferentialResearchEngine().compare_behaviors(
        baseline={"label": "v2/export", "status_code": 403, "resource_owner": "user_b"},
        variant={"label": "v1/export_raw", "status_code": 200, "principal": "user_a", "exposed_private_markers": ["SECRET_B"]},
        expected_invariant="All export routes enforce owner check",
    )
    assert diff["invariant_violated"] is True

    # Falsified experiment MUST automatically populate negative_knowledge
    ed = ExperimentDesigner(frontier_db)
    d = ed.design_experiment(
        research_question="Does safe route leak?", hypothesis="Safe route leaks tenant data",
        threat_model="auth user", test_environment="local_lab",
        independent_variables=["id"], dependent_variables=["status"], control_variables=["token_a"],
        baseline="403", expected_results="200", counter_evidence="403", falsification_conditions="403 returned",
        resource_budget={"max_requests": 2}, evaluation_metrics=["fp"],
    )
    res = ed.record_independent_outcome(
        design_id=d["design_id"], verified=False, outcome_summary="Strictly returned 403",
        applicable_scope="safe_v2", tested_conditions={"id": 202}, evidence_ids=[],
    )
    assert res["negative_knowledge_recorded"] is not None

    # Controlled A/B/C Benchmark: Agent C (Frontier) > Agent B (Knowledge) > Agent A (Baseline)
    abc = run_abc_benchmark(frontier_db, rounds=2)
    assert abc["agent_c"]["verified_finding_count"] > abc["agent_b"]["verified_finding_count"] > abc["agent_a"]["verified_finding_count"]
    assert abc["agent_c"]["unique_verified_finding_count"] >= 2
    assert abc["agent_c"]["prior_art_duplication_rate"] < abc["agent_a"]["prior_art_duplication_rate"]
    assert abc["agent_c"]["research_direction_diversity"] > abc["agent_a"]["research_direction_diversity"]
    assert abc["agent_c"]["evidence_quality"] == 1.0


def test_mcp_33_tools_35_skills_and_dashboard_frontier_view():
    sk = build_and_sync_skills()
    assert sk["total_skills"] == 35 and sk["errors"] == []
    tools = asyncio.run(mcp.list_tools())
    assert len(tools) >= 33
    names = {t.name for t in tools}
    assert {
        "frontier_prior_art_map", "frontier_mine_contradictions", "frontier_run_discovery",
        "frontier_scan_oss_repo", "frontier_abc_benchmark",
        "intel_sync_silent_fixes", "kb_generate_semgrep_rule", "kb_cross_verify", "radar_generate_delta",
    } <= names

    client = TestClient(dashboard_app)
    r = client.get("/api/frontier")
    assert r.status_code == 200
    body = r.json()
    assert "gap_cards" in body and "abc_benchmarks" in body and "negative_knowledge" in body
