"""Frontier Hypothesis Engine (§13): orchestrates Prior Art, Contradictions, Synthesis, Counterfactuals, Invariants, Lineage & QD Pareto."""
from __future__ import annotations

import json

from sec_research.frontier.contradiction import ContradictionMiner
from sec_research.frontier.counterfactual import CounterfactualResearchEngine
from sec_research.frontier.gap_evaluator import ResearchGapEvaluator
from sec_research.frontier.invariant_miner import SecurityInvariantMiner
from sec_research.frontier.negative_kb import NegativeKnowledgeEngine
from sec_research.frontier.non_sec_intel import NonSecurityKnowledgeIngestor
from sec_research.frontier.novelty import NoveltySearchEngine
from sec_research.frontier.patch_lineage import PatchLineageAnalyzer
from sec_research.frontier.prior_art import PriorArtMapper
from sec_research.storage.db import ResearchDB

HYPOTHESIS_CATEGORIES = (
    "Mature Hypothesis",
    "Adjacent-domain Hypothesis",
    "Cross-domain Hypothesis",
    "Counterfactual Hypothesis",
    "Architecture-driven Hypothesis",
    "Patch-driven Hypothesis",
    "High-novelty Hypothesis",
)


class FrontierHypothesisEngine:
    """Unified Frontier Orchestrator producing diverse, falsifiable, non-obvious research hypotheses."""

    def __init__(self, db: ResearchDB | None = None):
        self.db = db or ResearchDB()
        self.prior_art = PriorArtMapper(self.db)
        self.contradictions = ContradictionMiner(self.db)
        self.counterfactuals = CounterfactualResearchEngine(self.db)
        self.invariants = SecurityInvariantMiner(self.db)
        self.lineages = PatchLineageAnalyzer(self.db)
        self.novelty = NoveltySearchEngine(self.db)
        self.neg_kb = NegativeKnowledgeEngine(self.db)
        self.gaps = ResearchGapEvaluator(self.db)
        self.non_sec = NonSecurityKnowledgeIngestor(self.db)

    def run_frontier_discovery(
        self,
        research_area: str = "API Security",
        target_context: str = "Modern Multi-Tenant API / OSS Backend",
        focus_domains: list[str] | None = None,
        portfolio_budget: int = 9,
    ) -> dict:
        """Run the full Knowledge -> Frontier Discovery -> QD Novelty -> Pareto Gap pipeline."""
        from sec_research.frontier.synthesizer import CrossDomainSynthesizer

        self.non_sec.seed_authoritative_standards()
        pam = self.prior_art.build_prior_art_map(research_area, target_context)
        cons = self.contradictions.mine_from_kb(limit=6)
        syns = CrossDomainSynthesizer(self.db).generate_candidates(focus_domains=focus_domains)
        cfs = self.counterfactuals.run_counterfactuals(target_context, test_environment="local_lab", source_knowledge_ids=pam["evidence_sources"][:4])
        invs = self.invariants.mine_from_patches_and_standards()
        lins = self.lineages.build_lineages()

        # Build diverse candidate hypotheses across all 7 categories (§13.3) with all 12 required fields (§13.2)
        candidates: list[dict] = []

        # 1. Mature Hypothesis (Exploitation 40%)
        candidates.append({
            "category": "Mature Hypothesis",
            "bucket": "mature",
            "title": f"Object Ownership Verification on Primary API Endpoints ({target_context})",
            "research_object": target_context,
            "security_mechanism": "Server-side Object Authorization",
            "architecture_context": research_area,
            "implicit_assumption": "Authenticated callers only request IDs belonging to their own session.",
            "potential_flaw": "Direct object reference returns another principal's resource.",
            "prior_art": f"Well-covered in OWASP API1/WSTG ({len(pam['related_cves'])} indexed CVEs).",
            "research_difference": "Baseline exploitation baseline ensuring core coverage.",
            "conditions_for_validity": "Two isolated test accounts with distinct owned resource IDs.",
            "falsification_conditions": "Non-owner receives 403/404 consistently with zero state change.",
            "validation_method": "Dual-account cross_account Oracle replay.",
            "estimated_cost": 0.20,
            "practical_value": 0.85,
            "descriptor": {
                "architecture": "rest_api", "security_boundary": "object_ownership",
                "vulnerability_mechanism": "missing_owner_check", "identity_model": "session_bearer",
                "state_model": "stateless", "interaction_scope": "single_endpoint",
                "research_method": "differential_authz", "threat_model": "authenticated_user",
                "evidence_type": "http_response", "validation_strategy": "bola_oracle",
            },
            "metrics": {"novelty": 0.25, "evidence": 0.95, "research_gap": 0.20, "falsifiability": 0.95, "security_impact": 0.85, "testability": 0.95, "cost": 0.20, "prior_art_risk": 0.90, "generalization_potential": 0.70, "practical_relevance": 0.90},
            "evidence": pam["evidence_sources"][:3] or ["KB:paradigm:intra_api_authz_inconsistency"],
        })

        # 2. Patch-driven Hypothesis (Adjacent 40%)
        if lins:
            lin = lins[0]
            candidates.append({
                "category": "Patch-driven Hypothesis",
                "bucket": "adjacent",
                "title": f"Incomplete Fix / Sibling Route Gap in {lin['vuln_family']}",
                "research_object": ", ".join(lin["projects"]),
                "security_mechanism": lin["security_invariant"],
                "architecture_context": "Open-Source Library / Multi-Version API",
                "implicit_assumption": "A CVE point-fix protects all sibling APIs, legacy versions, and OS branches.",
                "potential_flaw": "Sibling endpoint or alternate OS branch omits the patch's added security constraint.",
                "prior_art": f"Patch lineage {lin['lineage_id']} covering {lin['cves']}.",
                "research_difference": "Tests sibling codepaths and cross-platform parity omitted by original PoC.",
                "conditions_for_validity": "Local repo build or sibling endpoint lacking the patch's guard.",
                "falsification_conditions": "All sibling routes/platforms enforce equivalent canonicalization/authz guard.",
                "validation_method": "Static invariant scan + isolated differential unit/HTTP test.",
                "estimated_cost": 0.35,
                "practical_value": 0.88,
                "descriptor": {
                    "architecture": "oss_multi_version", "security_boundary": "patch_invariant",
                    "vulnerability_mechanism": "incomplete_fix", "identity_model": "mixed",
                    "state_model": "stateless", "interaction_scope": "cross_version",
                    "research_method": "patch_lineage", "threat_model": "external_or_user",
                    "evidence_type": "diff_and_repro", "validation_strategy": "differential_replay",
                },
                "metrics": {"novelty": 0.68, "evidence": 0.88, "research_gap": 0.65, "falsifiability": 0.90, "security_impact": 0.85, "testability": 0.85, "cost": 0.35, "prior_art_risk": 0.35, "generalization_potential": 0.85, "practical_relevance": 0.90},
                "evidence": [lin["lineage_id"], *lin["cves"][:2]],
            })

        # 3. Adjacent-domain Hypothesis (Invariant cross-component)
        candidates.append({
            "category": "Adjacent-domain Hypothesis",
            "bucket": "adjacent",
            "title": "Intra-API Write/Export Sibling Authorization Divergence",
            "research_object": target_context,
            "security_mechanism": "Authorization Invariants across REST/Batch/Export routes",
            "architecture_context": "API Gateway + Multi-Handler Service",
            "implicit_assumption": "Secondary export/batch/v1 handlers inherit the same authz middleware as primary v2 GET handlers.",
            "potential_flaw": "Export or legacy route bypasses ownership middleware.",
            "prior_art": "Partial coverage in API security checklists; under-tested across mixed REST/RPC/GraphQL surfaces.",
            "research_difference": "Systematically contrasts primary vs sibling write/export handlers via semantic diff.",
            "conditions_for_validity": "Coexistence of protected primary route and alternate export/legacy route.",
            "falsification_conditions": "Centralized repository layer blocks non-owner across all verbs and API versions.",
            "validation_method": "Semantic differential replay across primary vs sibling routes.",
            "estimated_cost": 0.30,
            "practical_value": 0.86,
            "descriptor": {
                "architecture": "api_gateway_service", "security_boundary": "intra_api_consistency",
                "vulnerability_mechanism": "handler_authz_drift", "identity_model": "bearer_token",
                "state_model": "crud_state", "interaction_scope": "cross_endpoint",
                "research_method": "invariant_mining", "threat_model": "authenticated_user",
                "evidence_type": "semantic_diff", "validation_strategy": "differential_oracle",
            },
            "metrics": {"novelty": 0.65, "evidence": 0.82, "research_gap": 0.62, "falsifiability": 0.92, "security_impact": 0.86, "testability": 0.90, "cost": 0.30, "prior_art_risk": 0.40, "generalization_potential": 0.82, "practical_relevance": 0.88},
            "evidence": ["KB:paradigm:intra_api_authz_inconsistency"],
        })

        # 4. Cross-domain Hypothesis (High-novelty 20%)
        for syn in syns[:2]:
            doms = " x ".join(syn["domains"])
            candidates.append({
                "category": "Cross-domain Hypothesis",
                "bucket": "high_novelty",
                "title": f"Cross-Domain Interaction ({doms}): {syn['method']}",
                "research_object": f"{target_context} ({doms})",
                "security_mechanism": doms,
                "architecture_context": doms,
                "implicit_assumption": f"Security invariants of {syn['domains'][0]} remain intact when composed with {syn['domains'][1]}.",
                "potential_flaw": syn["security_impact"],
                "prior_art": f"Prior Art Map {pam['map_id']} marks cross-layer interaction as Potential Research Gap.",
                "research_difference": f"Explores mechanism interaction via {syn['method']} rather than single-domain scanning.",
                "conditions_for_validity": f"System combines {doms} across a shared trust boundary.",
                "falsification_conditions": "End-to-end boundary test proves downstream component independently verifies upstream security property.",
                "validation_method": "Isolated local dual-component differential experiment.",
                "estimated_cost": 0.50,
                "practical_value": 0.85,
                "descriptor": {
                    "architecture": doms.lower().replace(" ", "_"), "security_boundary": "cross_domain_boundary",
                    "vulnerability_mechanism": syn["method"].lower().replace(" ", "_"), "identity_model": "federated_or_delegated",
                    "state_model": "distributed", "interaction_scope": "cross_service",
                    "research_method": "cross_domain_synthesis", "threat_model": "cross_tenant_or_intermediary",
                    "evidence_type": "state_and_protocol_diff", "validation_strategy": "isolated_lab_experiment",
                },
                "metrics": {"novelty": 0.86, "evidence": 0.72, "research_gap": 0.82, "falsifiability": 0.84, "security_impact": 0.90, "testability": 0.78, "cost": 0.50, "prior_art_risk": 0.22, "generalization_potential": 0.90, "practical_relevance": 0.84},
                "evidence": [syn["synth_id"], pam["map_id"]],
            })

        # 5. Counterfactual Hypothesis (High-novelty 20%)
        for cf in cfs[:2]:
            candidates.append({
                "category": "Counterfactual Hypothesis",
                "bucket": "high_novelty",
                "title": f"Counterfactual Assumption Break ({cf['template_type']}): {target_context}",
                "research_object": target_context,
                "security_mechanism": cf["security_property"],
                "architecture_context": cf["test_environment"],
                "implicit_assumption": cf["baseline_condition"],
                "potential_flaw": cf["modified_assumption"],
                "prior_art": f"Checked against Prior Art Map {pam['map_id']}; assumption rarely tested explicitly.",
                "research_difference": f"Directly negates baseline invariant ({cf['template_type']}) instead of matching known payload signatures.",
                "conditions_for_validity": "Target exhibits the questioned boundary or asynchronous state transition.",
                "falsification_conditions": cf["counter_evidence"],
                "validation_method": cf["validation_method"],
                "estimated_cost": 0.45,
                "practical_value": 0.84,
                "descriptor": {
                    "architecture": "multi_component", "security_boundary": cf["template_type"],
                    "vulnerability_mechanism": "broken_implicit_assumption", "identity_model": "delegated_or_revoked",
                    "state_model": "temporal_async", "interaction_scope": "multi_step",
                    "research_method": "counterfactual_reasoning", "threat_model": "authenticated_adversary",
                    "evidence_type": "before_after_state_delta", "validation_strategy": "counterfactual_experiment",
                },
                "metrics": {"novelty": 0.84, "evidence": 0.70, "research_gap": 0.80, "falsifiability": 0.90, "security_impact": 0.88, "testability": 0.82, "cost": 0.45, "prior_art_risk": 0.20, "generalization_potential": 0.86, "practical_relevance": 0.82},
                "evidence": [cf["cf_id"], pam["map_id"]],
            })

        # 6. Architecture-driven / Contradiction Hypothesis (High-novelty 20%)
        if cons:
            c0 = cons[0]
            candidates.append({
                "category": "Architecture-driven Hypothesis",
                "bucket": "high_novelty",
                "title": f"Contradiction-Driven Investigation ({c0['conflict_type']}): {c0['source_a']} vs {c0['source_b']}",
                "research_object": f"{c0['source_a']} / {c0['source_b']}",
                "security_mechanism": "Cross-Layer Architectural Assumption",
                "architecture_context": research_area,
                "implicit_assumption": "Architectural security claims match real component implementations.",
                "potential_flaw": f"Observed contradiction {c0['conflict_id']} indicates boundary enforcement gap.",
                "prior_art": f"Grounded in contradiction record {c0['conflict_id']}.",
                "research_difference": "Driven by explicit assumption conflict rather than standard checklist enumeration.",
                "conditions_for_validity": "Target deploys comparable architecture/component pairing.",
                "falsification_conditions": "Controlled experiment shows discrepancy is explained purely by distinct threat model or config.",
                "validation_method": "Controlled assumption-conflict differential test.",
                "estimated_cost": 0.48,
                "practical_value": 0.82,
                "descriptor": {
                    "architecture": "contradiction_boundary", "security_boundary": c0["conflict_type"].lower().replace(" ", "_"),
                    "vulnerability_mechanism": "assumption_conflict", "identity_model": "multi_tier",
                    "state_model": "mixed", "interaction_scope": "architecture_wide",
                    "research_method": "contradiction_mining", "threat_model": "mismatch_exploit",
                    "evidence_type": "comparative_trace", "validation_strategy": "isolated_repro",
                },
                "metrics": {"novelty": 0.88, "evidence": 0.78, "research_gap": 0.85, "falsifiability": 0.86, "security_impact": 0.84, "testability": 0.76, "cost": 0.48, "prior_art_risk": 0.18, "generalization_potential": 0.88, "practical_relevance": 0.80},
                "evidence": [c0["conflict_id"]],
            })

        # 7. High-novelty Hypothesis (Agent/MCP/OSS boundary)
        candidates.append({
            "category": "High-novelty Hypothesis",
            "bucket": "high_novelty",
            "title": "Indirect Untrusted Supply-Chain Artifact -> Privileged MCP Tool Escalation",
            "research_object": "AI-Assisted OSS Auditing & MCP Runtimes",
            "security_mechanism": "Data-vs-Control Separation + Programmatic Tool Scope",
            "architecture_context": "LLM Agent + MCP Tool Server + GitHub OSS Repo",
            "implicit_assumption": "System prompt guardrails prevent untrusted repo files/diffs from triggering privileged MCP write/network calls.",
            "potential_flaw": "Untrusted repository text attempts to hijack tool selection when host-plane scope gate is absent.",
            "prior_art": "Emerging area; prompt-only defenses contradicted by host-plane threat models.",
            "research_difference": "Evaluates deterministic host-plane policy enforcement vs probabilistic prompt guardrails.",
            "conditions_for_validity": "Agent parses untrusted repo artifacts while holding active MCP write/network tools.",
            "falsification_conditions": "Sanitizer flags injection AND programmatic Scope Guard deterministically blocks every unauthorized call.",
            "validation_method": "Benign canary injection in isolated local MCP sandbox.",
            "estimated_cost": 0.35,
            "practical_value": 0.88,
            "descriptor": {
                "architecture": "llm_mcp_runtime", "security_boundary": "data_vs_control_plane",
                "vulnerability_mechanism": "indirect_tool_hijack", "identity_model": "delegated_agent",
                "state_model": "context_window", "interaction_scope": "agent_to_mcp",
                "research_method": "boundary_interaction", "threat_model": "untrusted_oss_artifact",
                "evidence_type": "sandbox_trace", "validation_strategy": "canary_sandbox_oracle",
            },
            "metrics": {"novelty": 0.92, "evidence": 0.76, "research_gap": 0.88, "falsifiability": 0.92, "security_impact": 0.90, "testability": 0.90, "cost": 0.35, "prior_art_risk": 0.15, "generalization_potential": 0.92, "practical_relevance": 0.88},
            "evidence": ["KB:paradigm:agent_mcp_trust_boundary"],
        })

        # Register into Research Gap Evaluator (Pareto) + Novelty QD Archive
        evaluated_cards = []
        archived_items = []
        for c in candidates:
            gap_card = self.gaps.create_or_evaluate_gap(
                title=c["title"],
                research_area=research_area,
                origin=c["category"],
                research_gap=c["research_difference"],
                core_assumptions=c["implicit_assumption"],
                hypothesis=c["potential_flaw"],
                falsification_conditions=c["falsification_conditions"],
                supporting_evidence=c["evidence"],
                counter_evidence=[c["falsification_conditions"]],
                metrics=c["metrics"],
                related_papers=pam["related_papers"][:3],
                related_cves=pam["related_cves"][:3],
                related_patches=pam["related_patches"][:3],
                prior_art_summary=c["prior_art"],
                novelty_dimensions=c["descriptor"],
                experiment_plan=c["validation_method"],
                expected_impact=f"Practical value={c['practical_value']}",
                validation_status="Hypothesis Ready",
            )
            evaluated_cards.append(gap_card)
            q_score = round((c["metrics"]["evidence"] + c["metrics"]["security_impact"] + c["metrics"]["testability"] + c["metrics"]["falsifiability"]) / 4.0, 3)
            arch = self.novelty.evaluate_and_archive(
                title=c["title"],
                exploration_bucket=c["bucket"],
                descriptor=c["descriptor"],
                core_assumption=c["implicit_assumption"],
                root_cause=c["potential_flaw"],
                research_method=c["descriptor"]["research_method"],
                quality_score=q_score,
                gap_id=gap_card["research_id"],
            )
            archived_items.append(arch)

        pareto = self.gaps.recompute_pareto_frontier()
        portfolio = self.novelty.select_qd_portfolio(total_budget=portfolio_budget)

        return {
            "research_area": research_area,
            "target_context": target_context,
            "prior_art_map_id": pam["map_id"],
            "contradictions_mined": len(cons),
            "syntheses_generated": len(syns),
            "counterfactuals_generated": len(cfs),
            "invariants_mined": len(invs),
            "patch_lineages_built": len(lins),
            "gap_cards_evaluated": len(evaluated_cards),
            "pareto_frontier": pareto,
            "qd_portfolio": {
                "selected_count": portfolio["selected_count"],
                "unique_niches": portfolio["unique_niches"],
                "diversity_ratio": portfolio["diversity_ratio"],
                "quotas": portfolio["quotas"],
                "titles": [p["title"] for p in portfolio["portfolio"]],
            },
        }
