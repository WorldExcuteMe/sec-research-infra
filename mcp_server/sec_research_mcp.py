"""AI Security Research Infrastructure 2.0 — Universal Multi-Agent MCP Server (Gemini CLI / Claude Code / Codex / Cursor / Antigravity / Web DSH).

Mounted in ~/.dsh/profiles/web/cordis.patch.yml via `@deepseek-ai/dsh-mcp-client` (transport: stdio).
Exposes tools under namespace `mcp__sec_research__*`.
"""
from __future__ import annotations

import json
from typing import Any

from mcp.server.mcpserver import MCPServer

from sec_research.engine.research_engine import ResearchEngine
from sec_research.intel.connectors import IntelligenceSyncManager
from sec_research.kb.analyzers import ResearchKnowledgeAnalyzer
from sec_research.kb.hybrid_search import HybridKnowledgeSearch
from sec_research.kb.lifecycle import KnowledgeLifecycleManager
from sec_research.storage.db import ResearchDB

mcp = MCPServer(
    "sec_research",
    instructions=(
        "AI Security Research Infrastructure 2.0 MCP Server. "
        "Always validate scope before testing, search the knowledge base before hypothesizing, "
        "separate facts from unverified hypotheses, and require independent validation + SHA-256 evidence "
        "before marking any finding as verified."
    ),
)

_db = ResearchDB()
_sync = IntelligenceSyncManager(_db)
_search = HybridKnowledgeSearch(_db)
_lifecycle = KnowledgeLifecycleManager(_db)
_analyzer = ResearchKnowledgeAnalyzer(_db)
_engine = ResearchEngine(_db)


def _ok(data: Any) -> str:
    return json.dumps(data, ensure_ascii=False, indent=2)


# ── Intelligence & Knowledge Base Tools ──────────────────────────────────────

@mcp.tool()
def kb_hybrid_search(query: str, doc_types: list[str] | None = None, limit: int = 8, include_candidates: bool = True) -> str:
    """Search vulnerabilities, papers, patches, paradigms, invariants, and patterns via 5-way hybrid retrieval."""
    return _ok(_search.hybrid_query(query, doc_types=doc_types, limit=limit, include_candidates=include_candidates))


@mcp.tool()
def kb_exact_lookup(identifier: str) -> str:
    """Exact lookup by CVE/GHSA/OSV/CWE/WSTG/arXiv/Paradigm/Patch/Invariant ID plus 2-hop knowledge graph."""
    res = _search.exact_lookup(identifier)
    if not res:
        return _ok({"found": False, "identifier": identifier})
    res["relations"] = _search.graph_neighbors(res["doc_id"], depth=2)
    return _ok({"found": True, **res})


@mcp.tool()
def kb_stats() -> str:
    """Return current record counts across all 15 Security Intelligence & Research Knowledge Base modules."""
    return _ok(_db.stats())


@mcp.tool()
def intel_sync(source_id: str = "all", quick: bool = True) -> str:
    """Run incremental intelligence sync (source_id: all|nvd_cve|cisa_kev|first_epss|osv_vulns|github_ghsa|github_patches|arxiv_papers|top_venues_index)."""
    if source_id == "all":
        res = _sync.sync_all(quick=quick)
    elif source_id == "nvd_cve":
        res = _sync.sync_nvd(limit=12 if quick else 30)
    elif source_id == "cisa_kev":
        res = _sync.sync_cisa_kev(limit=12 if quick else 30)
    elif source_id == "first_epss":
        res = _sync.sync_epss(batch_limit=40)
    elif source_id == "osv_vulns":
        res = _sync.sync_osv(limit_per_pkg=4 if quick else 10)
    elif source_id == "github_ghsa":
        res = _sync.sync_ghsa(limit=12 if quick else 30)
    elif source_id == "github_patches":
        res = _sync.sync_github_patches(limit=6 if quick else 15)
    elif source_id == "arxiv_papers":
        res = _sync.sync_arxiv(max_results=12 if quick else 30)
    elif source_id == "top_venues_index":
        res = _sync.sync_top_venues(limit=10 if quick else 25)
    else:
        return _ok({"error": f"Unknown source_id: {source_id}"})
    emb = _search.build_embeddings()
    return _ok({"sync": res, "embeddings": emb})


@mcp.tool()
def analyze_cve_to_research(vuln_id: str) -> str:
    """Extract root cause, security invariant, and transferable pattern from a CVE + linked patches into candidate staging."""
    return _ok(_analyzer.analyze_cve_to_research(vuln_id))


@mcp.tool()
def analyze_paper_to_research(paper_id: str, fetch_pdf: bool = False) -> str:
    """Run 12-question Paper-to-Research analysis. Explicitly flags abstract_only when PDF fulltext is unavailable."""
    return _ok(_analyzer.analyze_paper_to_research(paper_id, fetch_pdf=fetch_pdf))


@mcp.tool()
def kb_list_candidates() -> str:
    """List staged candidate knowledge items awaiting quality review / human approval."""
    return _ok({"candidates": _lifecycle.list_candidates(), "open_conflicts": _lifecycle.list_conflicts()})


@mcp.tool()
def kb_lifecycle_transition(entity_type: str, entity_id: str, to_state: str, actor: str = "reviewer", reason: str = "") -> str:
    """Transition a knowledge item along the audited lifecycle (candidate_staged -> reviewed -> approved_prod -> validated)."""
    return _ok(_lifecycle.transition(entity_type, entity_id, to_state, actor=actor, reason=reason))


# ── Research Engine & Scope Guard Tools ──────────────────────────────────────

@mcp.tool()
def project_create(project_id: str, name: str, environment: str, scope_spec: dict, budget: dict | None = None) -> str:
    """Initialize an isolated research project (environment: local_lab | training_lab | authorized_src)."""
    return _ok(_engine.create_project(project_id, name, environment, scope_spec, budget))


@mcp.tool()
def scope_check(project_id: str, url: str, method: str = "GET", action_type: str = "read_probe") -> str:
    """Programmatically verify whether a target URL, method, port, and action_type are authorized by Scope Guard."""
    gw = _engine.get_scope_gateway(project_id)
    return _ok(gw.check(url, method=method, action_type=action_type, consume_rate=False).as_dict())


@mcp.tool()
def asm_update(
    project_id: str,
    architecture: dict | None = None,
    assets: list[dict] | None = None,
    endpoints: list[dict] | None = None,
    identity_model: dict | None = None,
    authz_matrix: list[dict] | None = None,
    workflows: list[dict] | None = None,
    trust_boundaries: list[dict] | None = None,
) -> str:
    """Update structured Attack Surface Model (architecture, APIs, identity, authz matrix, workflows, trust boundaries)."""
    return _ok(
        _engine.update_attack_surface(
            project_id,
            architecture=architecture, assets=assets, endpoints=endpoints,
            identity_model=identity_model, authz_matrix=authz_matrix,
            workflows=workflows, trust_boundaries=trust_boundaries,
        )
    )


@mcp.tool()
def hypotheses_generate(project_id: str) -> str:
    """Generate knowledge-grounded vulnerability hypotheses with falsification criteria and build a dynamic research plan."""
    hyps = _engine.generate_hypotheses(project_id)
    plan = _engine.build_research_plan(project_id)
    return _ok({"hypotheses_count": len(hyps), "plan": plan})


@mcp.tool()
def controlled_http_probe(
    project_id: str,
    url: str,
    method: str = "GET",
    headers: dict | None = None,
    body: str = "",
    identity_context: str = "anonymous",
    hyp_id: str | None = None,
    action_type: str = "read_probe",
) -> str:
    """Execute a Scope-Guard-enforced HTTP probe with automatic rate limiting, circuit breaking, and experiment logging."""
    res = _engine.execute_http_probe(
        project_id, url, method=method, headers=headers, body=body,
        identity_context=identity_context, hyp_id=hyp_id, action_type=action_type,
    )
    # Return compact structured output to protect agent context windows
    compact = {k: v for k, v in res.items() if k not in ("raw_request", "raw_response")}
    if "body" in compact and isinstance(compact["body"], str):
        compact["body"] = compact["body"][:2000]
    return _ok(compact)


@mcp.tool()
def finding_create_and_stage(
    project_id: str,
    title: str,
    cls: str,
    target: str,
    endpoint: str,
    verdict: str,
    hyp_id: str | None = None,
    severity: str = "medium",
    root_cause: str = "",
    impact: str = "",
) -> str:
    """Create a finding and promote it to 'candidate' state (requires explicit verifiable verdict criteria)."""
    created = _engine.create_finding(project_id, title, cls, target, endpoint, hyp_id=hyp_id, severity=severity, root_cause=root_cause, impact=impact)
    staged = _engine.transition_finding(created["finding_id"], "candidate", reason="Promoted with verdict criteria", verdict=verdict)
    return _ok(staged)


@mcp.tool()
def finding_validate_oracle(finding_id: int, oracle_path: str, ctx: dict | None = None) -> str:
    """Run Independent Validator subprocess Oracle against a candidate finding; verifies SHA-256 evidence before promoting."""
    return _ok(_engine.validate_candidate_with_oracle(finding_id, oracle_path, ctx=ctx))


@mcp.tool()
def report_generate(project_id: str) -> str:
    """Generate a secret-redacted SRC Markdown report (strictly verified findings with intact SHA-256 evidence only)."""
    out_path = _engine.generate_src_report(project_id)
    return _ok({"report_path": str(out_path)})


@mcp.tool()
def radar_generate(period: str = "weekly") -> str:
    """Generate source-backed Research Radar report (period: daily | weekly | monthly)."""
    from sec_research.radar.generator import ResearchRadarGenerator
    gen = ResearchRadarGenerator(_db)
    if period == "daily":
        return _ok(gen.generate_daily())
    if period == "monthly":
        return _ok(gen.generate_monthly())
    return _ok(gen.generate_weekly())


@mcp.tool()
def env_health_check() -> str:
    """Run automated Environment Health Check across runtimes, DB, Go PD tools, browsers, SAST, and Scope Guard."""
    from sec_research.env.health_check import run_health_check
    return _ok(run_health_check(db=_db))


# ── Research Frontier Engine 1.0 Tools ───────────────────────────────────────

@mcp.tool()
def frontier_prior_art_map(research_area: str, focus_query: str = "") -> str:
    """Build a traceable Prior Art Map (covered vs uncovered conditions, threat models, limitations, potential gaps)."""
    from sec_research.frontier.prior_art import PriorArtMapper
    return _ok(PriorArtMapper(_db).build_prior_art_map(research_area, focus_query))


@mcp.tool()
def frontier_mine_contradictions(limit: int = 8) -> str:
    """Mine assumption, implementation, architecture, version, and threat-model contradictions across KB sources."""
    from sec_research.frontier.contradiction import ContradictionMiner
    return _ok(ContradictionMiner(_db).mine_from_kb(limit=limit))


@mcp.tool()
def frontier_run_discovery(
    research_area: str = "API Security",
    target_context: str = "Modern Multi-Tenant API / OSS Backend",
    focus_domains: list[str] | None = None,
    portfolio_budget: int = 9,
) -> str:
    """Run full Research Frontier pipeline (Prior Art -> Contradictions -> Cross-domain -> Counterfactual -> Invariants -> Patch Lineage -> QD Novelty -> Pareto Gaps)."""
    from sec_research.frontier.hypothesis_engine import FrontierHypothesisEngine
    return _ok(FrontierHypothesisEngine(_db).run_frontier_discovery(research_area, target_context, focus_domains, portfolio_budget))


@mcp.tool()
def frontier_scan_oss_repo(repo_dir: str, max_files: int = 80) -> str:
    """Scan an authorized local / GitHub open-source repository for cross-route security invariant inconsistencies."""
    from sec_research.frontier.invariant_miner import SecurityInvariantMiner
    return _ok(SecurityInvariantMiner(_db).scan_oss_source_inconsistency(repo_dir, max_files=max_files))


@mcp.tool()
def frontier_scan_fresh_prs(
    target: str,
    since_days: int = 14,
    limit: int = 20,
    min_score: float = 2.0,
) -> str:
    """Fresh-PR Zero-Day-Delta Scanner: rank 0-14 day PRs/commits by time-decay freshness, security boundaries, and incomplete-fix sibling signals."""
    from sec_research.frontier.fresh_pr_scanner import FreshPRZeroDayDeltaScanner
    return _ok(FreshPRZeroDayDeltaScanner(_db).scan(target, since_days=since_days, limit=limit, min_score=min_score))


@mcp.tool()
def frontier_ingest_github_evolution(repo_full_name: str, limit: int = 5) -> str:
    """Ingest recent commit evolution of a GitHub open-source repository via `gh` CLI (sanitized untrusted data)."""
    from sec_research.frontier.non_sec_intel import NonSecurityKnowledgeIngestor
    return _ok(NonSecurityKnowledgeIngestor(_db).ingest_github_repo_evolution(repo_full_name, limit=limit))


@mcp.tool()
def frontier_check_negative_kb(candidate_hypothesis: str, current_architecture: str) -> str:
    """Check Negative Knowledge Engine for previously studied/falsified directions (supports reactivation under new architectures)."""
    from sec_research.frontier.negative_kb import NegativeKnowledgeEngine
    return _ok(NegativeKnowledgeEngine(_db).evaluate_suppression(candidate_hypothesis, current_architecture))


@mcp.tool()
def frontier_design_experiment(
    research_question: str,
    hypothesis: str,
    threat_model: str,
    test_environment: str,
    independent_variables: list[str],
    dependent_variables: list[str],
    control_variables: list[str],
    baseline: str,
    expected_results: str,
    counter_evidence: str,
    falsification_conditions: str,
    resource_budget: dict,
    evaluation_metrics: list[str],
    research_id: str | None = None,
) -> str:
    """Create a 13-element controlled scientific Experiment Design with explicit falsification conditions."""
    from sec_research.frontier.experiment_designer import ExperimentDesigner
    return _ok(
        ExperimentDesigner(_db).design_experiment(
            research_question=research_question, hypothesis=hypothesis, threat_model=threat_model,
            test_environment=test_environment, independent_variables=independent_variables,
            dependent_variables=dependent_variables, control_variables=control_variables,
            baseline=baseline, expected_results=expected_results, counter_evidence=counter_evidence,
            falsification_conditions=falsification_conditions, resource_budget=resource_budget,
            evaluation_metrics=evaluation_metrics, research_id=research_id,
        )
    )


@mcp.tool()
def frontier_abc_benchmark(rounds: int = 2) -> str:
    """Run controlled multi-round A/B/C Benchmark (Agent A Baseline vs Agent B Knowledge vs Agent C Frontier) across 12 metrics."""
    from sec_research.frontier.abc_benchmark import run_abc_benchmark
    return _ok(run_abc_benchmark(_db, rounds=rounds))


@mcp.tool()
def frontier_postmortem(project_id: str) -> str:
    """Run 14-point Frontier Postmortem auditing path convergence, cross-domain coverage, novelty, and negative knowledge updates."""
    from sec_research.frontier.postmortem import run_frontier_postmortem
    return _ok(run_frontier_postmortem(project_id, _db))



# ── Infrastructure 2.1 Universal & Executable Assets Tools ───────────────────

@mcp.tool()
def intel_sync_silent_fixes(per_repo: int = 15) -> str:
    """Monitor core OSS repos for security-semantic commits without CVE IDs (Silent Fix Radar)."""
    from sec_research.intel.connectors import IntelligenceSyncManager
    return _ok(IntelligenceSyncManager(_db).sync_silent_fixes(per_repo=per_repo))


@mcp.tool()
def intel_backfill_abstracts(limit: int = 50) -> str:
    """Backfill missing abstracts and arXiv links on peer-reviewed DOI papers via OpenAlex."""
    from sec_research.intel.connectors import IntelligenceSyncManager
    return _ok(IntelligenceSyncManager(_db).backfill_paper_abstracts(limit=limit))


@mcp.tool()
def kb_generate_semgrep_rule(patch_id: str) -> str:
    """Generate a starter Semgrep YAML variant-hunting rule from a real stored security patch diff."""
    from sec_research.kb.analyzers import ResearchKnowledgeAnalyzer
    return _ok(ResearchKnowledgeAnalyzer(_db).generate_semgrep_rule_for_patch(patch_id))


@mcp.tool()
def kb_generate_lab_fixture(paper_id: str) -> str:
    """Generate a minimal isolated local-lab verification fixture (positive & negative control) for an analyzed paper."""
    from sec_research.kb.analyzers import ResearchKnowledgeAnalyzer
    return _ok(ResearchKnowledgeAnalyzer(_db).generate_lab_fixture_for_paper(paper_id))


@mcp.tool()
def kb_cross_verify() -> str:
    """Run automated multi-source Cross-Verifier to promote corroborated candidate_staged records to approved_prod."""
    from sec_research.kb.lifecycle import CrossVerifier
    return _ok(CrossVerifier(_db).run_cross_verification())


@mcp.tool()
def radar_generate_delta() -> str:
    """Generate a Differential Delta Radar highlighting active KEV/high-EPSS CVEs, Silent Fixes, CCF-A/B papers, and Semgrep rules."""
    from sec_research.radar.generator import ResearchRadarGenerator
    return _ok(ResearchRadarGenerator(_db).generate_delta_radar())


# ── Execution-First v2.2 Engines (AST Matrix, Polyglot Oracles, Zero-Lag Seams) ─

@mcp.tool()
def exec_ast_guard_matrix(
    repo_path: str,
    subpath: str | None = None,
    languages: list[str] | None = None,
    min_peer_group_size: int = 3,
    top_outliers: int = 35,
) -> str:
    """Build real AST-backed Handler × Security Guard parity matrices (Python ast, Go go/parser, Rust/TS) and surface guard outliers."""
    from sec_research.execution.ast_guard_matrix import ASTGuardMatrixAnalyzer
    return _ok(
        ASTGuardMatrixAnalyzer().analyze(
            repo_path,
            subpath=subpath,
            languages=languages,
            min_peer_group_size=min_peer_group_size,
            top_outliers=top_outliers,
        )
    )


@mcp.tool()
def exec_parser_differential(
    corpus_name: str = "all",
    custom_inputs: list[str] | None = None,
    allowlist_regex: str | None = None,
    protected_prefix: str | None = None,
) -> str:
    """Execute live Python × Node.js (WHATWG URL) × Go (net/url) parser differentials to expose cross-layer authority and path normalization seams."""
    from sec_research.execution.polyglot_oracle import PolyglotParserDifferentialOracle
    return _ok(
        PolyglotParserDifferentialOracle().run_differential(
            corpus_name=corpus_name,
            custom_inputs=custom_inputs,
            allowlist_regex=allowlist_regex,
            protected_prefix=protected_prefix,
        )
    )


@mcp.tool()
def exec_isolated_test_oracle(
    repo_path: str,
    runner: str,
    test_args: list[str],
    timeout_sec: int = 90,
    project_id: str | None = None,
    finding_id: str | None = None,
    label: str = "isolated_oracle_run",
    persist_evidence: bool = False,
) -> str:
    """Run an isolated verification test (pytest, go_test, jest) safely without shell=True and produce SHA-256 content-addressed evidence."""
    from sec_research.execution.polyglot_oracle import IsolatedTestOracle
    return _ok(
        IsolatedTestOracle(_db).run_test(
            repo_path=repo_path,
            runner=runner,
            test_args=test_args,
            timeout_sec=timeout_sec,
            project_id=project_id,
            finding_id=finding_id,
            label=label,
            persist_evidence=persist_evidence,
        )
    )


@mcp.tool()
def exec_expand_patch_siblings(
    repo_path: str,
    commit_sha: str | None = None,
    since_days: int = 14,
    max_commits: int = 6,
) -> str:
    """Extract newly added guards from a fresh security commit (or top recent security fixes) and hunt untouched sibling files missing them."""
    from sec_research.execution.seam_miner import PatchSiblingExpander
    expander = PatchSiblingExpander()
    if commit_sha:
        return _ok(expander.expand_commit(repo_path, commit_sha))
    return _ok(expander.expand_fresh_security_commits(repo_path, since_days=since_days, max_commits=max_commits))


@mcp.tool()
def exec_audit_spec_invariants(
    repo_path: str,
    suites: list[str] | None = None,
    subpath: str | None = None,
    target_files: list[str] | None = None,
    top_leads: int = 30,
) -> str:
    """Audit repository files or fresh PR diffs directly against executable protocol-spec invariants (RFC 9700, SAML 2.0, HTTP Proxy, Auth Flow, MCP)."""
    from sec_research.execution.seam_miner import SpecInvariantAuditor
    return _ok(
        SpecInvariantAuditor().audit(
            repo_path,
            suites=suites,
            subpath=subpath,
            target_files=target_files,
            top_leads=top_leads,
        )
    )


# ── Security Automation & Continuous Disclosure Engine (v2.3) ────────────────

@mcp.tool()
def auto_audit_github_actions(
    repo_path: str,
    target_files: list[str] | None = None,
    repo_name: str | None = None,
    sarif_output_path: str | None = None,
) -> str:
    """Audit `.github/workflows/*.yml` for CI/CD supply-chain risks (pull_request_target checkout, run injection, workflow_run artifacts, write-all, unpinned actions, artipacked)."""
    from sec_research.automation.advisory_exporter import export_sarif
    from sec_research.automation.gha_auditor import GitHubActionsAuditor
    res = GitHubActionsAuditor().audit(repo_path, target_files=target_files, repo_name=repo_name)
    if sarif_output_path:
        res["sarif"] = export_sarif(
            res["findings"], tool_name="sec-research-infra/gha-auditor", output_path=sarif_output_path
        )["output_path"]
    return _ok(res)


@mcp.tool()
def auto_run_playbook(
    repo_path: str,
    playbook_path: str | None = None,
    repo_name: str | None = None,
    subpath: str | None = None,
    changed_only: bool = False,
    base_ref: str | None = None,
    since_days: int = 14,
    sarif_output_path: str | None = None,
) -> str:
    """Run a declarative YAML audit playbook (Fresh PRs -> Patch Siblings -> AST Matrix -> Spec Invariants -> GHA Audit -> Symbol-Fingerprint Reimport -> SARIF 2.1.0)."""
    from sec_research.automation.playbook_runner import AuditPlaybookRunner
    return _ok(
        AuditPlaybookRunner(_db).run(
            repo_path,
            playbook_path=playbook_path,
            repo_name=repo_name,
            subpath=subpath,
            changed_only=changed_only,
            base_ref=base_ref,
            since_days=since_days,
            sarif_output_path=sarif_output_path,
        )
    )


@mcp.tool()
def auto_mark_seam_fingerprint(
    repo: str,
    rel_path: str,
    symbol: str,
    rule_id: str,
    status: str,
    source_tool: str = "ast_guard_matrix",
    reason: str = "",
) -> str:
    """Mark a location-drift-resistant AST symbol fingerprint (e.g. falsified_safe, mitigated, active) to suppress future false positives or track regressions."""
    from sec_research.automation.lifecycle import SymbolFingerprintRegistry
    return _ok(
        SymbolFingerprintRegistry(_db).mark_status(
            repo=repo,
            rel_path=rel_path,
            symbol=symbol,
            rule_id=rule_id,
            status=status,
            source_tool=source_tool,
            reason=reason,
        )
    )


@mcp.tool()
def auto_disclosure_board(
    repo_full_name: str | None = None,
    status: str | None = None,
) -> str:
    """Return the multi-repo coordinated disclosure board with 90-day SLA countdowns, overdue alerts, and CVE/GHSA status."""
    from sec_research.automation.lifecycle import DisclosureTracker
    return _ok(DisclosureTracker(_db).board(repo_full_name=repo_full_name, status=status))


@mcp.tool()
def auto_disclosure_recheck(
    disclosure_id: str,
    repo_path: str,
    run_oracle: bool = False,
) -> str:
    """Re-check a tracked disclosure against a local repo HEAD (`git apply --check` + optional pytest oracle) to detect silent fixes or incomplete fixes."""
    from sec_research.automation.lifecycle import DisclosureTracker
    return _ok(DisclosureTracker(_db).recheck_disclosure(disclosure_id, repo_path, run_oracle=run_oracle))


@mcp.tool()
def auto_export_github_advisory(
    local_ref: str,
    repo_full_name: str,
    target_version: str,
    target_commit: str,
    title: str,
    cvss_vector: str,
    cwe_ids: list[str],
    summary: str = "",
    details_md: str = "",
    poc_md: str = "",
    impact: str = "",
    description_md: str = "",
    archetype: str = "",
    patch_diff: str = "",
    evidence_id: str = "",
    evidence_sha256: str = "",
    output_path: str | None = None,
) -> str:
    """Render a 1-to-1 GitHub Draft Security Advisory sheet (supports Archetype-Driven single-Description mode via description_md, exact CVSS v3.1 scoring, and fail-closed 0-PII/secret gate)."""
    from sec_research.automation.advisory_exporter import render_github_advisory
    return _ok(
        render_github_advisory(
            local_ref=local_ref,
            repo_full_name=repo_full_name,
            target_version=target_version,
            target_commit=target_commit,
            title=title,
            summary=summary,
            details_md=details_md,
            poc_md=poc_md,
            impact=impact,
            description_md=description_md,
            archetype=archetype,
            cvss_vector=cvss_vector,
            cwe_ids=cwe_ids,
            patch_diff=patch_diff,
            evidence_id=evidence_id,
            evidence_sha256=evidence_sha256,
            output_path=output_path,
        )
    )


@mcp.tool()
def auto_report_writing_brief(
    cwe_ids: list[str],
    title: str = "",
    summary: str = "",
    details: str = "",
    repo_hint: str = "",
    exemplar_limit: int = 2,
) -> str:
    """Classify a vulnerability into its Narrative Archetype and retrieve curated real-world published human GHSA exemplars from SQLite to guide non-formulaic advisory writing."""
    from sec_research.automation.report_architect import ExemplarAdvisoryStore
    return _ok(
        ExemplarAdvisoryStore(_db).build_writing_brief(
            cwe_ids=cwe_ids,
            title=title,
            summary=summary,
            details=details,
            repo_hint=repo_hint,
            exemplar_limit=exemplar_limit,
        )
    )


@mcp.tool()
def auto_lint_advisory_batch(target_dir_or_files: str | list[str]) -> str:
    """Audit a batch of draft advisories for cookie-cutter structural homogenization (heading Jaccard similarity, boilerplate repetition, word-count cadence) plus per-file CNA style and 0-PII readiness."""
    from sec_research.automation.report_architect import lint_batch_diversity
    return _ok(lint_batch_diversity(target_dir_or_files))


@mcp.tool()
def auto_sync_exemplar_advisories(online: bool = False, repos: list[str] | None = None) -> str:
    """Seed curated real-world human GHSA exemplars into SQLite+FTS5 from local seed JSON, or refresh live from GitHub public security-advisories API when online=True."""
    from sec_research.automation.report_architect import ExemplarAdvisoryStore
    store = ExemplarAdvisoryStore(_db)
    return _ok(store.sync_from_github(repos=repos) if online else store.seed_from_json())


@mcp.tool()
def auto_audit_blindspots(
    repo_path: str,
    claimed_routes: list[str] | None = None,
    target_files: list[str] | None = None,
) -> str:
    """Audit deployment-stack blind spots (Nginx Host forwarding, ProxyFix, TRUSTED_HOSTS, global middleware, exception cleanup, role gates) and verify claimed HTTP routes exist in source."""
    from sec_research.automation.verification_gate import DeploymentBlindSpotAuditor
    return _ok(
        DeploymentBlindSpotAuditor().audit(
            repo_path,
            claimed_routes=claimed_routes,
            target_files=target_files,
        )
    )




@mcp.tool()
def exec_map_preauth_sinks(
    repo_path: str,
    subpath: str | None = None,
    top_leads: int = 30,
) -> str:
    """Run defensive static analysis to map unauthenticated/public routes to dangerous sinks (code/command exec, deserialization, templates, file I/O, SSRF, token minting) across Python, TS/JS, and Go."""
    from sec_research.execution.preauth_reachability import PreAuthReachabilityMapper
    return _ok(PreAuthReachabilityMapper().analyze(repo_path, subpath=subpath, top_leads=top_leads))


@mcp.tool()
def intel_sync_critical_corpus(online: bool = False, repos: list[str] | None = None) -> str:
    """Seed defensive Critical (CVSS >= 9.0) CNA structural patterns into SQLite+FTS5, or refresh live from GitHub public security-advisories API when online=True."""
    from sec_research.intel.critical_corpus import CriticalCorpusStore
    store = CriticalCorpusStore(_db)
    return _ok(store.sync_from_github(repos=repos) if online else store.seed_from_json())


@mcp.tool()
def intel_query_critical_patterns(
    entry_surface: str | None = None,
    boundary_crossed: str | None = None,
    sink_category: str | None = None,
    query: str = "",
    limit: int = 10,
) -> str:
    """Query defensive Critical CNA structural patterns (entry_surface -> boundary_crossed -> sink_category + remediation_pattern) from SQLite+FTS5."""
    from sec_research.intel.critical_corpus import CriticalCorpusStore
    return _ok(
        CriticalCorpusStore(_db).query_patterns(
            entry_surface=entry_surface,
            boundary_crossed=boundary_crossed,
            sink_category=sink_category,
            query=query,
            limit=limit,
        )
    )




@mcp.tool()
def eval_rsi_benchmark(pack_version: str = "v2") -> str:
    """Evaluate a built-in static-analysis rule pack ('v1' baseline or 'v2' polyglot) on the offline Critical Train & Holdout benchmark splits."""
    from sec_research.eval.rsi_arena import BASELINE_RULE_PACK_V1, ENHANCED_RULE_PACK_V2, RSIArena
    pack = BASELINE_RULE_PACK_V1 if pack_version == "v1" else ENHANCED_RULE_PACK_V2
    arena = RSIArena(_db)
    return _ok({"train": arena.evaluate_rule_pack(pack, split="train"), "holdout": arena.evaluate_rule_pack(pack, split="holdout")})


@mcp.tool()
def eval_rsi_run_trial(
    detector_name: str,
    version_tag: str,
    rule_pack: dict,
    auto_promote: bool = True,
) -> str:
    """Run a Champion-Challenger RSI trial against the immutable Trust Plane + Holdout critical static benchmark and promote only on strict Holdout improvement with zero FP regression."""
    from sec_research.eval.rsi_arena import RSIArena
    return _ok(
        RSIArena(_db).run_challenger_trial(
            detector_name=detector_name,
            version_tag=version_tag,
            rule_pack=rule_pack,
            auto_promote=auto_promote,
        )
    )


@mcp.tool()
def eval_rsi_leaderboard(detector_name: str | None = None) -> str:
    """Return current RSI Champion detectors and recent trial telemetry from SQLite."""
    from sec_research.eval.rsi_arena import RSIArena
    return _ok(RSIArena(_db).leaderboard(detector_name=detector_name))




@mcp.tool()
def eval_courtroom_adjudicate(
    finding_ref: str,
    repo: str,
    title: str,
    description_md: str,
    cwe_ids: list[str],
    cvss_vector: str,
    verification_tier: str,
    verification_receipt: dict | None = None,
    require_receipt: bool = True,
    is_preauth: bool = False,
    repo_path: str | None = None,
    claimed_routes: list[str] | None = None,
    archetype: str | None = None,
) -> str:
    """Run the Adversarial Research Courtroom (Prover gates vs. Blue Skeptic built-in + learned falsifier rules) and persist the verdict docket."""
    from sec_research.eval.adversarial_courtroom import AdversarialCourtroom
    return _ok(
        AdversarialCourtroom(_db).adjudicate(
            finding_ref=finding_ref,
            repo=repo,
            title=title,
            description_md=description_md,
            cwe_ids=cwe_ids,
            cvss_vector=cvss_vector,
            verification_tier=verification_tier,
            verification_receipt=verification_receipt,
            require_receipt=require_receipt,
            is_preauth=is_preauth,
            repo_path=repo_path,
            claimed_routes=claimed_routes,
            archetype=archetype,
        )
    )


@mcp.tool()
def eval_record_triage_feedback(
    repo: str,
    outcome: str,
    maintainer_reason: str,
    cwe_ids: list[str] | None = None,
    disclosure_id: str = "",
    submitted_severity: str = "",
    final_severity: str = "",
) -> str:
    """Record a real maintainer GHSA triage outcome ('accepted', 'downgraded', 'rejected_informative', 'duplicate') and automatically compile downgrades/rejections into active Blue Falsifier rules."""
    from sec_research.eval.adversarial_courtroom import TriageFeedbackCompiler
    return _ok(
        TriageFeedbackCompiler(_db).record_outcome(
            repo=repo,
            outcome=outcome,
            maintainer_reason=maintainer_reason,
            cwe_ids=cwe_ids,
            disclosure_id=disclosure_id,
            submitted_severity=submitted_severity,
            final_severity=final_severity,
        )
    )


@mcp.tool()
def eval_list_falsifier_rules(active_only: bool = True) -> str:
    """List all built-in and triage-learned Blue Skeptic falsifier rules."""
    from sec_research.eval.adversarial_courtroom import TriageFeedbackCompiler
    return _ok(TriageFeedbackCompiler(_db).list_rules(active_only=active_only))


@mcp.tool()
def exec_sink_first_slice(
    repo_path: str,
    subpath: str | None = None,
    max_depth: int = 5,
    top_slices: int = 25,
) -> str:
    """Sink-First cross-file Python AST reverse call-graph slicer tracing crown-jewel sinks back to HTTP/API routes."""
    from sec_research.execution.sink_first_slicer import SinkFirstReverseSlicer
    return _ok(
        SinkFirstReverseSlicer().analyze(
            repo_path=repo_path,
            subpath=subpath,
            max_depth=max_depth,
            top_slices=top_slices,
        )
    )


@mcp.tool()
def exec_compose_risk_chains(
    findings: list[dict],
    repo_path: str | None = None,
    capabilities: dict[str, list[str]] | None = None,
) -> str:
    """Defensive architectural risk composition analyzer mapping findings against codebase capabilities to highlight defense-in-depth escalation priorities."""
    from sec_research.execution.risk_chain_analyzer import ArchitecturalRiskComposer
    return _ok(
        ArchitecturalRiskComposer().compose(
            findings=findings,
            repo_path=repo_path,
            capabilities=capabilities,
        )
    )


@mcp.tool()
def exec_parser_consistency_qa(cases: list[dict[str, str]] | None = None) -> str:
    """Defensive URL/path canonicalization consistency QA across urllib.parse, posixpath, and PurePosixPath."""
    from sec_research.execution.parser_consistency_qa import ParserConsistencyQA
    return _ok(ParserConsistencyQA().run_consistency_audit(cases=cases))


@mcp.tool()
def auto_pre_audit_gate(
    target: str,
    ecosystem: str = "web2",
    repo_path: str | None = None,
    check_online: bool = False,
) -> str:
    """Mandatory Step-0 ROI, ledger dedup, anti-AI/PVR policy, open-PR collision, and Dockerfile drift gate."""
    from sec_research.automation.pre_audit_gate import PreAuditROIGate
    return _ok(
        PreAuditROIGate(_db).evaluate(
            target=target, ecosystem=ecosystem, repo_path=repo_path, check_online=check_online
        )
    )


@mcp.tool()
def auto_target_ledger(
    action: str = "summary",
    target: str = "",
    ecosystem: str = "web2",
    status: str = "audited_clean",
    highest_cvss: float | None = None,
    findings_summary: str = "",
    exclusion_reason: str = "",
) -> str:
    """Manage unified Web2 + DeFi audited target deduplication ledger (`summary`, `lookup`, `record`, `seed`)."""
    from sec_research.automation.pre_audit_gate import AuditTargetLedger
    ledger = AuditTargetLedger(_db)
    if action == "seed":
        return _ok(ledger.seed_from_registry_markdown())
    if action == "lookup":
        return _ok(ledger.lookup(target, ecosystem=ecosystem or None))
    if action == "record":
        return _ok(
            ledger.record(
                repo_or_protocol=target, ecosystem=ecosystem, status=status,
                highest_cvss=highest_cvss, findings_summary=findings_summary,
                exclusion_reason=exclusion_reason,
            )
        )
    return _ok(ledger.summary())


@mcp.tool()
def frontier_reasoning_query(
    domain: str = "",
    query: str = "",
    abstraction_level: str | None = None,
    limit: int = 6,
) -> str:
    """Retrieve ReasoningBank transferable strategies & anti-patterns with anti-dead-formula boundaries."""
    from sec_research.frontier.reasoning_bank import ReasoningBank
    return _ok(
        ReasoningBank(_db).query_strategies(
            domain=domain, query=query, abstraction_level=abstraction_level, limit=limit
        )
    )


@mcp.tool()
def frontier_reasoning_distill(
    domain: str,
    outcome: str,
    title: str,
    principle: str,
    when_to_apply: str,
    when_not_to_apply: str,
    abstraction_level: str = "meta_question",
    proof_obligation: str = "",
) -> str:
    """Distill post-engagement insights via ACE Generator->Reflector->Curator incremental delta updates."""
    from sec_research.frontier.reasoning_bank import ReasoningBank
    return _ok(
        ReasoningBank(_db).distill_experience(
            domain=domain, outcome=outcome, title=title, principle=principle,
            when_to_apply=when_to_apply, when_not_to_apply=when_not_to_apply,
            abstraction_level=abstraction_level, proof_obligation=proof_obligation,
        )
    )


@mcp.tool()
def exec_icp_scaffold(
    repo: str,
    boundary_name: str,
    stated_invariant: str = "",
    target_commit: str = "",
) -> str:
    """Scaffold an Anthropic-style Informal Correctness Proof (ICP) sheet for a target trust boundary."""
    from sec_research.execution.icp_engine import InformalCorrectnessProofEngine
    return _ok(
        InformalCorrectnessProofEngine(_db).scaffold_proof(
            repo=repo, boundary_name=boundary_name,
            stated_invariant=stated_invariant, target_commit=target_commit,
        )
    )


@mcp.tool()
def exec_cloud_native_audit(
    repo_path: str,
    subpath: str | None = None,
    top_leads: int = 30,
) -> str:
    """Scan Go/K8s/Sandbox/Compose/SSO repositories for high-ROI Critical (CVSS >= 9.0) boundary patterns."""
    from sec_research.execution.cloud_native_auditor import CloudNativeCriticalAuditor
    return _ok(
        CloudNativeCriticalAuditor().analyze(repo_path=repo_path, subpath=subpath, top_leads=top_leads)
    )


@mcp.tool()
def defi_fork_diff(upstream_dir: str, target_dir: str) -> str:
    """Fork-differential Solidity analyzer (Zellic Forky style) isolating modified modifiers, math, callbacks, and EIP-7702 logic."""
    from sec_research.defi.evm_engine import ForkDifferentialAnalyzer
    return _ok(ForkDifferentialAnalyzer().diff_directories(upstream_dir=upstream_dir, target_dir=target_dir))


@mcp.tool()
def defi_invariant_harness(
    protocol_name: str,
    contract_name: str,
    invariant_ids: list[str] | None = None,
    output_path: str | None = None,
) -> str:
    """Generate a local-only Foundry StdInvariant test harness for EVM economic & EIP-7702 invariants."""
    from sec_research.defi.evm_engine import generate_foundry_invariant_harness
    return _ok(
        generate_foundry_invariant_harness(
            protocol_name=protocol_name, contract_name=contract_name,
            invariant_ids=invariant_ids, output_path=output_path,
        )
    )


@mcp.tool()
def intel_sync_industry(
    action: str = "query",
    org: str = "",
    query: str = "",
    online: bool = False,
    limit: int = 15,
) -> str:
    """Sync or query curated industrial security lab research (`summary_only` vs `fulltext` tracked explicitly)."""
    from sec_research.intel.industry_feeds import IndustryIntelConnector
    conn = IndustryIntelConnector(_db)
    if action == "seed":
        return _ok(conn.seed_from_json())
    if action == "sync":
        return _ok(conn.sync_feeds(online=online))
    return _ok({"items": conn.query_items(org=org, query=query, limit=limit)})


@mcp.tool()
def eval_rubric_score(
    title: str,
    description_md: str,
    cvss_vector: str,
    verification_tier: str = "L2_5_MINIMAL_HERMETIC_STACK",
    verification_receipt: dict | None = None,
    validator_verdict: dict | None = None,
    dimension_scores: dict[str, float] | None = None,
) -> str:
    """Evaluate a security advisory using the 10-Dimension Universal Maintainer Rubric and No-Upward-Claim-Drift Gate (no hard word cap)."""
    from sec_research.eval.rubric_v3 import evaluate_universal_rubric
    return _ok(
        evaluate_universal_rubric(
            title=title,
            description_md=description_md,
            cvss_vector=cvss_vector,
            verification_tier=verification_tier,
            verification_receipt=verification_receipt,
            validator_verdict=validator_verdict,
            dimension_scores=dimension_scores,
        )
    )


@mcp.tool()
def auto_validator_handoff(
    repo: str,
    target_commit: str,
    draft_path: str,
    local_repo_path: str = "",
    claimed_cvss_vector: str = "",
    summary_facts: str = "",
) -> str:
    """Generate a Cold Sealed Handoff prompt for 1 clean-context Adversarial Validator subagent (zero discovery history)."""
    from sec_research.eval.rubric_v3 import build_clean_validator_handoff
    return _ok(
        build_clean_validator_handoff(
            repo=repo,
            target_commit=target_commit,
            draft_path=draft_path,
            local_repo_path=local_repo_path,
            claimed_cvss_vector=claimed_cvss_vector,
            summary_facts=summary_facts,
        )
    )


if __name__ == "__main__":
    mcp.run(transport="stdio")
