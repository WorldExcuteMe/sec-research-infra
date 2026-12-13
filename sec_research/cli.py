"""Unified CLI entrypoint for AI Security Research Infrastructure 2.0."""
from __future__ import annotations

import argparse
import json
import sys


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="sec_research", description="AI Security Research Infrastructure 2.0 CLI")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("seed")
    p_sync = sub.add_parser("sync")
    p_sync.add_argument("--source", default="all")
    p_sync.add_argument("--full", action="store_true")
    p_search = sub.add_parser("search")
    p_search.add_argument("query")
    p_search.add_argument("--limit", type=int, default=8)
    p_radar = sub.add_parser("radar")
    p_radar.add_argument("--period", choices=("daily", "weekly", "monthly", "all"), default="all")
    sub.add_parser("benchmark")
    p_fr = sub.add_parser("frontier")
    p_fr.add_argument("--area", default="API Security")
    p_fr.add_argument("--context", default="Modern Multi-Tenant API / OSS Backend")
    p_fp = sub.add_parser("fresh-prs")
    p_fp.add_argument("target", help="Local git repo path or GitHub owner/repo")
    p_fp.add_argument("--days", type=int, default=14)
    p_fp.add_argument("--limit", type=int, default=20)
    p_fp.add_argument("--min-score", type=float, default=2.0)
    p_ast = sub.add_parser("ast-matrix")
    p_ast.add_argument("repo_path")
    p_ast.add_argument("--subpath", default=None)
    p_ast.add_argument("--lang", action="append", default=None)
    p_ast.add_argument("--top", type=int, default=35)
    p_pd = sub.add_parser("parser-diff")
    p_pd.add_argument("--corpus", default="all")
    p_pd.add_argument("--allowlist-regex", default=None)
    p_pd.add_argument("--protected-prefix", default=None)
    p_se = sub.add_parser("seam-expand")
    p_se.add_argument("repo_path")
    p_se.add_argument("--commit", default=None)
    p_se.add_argument("--days", type=int, default=14)
    p_sa = sub.add_parser("spec-audit")
    p_sa.add_argument("repo_path")
    p_sa.add_argument("--suite", action="append", default=None)
    p_sa.add_argument("--subpath", default=None)
    p_sa.add_argument("--top", type=int, default=30)
    p_gha = sub.add_parser("gha-audit")
    p_gha.add_argument("repo_path")
    p_gha.add_argument("--repo-name", default=None)
    p_gha.add_argument("--sarif", default=None)
    p_pb = sub.add_parser("playbook")
    p_pb.add_argument("repo_path")
    p_pb.add_argument("--playbook", default=None)
    p_pb.add_argument("--repo-name", default=None)
    p_pb.add_argument("--subpath", default=None)
    p_pb.add_argument("--changed-only", action="store_true")
    p_pb.add_argument("--base-ref", default=None)
    p_pb.add_argument("--since-days", type=int, default=14)
    p_pb.add_argument("--sarif", default=None)
    p_cvss = sub.add_parser("cvss")
    p_cvss.add_argument("vector")
    p_pii = sub.add_parser("pii-audit")
    p_pii.add_argument("target_path")
    p_fp_mark = sub.add_parser("fp-mark")
    p_fp_mark.add_argument("--repo", required=True)
    p_fp_mark.add_argument("--path", required=True)
    p_fp_mark.add_argument("--symbol", required=True)
    p_fp_mark.add_argument("--rule", required=True)
    p_fp_mark.add_argument("--status", required=True)
    p_fp_mark.add_argument("--source-tool", default="ast_guard_matrix")
    p_fp_mark.add_argument("--reason", default="")
    p_db = sub.add_parser("disclosure-board")
    p_db.add_argument("--repo", default=None)
    p_db.add_argument("--status", default=None)
    p_dr = sub.add_parser("disclosure-recheck")
    p_dr.add_argument("disclosure_id")
    p_dr.add_argument("repo_path")
    p_dr.add_argument("--run-oracle", action="store_true")
    p_bs = sub.add_parser("blindspot-audit")
    p_bs.add_argument("repo_path")
    p_bs.add_argument("--route", action="append", default=None)
    p_bs.add_argument("--file", action="append", default=None)
    p_la = sub.add_parser("lint-advisory")
    p_la.add_argument("advisory_path")
    p_la.add_argument("--archetype", default=None)
    p_lb = sub.add_parser("lint-batch")
    p_lb.add_argument("target_dir")
    p_rb = sub.add_parser("report-brief")
    p_rb.add_argument("--cwe", action="append", default=[])
    p_rb.add_argument("--title", default="")
    p_rb.add_argument("--summary", default="")
    p_rb.add_argument("--repo-hint", default="")
    p_rb.add_argument("--limit", type=int, default=2)
    p_se = sub.add_parser("sync-exemplars")
    p_se.add_argument("--online", action="store_true")
    p_se.add_argument("--repo", action="append", default=None)
    p_pm = sub.add_parser("preauth-map")
    p_pm.add_argument("repo_path")
    p_pm.add_argument("--subpath", default=None)
    p_pm.add_argument("--top", type=int, default=30)
    p_sc = sub.add_parser("sync-critical-corpus")
    p_sc.add_argument("--online", action="store_true")
    p_sc.add_argument("--repo", action="append", default=None)
    p_cp = sub.add_parser("critical-patterns")
    p_cp.add_argument("--entry", default=None)
    p_cp.add_argument("--boundary", default=None)
    p_cp.add_argument("--sink", default=None)
    p_cp.add_argument("--query", default="")
    p_cp.add_argument("--limit", type=int, default=10)
    p_rb2 = sub.add_parser("rsi-benchmark")
    p_rb2.add_argument("--pack", choices=["v1", "v2"], default="v2")
    p_rt = sub.add_parser("rsi-trial")
    p_rt.add_argument("rule_pack_json")
    p_rt.add_argument("--name", default="critical_static")
    p_rt.add_argument("--version", default="challenger")
    p_rl = sub.add_parser("rsi-leaderboard")
    p_rl.add_argument("--name", default=None)
    p_tf = sub.add_parser("triage-feedback")
    p_tf.add_argument("--repo", required=True)
    p_tf.add_argument("--outcome", required=True, choices=["accepted", "downgraded", "rejected_informative", "duplicate"])
    p_tf.add_argument("--reason", required=True)
    p_tf.add_argument("--cwe", action="append", default=[])
    p_tf.add_argument("--disclosure-id", default="")
    p_tf.add_argument("--submitted-severity", default="")
    p_tf.add_argument("--final-severity", default="")
    sub.add_parser("falsifier-rules")
    p_ss = sub.add_parser("sink-slice")
    p_ss.add_argument("repo_path")
    p_ss.add_argument("--subpath", default=None)
    p_ss.add_argument("--max-depth", type=int, default=5)
    p_ss.add_argument("--top", type=int, default=25)
    p_rc = sub.add_parser("risk-compose")
    p_rc.add_argument("findings_json")
    p_rc.add_argument("--repo-path", default=None)
    p_pq = sub.add_parser("parser-qa")
    p_pq.add_argument("--cases-json", default=None)
    p_abc = sub.add_parser("abc-benchmark")
    p_abc.add_argument("--rounds", type=int, default=2)
    p_pag = sub.add_parser("pre-audit-gate")
    p_pag.add_argument("--target", required=True)
    p_pag.add_argument("--ecosystem", default="web2", choices=["web2", "defi_evm"])
    p_pag.add_argument("--repo-path", default=None)
    p_pag.add_argument("--online", action="store_true")
    p_tl = sub.add_parser("target-ledger")
    p_tl.add_argument("--action", default="summary", choices=["summary", "lookup", "record", "seed"])
    p_tl.add_argument("--target", default="")
    p_tl.add_argument("--ecosystem", default="web2")
    p_tl.add_argument("--status", default="audited_clean")
    p_tl.add_argument("--cvss", type=float, default=None)
    p_tl.add_argument("--summary", default="")
    p_tl.add_argument("--reason", default="")
    p_rq = sub.add_parser("reasoning-query")
    p_rq.add_argument("--domain", default="")
    p_rq.add_argument("--query", default="")
    p_rq.add_argument("--level", default=None)
    p_rq.add_argument("--limit", type=int, default=6)
    p_rd = sub.add_parser("reasoning-distill")
    p_rd.add_argument("--domain", required=True)
    p_rd.add_argument("--outcome", default="success")
    p_rd.add_argument("--title", required=True)
    p_rd.add_argument("--principle", required=True)
    p_rd.add_argument("--when", required=True)
    p_rd.add_argument("--when-not", required=True)
    p_rd.add_argument("--level", default="meta_question")
    p_rd.add_argument("--proof-obligation", default="")
    p_icp = sub.add_parser("icp-scaffold")
    p_icp.add_argument("--repo", required=True)
    p_icp.add_argument("--boundary", required=True)
    p_icp.add_argument("--invariant", default="")
    p_icp.add_argument("--commit", default="")
    p_cna = sub.add_parser("cloud-native-audit")
    p_cna.add_argument("repo_path")
    p_cna.add_argument("--subpath", default=None)
    p_cna.add_argument("--top", type=int, default=30)
    p_dfd = sub.add_parser("defi-fork-diff")
    p_dfd.add_argument("upstream_dir")
    p_dfd.add_argument("target_dir")
    p_di = sub.add_parser("defi-invariants")
    p_di.add_argument("--protocol", default="TargetProtocol")
    p_di.add_argument("--contract", default="TargetContract")
    p_di.add_argument("--invariants", action="append", default=None)
    p_di.add_argument("--output", default=None)
    p_ii = sub.add_parser("industry-intel")
    p_ii.add_argument("--action", default="query", choices=["seed", "sync", "query"])
    p_ii.add_argument("--org", default="")
    p_ii.add_argument("--query", default="")
    p_ii.add_argument("--online", action="store_true")
    p_ii.add_argument("--limit", type=int, default=15)
    p_re = sub.add_parser("rubric-eval")
    p_re.add_argument("--title", required=True)
    p_re.add_argument("--description-file", required=True)
    p_re.add_argument("--cvss", required=True)
    p_re.add_argument("--tier", default="L2_5_MINIMAL_HERMETIC_STACK")
    p_re.add_argument("--verdict-json", default=None)
    p_re.add_argument("--scores-json", default=None)
    p_vh = sub.add_parser("validator-handoff")
    p_vh.add_argument("--repo", required=True)
    p_vh.add_argument("--commit", required=True)
    p_vh.add_argument("--draft-path", required=True)
    p_vh.add_argument("--repo-path", default="")
    p_vh.add_argument("--cvss", default="")
    p_vh.add_argument("--facts", default="")
    sub.add_parser("health")
    sub.add_parser("skills-sync")
    sub.add_parser("sync-silent-fixes")
    sub.add_parser("backfill-abstracts")
    sub.add_parser("cross-verify")
    sub.add_parser("delta-radar")
    sub.add_parser("agent-bootstrap")
    p_bak = sub.add_parser("backup")
    p_bak.add_argument("--label", default=None)
    p_res = sub.add_parser("restore")
    p_res.add_argument("backup_path")
    p_dash = sub.add_parser("dashboard")
    p_dash.add_argument("--port", type=int, default=8788)

    args = ap.parse_args(argv)
    from sec_research.storage.db import ResearchDB

    db = ResearchDB()
    if args.cmd == "seed":
        from sec_research.kb.seed_importer import import_all_seeds
        print(json.dumps(import_all_seeds(db), indent=2, ensure_ascii=False))
    elif args.cmd == "sync":
        from sec_research.intel.connectors import IntelligenceSyncManager
        from sec_research.kb.hybrid_search import HybridKnowledgeSearch
        mgr = IntelligenceSyncManager(db)
        quick = not args.full
        res = mgr.sync_all(quick=quick) if args.source == "all" else getattr(mgr, f"sync_{args.source}")()
        emb = HybridKnowledgeSearch(db).build_embeddings()
        print(json.dumps({"sync": res, "embeddings": emb}, indent=2, ensure_ascii=False))
    elif args.cmd == "search":
        from sec_research.kb.hybrid_search import HybridKnowledgeSearch
        print(json.dumps(HybridKnowledgeSearch(db).hybrid_query(args.query, limit=args.limit), indent=2, ensure_ascii=False))
    elif args.cmd == "radar":
        from sec_research.radar.generator import ResearchRadarGenerator
        gen = ResearchRadarGenerator(db)
        if args.period == "all":
            out = {"daily": gen.generate_daily(), "weekly": gen.generate_weekly(), "monthly": gen.generate_monthly()}
        else:
            out = getattr(gen, f"generate_{args.period}")()
        print(json.dumps(out, indent=2, ensure_ascii=False))
    elif args.cmd == "benchmark":
        from sec_research.eval.benchmark import run_migration_and_regression_benchmark
        print(json.dumps(run_migration_and_regression_benchmark(db), indent=2, ensure_ascii=False))
    elif args.cmd == "frontier":
        from sec_research.frontier.hypothesis_engine import FrontierHypothesisEngine
        print(json.dumps(FrontierHypothesisEngine(db).run_frontier_discovery(args.area, args.context), indent=2, ensure_ascii=False))
    elif args.cmd == "fresh-prs":
        from sec_research.frontier.fresh_pr_scanner import FreshPRZeroDayDeltaScanner
        print(json.dumps(FreshPRZeroDayDeltaScanner(db).scan(args.target, since_days=args.days, limit=args.limit, min_score=args.min_score), indent=2, ensure_ascii=False))
    elif args.cmd == "ast-matrix":
        from sec_research.execution.ast_guard_matrix import ASTGuardMatrixAnalyzer
        print(json.dumps(ASTGuardMatrixAnalyzer().analyze(args.repo_path, subpath=args.subpath, languages=args.lang, top_outliers=args.top), indent=2, ensure_ascii=False))
    elif args.cmd == "parser-diff":
        from sec_research.execution.polyglot_oracle import PolyglotParserDifferentialOracle
        print(json.dumps(PolyglotParserDifferentialOracle().run_differential(corpus_name=args.corpus, allowlist_regex=args.allowlist_regex, protected_prefix=args.protected_prefix), indent=2, ensure_ascii=False))
    elif args.cmd == "seam-expand":
        from sec_research.execution.seam_miner import PatchSiblingExpander
        exp = PatchSiblingExpander()
        res = exp.expand_commit(args.repo_path, args.commit) if args.commit else exp.expand_fresh_security_commits(args.repo_path, since_days=args.days)
        print(json.dumps(res, indent=2, ensure_ascii=False))
    elif args.cmd == "spec-audit":
        from sec_research.execution.seam_miner import SpecInvariantAuditor
        print(json.dumps(SpecInvariantAuditor().audit(args.repo_path, suites=args.suite, subpath=args.subpath, top_leads=args.top), indent=2, ensure_ascii=False))
    elif args.cmd == "gha-audit":
        from sec_research.automation.advisory_exporter import export_sarif
        from sec_research.automation.gha_auditor import GitHubActionsAuditor
        res = GitHubActionsAuditor().audit(args.repo_path, repo_name=args.repo_name)
        if args.sarif:
            res["sarif"] = export_sarif(res["findings"], tool_name="sec-research-infra/gha-auditor", output_path=args.sarif)["output_path"]
        print(json.dumps(res, indent=2, ensure_ascii=False))
    elif args.cmd == "playbook":
        from sec_research.automation.playbook_runner import AuditPlaybookRunner
        res = AuditPlaybookRunner(db).run(
            args.repo_path,
            playbook_path=args.playbook,
            repo_name=args.repo_name,
            subpath=args.subpath,
            changed_only=args.changed_only,
            base_ref=args.base_ref,
            since_days=args.since_days,
            sarif_output_path=args.sarif,
        )
        print(json.dumps(res, indent=2, ensure_ascii=False))
    elif args.cmd == "cvss":
        from sec_research.automation.advisory_exporter import calculate_cvss31
        print(json.dumps(calculate_cvss31(args.vector), indent=2, ensure_ascii=False))
    elif args.cmd == "pii-audit":
        from pathlib import Path
        from sec_research.automation.advisory_exporter import audit_pii_and_secrets
        tp = Path(args.target_path)
        files = [tp] if tp.is_file() else sorted(p for p in tp.rglob("*") if p.is_file())
        report = {"files_scanned": 0, "clean": True, "file_hits": {}}
        for fp in files:
            txt = fp.read_text(encoding="utf-8", errors="replace")
            r = audit_pii_and_secrets(txt)
            report["files_scanned"] += 1
            if not r["clean"]:
                report["clean"] = False
                report["file_hits"][str(fp)] = r["hits"]
        print(json.dumps(report, indent=2, ensure_ascii=False))
    elif args.cmd == "fp-mark":
        from sec_research.automation.lifecycle import SymbolFingerprintRegistry
        res = SymbolFingerprintRegistry(db).mark_status(
            repo=args.repo,
            rel_path=args.path,
            symbol=args.symbol,
            rule_id=args.rule,
            status=args.status,
            source_tool=args.source_tool,
            reason=args.reason,
        )
        print(json.dumps(res, indent=2, ensure_ascii=False))
    elif args.cmd == "disclosure-board":
        from sec_research.automation.lifecycle import DisclosureTracker
        print(json.dumps(DisclosureTracker(db).board(repo_full_name=args.repo, status=args.status), indent=2, ensure_ascii=False))
    elif args.cmd == "disclosure-recheck":
        from sec_research.automation.lifecycle import DisclosureTracker
        print(json.dumps(DisclosureTracker(db).recheck_disclosure(args.disclosure_id, args.repo_path, run_oracle=args.run_oracle), indent=2, ensure_ascii=False))
    elif args.cmd == "blindspot-audit":
        from sec_research.automation.verification_gate import DeploymentBlindSpotAuditor
        print(json.dumps(DeploymentBlindSpotAuditor().audit(args.repo_path, claimed_routes=args.route, target_files=args.file), indent=2, ensure_ascii=False))
    elif args.cmd == "lint-advisory":
        from sec_research.automation.advisory_exporter import lint_advisory_markdown_file
        print(json.dumps(lint_advisory_markdown_file(args.advisory_path, archetype=args.archetype), indent=2, ensure_ascii=False))
    elif args.cmd == "lint-batch":
        from sec_research.automation.report_architect import lint_batch_diversity
        print(json.dumps(lint_batch_diversity(args.target_dir), indent=2, ensure_ascii=False))
    elif args.cmd == "report-brief":
        from sec_research.automation.report_architect import ExemplarAdvisoryStore
        print(json.dumps(
            ExemplarAdvisoryStore(db).build_writing_brief(
                cwe_ids=args.cwe, title=args.title, summary=args.summary,
                repo_hint=args.repo_hint, exemplar_limit=args.limit,
            ),
            indent=2,
            ensure_ascii=False,
        ))
    elif args.cmd == "sync-exemplars":
        from sec_research.automation.report_architect import ExemplarAdvisoryStore
        store = ExemplarAdvisoryStore(db)
        res = store.sync_from_github(repos=args.repo) if args.online else store.seed_from_json()
        print(json.dumps(res, indent=2, ensure_ascii=False))
    elif args.cmd == "preauth-map":
        from sec_research.execution.preauth_reachability import PreAuthReachabilityMapper
        print(json.dumps(PreAuthReachabilityMapper().analyze(args.repo_path, subpath=args.subpath, top_leads=args.top), indent=2, ensure_ascii=False))
    elif args.cmd == "sync-critical-corpus":
        from sec_research.intel.critical_corpus import CriticalCorpusStore
        store = CriticalCorpusStore(db)
        res = store.sync_from_github(repos=args.repo) if args.online else store.seed_from_json()
        print(json.dumps(res, indent=2, ensure_ascii=False))
    elif args.cmd == "critical-patterns":
        from sec_research.intel.critical_corpus import CriticalCorpusStore
        print(json.dumps(CriticalCorpusStore(db).query_patterns(entry_surface=args.entry, boundary_crossed=args.boundary, sink_category=args.sink, query=args.query, limit=args.limit), indent=2, ensure_ascii=False))
    elif args.cmd == "rsi-benchmark":
        from sec_research.eval.rsi_arena import BASELINE_RULE_PACK_V1, ENHANCED_RULE_PACK_V2, RSIArena
        pack = BASELINE_RULE_PACK_V1 if args.pack == "v1" else ENHANCED_RULE_PACK_V2
        arena = RSIArena(db)
        print(json.dumps({"train": arena.evaluate_rule_pack(pack, split="train"), "holdout": arena.evaluate_rule_pack(pack, split="holdout")}, indent=2, ensure_ascii=False))
    elif args.cmd == "rsi-trial":
        from pathlib import Path
        from sec_research.eval.rsi_arena import RSIArena
        pack = json.loads(Path(args.rule_pack_json).read_text(encoding="utf-8"))
        print(json.dumps(RSIArena(db).run_challenger_trial(detector_name=args.name, version_tag=args.version, rule_pack=pack), indent=2, ensure_ascii=False))
    elif args.cmd == "rsi-leaderboard":
        from sec_research.eval.rsi_arena import RSIArena
        print(json.dumps(RSIArena(db).leaderboard(detector_name=args.name), indent=2, ensure_ascii=False))
    elif args.cmd == "triage-feedback":
        from sec_research.eval.adversarial_courtroom import TriageFeedbackCompiler
        print(json.dumps(TriageFeedbackCompiler(db).record_outcome(
            repo=args.repo, outcome=args.outcome, maintainer_reason=args.reason,
            cwe_ids=args.cwe, disclosure_id=args.disclosure_id,
            submitted_severity=args.submitted_severity, final_severity=args.final_severity,
        ), indent=2, ensure_ascii=False))
    elif args.cmd == "falsifier-rules":
        from sec_research.eval.adversarial_courtroom import TriageFeedbackCompiler
        print(json.dumps(TriageFeedbackCompiler(db).list_rules(), indent=2, ensure_ascii=False))
    elif args.cmd == "sink-slice":
        from sec_research.execution.sink_first_slicer import SinkFirstReverseSlicer
        print(json.dumps(SinkFirstReverseSlicer().analyze(args.repo_path, subpath=args.subpath, max_depth=args.max_depth, top_slices=args.top), indent=2, ensure_ascii=False))
    elif args.cmd == "risk-compose":
        from pathlib import Path
        from sec_research.execution.risk_chain_analyzer import ArchitecturalRiskComposer
        findings_data = json.loads(Path(args.findings_json).read_text(encoding="utf-8"))
        print(json.dumps(ArchitecturalRiskComposer().compose(findings=findings_data, repo_path=args.repo_path), indent=2, ensure_ascii=False))
    elif args.cmd == "parser-qa":
        from pathlib import Path
        from sec_research.execution.parser_consistency_qa import ParserConsistencyQA
        cases = json.loads(Path(args.cases_json).read_text(encoding="utf-8")) if args.cases_json else None
        print(json.dumps(ParserConsistencyQA().run_consistency_audit(cases=cases), indent=2, ensure_ascii=False))
    elif args.cmd == "abc-benchmark":
        from sec_research.frontier.abc_benchmark import run_abc_benchmark
        print(json.dumps(run_abc_benchmark(db, rounds=args.rounds), indent=2, ensure_ascii=False))
    elif args.cmd == "pre-audit-gate":
        from sec_research.automation.pre_audit_gate import PreAuditROIGate
        print(json.dumps(
            PreAuditROIGate(db).evaluate(
                args.target, ecosystem=args.ecosystem, repo_path=args.repo_path, check_online=args.online
            ),
            indent=2,
            ensure_ascii=False,
        ))
    elif args.cmd == "target-ledger":
        from sec_research.automation.pre_audit_gate import AuditTargetLedger
        ledger = AuditTargetLedger(db)
        if args.action == "seed":
            res = ledger.seed_from_registry_markdown()
        elif args.action == "lookup":
            res = ledger.lookup(args.target, ecosystem=args.ecosystem or None)
        elif args.action == "record":
            res = ledger.record(
                repo_or_protocol=args.target, ecosystem=args.ecosystem, status=args.status,
                highest_cvss=args.cvss, findings_summary=args.summary, exclusion_reason=args.reason,
            )
        else:
            res = ledger.summary()
        print(json.dumps(res, indent=2, ensure_ascii=False))
    elif args.cmd == "reasoning-query":
        from sec_research.frontier.reasoning_bank import ReasoningBank
        print(json.dumps(
            ReasoningBank(db).query_strategies(
                domain=args.domain, query=args.query, abstraction_level=args.level, limit=args.limit
            ),
            indent=2,
            ensure_ascii=False,
        ))
    elif args.cmd == "reasoning-distill":
        from sec_research.frontier.reasoning_bank import ReasoningBank
        print(json.dumps(
            ReasoningBank(db).distill_experience(
                domain=args.domain, outcome=args.outcome, title=args.title,
                principle=args.principle, when_to_apply=args.when, when_not_to_apply=args.when_not,
                abstraction_level=args.level, proof_obligation=args.proof_obligation,
            ),
            indent=2,
            ensure_ascii=False,
        ))
    elif args.cmd == "icp-scaffold":
        from sec_research.execution.icp_engine import InformalCorrectnessProofEngine
        print(json.dumps(
            InformalCorrectnessProofEngine(db).scaffold_proof(
                repo=args.repo, boundary_name=args.boundary,
                stated_invariant=args.invariant, target_commit=args.commit,
            ),
            indent=2,
            ensure_ascii=False,
        ))
    elif args.cmd == "cloud-native-audit":
        from sec_research.execution.cloud_native_auditor import CloudNativeCriticalAuditor
        print(json.dumps(
            CloudNativeCriticalAuditor().analyze(args.repo_path, subpath=args.subpath, top_leads=args.top),
            indent=2,
            ensure_ascii=False,
        ))
    elif args.cmd == "defi-fork-diff":
        from sec_research.defi.evm_engine import ForkDifferentialAnalyzer
        print(json.dumps(
            ForkDifferentialAnalyzer().diff_directories(args.upstream_dir, args.target_dir),
            indent=2,
            ensure_ascii=False,
        ))
    elif args.cmd == "defi-invariants":
        from sec_research.defi.evm_engine import generate_foundry_invariant_harness
        print(json.dumps(
            generate_foundry_invariant_harness(
                protocol_name=args.protocol, contract_name=args.contract,
                invariant_ids=args.invariants, output_path=args.output,
            ),
            indent=2,
            ensure_ascii=False,
        ))
    elif args.cmd == "industry-intel":
        from sec_research.intel.industry_feeds import IndustryIntelConnector
        conn = IndustryIntelConnector(db)
        if args.action == "seed":
            res = conn.seed_from_json()
        elif args.action == "sync":
            res = conn.sync_feeds(online=args.online)
        else:
            res = {"items": conn.query_items(org=args.org, query=args.query, limit=args.limit)}
        print(json.dumps(res, indent=2, ensure_ascii=False))
    elif args.cmd == "rubric-eval":
        from pathlib import Path
        from sec_research.eval.rubric_v3 import evaluate_universal_rubric
        desc = Path(args.description_file).read_text(encoding="utf-8")
        verdict = json.loads(Path(args.verdict_json).read_text(encoding="utf-8")) if args.verdict_json else None
        scores = json.loads(Path(args.scores_json).read_text(encoding="utf-8")) if args.scores_json else None
        print(json.dumps(
            evaluate_universal_rubric(
                title=args.title,
                description_md=desc,
                cvss_vector=args.cvss,
                verification_tier=args.tier,
                validator_verdict=verdict,
                dimension_scores=scores,
            ),
            indent=2,
            ensure_ascii=False,
        ))
    elif args.cmd == "validator-handoff":
        from sec_research.eval.rubric_v3 import build_clean_validator_handoff
        print(json.dumps(
            build_clean_validator_handoff(
                repo=args.repo,
                target_commit=args.commit,
                draft_path=args.draft_path,
                local_repo_path=args.repo_path,
                claimed_cvss_vector=args.cvss,
                summary_facts=args.facts,
            ),
            indent=2,
            ensure_ascii=False,
        ))
    elif args.cmd == "health":
        from sec_research.env.health_check import run_health_check
        print(json.dumps(run_health_check(db), indent=2, ensure_ascii=False))
    elif args.cmd == "sync-silent-fixes":
        from sec_research.intel.connectors import IntelligenceSyncManager
        print(json.dumps(IntelligenceSyncManager(db).sync_silent_fixes(), indent=2, ensure_ascii=False))
    elif args.cmd == "backfill-abstracts":
        from sec_research.intel.connectors import IntelligenceSyncManager
        print(json.dumps(IntelligenceSyncManager(db).backfill_paper_abstracts(), indent=2, ensure_ascii=False))
    elif args.cmd == "cross-verify":
        from sec_research.kb.lifecycle import CrossVerifier
        print(json.dumps(CrossVerifier(db).run_cross_verification(), indent=2, ensure_ascii=False))
    elif args.cmd == "agent-bootstrap":
        from sec_research.skills.manager import build_and_sync_skills
        from sec_research.env.health_check import run_health_check
        sk = build_and_sync_skills(db)
        hc = run_health_check(db, write_report=False)
        svcs = hc.get("services", {})
        print(json.dumps({"skills": sk, "agent_configs": svcs.get("agent_configs", {}), "universal_agent_ready": svcs.get("universal_agent_ready")}, indent=2, ensure_ascii=False))
    elif args.cmd == "delta-radar":
        from sec_research.radar.generator import ResearchRadarGenerator
        print(json.dumps(ResearchRadarGenerator(db).generate_delta_radar(), indent=2, ensure_ascii=False))
    elif args.cmd == "skills-sync":
        from sec_research.skills.manager import build_and_sync_skills
        print(json.dumps(build_and_sync_skills(db), indent=2, ensure_ascii=False))
    elif args.cmd == "backup":
        print(json.dumps(db.backup(args.label), indent=2, ensure_ascii=False))
    elif args.cmd == "restore":
        print(json.dumps(db.restore(args.backup_path), indent=2, ensure_ascii=False))
    elif args.cmd == "dashboard":
        import uvicorn
        uvicorn.run("dashboard.app:app", host="127.0.0.1", port=args.port, reload=False)
    return 0


if __name__ == "__main__":
    sys.exit(main())
