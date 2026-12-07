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
    p_abc = sub.add_parser("abc-benchmark")
    p_abc.add_argument("--rounds", type=int, default=2)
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
        print(json.dumps(lint_advisory_markdown_file(args.advisory_path), indent=2, ensure_ascii=False))
    elif args.cmd == "abc-benchmark":
        from sec_research.frontier.abc_benchmark import run_abc_benchmark
        print(json.dumps(run_abc_benchmark(db, rounds=args.rounds), indent=2, ensure_ascii=False))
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
