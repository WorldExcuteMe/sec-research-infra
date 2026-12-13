"""Unit tests for RSI Phase 1 (v2.5): Proof-Carrying Verification Gate, Polyglot Adapters, Pre-Auth Sink Mapper, and Critical CNA Corpus."""
from __future__ import annotations

import ast
import tempfile
import unittest
from pathlib import Path

from sec_research.automation import (
    DeploymentBlindSpotAuditor,
    VerificationTier,
    check_verification_gate,
    classify_sensitivity,
    validate_verification_receipt,
)
from sec_research.execution.preauth_reachability import PreAuthReachabilityMapper
from sec_research.intel.critical_corpus import CriticalCorpusStore
from sec_research.storage.db import ResearchDB


class TestRSIPhase1V25(unittest.TestCase):
    def test_critical_and_preauth_escalate_to_l25(self) -> None:
        s_crit = classify_sensitivity(cwe_ids=["CWE-94"], summary="Template eval", cvss_score=9.8)
        self.assertEqual(s_crit["sensitivity_class"], "B+")
        self.assertEqual(s_crit["minimum_tier"], VerificationTier.L2_5_MINIMAL_HERMETIC_STACK.value)

        s_pre = classify_sensitivity(cwe_ids=["CWE-287"], summary="Auth bypass", is_preauth=True)
        self.assertEqual(s_pre["sensitivity_class"], "B+")
        self.assertEqual(s_pre["minimum_tier"], VerificationTier.L2_5_MINIMAL_HERMETIC_STACK.value)

    def test_proof_carrying_receipt_validation_and_gate(self) -> None:
        # Missing receipt blocks when require_receipt=True
        g_missing = check_verification_gate(
            verification_tier=VerificationTier.L2_5_MINIMAL_HERMETIC_STACK.value,
            cwe_ids=["CWE-94"],
            summary="Code exec",
            cvss_score=9.8,
            require_receipt=True,
        )
        self.assertFalse(g_missing["passed"])
        self.assertTrue(any("receipt" in b.lower() for b in g_missing["blockers"]))

        # Identical unpatched/patched fails differential check
        bad_r = validate_verification_receipt(
            {
                "target_commit": "abc1234",
                "command": "pytest tests/repro.py",
                "unpatched_observed": "HTTP 200",
                "patched_observed": "HTTP 200",
                "stack_components": ["nginx", "gunicorn", "redis"],
            },
            required_tier=VerificationTier.L2_5_MINIMAL_HERMETIC_STACK,
        )
        self.assertFalse(bad_r["valid"])

        # Valid proof-carrying receipt passes cleanly
        g_ok = check_verification_gate(
            verification_tier=VerificationTier.L2_5_MINIMAL_HERMETIC_STACK.value,
            cwe_ids=["CWE-94"],
            summary="Code exec",
            cvss_score=9.8,
            require_receipt=True,
            verification_receipt={
                "target_commit": "bc56e758",
                "command": "python3 scripts/repro_hermetic.py",
                "unpatched_observed": "HTTP 200 vulnerable_marker",
                "patched_observed": "HTTP 403 forbidden",
                "stack_components": ["nginx-default", "api-worker", "redis"],
                "evidence_sha256": "a" * 64,
            },
        )
        self.assertTrue(g_ok["passed"], f"Unexpected blockers: {g_ok['blockers']}")
        self.assertEqual(len(g_ok["receipt_validation"]["receipt_sha256"]), 64)

    def test_polyglot_blindspot_auditor_ts_go_traefik_and_unsupported_rust(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # TS/Next.js + Traefik repo
            (root / "traefik.yml").write_text("http:\n  routers:\n    app:\n      rule: Host(`example.com`)\n", encoding="utf-8")
            (root / "src").mkdir()
            (root / "src" / "middleware.ts").write_text("export function middleware(req) { return req; }\n", encoding="utf-8")
            (root / "src" / "server.ts").write_text(
                "app.set('trust proxy', true);\napp.use(authMiddleware);\napp.post('/api/v1/webhooks/import', handler);\n",
                encoding="utf-8",
            )
            (root / "cmd").mkdir()
            (root / "cmd" / "main.go").write_text(
                'package main\nfunc main() { r.Use(Auth()); r.GET("/api/v1/health", Health) }\n',
                encoding="utf-8",
            )
            audit = DeploymentBlindSpotAuditor().audit(
                root,
                claimed_routes=["POST /api/v1/webhooks/import", "GET /api/v1/health"],
            )
            self.assertIn("proxy:traefik", audit["detected_stacks"])
            self.assertIn("framework:ts_js", audit["detected_stacks"])
            self.assertIn("framework:go", audit["detected_stacks"])
            self.assertEqual(audit["stack_coverage"], "supported")
            self.assertTrue(audit["all_claimed_routes_verified"])
            self.assertGreaterEqual(len(audit["global_middleware_hooks"]), 2)

            # Pure Rust repo -> explicit unsupported_stack warning instead of silent empty pass
            rust_root = Path(td) / "rust_only"
            rust_root.mkdir()
            (rust_root / "main.rs").write_text("fn main() {}\n", encoding="utf-8")
            r_audit = DeploymentBlindSpotAuditor().audit(rust_root)
            self.assertEqual(r_audit["stack_coverage"], "unsupported_stack")
            self.assertIn(".rs", r_audit["unsupported_stack_warning"])

    def test_preauth_reachability_mapper_python_ts_go(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Synthetic Python file: 1 unguarded route calling helper with eval(), 1 guarded route
            (root / "app.py").write_text(
                "def _run_expr(x):\n"
                "    return eval(x)\n\n"
                "@app.post('/public/webhook/eval')\n"
                "def public_webhook():\n"
                "    return _run_expr('1+1')\n\n"
                "@app.post('/admin/eval')\n"
                "@login_required\n"
                "def admin_eval():\n"
                "    return _run_expr('1+1')\n",
                encoding="utf-8",
            )
            # Synthetic TS file: unguarded route calling child_process.exec
            (root / "routes.ts").write_text(
                "router.post('/public/import', (req, res) => {\n"
                "  child_process.exec(req.body.cmd);\n"
                "});\n",
                encoding="utf-8",
            )
            res = PreAuthReachabilityMapper().analyze(root)
            self.assertEqual(res["routes_inspected"], 3)
            self.assertEqual(res["total_leads"], 2)
            sinks = {x["sink_category"] for x in res["top_leads"]}
            self.assertIn("code_execution", sinks)
            self.assertIn("command_execution", sinks)
            # Guarded admin route must NOT appear in unauthenticated leads
            self.assertFalse(any(x["symbol"] == "admin_eval" for x in res["top_leads"]))

    def test_critical_corpus_seed_and_query(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = ResearchDB(Path(td) / "crit.db")
            store = CriticalCorpusStore(db)
            seeded = store.seed_from_json()
            self.assertTrue(seeded["seeded"])
            self.assertGreaterEqual(seeded["total_in_db"], 20)

            stats = store.stats()
            self.assertGreaterEqual(stats["total"], 20)
            self.assertIn("sandbox_escape", stats["by_boundary_crossed"])

            rows = store.query_patterns(boundary_crossed="sandbox_escape", limit=5)
            self.assertGreaterEqual(len(rows), 1)
            self.assertTrue(all(r["cvss_score"] >= 9.0 for r in rows))

    def test_v25_mcp_tools_defined(self) -> None:
        src = Path("mcp_server/sec_research_mcp.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        funcs = {n.name for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}
        for name in ("exec_map_preauth_sinks", "intel_sync_critical_corpus", "intel_query_critical_patterns"):
            self.assertIn(name, funcs)


if __name__ == "__main__":
    unittest.main()
