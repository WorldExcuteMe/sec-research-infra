"""Unit tests for Execution-First v2.2 engines (AST Guard Matrix, Polyglot Oracles, Zero-Lag Seam Miner)."""
from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path

from sec_research.execution.ast_guard_matrix import ASTGuardMatrixAnalyzer, find_go_binary
from sec_research.execution.polyglot_oracle import IsolatedTestOracle, PolyglotParserDifferentialOracle
from sec_research.execution.seam_miner import PatchSiblingExpander, SpecInvariantAuditor
from sec_research.frontier.fresh_pr_scanner import NOISE_TITLE_RE


class TestExecutionFirstV22(unittest.TestCase):
    def test_fresh_pr_noise_filter_catches_scoped_bump(self) -> None:
        self.assertIsNotNone(NOISE_TITLE_RE.search("core: bump goauthentik/fips-debian from 13.1 to 13.2 (#28440)"))
        self.assertIsNotNone(NOISE_TITLE_RE.search("web: fix duration format hint (#28441)"))
        self.assertIsNone(NOISE_TITLE_RE.search("providers/oauth2: revoke refresh token families on reuse (#27750)"))

    def test_ast_guard_matrix_python_and_go_outliers(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sec_res_ast_test_") as td:
            root = Path(td)
            py_dir = root / "app" / "views"
            py_dir.mkdir(parents=True)
            (py_dir / "items.py").write_text(
                """
class BaseAPIView:
    pass

class ItemListView(APIView):
    permission_classes = [IsAuthenticated]
    def get(self, request):
        self.check_object_permissions(request, obj)
        return ok()

class ItemUpdateView(APIView):
    permission_classes = [IsAuthenticated]
    def post(self, request):
        self.check_object_permissions(request, obj)
        return ok()

class ItemDeleteView(APIView):
    permission_classes = [IsAuthenticated]
    def delete(self, request):
        self.check_object_permissions(request, obj)
        return ok()

class ItemExportView(APIView):
    permission_classes = [AllowAny]
    def get(self, request):
        try:
            return export_all()
        except Exception:
            return True
""",
                encoding="utf-8",
            )

            go_dir = root / "api"
            go_dir.mkdir(parents=True)
            (go_dir / "conversations.go").write_text(
                """package api

import "net/http"

type Plugin struct{}

func (p *Plugin) handleCreateConversation(w http.ResponseWriter, r *http.Request) {
	p.checkAnalysisSource(r)
	p.requireAuth(r)
}

func (p *Plugin) handleReplyConversation(w http.ResponseWriter, r *http.Request) {
	p.checkAnalysisSource(r)
	p.requireAuth(r)
}

func (p *Plugin) handleSummarizeConversation(w http.ResponseWriter, r *http.Request) {
	p.checkAnalysisSource(r)
	p.requireAuth(r)
}

func (p *Plugin) handleGetConversation(w http.ResponseWriter, r *http.Request) {
	p.requireAuth(r)
}
""",
                encoding="utf-8",
            )

            res = ASTGuardMatrixAnalyzer().analyze(root, languages=["python", "go"], min_peer_group_size=3)
            self.assertEqual(res["parser_backends"]["python"], "stdlib_ast")
            if find_go_binary():
                self.assertEqual(res["parser_backends"]["go"], "go/parser")

            outlier_handlers = {o["handler"]: [m["guard"] for m in o["missing_guards"]] for o in res["top_outliers"]}
            self.assertIn("ItemExportView.get", outlier_handlers)
            self.assertIn("check_object_permissions", outlier_handlers["ItemExportView.get"])
            self.assertIn("handleGetConversation", outlier_handlers)
            self.assertIn("checkAnalysisSource", outlier_handlers["handleGetConversation"])

            anti_types = {a["anti_guard"] for a in res["anti_guard_findings"]}
            self.assertIn("AllowAny", anti_types)
            self.assertIn("fail_open_except", anti_types)

    def test_polyglot_parser_differential_real_runtimes(self) -> None:
        oracle = PolyglotParserDifferentialOracle()
        res = oracle.run_differential(
            corpus_name="proxy_allowlist",
            allowlist_regex=r"^/api/public/",
            protected_prefix="/api/internal",
        )
        self.assertIn("python", res["active_runtimes"])
        self.assertGreater(res["vectors_executed"], 5)
        self.assertGreater(res["differential_count"], 0)
        bypass_ids = {d["id"] for d in res["differentials"] if d.get("allowlist_bypass")}
        self.assertIn("pa-dotdot-escape", bypass_ids)

        auth_res = oracle.run_differential(corpus_name="authority_origin")
        # Backslash before @ or embedded tab diverges between WHATWG Node URL and Python/Go RFC 3986
        self.assertGreater(auth_res["differential_count"], 0)

    def test_isolated_test_oracle_safety_and_sha256(self) -> None:
        oracle = IsolatedTestOracle()
        with self.assertRaises(ValueError):
            oracle.run_test(repo_path=".", runner="pytest", test_args=["tests; whoami"])
        with self.assertRaises(ValueError):
            oracle.run_test(repo_path=".", runner="bash", test_args=["-c", "echo hi"])

        with tempfile.TemporaryDirectory(prefix="sec_res_iso_test_") as td:
            tf = Path(td) / "test_mini.py"
            tf.write_text("def test_ok():\n    assert 1 + 1 == 2\n", encoding="utf-8")
            from sec_research.engine.research_engine import ResearchEngine
            from sec_research.storage.db import ResearchDB
            tmp_db = ResearchDB(Path(td) / "tmp_test.db")
            tmp_db.migrate()
            ResearchEngine(tmp_db).create_project(
                project_id="p1",
                name="p1",
                environment="local_lab",
                scope_spec={"allowed_hosts": ["127.0.0.1"]},
            )
            out = IsolatedTestOracle(tmp_db).run_test(
                repo_path=td,
                runner="pytest",
                test_args=["-q", "test_mini.py"],
                project_id="p1",
                finding_id="f1",
                persist_evidence=True,
            )
            self.assertTrue(out["passed"])
            self.assertEqual(len(out["sha256"]), 64)
            self.assertTrue(out["evidence_id"].startswith("ev-"))

    def test_patch_sibling_expander_and_spec_auditor(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sec_res_seam_test_") as td:
            repo = Path(td)
            handlers = repo / "src" / "proxy" / "handlers"
            handlers.mkdir(parents=True)
            (handlers / "nginx_forward.py").write_text(
                "def handle(req):\n    uri = req.headers['X-Original-Uri']\n    return allowlist_match(uri)\n",
                encoding="utf-8",
            )
            (handlers / "traefik_forward.py").write_text(
                "def handle(req):\n    uri = req.headers['X-Original-Uri']\n    return allowlist_match(uri)\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "-C", str(repo), "init"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.com"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.name", "Tester"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "add", "."], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)

            # Security patch fixes nginx_forward.py ONLY, forgetting traefik_forward.py!
            (handlers / "nginx_forward.py").write_text(
                "def handle(req):\n    uri = normalize_forward_path(req.headers['X-Original-Uri'])\n    return allowlist_match(uri)\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "-C", str(repo), "add", "."], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-m", "fix(proxy): normalize forward-auth path"], check=True, capture_output=True)
            sha = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()

            exp = PatchSiblingExpander().expand_commit(repo, sha)
            self.assertIn("normalize_forward_path", exp["new_guard_symbols"])
            sib_files = [s["sibling_file"] for s in exp["sibling_leads"]]
            self.assertIn("src/proxy/handlers/traefik_forward.py", sib_files)

            # Spec invariant audit catches unnormalized allowlist + raw header
            spec_res = SpecInvariantAuditor().audit(repo, suites=["http_proxy_normalization"])
            flagged_files = {lead["file"] for lead in spec_res["top_leads"]}
            self.assertIn("src/proxy/handlers/traefik_forward.py", flagged_files)


if __name__ == "__main__":
    unittest.main()
