"""Unit tests for v2.8 Defensive Deep Analysis & QA modules."""
from __future__ import annotations

import ast
import tempfile
import unittest
from pathlib import Path

from sec_research.config import WORKSPACE_ROOT
from sec_research.execution.parser_consistency_qa import ParserConsistencyQA
from sec_research.execution.risk_chain_analyzer import ArchitecturalRiskComposer
from sec_research.execution.sink_first_slicer import SinkFirstReverseSlicer


class TestV28DeepAnalysis(unittest.TestCase):
    def test_sink_first_cross_file_reverse_slicer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "engine.py").write_text(
                "def run_expression(expr: str):\n"
                "    return eval(expr)\n",
                encoding="utf-8",
            )
            (root / "service.py").write_text(
                "from engine import run_expression\n"
                "def evaluate_formula(payload: str):\n"
                "    return run_expression(payload)\n",
                encoding="utf-8",
            )
            (root / "routes.py").write_text(
                "@app.post('/api/v1/public/calc')\n"
                "def public_calc(body: dict):\n"
                "    return evaluate_formula(body['expr'])\n\n"
                "@app.post('/api/v1/admin/calc')\n"
                "@login_required\n"
                "def admin_calc(body: dict):\n"
                "    return evaluate_formula(body['expr'])\n",
                encoding="utf-8",
            )

            res = SinkFirstReverseSlicer().analyze(root, max_depth=5)
            self.assertEqual(res["files_scanned"], 3)
            self.assertEqual(res["sink_nodes_found"], 1)
            self.assertGreaterEqual(res["total_reachable_slices"], 2)

            top = res["top_slices"][0]
            self.assertEqual(top["entry_route"], "/api/v1/public/calc")
            self.assertFalse(top["auth_guard_on_path"])
            self.assertTrue(top["cross_file"])
            self.assertEqual(top["hop_count"], 2)
            self.assertEqual(top["severity"], "critical")
            self.assertEqual(top["cwe_ids"], ["CWE-94"])
            self.assertEqual(
                top["call_chain_entry_to_sink"],
                ["routes.py::public_calc", "service.py::evaluate_formula", "engine.py::run_expression"],
            )

            guarded = [s for s in res["top_slices"] if s["entry_route"] == "/api/v1/admin/calc"]
            self.assertEqual(len(guarded), 1)
            self.assertTrue(guarded[0]["auth_guard_on_path"])
            self.assertEqual(guarded[0]["severity"], "medium")

    def test_architectural_risk_composer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "sandbox_runner.py").write_text(
                "class CodeNode:\n"
                "    def execute(self, src): return sandbox_eval(src)\n",
                encoding="utf-8",
            )
            (root / "plugin_mgr.py").write_text(
                "def install_plugin(pkg):\n"
                "    return load_plugin(pkg)\n",
                encoding="utf-8",
            )
            findings = [
                {"id": "F-01", "title": "Missing RBAC on workflow endpoint", "cwe_ids": ["CWE-862"]},
                {"id": "F-02", "title": "Informational header", "cwe_ids": ["CWE-693"]},
            ]
            res = ArchitecturalRiskComposer().compose(findings=findings, repo_path=root)
            self.assertIn("dynamic_code_or_sandbox", res["capabilities_detected"])
            self.assertIn("plugin_or_extension_loader", res["capabilities_detected"])
            self.assertEqual(res["escalation_count"], 2)
            pattern_ids = {e["pattern_id"] for e in res["escalations"]}
            self.assertEqual(pattern_ids, {"COMP-AUTHZ-SANDBOX", "COMP-AUTHZ-PLUGIN"})

    def test_parser_consistency_qa(self) -> None:
        res = ParserConsistencyQA().run_consistency_audit()
        self.assertEqual(res["cases_tested"], 6)
        self.assertGreaterEqual(res["discrepancy_count"], 4)
        by_id = {r["id"]: r for r in res["results"]}
        self.assertTrue(by_id["NORM-01"]["discrepancy_detected"])
        self.assertTrue(by_id["NORM-02"]["discrepancy_detected"])
        self.assertTrue(by_id["NORM-06"]["discrepancy_detected"])
        self.assertFalse(by_id["NORM-04"]["discrepancy_detected"])

    def test_v28_mcp_tools_registered(self) -> None:
        mcp_file = WORKSPACE_ROOT / "mcp_server" / "sec_research_mcp.py"
        tree = ast.parse(mcp_file.read_text(encoding="utf-8"))
        tool_names = []
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef):
                for dec in node.decorator_list:
                    if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute) and dec.func.attr == "tool":
                        tool_names.append(node.name)
        self.assertGreaterEqual(len(tool_names), 61)
        for expected in ("exec_sink_first_slice", "exec_compose_risk_chains", "exec_parser_consistency_qa"):
            self.assertIn(expected, tool_names)


if __name__ == "__main__":
    unittest.main()
