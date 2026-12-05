"""交付层测试：KB 导入 / 报告生成 / 图谱回灌。"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(TOOLS))

import evidence  # noqa: E402
import findings  # noqa: E402
import graph  # noqa: E402
import graph_sync  # noqa: E402
import kb_import  # noqa: E402
import report  # noqa: E402


class TestKbImport(unittest.TestCase):
    def test_parse_and_merge(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "a.md").write_text("# WSTG-APIT-01 Test API Recon\nbody\n", encoding="utf-8")
            (base / "b.md").write_text("## WSTG-CLNT-99 Custom check\n", encoding="utf-8")
            items = kb_import.parse_dir(base)
            ids = {i["id"] for i in items}
            self.assertEqual(ids, {"WSTG-APIT-01", "WSTG-CLNT-99"})
            out = base / "extra.json"
            first = kb_import.merge(items, out)
            self.assertEqual(first["added"], 2)
            second = kb_import.merge(items, out)
            self.assertEqual(second["added"], 0)  # 幂等

    def test_import_asvs_nested_schema(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            src = base / "asvs.json"
            src.write_text(json.dumps({"Requirements": [
                {"Shortcode": "V4", "Name": "Access Control", "Items": [
                    {"Shortcode": "V4.1", "Name": "General", "Items": [
                        {"Shortcode": "V4.1.1", "Description": "Verify least privilege",
                         "L1": {"Required": True}},
                        {"Shortcode": "V4.1.3", "Description": "Verify object-level authz",
                         "L2": {"Required": True}}]}]}]}), encoding="utf-8")
            orig = kb_import.ASVS_OUT
            kb_import.ASVS_OUT = base / "asvs_extra.json"
            try:
                out = kb_import.import_asvs(src)
            finally:
                kb_import.ASVS_OUT = orig
            self.assertEqual(out["requirements"], 2)
            data = json.loads((base / "asvs_extra.json").read_text(encoding="utf-8"))
            levels = {r["id"]: r["level"] for c in data["chapters"] for r in c["requirements"]}
            self.assertEqual(levels, {"V4.1.1": 1, "V4.1.3": 2})


class TestReport(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self._orig = [(m, m.ENGAGEMENTS) for m in (findings, evidence)]
        for m, _ in self._orig:
            m.ENGAGEMENTS = self.base
        ev = evidence.record("acme", "GET /api/users/2 HTTP/1.1\nCookie: a=1\n\n",
                             "HTTP/1.1 200 OK\n\n{\"email\":\"b@x.test\"}")
        fid = findings.add("acme", title="BOLA 跨账号读取", cls="bola", target="app.demo.test",
                           endpoint="GET /api/users/2", severity="high")
        findings.transition("acme", fid, "candidate", verdict="返回 B 的邮箱")
        findings.transition("acme", fid, "verified", reason="ok", evidence_id=ev["ev_id"])
        self.ev_id = ev["ev_id"]

    def tearDown(self):
        for m, orig in self._orig:
            m.ENGAGEMENTS = orig
        self.tmp.cleanup()

    def test_build_contains_evidence(self):
        path = report.build("acme", self.base)
        text = path.read_text(encoding="utf-8")
        self.assertIn("已验证漏洞：1 条", text)
        self.assertIn("GET /api/users/2", text)
        self.assertIn("b@x.test", text)
        self.assertIn(self.ev_id, text)
        self.assertIn("| `app.demo.test` | 1 | high |", text)   # 按目标分组 + 严重级
        self.assertIn("### 状态变更", text)                    # 审计时间线

    def test_refuse_when_evidence_tampered(self):
        ev_dir = self.base / "acme" / "evidence" / self.ev_id
        (ev_dir / "response.txt").write_bytes(b"tampered")
        with self.assertRaises(SystemExit):
            report.build("acme", self.base)

    def test_refuse_without_verified(self):
        with self.assertRaises(SystemExit):
            report.build("empty-eng", self.base)


class TestGraphSync(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self._orig_db = graph.DB
        self._orig_findings = findings.ENGAGEMENTS
        graph.DB = self.base / "graph.db"
        findings.ENGAGEMENTS = self.base
        graph.Graph().seed()

    def tearDown(self):
        graph.DB = self._orig_db
        findings.ENGAGEMENTS = self._orig_findings
        self.tmp.cleanup()

    def test_sync_gaps_and_regression(self):
        eng = self.base / "acme"
        eng.mkdir(parents=True)
        (eng / "actions.json").write_text(json.dumps({
            "knowledge_gaps": ["csrf"],
            "regression_cases": [{"finding_id": 7, "endpoint": "GET /x",
                                  "cls": "bola", "evidence_id": "abc123"}],
        }), encoding="utf-8")
        out = graph_sync.sync("acme")
        self.assertTrue(any("class:csrf" in e for e in out["created_edges"]))
        g = graph.Graph()
        node = g.node("finding:acme:7")
        self.assertEqual(node["kind"], "finding")
        edges = {e["rel"] for e in g.out_edges("finding:acme:7")}
        self.assertEqual(edges, {"instance_of", "evidenced_by"})

    def test_sync_idempotent_and_gap_resolution(self):
        eng = self.base / "acme"
        eng.mkdir(parents=True)
        (eng / "actions.json").write_text(json.dumps({
            "knowledge_gaps": ["csrf"],
            "regression_cases": [{"finding_id": 7, "endpoint": "GET /x", "cls": "bola"}],
        }), encoding="utf-8")
        graph_sync.sync("acme")
        before = graph.Graph().stats()
        graph_sync.sync("acme")
        after = graph.Graph().stats()
        self.assertEqual(before["total_nodes"], after["total_nodes"])
        self.assertEqual(before["total_edges"], after["total_edges"])

        # 补上 Skill 后，gap 标记应被清掉
        g = graph.Graph()
        g.add_node("skill:csrf-test", "skill", "test")
        g.add_edge("class:csrf", "skill:csrf-test", "covered_by")
        out = graph_sync.sync("acme")
        self.assertIn("class:csrf", out["resolved_gaps"])
        self.assertFalse(g.node("class:csrf")["props"].get("gap"))


if __name__ == "__main__":
    unittest.main()

