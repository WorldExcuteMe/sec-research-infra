"""图谱 / ASM 采集 / 复盘 的单元测试（离线）。"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parent.parent
ROOT = TOOLS.parent
sys.path.insert(0, str(TOOLS))

import asm  # noqa: E402
import asm_collect  # noqa: E402
import evidence  # noqa: E402
import findings  # noqa: E402
import graph  # noqa: E402
import review  # noqa: E402
import scope_engine  # noqa: E402


class TestGraph(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.g = graph.Graph(Path(self.tmp.name) / "g.db")
        self.g.seed()

    def tearDown(self):
        self.tmp.cleanup()

    def test_seed_counts(self):
        s = self.g.stats()
        self.assertGreaterEqual(s["total_nodes"], 50)
        self.assertGreaterEqual(s["total_edges"], 50)

    def test_concept_reaches_skill_and_oracle(self):
        reach = self.g.traverse("concept:multi_tenancy", depth=3)
        ids = {r["node"]["id"] for r in reach}
        self.assertIn("class:bola", ids)
        self.assertIn("class:authz_bypass", ids)
        self.assertIn("skill:authz-bola", ids)
        self.assertIn("oracle:bola", ids)

    def test_path(self):
        p = self.g.find_path("concept:multi_tenancy", "oracle:bola")
        self.assertTrue(p)
        self.assertEqual(p[0]["from"], "concept:multi_tenancy")

    def test_class_explain(self):
        ex = self.g.explain("class:authz_bypass")
        controls = {i["id"] for i in ex["out"].get("control", [])}
        self.assertIn("control:x_original_url", controls)
        labs = {i["id"] for i in ex["in"].get("lab", [])}
        self.assertIn("lab:P4", labs)


class TestCollector(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        for mod in (asm, findings, evidence, scope_engine):
            setattr(self, f"_orig_{mod.__name__}", mod.ENGAGEMENTS)
            mod.ENGAGEMENTS = self.base
        eng = self.base / "acme"
        eng.mkdir(parents=True)
        (eng / "scope.json").write_text(json.dumps({
            "engagement": "acme", "default": "deny", "max_rps": 3,
            "allow": [{"host": "*.demo.test", "path": "/*", "methods": ["GET"], "rate": 3}],
            "deny": [{"host": "admin.demo.test", "reason": "敏感"}],
        }), encoding="utf-8")
        self.recon = self.base / "recon"
        (self.recon / "http").mkdir(parents=True)
        (self.recon / "urls").mkdir()
        (self.recon / "http" / "live.tsv").write_text(
            "url\tstatus\ttitle\ttech\n"
            "https://app.demo.test/home\t200\tHome\tnginx\n"
            "https://admin.demo.test/x\t200\tAdmin\t\n", encoding="utf-8")
        (self.recon / "urls" / "links.txt").write_text(
            "https://app.demo.test/api/users?id=1&role=admin\n", encoding="utf-8")
        (self.recon / "urls" / "paths-from-js.txt").write_text("/api/orders\n", encoding="utf-8")
        (self.recon / "urls" / "interesting.txt").write_text(
            "https://app.demo.test/debug\t200\t10\tjson\t{}\n", encoding="utf-8")

    def tearDown(self):
        for mod in (asm, findings, evidence, scope_engine):
            mod.ENGAGEMENTS = getattr(self, f"_orig_{mod.__name__}")
        self.tmp.cleanup()

    def test_collect_scope_and_params(self):
        stats = asm_collect.collect("acme", str(self.recon))
        surface = asm.Surface.load("acme")
        hosts = {e["host"] for e in surface.query()}
        self.assertIn("app.demo.test", hosts)
        self.assertNotIn("admin.demo.test", hosts)   # deny 规则生效
        users = [e for e in surface.query(path_contains="/api/users")][0]
        self.assertEqual(users["params"], ["id", "role"])
        self.assertEqual(stats["denied"], 1)
        self.assertTrue((self.base / "acme" / "surface.md").exists())


class TestReview(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self._mods = (asm, findings, evidence, scope_engine)
        self._orig = [(m, m.ENGAGEMENTS) for m in self._mods]
        for m in self._mods:
            m.ENGAGEMENTS = self.base
        eng = self.base / "acme"
        eng.mkdir(parents=True)
        (eng / "scope.json").write_text(json.dumps({
            "engagement": "acme", "default": "deny",
            "allow": [{"host": "*.demo.test", "path": "/*", "methods": ["GET", "POST"], "rate": 3}],
            "deny": [],
        }), encoding="utf-8")
        surface = asm.Surface("acme")
        surface.add_endpoint("app.demo.test", "GET", "/api/users", params=["id"], status=200)
        surface.add_endpoint("app.demo.test", "POST", "/admin/roles", params=["username"], status=401)
        surface.add_endpoint("app.demo.test", "GET", "/static/app.js", cacheable=True)
        surface.save()
        hyps = [{"id": "h1", "cls": "bola", "endpoint": "GET /api/users", "verdict_rule": "跨账号字段"},
                {"id": "h2", "cls": "authz", "endpoint": "POST /admin/roles", "verdict_rule": "200 且含后台"},
                {"id": "h3", "cls": "smuggling", "endpoint": "GET /static/app.js", "verdict_rule": "302 命中"}]
        (eng / "hypotheses.json").write_text(json.dumps(hyps), encoding="utf-8")
        ev = evidence.record("acme", "GET /api/users?id=2 HTTP/1.1\n\n", "HTTP/1.1 200\n\nb@x.test")
        fid = findings.add("acme", title="BOLA", cls="bola", target="app.demo.test",
                           endpoint="GET /api/users")
        findings.transition("acme", fid, "candidate", verdict="跨账号字段")
        findings.transition("acme", fid, "verified", reason="ok", evidence_id=ev["ev_id"])
        fid2 = findings.add("acme", title="authz 未成立", cls="authz", target="app.demo.test",
                            endpoint="POST /admin/roles")
        findings.transition("acme", fid2, "candidate", verdict="200")
        findings.transition("acme", fid2, "rejected", reason="403")

    def tearDown(self):
        for m, orig in self._orig:
            m.ENGAGEMENTS = orig
        self.tmp.cleanup()

    def test_review_pass_paths(self):
        r = review.review("acme")
        c8 = next(c for c in r["checks"] if c["id"] == "C8")
        self.assertEqual(c8["status"], "pass")
        self.assertEqual(r["verdict"], "pass")
        self.assertEqual(len(r["actions"]["regression_cases"]), 1)
        self.assertEqual(len(r["actions"]["benchmark_candidates"]), 1)
        self.assertTrue((self.base / "acme" / "review.md").exists())

    def test_review_detects_tampered_evidence(self):
        ev_dir = next((self.base / "acme" / "evidence").iterdir())
        (ev_dir / "response.txt").write_bytes(b"tampered")
        r = review.review("acme")
        c8 = next(c for c in r["checks"] if c["id"] == "C8")
        self.assertEqual(c8["status"], "fail")
        self.assertEqual(r["verdict"], "fail")


if __name__ == "__main__":
    unittest.main()
