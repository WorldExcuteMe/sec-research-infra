"""研究闭环单元测试：kb / scope / asm / hypothesis / findings / evidence / oracle。"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(TOOLS))

import asm  # noqa: E402
import evidence  # noqa: E402
import findings  # noqa: E402
import hypothesis  # noqa: E402
import kb  # noqa: E402
import oracle  # noqa: E402
import scope_engine  # noqa: E402

DEMO_OK = str(TOOLS.parent / "oracles" / "demo" / "verify_ok.py")
DEMO_FAIL = str(TOOLS.parent / "oracles" / "demo" / "verify_fail.py")


class TempEngagement(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self._orig = {}
        for mod in (asm, evidence, findings):
            self._orig[mod.__name__] = mod.ENGAGEMENTS
            mod.ENGAGEMENTS = self.base

    def tearDown(self) -> None:
        for mod in (asm, evidence, findings):
            mod.ENGAGEMENTS = self._orig[mod.__name__]
        self.tmp.cleanup()


class TestKnowledgeBase(unittest.TestCase):
    def test_wstg_contract(self):
        checks = kb.checks()
        self.assertGreaterEqual(len(checks), 20)
        for c in checks:
            for field in ("preconditions", "request", "verdict", "false_positive"):
                self.assertTrue(c[field], f"{c['id']} 缺 {field}")

    def test_domains_cover_11(self):
        domains = {d["id"] for d in kb.wstg()["domains"]}
        self.assertEqual(len(domains), 11)
        self.assertIn("ATHZ", domains)
        self.assertIn("BUSL", domains)

    def test_asvs_l2(self):
        reqs = kb.asvs(level=2)
        self.assertGreaterEqual(len(reqs), 14)
        self.assertTrue(all(r["level"] == 2 for r in reqs))


class TestScope(unittest.TestCase):
    SPEC = {
        "engagement": "t", "default": "deny", "max_rps": 5,
        "allow": [{"host": "*.example.com", "path": "/api/*",
                   "methods": ["GET", "POST"], "rate": 4}],
        "deny": [{"host": "admin.example.com", "reason": "敏感"}],
    }

    def setUp(self):
        self.scope = scope_engine.ScopeEngine(self.SPEC)

    def test_allow(self):
        d = self.scope.check("https://api.example.com/api/users", "GET")
        self.assertTrue(d.allowed)
        self.assertEqual(d.rate, 4)

    def test_deny_precedence(self):
        d = self.scope.check("https://admin.example.com/api/x", "GET")
        self.assertFalse(d.allowed)

    def test_method_rejected(self):
        d = self.scope.check("https://api.example.com/api/users", "DELETE")
        self.assertFalse(d.allowed)

    def test_path_rejected(self):
        d = self.scope.check("https://api.example.com/admin", "GET")
        self.assertFalse(d.allowed)

    def test_default_deny(self):
        d = self.scope.check("https://other.test/api", "GET")
        self.assertFalse(d.allowed)


class TestSurface(TempEngagement):
    def test_upsert_and_merge(self):
        s = asm.Surface("demo")
        s.add_endpoint("a.test", "get", "/x", params=["id"], status=200)
        s.add_endpoint("a.test", "GET", "/x", params=["name"], auth="none")
        eps = s.query()
        self.assertEqual(len(eps), 1)
        self.assertEqual(eps[0]["params"], ["id", "name"])
        self.assertEqual(eps[0]["status"], 200)
        self.assertEqual(eps[0]["auth"], "none")

    def test_roundtrip(self):
        s = asm.Surface("demo")
        s.add_endpoint("a.test", "GET", "/x", params=["id"])
        s.save()
        loaded = asm.Surface.load("demo")
        self.assertEqual(len(loaded.endpoints), 1)
        self.assertIn("# Attack Surface", loaded.export_md())


class TestHypothesis(TempEngagement):
    def _surface(self):
        s = asm.Surface("demo")
        s.add_asset("api.test", tech=["nginx"])
        s.add_endpoint("api.test", "GET", "/v1/users/1", params=["id"], auth="none", status=200)
        s.add_endpoint("api.test", "POST", "/admin/roles", params=["username"], status=401)
        s.add_endpoint("api.test", "GET", "/fetch", params=["url"], status=200)
        s.add_endpoint("api.test", "POST", "/soap", content_type="application/xml")
        s.add_endpoint("api.test", "GET", "/search", params=["q"], reflected=True)
        s.add_endpoint("api.test", "GET", "/static/app.js", cacheable=True)
        return s

    def test_classes(self):
        hs = hypothesis.generate(self._surface())
        classes = {h["cls"] for h in hs}
        self.assertTrue({"bola", "authz", "ssrf", "xxe", "xss", "smuggling"} <= classes)

    def test_contract(self):
        for h in hypothesis.generate(self._surface()):
            self.assertTrue(h["verdict_rule"])
            self.assertGreater(h["score"], 0)
            self.assertLessEqual(h["kill_budget"], 40)

    def test_sorted(self):
        hs = hypothesis.generate(self._surface())
        self.assertEqual(hs, sorted(hs, key=lambda h: (-h["score"], h["cls"], h["endpoint"])))


class TestFindings(TempEngagement):
    def test_state_machine(self):
        fid = findings.add("demo", title="t", cls="bola")
        findings.transition("demo", fid, "candidate", verdict="200 且含他人字段")
        with self.assertRaises(SystemExit):
            findings.transition("demo", fid, "verified")  # 缺 evidence
        findings.transition("demo", fid, "verified", reason="ok", evidence_id="deadbeef")
        with self.assertRaises(SystemExit):
            findings.transition("demo", fid, "candidate")  # 不可回退

    def test_candidate_requires_verdict(self):
        fid = findings.add("demo", title="t")
        with self.assertRaises(SystemExit):
            findings.transition("demo", fid, "candidate")

    def test_rejected_requires_reason(self):
        fid = findings.add("demo", title="t")
        findings.transition("demo", fid, "candidate", verdict="v")
        with self.assertRaises(SystemExit):
            findings.transition("demo", fid, "rejected")


class TestEvidence(TempEngagement):
    def test_hash_and_tamper(self):
        meta = evidence.record("demo", "GET / HTTP/1.1\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\nhi")
        self.assertTrue(evidence.verify("demo", meta["ev_id"]))
        path = self.base / "demo" / "evidence" / meta["ev_id"] / "response.txt"
        path.write_text("HTTP/1.1 200 OK\r\n\r\ntampered", encoding="utf-8")
        self.assertFalse(evidence.verify("demo", meta["ev_id"]))

    def test_same_input_same_id(self):
        a = evidence.ev_id_for("req", "res")
        b = evidence.ev_id_for("req", "res")
        self.assertEqual(a, b)


class TestOracle(TempEngagement):
    def _candidate(self):
        fid = findings.add("demo", title="bola", cls="bola", target="api.test",
                           endpoint="GET /v1/users/1")
        findings.transition("demo", fid, "candidate", verdict="跨账号字段")
        return fid

    def test_verified_path(self):
        fid = self._candidate()
        res = oracle.run("demo", fid, DEMO_OK)
        self.assertTrue(res["ok"])
        self.assertEqual(res["finding"]["status"], "verified")
        self.assertTrue(evidence.verify("demo", res["evidence"]["ev_id"]))

    def test_rejected_path(self):
        fid = self._candidate()
        res = oracle.run("demo", fid, DEMO_FAIL)
        self.assertFalse(res["ok"])
        self.assertEqual(res["finding"]["status"], "rejected")

    def test_only_candidate_can_verify(self):
        fid = findings.add("demo", title="open finding")
        with self.assertRaises(SystemExit):
            oracle.run("demo", fid, DEMO_OK)


if __name__ == "__main__":
    unittest.main()
