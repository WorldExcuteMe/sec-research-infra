"""Oracle 单元测试：用本地 HTTP 服务模拟实验室行为，离线验证五个 Oracle。"""
from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

TOOLS = Path(__file__).resolve().parent.parent
ROOT = TOOLS.parent
sys.path.insert(0, str(TOOLS))

import findings  # noqa: E402
import oracle  # noqa: E402


class Lab(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):  # noqa: D401
        pass

    def _send(self, status: int, body: str, ctype: str = "text/html") -> None:
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:  # noqa: N802
        u = urlsplit(self.path)
        q = parse_qs(u.query)
        cookie = self.headers.get("Cookie", "")

        if u.path == "/protected":
            if self.headers.get("X-Original-URL") == "/admin":
                self._send(200, "Admin panel: user table")
            else:
                self._send(403, "denied")
        elif u.path == "/protected-strict":
            self._send(403, "denied")
        elif u.path == "/v1/users/1":
            self._send(200, '{"id":1,"email":"a@x.test"}', "application/json")
        elif u.path == "/v1/users/2":
            # 有漏洞：任何已登录用户都能读到 B 的对象
            self._send(200, '{"id":2,"email":"b@x.test"}', "application/json")
        elif u.path == "/v1/users/3":
            self._send(403, "forbidden")
        elif u.path == "/search":
            qs = q.get("q", [""])[0]
            if "<img" in qs or "<a href" in qs:
                self._send(400, "Tag is not allowed")
            else:
                self._send(200, f"results for '{qs}'")
        elif u.path == "/echo":
            qs = q.get("q", [""])[0]
            self._send(200, f"results for '{qs}'")
        else:
            self._send(404, "nope")

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace")
        u = urlsplit(self.path)
        if u.path == "/soap":
            if "ISOamso" in body:
                self._send(400, "FileNotFoundException: /nonexistent/root:x:0:0:root:/root:/bin/bash")
            else:
                self._send(200, "ok")
        elif u.path == "/stock":
            raw = unquote(body)
            if "localhost" in raw and "%2523" in body:
                self._send(200, "Admin panel of stock service")
            else:
                self._send(400, "External stock check host must be stock.weliketop.net")
        else:
            self._send(404, "nope")


def load_oracle(rel: str):
    path = ROOT / "oracles" / rel
    spec = importlib.util.spec_from_file_location(path.stem, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class OracleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Lab)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    # ---- authz ----
    def test_authz_header_bypass(self):
        mod = load_oracle("authz/bypass_headers.py")
        ok = mod.verify({"url": self.base + "/protected", "admin_path": "/admin",
                         "markers": ["Admin panel"]})
        self.assertTrue(ok["ok"], ok["detail"])
        bad = mod.verify({"url": self.base + "/protected-strict", "admin_path": "/admin",
                          "markers": ["Admin panel"]})
        self.assertFalse(bad["ok"])

    # ---- xxe ----
    def test_xxe_local_dtd(self):
        mod = load_oracle("xxe/local_dtd.py")
        ok = mod.verify({"url": self.base + "/soap", "marker": "root:x:0:0"})
        self.assertTrue(ok["ok"], ok["detail"])
        bad = mod.verify({"url": self.base + "/soap", "marker": "no-such-marker"})
        self.assertFalse(bad["ok"])

    # ---- ssrf ----
    def test_ssrf_whitelist(self):
        mod = load_oracle("ssrf/whitelist_bypass.py")
        ok = mod.verify({"url": self.base + "/stock", "param": "stockApi",
                         "payload": "http://localhost:80%2523@stock.weliketop.net/admin",
                         "marker": "Admin panel"})
        self.assertTrue(ok["ok"], ok["detail"])
        bad = mod.verify({"url": self.base + "/stock", "param": "stockApi",
                          "payload": "http://127.0.0.1/admin", "marker": "Admin panel"})
        self.assertFalse(bad["ok"])

    # ---- bola ----
    def test_bola_cross_account(self):
        mod = load_oracle("bola/cross_account.py")
        ok = mod.verify({"url_own": self.base + "/v1/users/1",
                         "url_other": self.base + "/v1/users/2",
                         "cookie_own": "a=1", "cookie_other": "b=1",
                         "marker": "b@x.test"})
        self.assertTrue(ok["ok"], ok["detail"])
        bad = mod.verify({"url_own": self.base + "/v1/users/1",
                          "url_other": self.base + "/v1/users/3",
                          "cookie_own": "a=1", "cookie_other": "b=1",
                          "marker": "b@x.test"})
        self.assertFalse(bad["ok"])

    # ---- xss ----
    def test_xss_filter_probe(self):
        mod = load_oracle("xss/filter_probe.py")
        ok = mod.verify({"url": self.base + "/search?q={payload}"})
        self.assertTrue(ok["ok"], ok["detail"])
        bad = mod.verify({"url": self.base + "/echo?q={payload}"})
        self.assertFalse(bad["ok"])  # 什么都放行 = 没有过滤证据


class RunnerTests(unittest.TestCase):
    """oracle.run 的端到端：candidate → 子进程 oracle → verified + 证据。"""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        import evidence
        self.evidence = evidence
        self._orig = []
        for mod in (findings, evidence):
            self._orig.append((mod, mod.ENGAGEMENTS))
            mod.ENGAGEMENTS = self.base

    def tearDown(self):
        for mod, orig in self._orig:
            mod.ENGAGEMENTS = orig
        self.tmp.cleanup()

    def test_run_with_ctx_and_evidence(self):
        fid = findings.add("eng", title="authz header bypass", cls="authz",
                           target="127.0.0.1", endpoint="GET /protected")
        findings.transition("eng", fid, "candidate", verdict="200 且含 Admin panel")
        res = oracle.run("eng", fid, str(ROOT / "oracles" / "demo" / "verify_ok.py"),
                         ctx={"note": "demo"})
        self.assertTrue(res["ok"])
        self.assertEqual(res["finding"]["status"], "verified")
        self.assertTrue(self.evidence.verify("eng", res["evidence"]["ev_id"]))


if __name__ == "__main__":
    unittest.main()
