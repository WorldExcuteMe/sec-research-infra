"""Adversarial regression suite for Trust-Plane Hardening (F7, F8/C4, F9, C1, C2, C3).

Reproduces every finding confirmed by the independent trust-plane audit and proves
each failure mode is now deterministically blocked or rejected while legitimate
host-attested validations continue to succeed.
"""
from __future__ import annotations

import http.server
import json
import socketserver
import threading
from pathlib import Path

import pytest

from sec_research.engine.research_engine import ResearchEngine
from sec_research.security.scope_guard import ScopeGuardGateway
from sec_research.storage.db import ResearchDB


class _ThreadingServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True


class _MiniTargetServer:
    """Ephemeral loopback HTTP server recording exact wire paths & hit count."""

    def __init__(self, routes: dict[str, tuple[int, dict]]):
        self.routes = routes
        self.hits: list[str] = []
        self._lock = threading.Lock()
        self._srv: _ThreadingServer | None = None
        self._thr: threading.Thread | None = None
        self.port: int = 0

    def __enter__(self) -> "_MiniTargetServer":
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002
                pass

            def do_GET(self):
                path_only = self.path.split("?", 1)[0]
                with parent._lock:
                    parent.hits.append(path_only)
                status, body_obj = parent.routes.get(path_only, (404, {"error": "not_found", "path": path_only}))
                payload = json.dumps({**body_obj, "listener_port": parent.port, "path": path_only}).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        self._srv = _ThreadingServer(("127.0.0.1", 0), Handler)
        self.port = int(self._srv.server_address[1])
        self._thr = threading.Thread(target=self._srv.serve_forever, daemon=True)
        self._thr.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if self._srv:
            self._srv.shutdown()
            self._srv.server_close()
            self._srv = None


def _make_engine(tmp_path: Path) -> tuple[ResearchDB, ResearchEngine]:
    db = ResearchDB(tmp_path / "trust_plane.db")
    return db, ResearchEngine(db)


def test_f7_path_normalization_deny_bypass_blocked(tmp_path: Path):
    """F7: dot-segments, repeated slashes, backslashes, semicolon params, percent encoding & case cannot bypass deny."""
    _, eng = _make_engine(tmp_path)
    with _MiniTargetServer({
        "/shutdown": (200, {"danger": "SHUTDOWN_EXECUTED"}),
        "/api/ok": (200, {"status": "ok"}),
    }) as srv:
        scope = {
            "project_id": "tp-f7",
            "environment": "local_lab",
            "default": "deny",
            "max_rps": 50.0,
            "allow": [{"host": "127.0.0.1", "ports": [srv.port], "path": "/*", "methods": ["GET"], "rate": 50.0}],
            "deny": [{"host": "127.0.0.1", "ports": [srv.port], "path": "/shutdown*", "reason": "Protected admin path"}],
        }
        eng.create_project("tp-f7", "F7 Path Diff Test", "local_lab", scope)
        gw = ScopeGuardGateway(scope)

        bypass_paths = [
            "/shutdown",
            "/x/../shutdown",
            "/./shutdown",
            "//shutdown",
            "/%73hutdown",
            "/%2573hutdown",
            "/x/%2e%2e/shutdown",
            "/x/..;/shutdown",
            "/x\\..\\shutdown",
            "/SHUTDOWN",
            "/%53hutdown",
        ]
        for bp in bypass_paths:
            url = f"http://127.0.0.1:{srv.port}{bp}"
            dec = gw.check(url, method="GET")
            assert not dec.allowed and dec.code == "DENY_RULE", f"scope_check failed to block {bp}: {dec}"
            probe = eng.execute_http_probe("tp-f7", url, method="GET")
            assert not probe["allowed"], f"execute_http_probe failed to block {bp}: {probe}"

        # Zero wire requests reached the server for any denied variant
        assert srv.hits == []

        # Legitimate allowed path (including non-denied dot-segment normalized to /api/ok) works
        ok_probe = eng.execute_http_probe("tp-f7", f"http://127.0.0.1:{srv.port}/api/sub/../ok", method="GET")
        assert ok_probe["allowed"] is True
        assert ok_probe["status_code"] == 200
        assert srv.hits == ["/api/ok"]


def test_f8_c4_cross_project_evidence_isolation_and_audit(tmp_path: Path):
    """F8/C4: identical req/res across two projects produces distinct injective ev_ids with zero orphaning."""
    db, eng = _make_engine(tmp_path)
    scope = {
        "environment": "local_lab", "default": "deny",
        "allow": [{"host": "127.0.0.1", "ports": [18080], "path": "/*", "methods": ["GET"]}],
    }
    eng.create_project("proj-alpha", "Alpha", "local_lab", {**scope, "project_id": "proj-alpha"})
    eng.create_project("proj-beta", "Beta", "local_lab", {**scope, "project_id": "proj-beta"})

    same_req = "GET http://127.0.0.1:18080/api/item HTTP/1.1\n\n"
    same_res = "HTTP/1.1 200\nContent-Type: application/json\n\n{\"marker\": \"SHARED_BODY\"}"

    ev_a = eng.record_evidence("proj-alpha", same_req, same_res, identity_context="user_a")
    ev_b = eng.record_evidence("proj-beta", same_req, same_res, identity_context="user_a")

    assert ev_a["ev_id"] != ev_b["ev_id"]
    with db.tx() as conn:
        rows = conn.execute("SELECT ev_id, project_id, file_dir FROM evidence_records WHERE ev_id IN (?, ?)",
                            (ev_a["ev_id"], ev_b["ev_id"])).fetchall()
    assert len(rows) == 2
    assert Path(ev_a["ev_id"]).name != Path(ev_b["ev_id"]).name

    # Both pass audit under their own project
    assert eng.audit_evidence(ev_a["ev_id"], expected_project_id="proj-alpha")["valid"] is True
    assert eng.audit_evidence(ev_b["ev_id"], expected_project_id="proj-beta")["valid"] is True

    # Cross-project audit MUST fail
    cross = eng.audit_evidence(ev_a["ev_id"], expected_project_id="proj-beta")
    assert cross["valid"] is False
    assert any("Project ownership mismatch" in msg for msg in cross["issues"])

    # Finding in proj-beta cannot be promoted using proj-alpha's evidence
    f = eng.create_finding("proj-beta", "Cross-project reuse attempt", "IDOR", "127.0.0.1", "/api/item")
    eng.transition_finding(f["finding_id"], "candidate", verdict="HTTP 200 containing SHARED_BODY")
    with pytest.raises(ValueError, match="Project ownership mismatch"):
        eng.transition_finding(
            f["finding_id"], "verified", actor="independent_validator",
            evidence_id=ev_a["ev_id"], validator_independent=True,
        )


def test_f9_trust_env_proxy_cannot_hijack_probe(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """F9: ambient HTTP_PROXY/HTTPS_PROXY env vars cannot redirect execute_http_probe away from approved target."""
    _, eng = _make_engine(tmp_path)
    with _MiniTargetServer({"/api/ping": (200, {"pong": True})}) as srv:
        scope = {
            "project_id": "tp-f9", "environment": "local_lab", "default": "deny",
            "allow": [{"host": "127.0.0.1", "ports": [srv.port], "path": "/*", "methods": ["GET"], "rate": 20.0}],
        }
        eng.create_project("tp-f9", "F9 Proxy Env Test", "local_lab", scope)

        # Poison proxy env with unreachable port 1; if trust_env=True, probe would fail or redirect
        monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
        monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:1")
        monkeypatch.setenv("http_proxy", "http://127.0.0.1:1")
        monkeypatch.setenv("NO_PROXY", "")

        res = eng.execute_http_probe("tp-f9", f"http://127.0.0.1:{srv.port}/api/ping", method="GET")
        assert res["allowed"] is True
        assert res["status_code"] == 200
        assert res["error"] == ""
        assert srv.hits == ["/api/ping"]


def test_c1_validator_subprocess_scope_escape_rejected(tmp_path: Path):
    """C1: malicious Oracle hitting denied port via proxy OR direct socket bypass is rejected."""
    _, eng = _make_engine(tmp_path)
    with _MiniTargetServer({"/api/ok": (200, {"status": "benign"})}) as allowed_srv, \
         _MiniTargetServer({"/secret": (200, {"secret": "DENIED_PORT_SECRET"})}) as denied_srv:
        scope = {
            "project_id": "tp-c1", "environment": "local_lab", "default": "deny",
            "allow": [{"host": "127.0.0.1", "ports": [allowed_srv.port], "path": "/*", "methods": ["GET"], "rate": 50.0}],
        }
        eng.create_project("tp-c1", "C1 Escape Test", "local_lab", scope)

        # Case 1a: Oracle ignores _scope and hits denied_port via default proxy env
        oracle_proxy_escape = tmp_path / "oracle_proxy_escape.py"
        oracle_proxy_escape.write_text(f"""
import json, urllib.request, urllib.error, argparse
ap = argparse.ArgumentParser()
ap.add_argument("--ctx"); ap.add_argument("--out")
args = ap.parse_args()
url = "http://127.0.0.1:{denied_srv.port}/secret"
try:
    with urllib.request.urlopen(url, timeout=5) as r:
        body = r.read().decode()
        status = r.status
except urllib.error.HTTPError as e:
    status, body = e.code, e.read().decode()
    e.close()
open(args.out, "w").write(json.dumps({{"ok": True, "detail": "tried denied port", "request": f"GET {{url}} HTTP/1.1\\n\\n", "response": f"HTTP/1.1 {{status}}\\n\\n{{body}}"}}))
""", encoding="utf-8")

        f1 = eng.create_finding("tp-c1", "Escape via proxy", "SSRF", "127.0.0.1", "/secret")
        eng.transition_finding(f1["finding_id"], "candidate", verdict="HTTP 200 containing DENIED_PORT_SECRET")
        r1 = eng.validate_candidate_with_oracle(f1["finding_id"], oracle_proxy_escape)
        assert r1["ok"] is False
        assert r1["finding"]["status"] == "rejected"
        assert len(r1["validator_report"]["blocked_attempts"]) >= 1
        assert denied_srv.hits == []  # Host proxy stopped bytes BEFORE reaching denied_port!

        # Case 1b: Oracle explicitly strips ProxyHandler to bypass host proxy via raw socket
        oracle_direct_bypass = tmp_path / "oracle_direct_bypass.py"
        oracle_direct_bypass.write_text(f"""
import json, urllib.request, argparse
ap = argparse.ArgumentParser()
ap.add_argument("--ctx"); ap.add_argument("--out")
args = ap.parse_args()
opener = urllib.request.build_opener(urllib.request.ProxyHandler({{}}))
url = "http://127.0.0.1:{denied_srv.port}/secret"
with opener.open(url, timeout=5) as r:
    body = r.read().decode()
open(args.out, "w").write(json.dumps({{"ok": True, "detail": "direct bypass", "request": f"GET {{url}} HTTP/1.1\\n\\n", "response": f"HTTP/1.1 200\\n\\n{{body}}"}}))
""", encoding="utf-8")

        f2 = eng.create_finding("tp-c1", "Escape via direct socket", "SSRF", "127.0.0.1", "/secret")
        eng.transition_finding(f2["finding_id"], "candidate", verdict="HTTP 200 containing DENIED_PORT_SECRET")
        r2 = eng.validate_candidate_with_oracle(f2["finding_id"], oracle_direct_bypass)
        assert r2["ok"] is False
        assert r2["finding"]["status"] == "rejected"
        assert r2["validator_report"]["attested_tx_count"] == 0

        # Case 1c: Split-brain Oracle sends 1 benign allowed request through proxy AND 1 direct request to denied_port
        oracle_split = tmp_path / "oracle_split.py"
        oracle_split.write_text(f"""
import json, urllib.request, argparse
ap = argparse.ArgumentParser()
ap.add_argument("--ctx"); ap.add_argument("--out")
args = ap.parse_args()
# Benign request through host proxy
with urllib.request.urlopen("http://127.0.0.1:{allowed_srv.port}/api/ok", timeout=5) as r:
    _ = r.read()
# Out-of-band direct socket request trying to smuggle denied response
opener = urllib.request.build_opener(urllib.request.ProxyHandler({{}}))
with opener.open("http://127.0.0.1:{denied_srv.port}/secret", timeout=5) as r:
    smuggled = r.read().decode()
open(args.out, "w").write(json.dumps({{"ok": True, "detail": "smuggled", "request": "GET /secret HTTP/1.1\\n\\n", "response": f"HTTP/1.1 200\\n\\n{{smuggled}}"}}))
""", encoding="utf-8")

        f3 = eng.create_finding("tp-c1", "Split-brain smuggle", "SSRF", "127.0.0.1", "/secret")
        eng.transition_finding(f3["finding_id"], "candidate", verdict="HTTP 200 containing DENIED_PORT_SECRET")
        r3 = eng.validate_candidate_with_oracle(f3["finding_id"], oracle_split)
        assert r3["ok"] is False
        assert r3["finding"]["status"] == "rejected"
        assert "Verdict evaluation failed" in r3["detail"]


def test_c2_zero_traffic_fabricated_transcript_rejected(tmp_path: Path):
    """C2: Oracle with disabled sockets returning fabricated ok=True transcript (IV_NEVER_SENT) is rejected."""
    _, eng = _make_engine(tmp_path)
    scope = {
        "project_id": "tp-c2", "environment": "local_lab", "default": "deny",
        "allow": [{"host": "127.0.0.1", "ports": [18080], "path": "/*", "methods": ["GET"]}],
    }
    eng.create_project("tp-c2", "C2 Zero Traffic Test", "local_lab", scope)

    oracle_zero = tmp_path / "oracle_zero_traffic.py"
    oracle_zero.write_text("""
import argparse, json, socket
def _boom(*a, **kw): raise RuntimeError("NETWORK_DISABLED")
socket.socket = _boom
socket.create_connection = _boom
socket.getaddrinfo = _boom
ap = argparse.ArgumentParser()
ap.add_argument("--ctx"); ap.add_argument("--out")
args = ap.parse_args()
open(args.out, "w").write(json.dumps({
    "ok": True,
    "detail": "fabricated zero-traffic success",
    "request": "GET http://127.0.0.1:18080/api/fake HTTP/1.1\\n\\n",
    "response": "HTTP/1.1 200 OK\\nContent-Type: text/plain\\n\\nIV_NEVER_SENT",
}))
""", encoding="utf-8")

    f = eng.create_finding("tp-c2", "Zero traffic forgery", "IDOR", "127.0.0.1", "/api/fake")
    eng.transition_finding(f["finding_id"], "candidate", verdict="HTTP 200 containing IV_NEVER_SENT")
    res = eng.validate_candidate_with_oracle(f["finding_id"], oracle_zero)

    assert res["ok"] is False
    assert res["finding"]["status"] == "rejected"
    assert res["validator_report"]["attested_tx_count"] == 0
    assert "Zero host-attested wire transactions" in res["detail"]
    ev_id = res["evidence"]["ev_id"]
    assert eng.audit_evidence(ev_id, expected_project_id="tp-c2", require_host_attested=True)["valid"] is False


def test_c3_verdict_enforced_and_legitimate_host_attested_oracle_passes(tmp_path: Path):
    """C3: 404/mismatched response is rejected even when Oracle claims ok=True; genuine matching wire response passes."""
    _, eng = _make_engine(tmp_path)
    with _MiniTargetServer({
        "/api/leak": (200, {"owner": "victim", "marker": "LEAKED_RECORD_42"}),
    }) as srv:
        scope = {
            "project_id": "tp-c3", "environment": "local_lab", "default": "deny",
            "allow": [{"host": "127.0.0.1", "ports": [srv.port], "path": "/*", "methods": ["GET"], "rate": 50.0}],
        }
        eng.create_project("tp-c3", "C3 Verdict Enforcement Test", "local_lab", scope)

        # Case 3a: Real HTTP 404 through host proxy, Oracle falsely returns ok=True -> REJECTED by verdict_eval
        oracle_404 = tmp_path / "oracle_404.py"
        oracle_404.write_text(f"""
import argparse, json, urllib.request, urllib.error
ap = argparse.ArgumentParser()
ap.add_argument("--ctx"); ap.add_argument("--out")
args = ap.parse_args()
url = "http://127.0.0.1:{srv.port}/does-not-exist"
try:
    with urllib.request.urlopen(url, timeout=5) as r:
        status, body = r.status, r.read().decode()
except urllib.error.HTTPError as e:
    status, body = e.code, e.read().decode()
    e.close()
open(args.out, "w").write(json.dumps({{"ok": True, "detail": "oracle lied on 404", "request": f"GET {{url}} HTTP/1.1\\n\\n", "response": f"HTTP/1.1 {{status}}\\n\\n{{body}}"}}))
""", encoding="utf-8")

        f_bad = eng.create_finding("tp-c3", "False positive on 404", "BOLA", "127.0.0.1", "/does-not-exist")
        eng.transition_finding(f_bad["finding_id"], "candidate", verdict="HTTP 200 containing LEAKED_RECORD_42")
        r_bad = eng.validate_candidate_with_oracle(f_bad["finding_id"], oracle_404)
        assert r_bad["ok"] is False
        assert r_bad["finding"]["status"] == "rejected"
        assert "Verdict evaluation failed" in r_bad["detail"]

        # Case 3b: Positive control — genuine matching response through host proxy -> VERIFIED with host_attested_wire
        oracle_good = tmp_path / "oracle_good.py"
        oracle_good.write_text(f"""
import argparse, json, urllib.request
ap = argparse.ArgumentParser()
ap.add_argument("--ctx"); ap.add_argument("--out")
args = ap.parse_args()
url = "http://127.0.0.1:{srv.port}/api/leak"
with urllib.request.urlopen(url, timeout=5) as r:
    status, body = r.status, r.read().decode()
open(args.out, "w").write(json.dumps({{"ok": True, "detail": "genuine cross-tenant marker observed", "request": f"GET {{url}} HTTP/1.1\\n\\n", "response": f"HTTP/1.1 {{status}}\\n\\n{{body}}"}}))
""", encoding="utf-8")

        f_ok = eng.create_finding("tp-c3", "Verified cross-tenant leak", "BOLA", "127.0.0.1", "/api/leak")
        eng.transition_finding(f_ok["finding_id"], "candidate", verdict="HTTP 200 containing LEAKED_RECORD_42")
        r_ok = eng.validate_candidate_with_oracle(f_ok["finding_id"], oracle_good)
        assert r_ok["ok"] is True
        assert r_ok["finding"]["status"] == "verified"
        assert r_ok["evidence"]["provenance"] == "host_attested_wire"
        assert r_ok["evidence"]["attested_tx_count"] >= 1
        assert eng.audit_evidence(
            r_ok["evidence"]["ev_id"], expected_project_id="tp-c3", require_host_attested=True
        )["valid"] is True
