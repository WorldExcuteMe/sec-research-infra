"""Host-Side Scoped Attesting HTTP Proxy (Fixes C1 Validator Escape & C2 Zero-Traffic Forgery).

Runs strictly inside the host process on 127.0.0.1:<ephemeral_port> during Oracle execution:
1. Evaluates EVERY forwarded request through the host's ScopeGuardGateway (with canonical path normalization).
2. Blocks any out-of-scope or deny-rule request BEFORE bytes leave the host (returns 403 + increments blocked_count).
3. Executes allowed requests directly via httpx.Client(trust_env=False, follow_redirects=False) using normalized_url.
4. Records authoritative host-observed wire transcripts (request + response + SHA-256) so an untrusted
   Oracle subprocess can NEVER forge a zero-traffic verified finding or escape Scope Guard silently.
"""
from __future__ import annotations

import http.server
import socketserver
import threading
from dataclasses import dataclass, field

import httpx

from sec_research.security.scope_guard import ScopeGuardGateway
from sec_research.storage.db import sha256_text


@dataclass
class ObservedWireTx:
    method: str
    requested_url: str
    normalized_url: str
    status_code: int
    response_headers: dict
    response_body: str
    raw_request: str
    raw_response: str
    wire_sha256: str


class _ThreadingTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True


class ScopedAttestingProxy:
    """Ephemeral host-plane HTTP proxy that enforces ScopeGuardGateway and attests real wire traffic."""

    def __init__(self, gateway: ScopeGuardGateway, upstream_timeout: float = 15.0):
        self.gateway = gateway
        self.upstream_timeout = upstream_timeout
        self.observed_transactions: list[ObservedWireTx] = []
        self.blocked_attempts: list[dict] = []
        self._lock = threading.Lock()
        self._server: _ThreadingTCPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int = 0

    @property
    def blocked_count(self) -> int:
        with self._lock:
            return len(self.blocked_attempts)

    @property
    def proxy_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def _make_handler(self):
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format, *args):  # noqa: A002
                pass

            def _handle(self, method: str):
                target_url = self.path
                if not target_url.startswith(("http://", "https://")):
                    host_hdr = self.headers.get("Host", "")
                    target_url = f"http://{host_hdr}{target_url}"

                content_len = int(self.headers.get("Content-Length", "0") or "0")
                body_bytes = self.rfile.read(content_len) if content_len > 0 else b""

                dec = parent.gateway.check(target_url, method=method, consume_rate=True)
                if not dec.allowed:
                    with parent._lock:
                        parent.blocked_attempts.append({
                            "method": method, "url": target_url,
                            "code": dec.code, "reason": dec.reason,
                        })
                    msg = f"BLOCKED_BY_HOST_SCOPE_GUARD ({dec.code}): {dec.reason}".encode("utf-8")
                    self.send_response(403, "Scope Guard Denied")
                    self.send_header("Content-Type", "text/plain; charset=utf-8")
                    self.send_header("X-Scope-Guard-Blocked", dec.code)
                    self.send_header("Content-Length", str(len(msg)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(msg)
                    return

                send_url = dec.normalized_url or target_url
                fwd_headers = {
                    k: v for k, v in self.headers.items()
                    if k.lower() not in ("host", "proxy-connection", "connection", "content-length")
                }
                raw_req = (
                    f"{method} {send_url} HTTP/1.1\n"
                    + "\n".join(f"{k}: {v}" for k, v in fwd_headers.items())
                    + "\n\n"
                    + body_bytes.decode("utf-8", "replace")
                )

                try:
                    with httpx.Client(timeout=parent.upstream_timeout, follow_redirects=False, trust_env=False) as client:
                        r = client.request(method, send_url, headers=fwd_headers, content=body_bytes if body_bytes else None)
                    parent.gateway.record_outcome(send_url, r.status_code, timed_out=False)
                    resp_bytes = r.content
                    resp_text = resp_bytes.decode("utf-8", "replace")
                    resp_hdrs = dict(r.headers)
                    raw_resp = (
                        f"HTTP/1.1 {r.status_code}\n"
                        + "\n".join(f"{k}: {v}" for k, v in resp_hdrs.items())
                        + "\n\n"
                        + resp_text[:6000]
                    )
                    tx = ObservedWireTx(
                        method=method,
                        requested_url=target_url,
                        normalized_url=send_url,
                        status_code=r.status_code,
                        response_headers=resp_hdrs,
                        response_body=resp_text[:6000],
                        raw_request=raw_req,
                        raw_response=raw_resp,
                        wire_sha256=sha256_text(raw_req + "\x00" + raw_resp),
                    )
                    with parent._lock:
                        parent.observed_transactions.append(tx)

                    self.send_response(r.status_code)
                    for k, v in resp_hdrs.items():
                        if k.lower() in ("transfer-encoding", "connection", "content-length", "content-encoding"):
                            continue
                        self.send_header(k, v)
                    self.send_header("Content-Length", str(len(resp_bytes)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(resp_bytes)
                except Exception as exc:
                    parent.gateway.record_outcome(send_url, None, timed_out=True)
                    err_msg = f"HOST_PROXY_UPSTREAM_ERROR: {exc!r}".encode("utf-8")
                    self.send_response(502, "Bad Gateway")
                    self.send_header("Content-Type", "text/plain; charset=utf-8")
                    self.send_header("Content-Length", str(len(err_msg)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(err_msg)

            def do_GET(self): self._handle("GET")
            def do_POST(self): self._handle("POST")
            def do_PUT(self): self._handle("PUT")
            def do_PATCH(self): self._handle("PATCH")
            def do_DELETE(self): self._handle("DELETE")
            def do_HEAD(self): self._handle("HEAD")
            def do_OPTIONS(self): self._handle("OPTIONS")

            def do_CONNECT(self):
                # Explicitly deny uninspected HTTPS CONNECT tunneling through attesting proxy so
                # subprocesses cannot bypass path/method inspection or wire attestation.
                with parent._lock:
                    parent.blocked_attempts.append({
                        "method": "CONNECT", "url": self.path,
                        "code": "TUNNEL_DENY", "reason": "Opaque CONNECT tunnel disallowed on attesting proxy",
                    })
                msg = b"BLOCKED_BY_HOST_SCOPE_GUARD (TUNNEL_DENY): opaque CONNECT tunnel disallowed"
                self.send_response(403, "Forbidden")
                self.send_header("Content-Length", str(len(msg)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(msg)

        return Handler

    def __enter__(self) -> "ScopedAttestingProxy":
        self._server = _ThreadingTCPServer(("127.0.0.1", 0), self._make_handler())
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if self._server:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
