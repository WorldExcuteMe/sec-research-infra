"""Oracle 公共库：HTTP 请求、ctx/out 协议。

协议：
  python oracle.py --ctx ctx.json --out out.json
  ctx.json = {"finding": {...}, "ctx": {...}}
  out.json = {"ok": bool, "detail": str, "request": str, "response": str}
"""
from __future__ import annotations

import argparse
import json
import ssl
import urllib.error
import urllib.request


def parse_args() -> tuple[dict, str]:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ctx", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    return json.loads(open(args.ctx, encoding="utf-8").read()), args.out


def write_out(path: str, ok: bool, detail: str, request: str = "", response: str = "") -> None:
    data = {"ok": bool(ok), "detail": detail,
            "request": request[:8000], "response": response[:8000]}
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2)


def _raw_request(method: str, url: str, headers: dict, body: str) -> str:
    lines = [f"{method} {url} HTTP/1.1"]
    lines += [f"{k}: {v}" for k, v in headers.items()]
    return "\n".join(lines) + "\n\n" + body


def _raw_response(status: int, headers: dict, body: str) -> str:
    lines = [f"HTTP/1.1 {status}"]
    lines += [f"{k}: {v}" for k, v in headers.items()]
    return "\n".join(lines) + "\n\n" + body[:6000]


def http(url: str, method: str = "GET", headers: dict | None = None,
         body: str | bytes = "", timeout: int = 20, proxy: str | None = None,
         scope_spec: dict | None = None) -> dict:
    headers = headers or {}
    payload = body.encode() if isinstance(body, str) else body
    if scope_spec:
        try:
            from sec_research.security.scope_guard import ScopeGuardGateway
            dec = ScopeGuardGateway(scope_spec).check(url, method=method, consume_rate=True)
            if not dec.allowed:
                return {"status": 0, "headers": {}, "text": "", "error": f"SCOPE_DENY: {dec.reason}",
                        "raw_request": _raw_request(method, url, headers, payload.decode("utf-8", "replace")),
                        "raw_response": f"BLOCKED_BY_SCOPE_GUARD: {dec.reason}"}
        except ImportError:
            pass
    req = urllib.request.Request(url, data=payload if payload else None,
                                 headers=headers, method=method)
    handlers = []
    if proxy:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    handlers.append(urllib.request.HTTPSHandler(context=ctx))
    opener = urllib.request.build_opener(*handlers)
    try:
        with opener.open(req, timeout=timeout) as resp:
            status, hdrs, data = resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as exc:
        try:
            status, hdrs, data = exc.code, dict(exc.headers or {}), exc.read()
        finally:
            exc.close()
    except Exception as exc:  # noqa: BLE001  网络错误同样是可记录的结果
        return {"status": 0, "headers": {}, "text": "", "error": repr(exc)[:200],
                "raw_request": _raw_request(method, url, headers, payload.decode("utf-8", "replace")),
                "raw_response": f"ERROR {exc!r}"[:2000]}
    text = data.decode("utf-8", "replace")
    return {"status": status, "headers": hdrs, "text": text, "error": "",
            "raw_request": _raw_request(method, url, headers, payload.decode("utf-8", "replace")),
            "raw_response": _raw_response(status, hdrs, text)}
