"""Executable Verdict Evaluator (Fixes C3: dead verdict field never checked at validation time).

Evaluates a finding's `verdict` rule (either structured JSON spec or natural-language rule)
against the actual observed HTTP response (status code, headers, and body) before allowing
promotion to `verified`.
"""
from __future__ import annotations

import json
import re

STATUS_LINE_RE = re.compile(r"^HTTP/\d(?:\.\d)?\s+(\d{3})", re.IGNORECASE)
EXPLICIT_STATUS_RE = re.compile(r"\b(?:HTTP\s+|status\s*[=:]\s*)([1-5]\d{2})\b", re.IGNORECASE)
BARE_2XX_RE = re.compile(r"\b(200|201|202|204|301|302|307|308)\b")
CONTAINS_TOKEN_RE = re.compile(r"(?:containing|contains|含)\s+([A-Za-z0-9_.:/\-]{4,})", re.IGNORECASE)
KV_PAIR_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]{2,})=([A-Za-z0-9_.\-]{2,})\b")
QUOTED_LITERAL_RE = re.compile(r"['\"]([^'\"]{3,80})['\"]")


def parse_raw_http_response(raw_response: str) -> tuple[int | None, dict[str, str], str]:
    """Parse status code, headers dict, and body from a raw HTTP response transcript."""
    if not raw_response:
        return None, {}, ""
    normalized = raw_response.replace("\r\n", "\n")
    head, _, body = normalized.partition("\n\n")
    lines = head.splitlines()
    if not lines:
        return None, {}, body
    m = STATUS_LINE_RE.match(lines[0].strip())
    status = int(m.group(1)) if m else None
    headers: dict[str, str] = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, _, v = ln.partition(":")
            headers[k.strip().lower()] = v.strip()
    return status, headers, body


def _parse_verdict_spec(verdict: str) -> dict:
    v = (verdict or "").strip()
    if not v:
        return {"parse_error": "Empty verdict rule"}

    # 1. Structured JSON verdict spec (preferred for machine-precise assertions)
    if v.startswith("{") and v.endswith("}"):
        try:
            spec = json.loads(v)
            if isinstance(spec, dict):
                return {"mode": "structured_json", **spec}
        except json.JSONDecodeError:
            pass

    # 2. Natural-language rule extraction
    status_in: list[int] = []
    for m in EXPLICIT_STATUS_RE.finditer(v):
        code = int(m.group(1))
        if code not in status_in:
            status_in.append(code)
    if not status_in:
        if re.search(r"\b2xx\b", v, re.IGNORECASE):
            status_in = list(range(200, 300))
        else:
            for m in BARE_2XX_RE.finditer(v):
                code = int(m.group(1))
                if code not in status_in:
                    status_in.append(code)

    body_contains: list[str] = []
    for m in CONTAINS_TOKEN_RE.finditer(v):
        tok = m.group(1).strip(".,;:()")
        if tok.lower() not in ("http", "status", "body", "response", "data", "with"):
            body_contains.append(tok)
    for m in QUOTED_LITERAL_RE.finditer(v):
        lit = m.group(1).strip()
        if lit and lit not in body_contains:
            body_contains.append(lit)

    kv_checks: list[tuple[str, str]] = []
    for m in KV_PAIR_RE.finditer(v):
        k, val = m.group(1), m.group(2)
        if k.lower() in ("status", "http", "code"):
            continue
        kv_checks.append((k, val))

    return {
        "mode": "parsed_rule",
        "status_in": status_in,
        "body_contains": body_contains,
        "kv_checks": kv_checks,
        "raw_verdict": v,
    }


def evaluate_verdict(verdict: str, raw_response: str, status_code: int | None = None, body: str | None = None) -> dict:
    """Evaluate verdict criteria against observed response. Fails closed on unmet conditions."""
    spec = _parse_verdict_spec(verdict)
    if spec.get("parse_error"):
        return {"passed": False, "reasons": [spec["parse_error"]], "spec": spec}

    parsed_status, headers, parsed_body = parse_raw_http_response(raw_response)
    actual_status = status_code if status_code is not None else parsed_status
    actual_body = body if body is not None else parsed_body
    full_text = raw_response or actual_body

    reasons: list[str] = []

    if actual_status is None:
        reasons.append("Response does not contain a valid HTTP status line")

    expected_statuses = spec.get("status_in") or []
    if expected_statuses:
        if actual_status not in expected_statuses:
            reasons.append(f"HTTP status {actual_status} not in expected {expected_statuses}")
    else:
        # Even without explicit status in verdict, reject obvious 404/5xx unless explicitly allowed
        if actual_status in (404, 500, 502, 503, 504):
            reasons.append(f"Unexpected error status {actual_status} not permitted by verdict rule")

    for needle in spec.get("body_contains") or []:
        if needle not in actual_body and needle not in full_text:
            reasons.append(f"Required verdict marker '{needle}' not found in observed response")

    for forbidden in spec.get("body_not_contains") or []:
        if forbidden in actual_body or forbidden in full_text:
            reasons.append(f"Forbidden marker '{forbidden}' appeared in observed response")

    for k, val in spec.get("kv_checks") or []:
        # Match either JSON ("k": "val" / "k": val) or plain k=val
        pat = re.compile(rf'(?i)"?{re.escape(k)}"?\s*[:=]\s*"?{re.escape(val)}"?')
        if not pat.search(actual_body) and not pat.search(full_text):
            reasons.append(f"Required key/value '{k}={val}' not matched in observed response")

    for hk, hv in (spec.get("header_contains") or {}).items():
        actual_hv = headers.get(hk.lower(), "")
        if hv.lower() not in actual_hv.lower():
            reasons.append(f"Required header '{hk}' containing '{hv}' not found")

    return {
        "passed": len(reasons) == 0,
        "actual_status": actual_status,
        "reasons": reasons,
        "spec": spec,
    }
