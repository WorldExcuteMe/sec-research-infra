"""Unified Programmatic Scope Guard Gateway.

Enforces:
1. Three-environment hard isolation: local_lab / training_lab / authorized_src.
2. Multi-dimensional rules: Host (exact / *.wildcard / CIDR / IP), Path glob, Port, HTTP Method.
3. Precedence: Global Forbidden -> Deny -> Allow -> Default Deny.
4. Per-host Token-Bucket rate limiting & 5xx/timeout Circuit Breaker.
5. High-risk action human approval gate.
"""
from __future__ import annotations

import fnmatch
import ipaddress
import json
import posixpath
import re
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import quote, unquote, urlsplit, urlunsplit

LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}
HIGH_RISK_ACTIONS = {
    "destructive_write",
    "mass_enum",
    "data_exfil",
    "credential_spray",
    "dos_load",
    "real_user_data_access",
    "boundary_ambiguous",
}


@dataclass
class ScopeDecision:
    allowed: bool
    reason: str
    environment: str = "unknown"
    rate: float | None = None
    rule: str | None = None
    requires_approval: bool = False
    code: str = "OK"
    normalized_url: str | None = None

    def as_dict(self) -> dict:
        return {
            "allowed": self.allowed,
            "reason": self.reason,
            "environment": self.environment,
            "rate": self.rate,
            "rule": self.rule,
            "requires_approval": self.requires_approval,
            "code": self.code,
            "normalized_url": self.normalized_url,
        }


class TokenBucket:
    def __init__(self, rps: float):
        self.rps = max(rps, 0.1)
        self.capacity = max(1.0, self.rps)
        self.tokens = self.capacity
        self.last = time.monotonic()
        self._lock = threading.Lock()

    def try_acquire(self) -> tuple[bool, float]:
        with self._lock:
            now = time.monotonic()
            elapsed = now - self.last
            self.last = now
            self.tokens = min(self.capacity, self.tokens + elapsed * self.rps)
            if self.tokens >= 1.0:
                self.tokens -= 1.0
                return True, 0.0
            wait = (1.0 - self.tokens) / self.rps
            return False, wait


@dataclass
class CircuitState:
    consecutive_errors: int = 0
    open_until: float = 0.0
    threshold: int = 5
    cooldown_sec: float = 60.0

    def is_open(self) -> bool:
        return time.monotonic() < self.open_until

    def record_success(self) -> None:
        self.consecutive_errors = 0

    def record_error(self) -> bool:
        self.consecutive_errors += 1
        if self.consecutive_errors >= self.threshold:
            self.open_until = time.monotonic() + self.cooldown_sec
            return True
        return False


def _match_host(pattern: str, host: str) -> bool:
    p = (pattern or "").lower().strip()
    h = (host or "").lower().strip().rstrip(".")
    if not p or not h:
        return False
    if p == "*":
        return True
    try:
        ip = ipaddress.ip_address(h)
        try:
            net = ipaddress.ip_network(p, strict=False)
            return ip in net
        except ValueError:
            return str(ip) == p
    except ValueError:
        pass
    if p.startswith("*."):
        base = p[2:]
        return h != base and h.endswith("." + base)
    return fnmatch.fnmatch(h, p)


MULTI_SLASH_RE = re.compile(r"/{2,}")


def canonicalize_path_variants(raw_path: str) -> tuple[str, list[str]]:
    """Compute canonical RFC3986/decoded path and all intermediate variants (Fixes F7).

    Defeats:
    - Dot-segment traversal: /x/../shutdown, /./shutdown
    - Repeated slashes: //shutdown
    - Backslashes: /x\\..\\shutdown
    - Single/multi percent-encoding: /%73hutdown, /%2573hutdown, /x/%2e%2e/shutdown
    - Semicolon path params: /x/..;/shutdown
    """
    base = raw_path or "/"
    variants: list[str] = []

    def add(p: str) -> None:
        if p and p not in variants:
            variants.append(p)

    cur = base
    for _ in range(4):
        add(cur)
        slash_fixed = cur.replace("\\", "/")
        add(slash_fixed)
        collapsed = MULTI_SLASH_RE.sub("/", slash_fixed)
        if not collapsed.startswith("/"):
            collapsed = "/" + collapsed
        add(collapsed)
        # Strip ;params inside segments (e.g. /x/..;/shutdown -> /x/../shutdown)
        no_semi = "/".join(seg.split(";", 1)[0] for seg in collapsed.split("/"))
        if not no_semi.startswith("/"):
            no_semi = "/" + no_semi
        add(no_semi)
        for cand in (collapsed, no_semi):
            trailing = cand.endswith("/") and cand != "/"
            norm = posixpath.normpath(cand)
            if not norm.startswith("/"):
                norm = "/" + norm
            if trailing and norm != "/" and not norm.endswith("/"):
                norm += "/"
            add(norm)
        nxt = unquote(cur)
        if nxt == cur:
            break
        cur = nxt

    # Canonical path = fully decoded, slash-collapsed, semicolon-cleaned, dot-resolved
    final_clean = MULTI_SLASH_RE.sub("/", cur.replace("\\", "/"))
    if not final_clean.startswith("/"):
        final_clean = "/" + final_clean
    final_no_semi = "/".join(seg.split(";", 1)[0] for seg in final_clean.split("/")) or "/"
    trailing = final_no_semi.endswith("/") and final_no_semi != "/"
    canonical = posixpath.normpath(final_no_semi)
    if not canonical.startswith("/"):
        canonical = "/" + canonical
    if trailing and canonical != "/" and not canonical.endswith("/"):
        canonical += "/"
    add(canonical)
    return canonical, variants


def _match_path(pattern: str, path: str, *, case_insensitive: bool = False) -> bool:
    p = pattern or "*"
    if p in ("", "*", "/*"):
        return True
    target = path or "/"
    if case_insensitive:
        return fnmatch.fnmatchcase(target.lower(), p.lower())
    return fnmatch.fnmatchcase(target, p)


def _match_port(allowed_ports: list[int] | None, port: int) -> bool:
    if not allowed_ports:
        return True
    return port in allowed_ports


class ScopeGuardGateway:
    """Programmatic authorization & rate-limit enforcement gateway."""

    def __init__(self, spec: dict):
        self.spec = spec
        self.project_id = spec.get("project_id") or spec.get("engagement") or "unnamed"
        self.environment = spec.get("environment", "local_lab")
        if self.environment not in ("local_lab", "training_lab", "authorized_src"):
            raise ValueError(f"Invalid environment: {self.environment}")
        self.default = spec.get("default", "deny")
        self.max_rps = float(spec.get("max_rps", 3.0))
        self._buckets: dict[str, TokenBucket] = {}
        self._circuits: dict[str, CircuitState] = {}

    @classmethod
    def from_file(cls, path: Path | str) -> "ScopeGuardGateway":
        return cls(json.loads(Path(path).read_text(encoding="utf-8")))

    def _bucket(self, host: str, rps: float) -> TokenBucket:
        if host not in self._buckets:
            self._buckets[host] = TokenBucket(rps)
        return self._buckets[host]

    def _circuit(self, host: str) -> CircuitState:
        if host not in self._circuits:
            self._circuits[host] = CircuitState(
                threshold=int(self.spec.get("circuit_threshold", 5)),
                cooldown_sec=float(self.spec.get("circuit_cooldown_sec", 60.0)),
            )
        return self._circuits[host]

    def record_outcome(self, url: str, status_code: int | None, timed_out: bool = False) -> dict:
        parts = urlsplit(url if "://" in url else f"https://{url}")
        host = (parts.hostname or "").lower()
        cb = self._circuit(host)
        tripped = False
        if timed_out or (status_code is not None and status_code >= 500):
            tripped = cb.record_error()
        elif status_code is not None and status_code > 0:
            cb.record_success()
        return {"host": host, "consecutive_errors": cb.consecutive_errors, "circuit_open": cb.is_open(), "tripped": tripped}

    def check(
        self,
        url: str,
        method: str = "GET",
        action_type: str = "read_probe",
        consume_rate: bool = False,
        approved_high_risk: bool = False,
    ) -> ScopeDecision:
        if not url or not url.strip():
            return ScopeDecision(False, "Empty target URL", self.environment, code="INVALID_TARGET")
        parts = urlsplit(url if "://" in url else f"https://{url}")
        host = (parts.hostname or "").lower().rstrip(".")
        raw_path = parts.path or "/"
        canonical_path, path_variants = canonicalize_path_variants(raw_path)
        scheme = (parts.scheme or "https").lower()
        port = parts.port or (443 if scheme == "https" else 80)
        method_u = (method or "GET").upper()
        safe_norm_path = quote(canonical_path, safe="/:@!$&'()*+,;=-._~")
        normalized_url = urlunsplit((scheme, parts.netloc, safe_norm_path, parts.query, ""))

        if not host:
            return ScopeDecision(False, "Unable to parse target host", self.environment, code="INVALID_TARGET")

        # Hard environment boundary: local_lab MUST NEVER escape loopback
        if self.environment == "local_lab" and host not in LOCAL_HOSTS:
            return ScopeDecision(
                False,
                f"Environment isolation block: local_lab cannot access external host '{host}'",
                self.environment,
                code="ENV_ISOLATION_DENY",
            )

        # High-risk human approval gate
        if action_type in HIGH_RISK_ACTIONS and not approved_high_risk:
            return ScopeDecision(
                False,
                f"High-risk action '{action_type}' requires explicit human approval",
                self.environment,
                requires_approval=True,
                code="APPROVAL_REQUIRED",
            )

        # Circuit breaker check
        cb = self._circuit(host)
        if cb.is_open():
            return ScopeDecision(
                False,
                f"Circuit breaker open for '{host}' after repeated 5xx/timeouts",
                self.environment,
                code="CIRCUIT_OPEN",
            )

        # Forbidden test types
        forbidden_types = set(self.spec.get("forbidden_test_types", []))
        if action_type in forbidden_types:
            return ScopeDecision(False, f"Action type '{action_type}' is forbidden by project policy", self.environment, code="POLICY_DENY")

        # Deny rules first (Fail-closed across raw + ALL decoded/canonicalized path variants — Fixes F7)
        for rule in self.spec.get("deny", []):
            if _match_host(rule.get("host", "*"), host) and _match_port(rule.get("ports"), port):
                rpath = rule.get("path", "*")
                if any(_match_path(rpath, pv, case_insensitive=True) for pv in path_variants):
                    return ScopeDecision(
                        False,
                        rule.get("reason", "Matched explicit deny rule"),
                        self.environment,
                        rule=rule.get("host"),
                        code="DENY_RULE",
                        normalized_url=normalized_url,
                    )

        # Allow rules (must match canonical normalized path)
        for rule in self.spec.get("allow", []):
            if not _match_host(rule.get("host", ""), host):
                continue
            if not _match_path(rule.get("path", "*"), canonical_path):
                continue
            if not _match_port(rule.get("ports"), port):
                return ScopeDecision(
                    False,
                    f"Port {port} not in allowed ports {rule.get('ports')}",
                    self.environment,
                    rule=rule.get("host"),
                    code="PORT_DENY",
                )
            methods = [m.upper() for m in rule.get("methods", ["GET"])]
            if method_u not in methods:
                return ScopeDecision(
                    False,
                    f"Method {method_u} not in allowed methods {methods}",
                    self.environment,
                    rule=rule.get("host"),
                    code="METHOD_DENY",
                )
            rate = float(rule.get("rate", self.max_rps))
            if consume_rate:
                ok, wait = self._bucket(host, rate).try_acquire()
                if not ok:
                    return ScopeDecision(
                        False,
                        f"Rate limit exceeded for '{host}' ({rate} rps); retry after {wait:.2f}s",
                        self.environment,
                        rate=rate,
                        rule=rule.get("host"),
                        code="RATE_LIMITED",
                    )
            return ScopeDecision(
                True, "Matched allow rule", self.environment,
                rate=rate, rule=rule.get("host"), code="ALLOW", normalized_url=normalized_url,
            )

        return ScopeDecision(
            self.default == "allow",
            f"No rule matched; default={self.default}",
            self.environment,
            code="ALLOW" if self.default == "allow" else "DEFAULT_DENY",
            normalized_url=normalized_url if self.default == "allow" else None,
        )
