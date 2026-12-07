"""Non-Blind L1/L2/L3 Verification Gate & Deployment-Stack Blind-Spot Auditor (v2.3.1).

Prevents mock-induced false positives, missed middleware/proxy guards, overstated CVSS
preconditions, and route-path typos before any finding is submitted as a security advisory.
"""
from __future__ import annotations

import re
from enum import StrEnum
from pathlib import Path
from typing import Any

SKIP_DIRS = frozenset({
    ".git", ".venv", "venv", "node_modules", "vendor", "dist", "build", "target",
    "__pycache__", "tests", "test", "testdata", "fixtures", "mocks", "docs",
})


class VerificationTier(StrEnum):
    L1_UNIT_ORACLE = "L1_UNIT_ORACLE"
    L2_FRAMEWORK_INTEGRATION = "L2_FRAMEWORK_INTEGRATION"
    L3_REAL_STACK_E2E = "L3_REAL_STACK_E2E"


_TIER_RANK = {
    VerificationTier.L1_UNIT_ORACLE: 1,
    VerificationTier.L2_FRAMEWORK_INTEGRATION: 2,
    VerificationTier.L3_REAL_STACK_E2E: 3,
}

# CWEs & keywords that strongly depend on real proxy/middleware/concurrency/browser stack
_CLASS_C_CWES = frozenset({"CWE-444", "CWE-79", "CWE-918", "CWE-367"})
_CLASS_C_KEYWORDS = (
    "smuggling", "cache poison", "dns rebinding", "dom xss", "csp bypass", "toctou",
)
_CLASS_B_CWES = frozenset({"CWE-362", "CWE-601", "CWE-640", "CWE-345", "CWE-290"})
_CLASS_B_KEYWORDS = (
    "race condition", "concurrent", "host header", "x-forwarded", "proxy", "oauth redirect",
    "callback_url", "request.url_root", "middleware", "reverse proxy",
)


def classify_sensitivity(
    *,
    cwe_ids: list[str] | None = None,
    summary: str = "",
    explicit_class: str | None = None,
) -> dict[str, Any]:
    """Classify a finding into deployment-stack sensitivity Class A, B, or C."""
    if explicit_class and explicit_class.upper() in ("A", "B", "C"):
        cls = explicit_class.upper()
    else:
        cwes = {c.strip().upper() for c in (cwe_ids or [])}
        low = (summary or "").lower()
        if (cwes & _CLASS_C_CWES) or any(k in low for k in _CLASS_C_KEYWORDS):
            cls = "C"
        elif (cwes & _CLASS_B_CWES) or any(k in low for k in _CLASS_B_KEYWORDS):
            cls = "B"
        else:
            cls = "A"

    required_tier = {
        "A": VerificationTier.L1_UNIT_ORACLE,
        "B": VerificationTier.L2_FRAMEWORK_INTEGRATION,
        "C": VerificationTier.L3_REAL_STACK_E2E,
    }[cls]
    rationale = {
        "A": "Pure application logic/authz/serialization defect: L1 unit oracle + route & middleware blind-spot audit required.",
        "B": "Proxy/Host/OAuth/Concurrency-sensitive defect: requires at least L2 real framework/middleware/loopback verification + stack audit.",
        "C": "Protocol/Browser/Cache/Smuggling/TOCTOU defect: requires L3 real deployment-stack E2E reproduction to avoid false positives.",
    }[cls]
    return {"sensitivity_class": cls, "minimum_tier": required_tier.value, "rationale": rationale}


def _normalize_route_segments(route: str) -> list[str]:
    """Extract static path segments from a route string, stripping framework param templates."""
    cleaned = route.split("?", 1)[0].strip()
    # Strip optional HTTP method prefix like "GET /api/..."
    if " " in cleaned:
        parts = cleaned.split(None, 1)
        if parts[0].upper() in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"):
            cleaned = parts[1].strip()
    segs: list[str] = []
    for raw in cleaned.strip("/").split("/"):
        if not raw:
            continue
        if (
            (raw.startswith("<") and raw.endswith(">"))
            or (raw.startswith("{") and raw.endswith("}"))
            or raw.startswith(":")
        ):
            segs.append("<PARAM>")
        else:
            segs.append(raw.lower())
    return segs


_ROUTE_DECL_RE = re.compile(
    r"""(?:@(?:[A-Za-z0-9_.]+\.)?(?:route|get|post|put|patch|delete|api_view)\s*\(\s*["']([^"']+)["']"""
    r"""|\bpath\s*\(\s*["']([^"']+)["']"""
    r"""|\bre_path\s*\(\s*r?["']([^"']+)["'])"""
)


class DeploymentBlindSpotAuditor:
    """Inspects real proxy configs, global framework middleware, route declarations, and role gates."""

    def audit(
        self,
        repo_path: str | Path,
        *,
        claimed_routes: list[str] | None = None,
        target_files: list[str] | None = None,
    ) -> dict[str, Any]:
        root = Path(repo_path).resolve()
        if not root.exists():
            raise FileNotFoundError(f"Repository path not found: {root}")

        nginx_facts: list[dict[str, Any]] = []
        middleware_hooks: list[dict[str, Any]] = []
        proxy_fix_configs: list[dict[str, Any]] = []
        trusted_hosts_configs: list[dict[str, Any]] = []
        discovered_routes: list[dict[str, Any]] = []
        target_file_guards: list[dict[str, Any]] = []

        target_rel_set = (
            {str(Path(f)).replace("\\", "/").lstrip("./") for f in target_files}
            if target_files
            else None
        )

        for p in root.rglob("*"):
            if not p.is_file():
                continue
            if any(part in SKIP_DIRS for part in p.relative_to(root).parts):
                continue

            rel = p.relative_to(root).as_posix()
            name_low = p.name.lower()

            # 1. Nginx / reverse-proxy config inspection
            if (
                name_low.endswith(".conf")
                or name_low.endswith(".conf.template")
                or "nginx" in rel.lower()
            ) and p.suffix.lower() in (".conf", ".template", ".cfg"):
                txt = p.read_text(encoding="utf-8", errors="replace")
                if any(k in txt for k in ("proxy_set_header", "server_name", "proxy_pass", "map $http_host")):
                    host_headers = re.findall(r"proxy_set_header\s+Host\s+([^;\n]+);", txt, re.IGNORECASE)
                    server_names = re.findall(r"server_name\s+([^;\n]+);", txt, re.IGNORECASE)
                    host_maps = re.findall(r"map\s+\$http_host\s+([^{]+)\{([^}]+)\}", txt, re.IGNORECASE)
                    nginx_facts.append({
                        "file": rel,
                        "server_names": [s.strip() for s in server_names[:6]],
                        "proxy_host_headers": [h.strip() for h in host_headers[:6]],
                        "forwards_raw_http_host": any(
                            "$http_host" in h for h in host_headers
                        ) or any("default $http_host" in m[1] for m in host_maps),
                    })

            # 2. Python / Go / Rust / TS app middleware & routes
            if p.suffix.lower() == ".py":
                txt = p.read_text(encoding="utf-8", errors="replace")
                lines = txt.splitlines()

                if "TRUSTED_HOSTS" in txt or "ALLOWED_HOSTS" in txt:
                    for idx, ln in enumerate(lines, 1):
                        if "TRUSTED_HOSTS" in ln or "ALLOWED_HOSTS" in ln:
                            trusted_hosts_configs.append({"file": rel, "line": idx, "excerpt": ln.strip()[:120]})
                            break

                if "ProxyFix" in txt:
                    for idx, ln in enumerate(lines, 1):
                        if "ProxyFix(" in ln:
                            proxy_fix_configs.append({"file": rel, "line": idx, "excerpt": ln.strip()[:120]})

                if ".before_request" in txt or "MIDDLEWARE =" in txt:
                    for idx, ln in enumerate(lines, 1):
                        if ".before_request" in ln or "MIDDLEWARE =" in ln:
                            middleware_hooks.append({"file": rel, "line": idx, "excerpt": ln.strip()[:120]})

                if claimed_routes:
                    for m in _ROUTE_DECL_RE.finditer(txt):
                        rstr = m.group(1) or m.group(2) or m.group(3) or ""
                        if rstr:
                            line_no = txt.count("\n", 0, m.start()) + 1
                            discovered_routes.append({
                                "file": rel,
                                "line": line_no,
                                "route": rstr,
                                "segments": _normalize_route_segments(rstr),
                            })

                if target_rel_set and rel in target_rel_set:
                    role_gates: list[str] = []
                    cleanup_hooks: list[str] = []
                    for idx, ln in enumerate(lines, 1):
                        if re.search(r"(allowed_roles|manage\s*=\s*True|is_admin_or_owner|permission_classes|rbac_permission_required)", ln):
                            role_gates.append(f"L{idx}: {ln.strip()[:100]}")
                        if re.search(r"(\.discard\(|\.delete\(|finally:|except\s+BaseException)", ln):
                            cleanup_hooks.append(f"L{idx}: {ln.strip()[:100]}")
                    target_file_guards.append({
                        "file": rel,
                        "role_gates": role_gates[:12],
                        "cleanup_or_rollback_hooks": cleanup_hooks[:12],
                    })

        # 3. Verify claimed_routes against real discovered route declarations
        route_verification: list[dict[str, Any]] = []
        if claimed_routes:
            for cr in claimed_routes:
                c_segs = _normalize_route_segments(cr)
                matched = []
                for dr in discovered_routes:
                    d_segs = dr["segments"]
                    if not d_segs:
                        continue
                    # Match exact normalized segments, or a blueprint-stripped suffix with >=2 static segments
                    static_count = sum(1 for s in d_segs if s != "<PARAM>")
                    if c_segs == d_segs or (
                        static_count >= 2 and len(c_segs) >= len(d_segs) and c_segs[-len(d_segs):] == d_segs
                    ):
                        matched.append({"file": dr["file"], "line": dr["line"], "route": dr["route"]})
                route_verification.append({
                    "claimed_route": cr,
                    "verified_in_source": len(matched) > 0,
                    "matches": matched[:5],
                })

        return {
            "repo_path": str(root),
            "nginx_configs": nginx_facts[:15],
            "proxy_fix_configs": proxy_fix_configs[:10],
            "trusted_hosts_configs": trusted_hosts_configs[:10],
            "global_middleware_hooks": middleware_hooks[:20],
            "target_file_guards": target_file_guards,
            "route_verification": route_verification,
            "all_claimed_routes_verified": all(r["verified_in_source"] for r in route_verification)
            if route_verification
            else True,
        }


def check_verification_gate(
    *,
    verification_tier: str,
    cwe_ids: list[str] | None = None,
    summary: str = "",
    explicit_sensitivity_class: str | None = None,
    repo_path: str | Path | None = None,
    claimed_routes: list[str] | None = None,
    target_files: list[str] | None = None,
) -> dict[str, Any]:
    """Evaluate whether a finding meets its minimum non-blind verification tier and route checks."""
    try:
        actual = VerificationTier(verification_tier)
    except ValueError:
        raise ValueError(
            f"Invalid verification_tier {verification_tier!r}; expected one of {[t.value for t in VerificationTier]}"
        ) from None

    sens = classify_sensitivity(
        cwe_ids=cwe_ids,
        summary=summary,
        explicit_class=explicit_sensitivity_class,
    )
    required = VerificationTier(sens["minimum_tier"])
    tier_ok = _TIER_RANK[actual] >= _TIER_RANK[required]

    warnings: list[str] = []
    blockers: list[str] = []
    if not tier_ok:
        blockers.append(
            f"Sensitivity Class {sens['sensitivity_class']} requires at least {required.value}, "
            f"but current verification_tier is {actual.value}."
        )

    blindspot_report: dict[str, Any] | None = None
    if repo_path is not None:
        blindspot_report = DeploymentBlindSpotAuditor().audit(
            repo_path,
            claimed_routes=claimed_routes,
            target_files=target_files,
        )
        if not blindspot_report["all_claimed_routes_verified"]:
            unverified = [
                r["claimed_route"]
                for r in blindspot_report["route_verification"]
                if not r["verified_in_source"]
            ]
            blockers.append(f"Claimed route(s) not matched in target source tree: {unverified}")
        if blindspot_report["global_middleware_hooks"] and actual == VerificationTier.L1_UNIT_ORACLE:
            warnings.append(
                f"Detected {len(blindspot_report['global_middleware_hooks'])} global middleware/before_request hooks; "
                "confirm none intercept the target route (or upgrade to L2_FRAMEWORK_INTEGRATION)."
            )

    return {
        "passed": len(blockers) == 0,
        "actual_tier": actual.value,
        "required_tier": required.value,
        "sensitivity_class": sens["sensitivity_class"],
        "rationale": sens["rationale"],
        "blockers": blockers,
        "warnings": warnings,
        "blindspot_audit": blindspot_report,
    }
