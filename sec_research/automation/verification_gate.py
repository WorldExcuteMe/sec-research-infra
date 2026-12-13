"""Proof-Carrying L1/L2/L2.5/L3 Verification Gate & Polyglot Deployment-Stack Blind-Spot Auditor (v2.5).

Prevents mock-induced false positives, honor-system tier claims, silent unsupported-stack blind spots,
missed middleware/proxy guards, overstated CVSS preconditions, and route-path typos before any finding
is submitted as a security advisory.
"""
from __future__ import annotations

import hashlib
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
    L2_5_MINIMAL_HERMETIC_STACK = "L2_5_MINIMAL_HERMETIC_STACK"
    L3_REAL_STACK_E2E = "L3_REAL_STACK_E2E"


_TIER_RANK = {
    VerificationTier.L1_UNIT_ORACLE: 1,
    VerificationTier.L2_FRAMEWORK_INTEGRATION: 2,
    VerificationTier.L2_5_MINIMAL_HERMETIC_STACK: 3,
    VerificationTier.L3_REAL_STACK_E2E: 4,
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
# High-impact sink/boundary CWEs that require at least L2.5 minimal hermetic verification when Critical/Pre-Auth
_CRITICAL_SINK_CWES = frozenset({"CWE-94", "CWE-78", "CWE-502", "CWE-22", "CWE-287", "CWE-306"})


def classify_sensitivity(
    *,
    cwe_ids: list[str] | None = None,
    summary: str = "",
    explicit_class: str | None = None,
    cvss_score: float | None = None,
    is_preauth: bool = False,
) -> dict[str, Any]:
    """Classify a finding into deployment-stack sensitivity Class A, B, B+, or C."""
    cwes = {c.strip().upper() for c in (cwe_ids or [])}
    low = (summary or "").lower()

    if explicit_class and explicit_class.upper() in ("A", "B", "B+", "C"):
        cls = explicit_class.upper()
    else:
        if (cwes & _CLASS_C_CWES) or any(k in low for k in _CLASS_C_KEYWORDS):
            cls = "C"
        elif (
            (cvss_score is not None and cvss_score >= 8.5)
            or (is_preauth and bool(cwes & _CRITICAL_SINK_CWES))
        ):
            cls = "B+"
        elif (cwes & _CLASS_B_CWES) or any(k in low for k in _CLASS_B_KEYWORDS):
            cls = "B"
        else:
            cls = "A"

    required_tier = {
        "A": VerificationTier.L1_UNIT_ORACLE,
        "B": VerificationTier.L2_FRAMEWORK_INTEGRATION,
        "B+": VerificationTier.L2_5_MINIMAL_HERMETIC_STACK,
        "C": VerificationTier.L3_REAL_STACK_E2E,
    }[cls]
    rationale = {
        "A": "Pure application logic/authz/serialization defect: L1 unit oracle + route & middleware blind-spot audit required.",
        "B": "Proxy/Host/OAuth/Concurrency-sensitive defect: requires at least L2 real framework/middleware/loopback verification + stack audit.",
        "B+": "High-impact Critical or pre-auth sink defect: requires at least L2.5 minimal hermetic stack verification (real router/middleware + real backing store) to prove reachability.",
        "C": "Protocol/Browser/Cache/Smuggling/TOCTOU defect: requires L3 real deployment-stack E2E reproduction to avoid false positives.",
    }[cls]
    return {"sensitivity_class": cls, "minimum_tier": required_tier.value, "rationale": rationale}


def validate_verification_receipt(
    receipt: dict[str, Any] | None,
    *,
    required_tier: VerificationTier,
) -> dict[str, Any]:
    """Validate a Proof-Carrying Verification Receipt to prevent honor-system tier claims."""
    if not receipt or not isinstance(receipt, dict):
        return {
            "valid": False,
            "missing_fields": ["receipt_object"],
            "errors": [f"Missing proof-carrying verification receipt for {required_tier.value}."],
            "receipt_sha256": "",
        }

    required_keys = ["target_commit", "command", "unpatched_observed", "patched_observed"]
    if _TIER_RANK[required_tier] >= _TIER_RANK[VerificationTier.L2_5_MINIMAL_HERMETIC_STACK]:
        required_keys.append("stack_components")

    missing = [k for k in required_keys if not receipt.get(k)]
    errors: list[str] = []
    if missing:
        errors.append(f"Verification receipt missing required fields: {', '.join(missing)}")

    unpatched = str(receipt.get("unpatched_observed") or "").strip()
    patched = str(receipt.get("patched_observed") or "").strip()
    if unpatched and patched and unpatched == patched:
        errors.append("Receipt unpatched_observed and patched_observed are identical; differential proof not established.")

    ev_hash = str(receipt.get("evidence_sha256") or "").strip()
    if ev_hash and not re.fullmatch(r"[0-9a-fA-F]{64}", ev_hash):
        errors.append("Receipt evidence_sha256 must be a valid 64-hex SHA-256 digest.")

    canonical = "|".join(f"{k}={receipt.get(k)!r}" for k in sorted(receipt.keys()))
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return {
        "valid": len(errors) == 0,
        "missing_fields": missing,
        "errors": errors,
        "receipt_sha256": digest,
    }


def _normalize_route_segments(route: str) -> list[str]:
    """Extract static path segments from a route string, stripping framework param templates."""
    cleaned = route.split("?", 1)[0].strip()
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
            or (raw.startswith("[") and raw.endswith("]"))
            or raw.startswith(":")
        ):
            segs.append("<PARAM>")
        else:
            segs.append(raw.lower())
    return segs


# Polyglot route declaration patterns
_PY_ROUTE_DECL_RE = re.compile(
    r"""(?:@(?:[A-Za-z0-9_.]+\.)?(?:route|get|post|put|patch|delete|api_view)\s*\(\s*["']([^"']+)["']"""
    r"""|\bpath\s*\(\s*["']([^"']+)["']"""
    r"""|\bre_path\s*\(\s*r?["']([^"']+)["'])"""
)
_TS_ROUTE_DECL_RE = re.compile(
    r"""(?:\.(?:get|post|put|patch|delete|all|use)\s*\(\s*["'`](/[^"'`]+)["'`]"""
    r"""|@(?:Get|Post|Put|Patch|Delete|Controller)\s*\(\s*["']([^"']+)["'])"""
)
_GO_ROUTE_DECL_RE = re.compile(
    r"""(?:\.(?:GET|POST|PUT|PATCH|DELETE|Handle|HandleFunc)\s*\(\s*["']([^"']+)["']"""
    r"""|\bhttp\.HandleFunc\s*\(\s*["']([^"']+)["'])"""
)
_JAVA_ROUTE_DECL_RE = re.compile(
    r"""@(?:RequestMapping|GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping)\s*\(\s*(?:value\s*=\s*)?["']([^"']+)["']"""
)


class DeploymentBlindSpotAuditor:
    """Polyglot auditor inspecting reverse-proxy configs, framework middleware, route declarations, and role gates."""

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
        proxy_configs: list[dict[str, Any]] = []
        middleware_hooks: list[dict[str, Any]] = []
        proxy_fix_configs: list[dict[str, Any]] = []
        trusted_hosts_configs: list[dict[str, Any]] = []
        discovered_routes: list[dict[str, Any]] = []
        target_file_guards: list[dict[str, Any]] = []
        detected_stacks: set[str] = set()
        seen_code_exts: set[str] = set()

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
            ext = p.suffix.lower()

            # 1. Reverse-Proxy Adapters (Nginx, Traefik, Caddy, Envoy, K8s Ingress)
            if (
                name_low.endswith(".conf")
                or name_low.endswith(".conf.template")
                or "nginx" in rel.lower()
            ) and ext in (".conf", ".template", ".cfg"):
                txt = p.read_text(encoding="utf-8", errors="replace")
                if any(k in txt for k in ("proxy_set_header", "server_name", "proxy_pass", "map $http_host")):
                    detected_stacks.add("proxy:nginx")
                    host_headers = re.findall(r"proxy_set_header\s+Host\s+([^;\n]+);", txt, re.IGNORECASE)
                    server_names = re.findall(r"server_name\s+([^;\n]+);", txt, re.IGNORECASE)
                    host_maps = re.findall(r"map\s+\$http_host\s+([^{]+)\{([^}]+)\}", txt, re.IGNORECASE)
                    fact = {
                        "proxy_type": "nginx",
                        "file": rel,
                        "server_names": [s.strip() for s in server_names[:6]],
                        "proxy_host_headers": [h.strip() for h in host_headers[:6]],
                        "forwards_raw_http_host": any("$http_host" in h for h in host_headers)
                        or any("default $http_host" in m[1] for m in host_maps),
                    }
                    nginx_facts.append(fact)
                    proxy_configs.append(fact)

            elif name_low == "caddyfile" or name_low.endswith(".caddy"):
                txt = p.read_text(encoding="utf-8", errors="replace")
                detected_stacks.add("proxy:caddy")
                proxy_configs.append({
                    "proxy_type": "caddy",
                    "file": rel,
                    "forwards_raw_http_host": "reverse_proxy" in txt and "header_up Host" not in txt,
                })

            elif ext in (".yml", ".yaml"):
                txt = p.read_text(encoding="utf-8", errors="replace")
                if "traefik" in name_low or "traefik.http.routers" in txt:
                    detected_stacks.add("proxy:traefik")
                    proxy_configs.append({
                        "proxy_type": "traefik",
                        "file": rel,
                        "forwards_raw_http_host": "passHostHeader: false" not in txt,
                    })
                elif "kind: Ingress" in txt:
                    detected_stacks.add("proxy:k8s_ingress")
                    proxy_configs.append({
                        "proxy_type": "k8s_ingress",
                        "file": rel,
                        "forwards_raw_http_host": "upstream-vhost" not in txt,
                    })
                elif "envoy" in name_low and "static_resources" in txt:
                    detected_stacks.add("proxy:envoy")
                    proxy_configs.append({
                        "proxy_type": "envoy",
                        "file": rel,
                        "forwards_raw_http_host": "auto_host_rewrite" not in txt,
                    })

            # 2. Python Adapter (Flask / FastAPI / Django)
            if ext == ".py":
                seen_code_exts.add(".py")
                detected_stacks.add("framework:python")
                txt = p.read_text(encoding="utf-8", errors="replace")
                lines = txt.splitlines()

                if "TRUSTED_HOSTS" in txt or "ALLOWED_HOSTS" in txt or "TrustedHostMiddleware" in txt:
                    for idx, ln in enumerate(lines, 1):
                        if any(k in ln for k in ("TRUSTED_HOSTS", "ALLOWED_HOSTS", "TrustedHostMiddleware")):
                            trusted_hosts_configs.append({"file": rel, "line": idx, "excerpt": ln.strip()[:120]})
                            break

                if "ProxyFix" in txt or "ProxyHeadersMiddleware" in txt:
                    for idx, ln in enumerate(lines, 1):
                        if "ProxyFix(" in ln or "ProxyHeadersMiddleware" in ln:
                            proxy_fix_configs.append({"file": rel, "line": idx, "excerpt": ln.strip()[:120]})

                if ".before_request" in txt or "MIDDLEWARE =" in txt or "@app.middleware" in txt or "add_middleware(" in txt:
                    for idx, ln in enumerate(lines, 1):
                        if any(k in ln for k in (".before_request", "MIDDLEWARE =", "@app.middleware", "add_middleware(")):
                            middleware_hooks.append({"file": rel, "line": idx, "excerpt": ln.strip()[:120]})

                if claimed_routes:
                    for m in _PY_ROUTE_DECL_RE.finditer(txt):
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
                        if re.search(r"(allowed_roles|manage\s*=\s*True|is_admin_or_owner|permission_classes|rbac_permission_required|Depends\()", ln):
                            role_gates.append(f"L{idx}: {ln.strip()[:100]}")
                        if re.search(r"(\.discard\(|\.delete\(|finally:|except\s+BaseException)", ln):
                            cleanup_hooks.append(f"L{idx}: {ln.strip()[:100]}")
                    target_file_guards.append({
                        "file": rel,
                        "role_gates": role_gates[:12],
                        "cleanup_or_rollback_hooks": cleanup_hooks[:12],
                    })

            # 3. TypeScript / JavaScript Adapter (Next.js / Express / Fastify / NestJS)
            elif ext in (".ts", ".tsx", ".js", ".jsx", ".mjs"):
                seen_code_exts.add(ext)
                detected_stacks.add("framework:ts_js")
                txt = p.read_text(encoding="utf-8", errors="replace")
                lines = txt.splitlines()

                if name_low in ("middleware.ts", "middleware.js"):
                    middleware_hooks.append({"file": rel, "line": 1, "excerpt": f"Next.js edge middleware ({rel})"})
                if "trust proxy" in txt:
                    for idx, ln in enumerate(lines, 1):
                        if "trust proxy" in ln:
                            proxy_fix_configs.append({"file": rel, "line": idx, "excerpt": ln.strip()[:120]})
                            break
                if re.search(r"\b(?:app|router|fastify)\.(?:use|addHook)\s*\(", txt):
                    for idx, ln in enumerate(lines, 1):
                        if re.search(r"\b(?:app|router|fastify)\.(?:use|addHook)\s*\(", ln):
                            middleware_hooks.append({"file": rel, "line": idx, "excerpt": ln.strip()[:120]})
                            if len(middleware_hooks) >= 20:
                                break

                if claimed_routes:
                    for m in _TS_ROUTE_DECL_RE.finditer(txt):
                        rstr = m.group(1) or m.group(2) or ""
                        if rstr:
                            line_no = txt.count("\n", 0, m.start()) + 1
                            discovered_routes.append({
                                "file": rel,
                                "line": line_no,
                                "route": rstr,
                                "segments": _normalize_route_segments(rstr),
                            })
                    # Next.js App Router / Pages Router file-based route discovery
                    m_next = re.search(r"(?:^|/)(?:app|pages)/(api/.+?)/route\.(?:ts|js)$", rel)
                    if m_next:
                        rstr = "/" + m_next.group(1)
                        discovered_routes.append({
                            "file": rel,
                            "line": 1,
                            "route": rstr,
                            "segments": _normalize_route_segments(rstr),
                        })

            # 4. Go Adapter (Gin / Echo / Chi / net/http)
            elif ext == ".go":
                seen_code_exts.add(".go")
                detected_stacks.add("framework:go")
                txt = p.read_text(encoding="utf-8", errors="replace")
                lines = txt.splitlines()
                if "SetTrustedProxies(" in txt or "ForwardedByClientIP" in txt:
                    for idx, ln in enumerate(lines, 1):
                        if "SetTrustedProxies(" in ln or "ForwardedByClientIP" in ln:
                            proxy_fix_configs.append({"file": rel, "line": idx, "excerpt": ln.strip()[:120]})
                if re.search(r"\b(?:Use|UseMiddleware)\s*\(", txt):
                    for idx, ln in enumerate(lines, 1):
                        if re.search(r"\b(?:Use|UseMiddleware)\s*\(", ln):
                            middleware_hooks.append({"file": rel, "line": idx, "excerpt": ln.strip()[:120]})
                            break
                if claimed_routes:
                    for m in _GO_ROUTE_DECL_RE.finditer(txt):
                        rstr = m.group(1) or m.group(2) or ""
                        if rstr:
                            line_no = txt.count("\n", 0, m.start()) + 1
                            discovered_routes.append({
                                "file": rel,
                                "line": line_no,
                                "route": rstr,
                                "segments": _normalize_route_segments(rstr),
                            })

            # 5. Java Adapter (Spring Security / Spring Web)
            elif ext == ".java":
                seen_code_exts.add(".java")
                detected_stacks.add("framework:java")
                txt = p.read_text(encoding="utf-8", errors="replace")
                lines = txt.splitlines()
                if "SecurityFilterChain" in txt or "OncePerRequestFilter" in txt:
                    for idx, ln in enumerate(lines, 1):
                        if "SecurityFilterChain" in ln or "OncePerRequestFilter" in ln:
                            middleware_hooks.append({"file": rel, "line": idx, "excerpt": ln.strip()[:120]})
                            break
                if claimed_routes:
                    for m in _JAVA_ROUTE_DECL_RE.finditer(txt):
                        rstr = m.group(1) or ""
                        if rstr:
                            line_no = txt.count("\n", 0, m.start()) + 1
                            discovered_routes.append({
                                "file": rel,
                                "line": line_no,
                                "route": rstr,
                                "segments": _normalize_route_segments(rstr),
                            })

            elif ext in (".rs", ".rb", ".php", ".cs"):
                seen_code_exts.add(ext)

        # 6. Verify claimed_routes against discovered polyglot route declarations
        route_verification: list[dict[str, Any]] = []
        if claimed_routes:
            for cr in claimed_routes:
                c_segs = _normalize_route_segments(cr)
                matched = []
                for dr in discovered_routes:
                    d_segs = dr["segments"]
                    if not d_segs:
                        continue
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

        unsupported_exts = sorted(seen_code_exts - {".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".go", ".java"})
        if not detected_stacks and unsupported_exts:
            stack_coverage = "unsupported_stack"
            unsupported_warning = (
                f"Detected unsupported language extensions ({', '.join(unsupported_exts)}) with no active blind-spot adapter; "
                "manual proxy/middleware verification is required."
            )
        elif unsupported_exts:
            stack_coverage = "partial"
            unsupported_warning = f"Partial stack coverage: adapters ran for {sorted(detected_stacks)}, skipped {unsupported_exts}."
        else:
            stack_coverage = "supported"
            unsupported_warning = ""

        return {
            "repo_path": str(root),
            "detected_stacks": sorted(detected_stacks),
            "stack_coverage": stack_coverage,
            "unsupported_stack_warning": unsupported_warning,
            "nginx_configs": nginx_facts[:15],
            "proxy_configs": proxy_configs[:20],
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
    cvss_score: float | None = None,
    is_preauth: bool = False,
    verification_receipt: dict[str, Any] | None = None,
    require_receipt: bool = False,
    repo_path: str | Path | None = None,
    claimed_routes: list[str] | None = None,
    target_files: list[str] | None = None,
) -> dict[str, Any]:
    """Evaluate whether a finding meets its minimum verification tier, proof receipt, and route checks."""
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
        cvss_score=cvss_score,
        is_preauth=is_preauth,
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

    receipt_report: dict[str, Any] | None = None
    if require_receipt or verification_receipt is not None:
        receipt_report = validate_verification_receipt(verification_receipt, required_tier=actual)
        if not receipt_report["valid"]:
            blockers.extend(receipt_report["errors"])

    blindspot_report: dict[str, Any] | None = None
    if repo_path is not None:
        blindspot_report = DeploymentBlindSpotAuditor().audit(
            repo_path,
            claimed_routes=claimed_routes,
            target_files=target_files,
        )
        if blindspot_report["stack_coverage"] == "unsupported_stack":
            warnings.append(blindspot_report["unsupported_stack_warning"])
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
        "receipt_validation": receipt_report,
        "blockers": blockers,
        "warnings": warnings,
        "blindspot_audit": blindspot_report,
    }
