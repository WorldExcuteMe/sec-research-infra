"""Defensive Pre-Auth & Dangerous-Sink Static Reachability Mapper (v2.5).

Purely static source-code analysis tool (analogous to Bandit/Semgrep) that maps
unauthenticated or public HTTP route handlers to high-impact dangerous sinks
(code/command execution, unsafe deserialization, template rendering, archive/file I/O,
outbound HTTP, and token minting) to prioritize defensive hardening and code review.
"""
from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Any

SKIP_DIRS = frozenset({
    ".git", ".venv", "venv", "node_modules", "vendor", "dist", "build", "target",
    "__pycache__", "tests", "test", "testdata", "fixtures", "mocks", "docs",
})

# Auth guard indicators on decorators / handler bodies
_AUTH_GUARD_RE = re.compile(
    r"\b(?:login_required|auth_required|jwt_required|permission_required|rbac_permission_required|"
    r"require_auth|require_admin|current_user|get_current_user|authenticate|authorize|"
    r"console_account_admission|setup_required|account_initialization_required|"
    r"Depends\(\s*get_current|Security\(|UseGuards|AuthMiddleware|RequireAuth)\b",
    re.IGNORECASE,
)

# Public / webhook / callback route hints that merit heightened defensive scrutiny
_PUBLIC_ROUTE_HINT_RE = re.compile(
    r"(?:webhook|callback|trigger|public|health|openapi|oauth|sso|upload|import|preview|render|proxy|ping)",
    re.IGNORECASE,
)

# Dangerous sink patterns (defensive static audit rules)
SINK_RULES: dict[str, dict[str, Any]] = {
    "code_execution": {
        "cwe": "CWE-94",
        "severity": "critical",
        "pattern": re.compile(r"(?:(?<![.\w])(?:eval|exec|compile)|vm\.runInContext|vm\.runInNewContext|new\s+Function)\s*\("),
        "remediation": "Eliminate dynamic code execution on untrusted input or isolate strictly inside an OS/container sandbox.",
    },
    "command_execution": {
        "cwe": "CWE-78",
        "severity": "critical",
        "pattern": re.compile(r"\b(?:os\.system|os\.popen|subprocess\.(?:Popen|run|call|check_output|check_call)|child_process\.(?:exec|execSync|spawn)|exec\.Command)\s*\("),
        "remediation": "Avoid shell=True and string interpolation; pass strict allowlisted argument arrays.",
    },
    "unsafe_deserialization": {
        "cwe": "CWE-502",
        "severity": "critical",
        "pattern": re.compile(r"\b(?:pickle\.loads?|marshal\.loads?|shelve\.open|yaml\.load\s*\((?![^)]*SafeLoader)|yaml\.unsafe_load|jsonpickle\.decode)\b"),
        "remediation": "Replace unsafe deserializers with strict schema-validated JSON or yaml.safe_load().",
    },
    "template_rendering": {
        "cwe": "CWE-1336",
        "severity": "high",
        "pattern": re.compile(r"\b(?:render_template_string|jinja2\.Template|Environment\([^)]*\)\.from_string|ejs\.render|pug\.render|Handlebars\.compile)\s*\("),
        "remediation": "Render static template files with autoescaping instead of compiling user-controlled template strings.",
    },
    "file_io_or_archive": {
        "cwe": "CWE-22",
        "severity": "high",
        "pattern": re.compile(r"\b(?:tarfile\.open|zipfile\.ZipFile|extractall\s*\(|shutil\.unpack_archive|fs\.writeFile|fs\.readFile|os\.WriteFile|os\.ReadFile)\b"),
        "remediation": "Canonicalize resolved file paths and verify strict containment within an allowed base directory.",
    },
    "outbound_http_ssrf": {
        "cwe": "CWE-918",
        "severity": "high",
        "pattern": re.compile(r"\b(?:requests\.(?:get|post|put|request)|httpx\.(?:get|post|Client|AsyncClient)|urllib\.request\.urlopen|fetch\s*\(|axios\.(?:get|post|request)|http\.(?:Get|Post|Do))\b"),
        "remediation": "Validate outbound URL schemes/hosts against an allowlist and route through an egress SSRF proxy.",
    },
    "auth_token_minting": {
        "cwe": "CWE-287",
        "severity": "high",
        "pattern": re.compile(r"\b(?:jwt\.encode|jwt\.sign|create_access_token|generate_token|login_user|issue_token)\s*\("),
        "remediation": "Verify caller identity and strong secret/key binding before minting sessions or tokens.",
    },
}

_PY_ROUTE_DECORATOR_NAMES = frozenset({"route", "get", "post", "put", "patch", "delete", "api_view"})
_TS_ROUTE_BLOCK_RE = re.compile(
    r"(?:app|router|fastify)\.(get|post|put|patch|delete|all)\s*\(\s*[\"']([^\"']+)[\"']\s*,([^;\n]{0,200})",
    re.IGNORECASE,
)
_GO_ROUTE_LINE_RE = re.compile(
    r"\.(GET|POST|PUT|PATCH|DELETE|HandleFunc)\s*\(\s*\"([^\"]+)\"\s*,\s*([A-Za-z0-9_.]+)",
)


class PreAuthReachabilityMapper:
    """Maps unauthenticated/public route handlers to dangerous sinks via static source analysis."""

    def analyze(
        self,
        repo_path: str | Path,
        *,
        subpath: str | None = None,
        top_leads: int = 30,
    ) -> dict[str, Any]:
        root = Path(repo_path).resolve()
        scan_root = (root / subpath).resolve() if subpath else root
        if not scan_root.exists():
            raise FileNotFoundError(f"Scan path not found: {scan_root}")

        leads: list[dict[str, Any]] = []
        files_scanned = 0
        routes_inspected = 0

        for fp in scan_root.rglob("*"):
            if not fp.is_file():
                continue
            rel_parts = fp.relative_to(root).parts
            if any(part in SKIP_DIRS for part in rel_parts):
                continue
            rel = fp.relative_to(root).as_posix()
            ext = fp.suffix.lower()

            if ext == ".py":
                files_scanned += 1
                r_count, py_leads = self._scan_python_file(fp, rel)
                routes_inspected += r_count
                leads.extend(py_leads)
            elif ext in (".ts", ".tsx", ".js", ".jsx", ".mjs"):
                files_scanned += 1
                r_count, ts_leads = self._scan_ts_file(fp, rel)
                routes_inspected += r_count
                leads.extend(ts_leads)
            elif ext == ".go":
                files_scanned += 1
                r_count, go_leads = self._scan_go_file(fp, rel)
                routes_inspected += r_count
                leads.extend(go_leads)

        sev_rank = {"critical": 3, "high": 2, "medium": 1}
        leads.sort(
            key=lambda x: (
                -sev_rank.get(x["severity"], 0),
                -int(x["public_route_hint"]),
                x["rel_path"],
                x["line"],
            )
        )
        return {
            "repo_path": str(root),
            "files_scanned": files_scanned,
            "routes_inspected": routes_inspected,
            "total_leads": len(leads),
            "top_leads": leads[:top_leads],
        }

    def _scan_python_file(self, fp: Path, rel: str) -> tuple[int, list[dict[str, Any]]]:
        text = fp.read_text(encoding="utf-8", errors="replace")
        try:
            tree = ast.parse(text)
        except SyntaxError:
            return 0, []

        lines = text.splitlines()
        # Index top-level and method helper bodies by name for 1-hop intra-file sink tracing
        func_bodies: dict[str, str] = {}
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                src_seg = "\n".join(lines[node.lineno - 1 : getattr(node, "end_lineno", node.lineno)])
                func_bodies[node.name] = src_seg

        routes_found = 0
        leads: list[dict[str, Any]] = []

        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue

            route_str = ""
            dec_texts: list[str] = []
            for dec in node.decorator_list:
                d_seg = "\n".join(lines[dec.lineno - 1 : getattr(dec, "end_lineno", dec.lineno)])
                dec_texts.append(d_seg)
                if isinstance(dec, ast.Call):
                    func_name = ""
                    if isinstance(dec.func, ast.Attribute):
                        func_name = dec.func.attr
                    elif isinstance(dec.func, ast.Name):
                        func_name = dec.func.id
                    if func_name in _PY_ROUTE_DECORATOR_NAMES and dec.args:
                        arg0 = dec.args[0]
                        if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
                            route_str = arg0.value

            if not route_str:
                continue

            routes_found += 1
            body_seg = "\n".join(lines[node.lineno - 1 : getattr(node, "end_lineno", node.lineno)])
            combined_dec = "\n".join(dec_texts)
            has_auth = bool(_AUTH_GUARD_RE.search(combined_dec) or _AUTH_GUARD_RE.search(body_seg))
            if has_auth:
                continue

            # Include 1-hop intra-file helper calls
            called_names = {
                n.func.id
                for n in ast.walk(node)
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in func_bodies and n.func.id != node.name
            }
            trace_text = body_seg + "\n" + "\n".join(func_bodies[c] for c in sorted(called_names)[:6])

            for sink_name, rule in SINK_RULES.items():
                m = rule["pattern"].search(trace_text)
                if m:
                    leads.append({
                        "rule_id": f"PREAUTH-SINK:{sink_name}",
                        "title": f"Unauthenticated route {route_str} reaches {sink_name} sink",
                        "message": f"Handler `{node.name}` on `{route_str}` has no detected auth guard and reaches `{m.group(0).strip()}`.",
                        "rel_path": rel,
                        "line": node.lineno,
                        "symbol": node.name,
                        "route": route_str,
                        "sink_category": sink_name,
                        "cwe_ids": [rule["cwe"]],
                        "severity": rule["severity"],
                        "public_route_hint": bool(_PUBLIC_ROUTE_HINT_RE.search(route_str)),
                        "hops": 1 if m.start() < len(body_seg) else 2,
                        "recommendation": rule["remediation"],
                        "source_tool": "preauth_reachability_mapper",
                    })
        return routes_found, leads

    def _scan_ts_file(self, fp: Path, rel: str) -> tuple[int, list[dict[str, Any]]]:
        text = fp.read_text(encoding="utf-8", errors="replace")
        routes_found = 0
        leads: list[dict[str, Any]] = []
        for m in _TS_ROUTE_BLOCK_RE.finditer(text):
            routes_found += 1
            method, route_str, tail = m.group(1).upper(), m.group(2), m.group(3)
            line_no = text.count("\n", 0, m.start()) + 1
            window = text[m.start() : min(len(text), m.start() + 1800)]
            if _AUTH_GUARD_RE.search(tail) or _AUTH_GUARD_RE.search(window[:400]):
                continue
            for sink_name, rule in SINK_RULES.items():
                sm = rule["pattern"].search(window)
                if sm:
                    leads.append({
                        "rule_id": f"PREAUTH-SINK:{sink_name}",
                        "title": f"Unauthenticated route {method} {route_str} reaches {sink_name} sink",
                        "message": f"Route `{method} {route_str}` has no detected auth middleware and reaches `{sm.group(0).strip()}`.",
                        "rel_path": rel,
                        "line": line_no,
                        "symbol": f"{method}:{route_str}",
                        "route": f"{method} {route_str}",
                        "sink_category": sink_name,
                        "cwe_ids": [rule["cwe"]],
                        "severity": rule["severity"],
                        "public_route_hint": bool(_PUBLIC_ROUTE_HINT_RE.search(route_str)),
                        "hops": 1,
                        "recommendation": rule["remediation"],
                        "source_tool": "preauth_reachability_mapper",
                    })
        return routes_found, leads

    def _scan_go_file(self, fp: Path, rel: str) -> tuple[int, list[dict[str, Any]]]:
        text = fp.read_text(encoding="utf-8", errors="replace")
        routes_found = 0
        leads: list[dict[str, Any]] = []
        for m in _GO_ROUTE_LINE_RE.finditer(text):
            routes_found += 1
            method, route_str, handler = m.group(1), m.group(2), m.group(3)
            line_no = text.count("\n", 0, m.start()) + 1
            handler_name = handler.split(".")[-1]
            # Look for handler definition in the same file
            hm = re.search(rf"func\s+(?:\([^)]*\)\s*)?{re.escape(handler_name)}\s*\([^)]*\)\s*\{{", text)
            if not hm:
                continue
            window = text[hm.start() : min(len(text), hm.start() + 2000)]
            if _AUTH_GUARD_RE.search(window[:500]):
                continue
            for sink_name, rule in SINK_RULES.items():
                sm = rule["pattern"].search(window)
                if sm:
                    leads.append({
                        "rule_id": f"PREAUTH-SINK:{sink_name}",
                        "title": f"Unauthenticated Go route {method} {route_str} reaches {sink_name} sink",
                        "message": f"Handler `{handler_name}` on `{route_str}` has no detected auth check and reaches `{sm.group(0).strip()}`.",
                        "rel_path": rel,
                        "line": line_no,
                        "symbol": handler_name,
                        "route": f"{method} {route_str}",
                        "sink_category": sink_name,
                        "cwe_ids": [rule["cwe"]],
                        "severity": rule["severity"],
                        "public_route_hint": bool(_PUBLIC_ROUTE_HINT_RE.search(route_str)),
                        "hops": 1,
                        "recommendation": rule["remediation"],
                        "source_tool": "preauth_reachability_mapper",
                    })
        return routes_found, leads
