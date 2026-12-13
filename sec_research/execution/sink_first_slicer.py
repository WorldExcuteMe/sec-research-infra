"""Sink-First Cross-File Reverse Call-Graph Slicer (v2.8).

Purely defensive static source-code analysis tool (analogous to CodeQL / Semgrep call-graph slicing).
Starts from high-impact 'crown-jewel' sinks (code/command execution, unsafe deserialization,
template rendering, archive extraction, auth signature bypass) and performs reverse BFS across
the repository's Python AST call graph (up to `max_depth` hops across files) to trace reachable
HTTP/API entrypoints and prioritize defensive hardening.
"""
from __future__ import annotations

import ast
import re
from collections import deque
from pathlib import Path
from typing import Any

SKIP_DIRS = frozenset({
    ".git", ".venv", "venv", "node_modules", "vendor", "dist", "build", "target",
    "__pycache__", "tests", "test", "testdata", "fixtures", "mocks", "docs",
})

_ROUTE_DECORATOR_NAMES = frozenset({"route", "get", "post", "put", "patch", "delete", "api_view"})
_AUTH_GUARD_RE = re.compile(
    r"\b(?:login_required|auth_required|jwt_required|permission_required|rbac_permission_required|"
    r"require_auth|require_admin|current_user|get_current_user|console_account_admission|Depends\(\s*get_current)\b",
    re.IGNORECASE,
)

CROWN_JEWEL_SINKS: dict[str, dict[str, Any]] = {
    "code_execution": {
        "cwe": "CWE-94",
        "severity": "critical",
        "pattern": re.compile(r"(?<![.\w])(?:eval|exec|compile)\s*\("),
        "remediation": "Eliminate dynamic code execution on untrusted data or isolate in a hardened OS/container sandbox.",
    },
    "command_execution": {
        "cwe": "CWE-78",
        "severity": "critical",
        "pattern": re.compile(r"\b(?:os\.system|os\.popen|subprocess\.(?:Popen|run|call|check_output|check_call))\s*\("),
        "remediation": "Use argument arrays with shell=False and strict allowlist validation.",
    },
    "unsafe_deserialization": {
        "cwe": "CWE-502",
        "severity": "critical",
        "pattern": re.compile(r"\b(?:pickle\.loads?|marshal\.loads?|yaml\.load\s*\((?![^)]*SafeLoader)|yaml\.unsafe_load)\b"),
        "remediation": "Replace unsafe deserialization with schema-validated JSON or yaml.safe_load().",
    },
    "template_rendering": {
        "cwe": "CWE-1336",
        "severity": "high",
        "pattern": re.compile(r"\b(?:render_template_string|jinja2\.Template)\s*\("),
        "remediation": "Use static template files with autoescaping or ImmutableSandboxedEnvironment.",
    },
    "archive_extraction": {
        "cwe": "CWE-22",
        "severity": "high",
        "pattern": re.compile(r"\b(?:\.extractall|shutil\.unpack_archive)\s*\("),
        "remediation": "Validate every archive member's canonicalized target path stays within the destination root.",
    },
    "auth_verify_disabled": {
        "cwe": "CWE-287",
        "severity": "critical",
        "pattern": re.compile(r"verify_signature['\"]?\s*:\s*False"),
        "remediation": "Enforce cryptographic signature verification with an explicit algorithm allowlist.",
    },
}


class SinkFirstReverseSlicer:
    """Builds a cross-file Python AST call graph and slices backward from crown-jewel sinks to entrypoints."""

    def analyze(
        self,
        repo_path: str | Path,
        *,
        subpath: str | None = None,
        max_depth: int = 5,
        top_slices: int = 25,
    ) -> dict[str, Any]:
        root = Path(repo_path).resolve()
        scan_root = (root / subpath).resolve() if subpath else root
        if not scan_root.exists():
            raise FileNotFoundError(f"Scan path not found: {scan_root}")

        # Node metadata keyed by qualified id: "rel_path::func_name"
        nodes: dict[str, dict[str, Any]] = {}
        name_to_ids: dict[str, list[str]] = {}
        raw_calls: dict[str, set[str]] = {}
        files_scanned = 0

        for fp in sorted(scan_root.rglob("*.py")):
            if not fp.is_file():
                continue
            if any(part in SKIP_DIRS for part in fp.relative_to(root).parts):
                continue
            rel = fp.relative_to(root).as_posix()
            text = fp.read_text(encoding="utf-8", errors="replace")
            try:
                tree = ast.parse(text)
            except SyntaxError:
                continue
            files_scanned += 1
            lines = text.splitlines()

            for fn in ast.walk(tree):
                if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                nid = f"{rel}::{fn.name}"
                body_src = "\n".join(lines[fn.lineno - 1 : getattr(fn, "end_lineno", fn.lineno)])

                route_str = ""
                dec_srcs: list[str] = []
                for dec in fn.decorator_list:
                    dec_srcs.append("\n".join(lines[dec.lineno - 1 : getattr(dec, "end_lineno", dec.lineno)]))
                    if isinstance(dec, ast.Call):
                        dname = dec.func.attr if isinstance(dec.func, ast.Attribute) else (
                            dec.func.id if isinstance(dec.func, ast.Name) else ""
                        )
                        if dname in _ROUTE_DECORATOR_NAMES and dec.args:
                            a0 = dec.args[0]
                            if isinstance(a0, ast.Constant) and isinstance(a0.value, str):
                                route_str = a0.value

                has_auth = bool(_AUTH_GUARD_RE.search("\n".join(dec_srcs)) or _AUTH_GUARD_RE.search(body_src))
                sinks_hit: list[dict[str, str]] = []
                for s_name, rule in CROWN_JEWEL_SINKS.items():
                    m = rule["pattern"].search(body_src)
                    if m:
                        sinks_hit.append({
                            "sink_category": s_name,
                            "cwe": rule["cwe"],
                            "severity": rule["severity"],
                            "matched_call": m.group(0).strip(),
                            "remediation": rule["remediation"],
                        })

                callees: set[str] = set()
                for sub in ast.walk(fn):
                    if isinstance(sub, ast.Call):
                        if isinstance(sub.func, ast.Name):
                            callees.add(sub.func.id)
                        elif isinstance(sub.func, ast.Attribute):
                            callees.add(sub.func.attr)

                nodes[nid] = {
                    "id": nid,
                    "rel_path": rel,
                    "func_name": fn.name,
                    "line": fn.lineno,
                    "route": route_str,
                    "has_auth": has_auth,
                    "sinks": sinks_hit,
                }
                name_to_ids.setdefault(fn.name, []).append(nid)
                raw_calls[nid] = callees

        # Build reverse adjacency list: callee_id -> set of caller_ids
        reverse_edges: dict[str, set[str]] = {nid: set() for nid in nodes}
        for caller_id, callee_names in raw_calls.items():
            for cname in callee_names:
                for target_id in name_to_ids.get(cname, []):
                    if target_id != caller_id:
                        reverse_edges[target_id].add(caller_id)

        # Reverse BFS from every sink-bearing node up to max_depth
        slices: list[dict[str, Any]] = []
        sink_nodes = [n for n in nodes.values() if n["sinks"]]

        for sn in sink_nodes:
            for sink_info in sn["sinks"]:
                queue: deque[tuple[str, list[str], bool]] = deque([(sn["id"], [sn["id"]], sn["has_auth"])])
                visited: set[str] = {sn["id"]}
                reached_entries: list[dict[str, Any]] = []

                while queue:
                    curr_id, path, auth_seen = queue.popleft()
                    curr = nodes[curr_id]
                    if curr["route"]:
                        reached_entries.append({
                            "entry_route": curr["route"],
                            "entry_node": curr_id,
                            "entry_file": curr["rel_path"],
                            "entry_line": curr["line"],
                            "auth_guard_on_path": auth_seen,
                            "hop_count": len(path) - 1,
                            "call_chain_entry_to_sink": list(reversed(path)),
                        })
                    if len(path) - 1 >= max_depth:
                        continue
                    for caller_id in sorted(reverse_edges.get(curr_id, set())):
                        if caller_id in visited:
                            continue
                        visited.add(caller_id)
                        caller = nodes[caller_id]
                        queue.append((caller_id, [*path, caller_id], auth_seen or caller["has_auth"]))

                for ent in reached_entries:
                    cross_file = len({nodes[p]["rel_path"] for p in ent["call_chain_entry_to_sink"]}) > 1
                    slices.append({
                        "rule_id": f"SINK-SLICE:{sink_info['sink_category']}",
                        "severity": sink_info["severity"] if not ent["auth_guard_on_path"] else "medium",
                        "cwe_ids": [sink_info["cwe"]],
                        "sink_category": sink_info["sink_category"],
                        "sink_node": sn["id"],
                        "sink_file": sn["rel_path"],
                        "sink_line": sn["line"],
                        "matched_call": sink_info["matched_call"],
                        "entry_route": ent["entry_route"],
                        "entry_file": ent["entry_file"],
                        "entry_line": ent["entry_line"],
                        "auth_guard_on_path": ent["auth_guard_on_path"],
                        "hop_count": ent["hop_count"],
                        "cross_file": cross_file,
                        "call_chain_entry_to_sink": ent["call_chain_entry_to_sink"],
                        "recommendation": sink_info["remediation"],
                    })

        sev_rank = {"critical": 3, "high": 2, "medium": 1}
        slices.sort(
            key=lambda x: (
                int(x["auth_guard_on_path"]),  # Unauthenticated paths first!
                -sev_rank.get(x["severity"], 0),
                -int(x["cross_file"]),
                x["hop_count"],
            )
        )
        return {
            "repo_path": str(root),
            "files_scanned": files_scanned,
            "functions_indexed": len(nodes),
            "sink_nodes_found": len(sink_nodes),
            "total_reachable_slices": len(slices),
            "top_slices": slices[:top_slices],
        }
