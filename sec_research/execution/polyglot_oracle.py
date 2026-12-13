"""Polyglot Executable Oracle (Execution-First v2.2).

Provides high-frequency, low-cost physical-world truth feedback:
1. PolyglotParserDifferentialOracle: executes adversarial RFC 3986 / WHATWG / HTTP
   path & authority corpora simultaneously across real Python, Node.js (WHATWG URL),
   and Go (net/url + path.Clean) runtimes to expose cross-layer parser differentials
   and proxy allowlist normalization bypasses.
2. IsolatedTestOracle: safely runs local unit/regression tests (pytest, go test, jest)
   on authorized repositories, compares unpatched vs patched A/B outcomes, and produces
   SHA-256 content-addressed evidence records.
"""
from __future__ import annotations

import hashlib
import json
import os
import posixpath
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

from sec_research.execution.ast_guard_matrix import find_go_binary
from sec_research.security.sanitizer import redact_secrets, sanitize_untrusted_text
from sec_research.storage.db import ResearchDB, utc_now

DEFAULT_CORPORA: dict[str, list[dict[str, str]]] = {
    "path_normalization": [
        {"id": "pn-dotdot", "input": "https://app.example/public/../admin", "note": "Basic dot-segment traversal"},
        {"id": "pn-enc-slash", "input": "https://app.example/public/..%2fadmin", "note": "Percent-encoded slash after dot-dot"},
        {"id": "pn-enc-dots", "input": "https://app.example/public/%2e%2e/admin", "note": "Percent-encoded dot-dot segment"},
        {"id": "pn-double-enc", "input": "https://app.example/public/%252e%252e/admin", "note": "Double-encoded dot-dot"},
        {"id": "pn-semicolon", "input": "https://app.example/public/..;/admin", "note": "Spring/Tomcat/Nginx semicolon path parameter"},
        {"id": "pn-backslash", "input": "https://app.example/public/..\\admin", "note": "Backslash vs slash separator divergence"},
        {"id": "pn-double-slash", "input": "https://app.example//public/../admin", "note": "Leading double slash path ambiguity"},
        {"id": "pn-mid-double-slash", "input": "https://app.example/public//../admin", "note": "Internal empty segment collapse"},
        {"id": "pn-trailing-dot", "input": "https://app.example/admin/.", "note": "Trailing dot segment"},
        {"id": "pn-enc-prefix", "input": "https://app.example/%70ublic/../admin", "note": "Percent-encoded prefix char + traversal"},
        {"id": "pn-slash-enc-slash", "input": "https://app.example/public%2f..%2fadmin", "note": "Encoded slashes around traversal"},
        {"id": "pn-fragment-smuggle", "input": "https://app.example/admin#/public/ok", "note": "Fragment suffix confusion"},
        {"id": "pn-query-dotdot", "input": "https://app.example/public?x=/../admin", "note": "Query string path boundary"},
        {"id": "pn-null-byte", "input": "https://app.example/public%00/../admin", "note": "Encoded NUL byte in path"},
    ],
    "authority_origin": [
        {"id": "ao-userinfo", "input": "https://trusted.example@untrusted.example/login", "note": "Userinfo authority confusion"},
        {"id": "ao-backslash-at", "input": "https://trusted.example\\@untrusted.example/login", "note": "Backslash before @ (WHATWG vs RFC 3986)"},
        {"id": "ao-enc-slash-at", "input": "https://trusted.example%2f@untrusted.example/login", "note": "Percent-encoded slash in userinfo"},
        {"id": "ao-scheme-rel", "input": "//untrusted.example/login", "note": "Scheme-relative URL"},
        {"id": "ao-slash-backslash", "input": "/\\untrusted.example/login", "note": "Slash-backslash scheme-relative (WHATWG)"},
        {"id": "ao-slashless-custom", "input": "mattermost://untrusted.example", "note": "Slash-less custom protocol authority"},
        {"id": "ao-port-userinfo", "input": "https://trusted.example:443@untrusted.example/", "note": "Port-like string inside userinfo"},
        {"id": "ao-double-colon", "input": "https://trusted.example:80:443/path", "note": "Malformed double port"},
        {"id": "ao-ipv4-short", "input": "https://127.1/admin", "note": "Shortened IPv4 loopback"},
        {"id": "ao-ipv4-hex", "input": "https://0x7f000001/admin", "note": "Hex IPv4 loopback"},
        {"id": "ao-trailing-dot", "input": "https://trusted.example./admin", "note": "FQDN trailing dot host comparison"},
        {"id": "ao-whitespace", "input": "https://trusted.example\t.untrusted.example/", "note": "Embedded tab stripped by WHATWG"},
        {"id": "ao-crlf", "input": "https://trusted.example/a\r\nHost: untrusted.example", "note": "Embedded CRLF handling"},
    ],
    "proxy_allowlist": [
        {"id": "pa-dotdot-escape", "input": "https://app.example/api/public/../internal/secret", "note": "Escape allowlisted /api/public/ prefix"},
        {"id": "pa-enc-dotdot", "input": "https://app.example/api/public/%2e%2e/internal/secret", "note": "Encoded dot-dot escape after prefix match"},
        {"id": "pa-enc-slash", "input": "https://app.example/api/public/..%2finternal/secret", "note": "Encoded slash escape after prefix match"},
        {"id": "pa-semicolon", "input": "https://app.example/api/public/..;/internal/secret", "note": "Semicolon segment escape"},
        {"id": "pa-backslash", "input": "https://app.example/api/public/..\\internal/secret", "note": "Backslash traversal escape"},
        {"id": "pa-double-slash", "input": "https://app.example//api/public/../internal/secret", "note": "Double leading slash + traversal"},
        {"id": "pa-case-path", "input": "https://app.example/API/PUBLIC/../internal/secret", "note": "Case sensitivity vs regex"},
        {"id": "pa-fragment-end", "input": "https://app.example/internal/secret#/api/public/", "note": "Unanchored regex matching fragment"},
        {"id": "pa-query-end", "input": "https://app.example/internal/secret?next=/api/public/", "note": "Unanchored regex matching query"},
    ],
}

NODE_ORACLE_JS = r'''
const path = require("path");
const fs = require("fs");
const inputs = JSON.parse(fs.readFileSync(0, "utf8"));
const out = inputs.map((item) => {
  try {
    const u = new URL(item.input);
    let decoded = u.pathname;
    try { decoded = decodeURIComponent(u.pathname); } catch (_) {}
    const norm = path.posix.normalize(decoded || "/");
    return {
      id: item.id,
      ok: true,
      scheme: u.protocol.replace(/:$/, ""),
      host: u.hostname,
      port: u.port || "",
      username: u.username || "",
      raw_path: u.pathname,
      decoded_path: decoded,
      norm_path: norm,
      query: u.search.replace(/^\?/, ""),
      error: ""
    };
  } catch (e) {
    return { id: item.id, ok: false, error: String(e.message || e) };
  }
});
process.stdout.write(JSON.stringify(out));
'''

GO_ORACLE_SRC = r'''package main

import (
	"encoding/json"
	"io"
	"net/url"
	"os"
	"path"
)

type InItem struct {
	ID    string `json:"id"`
	Input string `json:"input"`
}

type OutItem struct {
	ID          string `json:"id"`
	OK          bool   `json:"ok"`
	Scheme      string `json:"scheme,omitempty"`
	Host        string `json:"host,omitempty"`
	Port        string `json:"port,omitempty"`
	Username    string `json:"username,omitempty"`
	RawPath     string `json:"raw_path,omitempty"`
	DecodedPath string `json:"decoded_path,omitempty"`
	NormPath    string `json:"norm_path,omitempty"`
	Query       string `json:"query,omitempty"`
	Error       string `json:"error,omitempty"`
}

func main() {
	data, err := io.ReadAll(os.Stdin)
	if err != nil {
		os.Exit(2)
	}
	var items []InItem
	if err := json.Unmarshal(data, &items); err != nil {
		os.Exit(2)
	}
	out := make([]OutItem, 0, len(items))
	for _, it := range items {
		u, err := url.Parse(it.Input)
		if err != nil {
			out = append(out, OutItem{ID: it.ID, OK: false, Error: err.Error()})
			continue
		}
		rawP := u.EscapedPath()
		decP := u.Path
		normP := path.Clean(decP)
		if decP == "" {
			normP = ""
		}
		user := ""
		if u.User != nil {
			user = u.User.Username()
		}
		out = append(out, OutItem{
			ID:          it.ID,
			OK:          true,
			Scheme:      u.Scheme,
			Host:        u.Hostname(),
			Port:        u.Port(),
			Username:    user,
			RawPath:     rawP,
			DecodedPath: decP,
			NormPath:    normP,
			Query:       u.RawQuery,
		})
	}
	_ = json.NewEncoder(os.Stdout).Encode(out)
}
'''


def find_node_binary() -> str | None:
    return shutil.which("node") or shutil.which("node.cmd")


def _run_python_parser(items: list[dict[str, str]]) -> dict[str, dict[str, Any]]:
    res: dict[str, dict[str, Any]] = {}
    for it in items:
        try:
            u = urlsplit(it["input"])
            raw_p = u.path
            dec_p = unquote(raw_p)
            norm_p = posixpath.normpath(dec_p) if dec_p else ""
            try:
                port = str(u.port) if u.port is not None else ""
            except ValueError as ve:
                res[it["id"]] = {"id": it["id"], "ok": False, "error": str(ve)}
                continue
            res[it["id"]] = {
                "id": it["id"],
                "ok": True,
                "scheme": u.scheme,
                "host": u.hostname or "",
                "port": port,
                "username": u.username or "",
                "raw_path": raw_p,
                "decoded_path": dec_p,
                "norm_path": norm_p,
                "query": u.query,
                "error": "",
            }
        except Exception as exc:  # noqa: BLE001
            res[it["id"]] = {"id": it["id"], "ok": False, "error": str(exc)}
    return res


def _run_node_parser(items: list[dict[str, str]]) -> tuple[dict[str, dict[str, Any]], str]:
    node_bin = find_node_binary()
    if not node_bin:
        return {}, "unavailable"
    try:
        with tempfile.TemporaryDirectory(prefix="sec_res_node_oracle_") as td:
            js_path = Path(td) / "oracle.js"
            js_path.write_text(NODE_ORACLE_JS, encoding="utf-8")
            proc = subprocess.run(
                [node_bin, str(js_path)],
                input=json.dumps(items),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
                shell=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                parsed = json.loads(proc.stdout)
                return {r["id"]: r for r in parsed}, f"node ({Path(node_bin).name})"
            return {}, f"error: {proc.stderr.strip()[:120]}"
    except (subprocess.SubprocessError, OSError, json.JSONDecodeError) as exc:
        return {}, f"error: {exc}"


def _run_go_parser(items: list[dict[str, str]]) -> tuple[dict[str, dict[str, Any]], str]:
    go_bin = find_go_binary()
    if not go_bin:
        return {}, "unavailable"
    try:
        with tempfile.TemporaryDirectory(prefix="sec_res_go_oracle_") as td:
            src_path = Path(td) / "oracle.go"
            src_path.write_text(GO_ORACLE_SRC, encoding="utf-8")
            go_tmp = Path(td) / "gotmp"
            go_cache = Path(td) / "gocache"
            go_tmp.mkdir(exist_ok=True)
            go_cache.mkdir(exist_ok=True)
            go_env = {**os.environ, "GOTMPDIR": str(go_tmp), "GOCACHE": str(go_cache)}
            proc = subprocess.run(
                [go_bin, "run", str(src_path)],
                input=json.dumps(items),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=25,
                shell=False,
                env=go_env,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                parsed = json.loads(proc.stdout)
                return {r["id"]: r for r in parsed}, "go (net/url+path.Clean)"
            return {}, f"error: {proc.stderr.strip()[:120]}"
    except (subprocess.SubprocessError, OSError, json.JSONDecodeError) as exc:
        return {}, f"error: {exc}"


class PolyglotParserDifferentialOracle:
    """Executes real Python × Node.js (WHATWG) × Go (net/url) parser differentials."""

    def run_differential(
        self,
        *,
        corpus_name: str = "all",
        custom_inputs: list[str] | None = None,
        allowlist_regex: str | None = None,
        protected_prefix: str | None = None,
    ) -> dict[str, Any]:
        items: list[dict[str, str]] = []
        if corpus_name == "all":
            for grp, rows in DEFAULT_CORPORA.items():
                for r in rows:
                    items.append({"id": r["id"], "group": grp, "input": r["input"], "note": r["note"]})
        elif corpus_name in DEFAULT_CORPORA:
            for r in DEFAULT_CORPORA[corpus_name]:
                items.append({"id": r["id"], "group": corpus_name, "input": r["input"], "note": r["note"]})
        elif not custom_inputs:
            raise ValueError(f"Unknown corpus_name '{corpus_name}'. Choose from: all, {', '.join(DEFAULT_CORPORA.keys())}")

        for idx, raw in enumerate(custom_inputs or [], start=1):
            items.append({"id": f"custom-{idx}", "group": "custom", "input": raw, "note": "User-supplied differential vector"})

        t0 = time.perf_counter()
        py_res = _run_python_parser(items)
        node_res, node_status = _run_node_parser(items)
        go_res, go_status = _run_go_parser(items)
        elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)

        runtimes: dict[str, dict[str, dict[str, Any]]] = {"python": py_res}
        runtime_status = {"python": f"python ({sys.version.split()[0]})", "node": node_status, "go": go_status}
        if node_res:
            runtimes["node"] = node_res
        if go_res:
            runtimes["go"] = go_res

        compiled_allow = re.compile(allowlist_regex) if allowlist_regex else None
        differentials: list[dict[str, Any]] = []

        for it in items:
            iid = it["id"]
            per_rt = {rt: data[iid] for rt, data in runtimes.items() if iid in data}
            ok_map = {rt: bool(v.get("ok")) for rt, v in per_rt.items()}
            hosts = {rt: v.get("host", "") for rt, v in per_rt.items() if v.get("ok")}
            schemes = {rt: v.get("scheme", "") for rt, v in per_rt.items() if v.get("ok")}
            raw_paths = {rt: v.get("raw_path", "") for rt, v in per_rt.items() if v.get("ok")}
            norm_paths = {rt: v.get("norm_path", "") for rt, v in per_rt.items() if v.get("ok")}

            reasons: list[str] = []
            severity = "none"

            if len(set(ok_map.values())) > 1:
                reasons.append(f"parse_accept_reject_divergence: {ok_map}")
                severity = "high"
            if len(set(hosts.values())) > 1:
                reasons.append(f"host_authority_divergence: {hosts}")
                severity = "critical"
            if len(set(schemes.values())) > 1:
                reasons.append(f"scheme_divergence: {schemes}")
                if severity not in ("critical",):
                    severity = "high"
            if len(set(norm_paths.values())) > 1:
                reasons.append(f"normalized_path_divergence: {norm_paths}")
                if severity not in ("critical",):
                    severity = "high"
            elif len(set(raw_paths.values())) > 1:
                reasons.append(f"raw_path_divergence: {raw_paths}")
                if severity == "none":
                    severity = "medium"

            # Optional concrete allowlist-bypass check: regex matches raw path in one layer while normalized path escapes to protected_prefix
            allowlist_bypass = False
            if compiled_allow:
                raw_matches = {rt: bool(compiled_allow.search(p)) for rt, p in raw_paths.items()}
                norm_matches = {rt: bool(compiled_allow.search(p)) for rt, p in norm_paths.items()}
                escaped_protected = False
                if protected_prefix:
                    escaped_protected = any(p.startswith(protected_prefix) for p in norm_paths.values())
                if any(raw_matches.values()) and (not all(norm_matches.values()) or escaped_protected):
                    allowlist_bypass = True
                    reasons.append(
                        f"allowlist_regex_vs_normalized_bypass: raw_matches={raw_matches}, norm_matches={norm_matches}"
                    )
                    severity = "critical"

            if reasons:
                differentials.append({
                    "id": iid,
                    "group": it["group"],
                    "input": it["input"],
                    "note": it["note"],
                    "severity": severity,
                    "allowlist_bypass": allowlist_bypass,
                    "reasons": reasons,
                    "parsed_by_runtime": per_rt,
                })

        sev_order = {"critical": 0, "high": 1, "medium": 2, "none": 3}
        differentials.sort(key=lambda d: (sev_order.get(d["severity"], 9), d["id"]))

        return {
            "corpus_name": corpus_name,
            "vectors_executed": len(items),
            "active_runtimes": list(runtimes.keys()),
            "runtime_status": runtime_status,
            "elapsed_ms": elapsed_ms,
            "differential_count": len(differentials),
            "critical_count": sum(1 for d in differentials if d["severity"] == "critical"),
            "high_count": sum(1 for d in differentials if d["severity"] == "high"),
            "allowlist_regex": allowlist_regex,
            "differentials": differentials,
        }


ALLOWED_TEST_RUNNERS = frozenset({"pytest", "go_test", "jest"})


class IsolatedTestOracle:
    """Safely executes isolated local verification tests (no shell=True) and emits SHA-256 evidence."""

    def __init__(self, db: ResearchDB | None = None):
        self.db = db

    def run_test(
        self,
        *,
        repo_path: str | Path,
        runner: str,
        test_args: list[str],
        timeout_sec: int = 90,
        project_id: str | None = None,
        finding_id: str | None = None,
        label: str = "isolated_oracle_run",
        persist_evidence: bool = False,
    ) -> dict[str, Any]:
        if runner not in ALLOWED_TEST_RUNNERS:
            raise ValueError(f"Unsupported runner '{runner}'. Allowed: {sorted(ALLOWED_TEST_RUNNERS)}")
        cwd = Path(repo_path).resolve()
        if not cwd.exists() or not cwd.is_dir():
            raise FileNotFoundError(f"Target repo directory not found: {cwd}")
        if not test_args or not all(isinstance(a, str) and a.strip() for a in test_args):
            raise ValueError("test_args must be a non-empty list of safe argument strings")

        # Reject shell metacharacters even though shell=False
        for arg in test_args:
            if any(ch in arg for ch in (";", "|", "&", "`", "$(", "\n", "\r")):
                raise ValueError(f"Disallowed metacharacter in test_args element: {arg!r}")

        if runner == "pytest":
            cmd = [sys.executable, "-m", "pytest", *test_args]
        elif runner == "go_test":
            go_bin = find_go_binary()
            if not go_bin:
                raise RuntimeError("Go toolchain not found on PATH or standard install locations")
            cmd = [go_bin, "test", *test_args]
        else:  # jest
            npx_bin = shutil.which("npx") or shutil.which("npx.cmd")
            if not npx_bin:
                raise RuntimeError("npx not found on PATH for jest runner")
            cmd = [npx_bin, "jest", *test_args]

        t0 = time.perf_counter()
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=max(5, min(timeout_sec, 300)),
            shell=False,
        )
        duration_ms = round((time.perf_counter() - t0) * 1000, 1)

        clean_stdout = redact_secrets(proc.stdout or "")
        clean_stderr = redact_secrets(proc.stderr or "")
        canonical_payload = json.dumps(
            {
                "label": label,
                "runner": runner,
                "repo_path": str(cwd),
                "test_args": test_args,
                "exit_code": proc.returncode,
                "stdout": clean_stdout,
                "stderr": clean_stderr,
            },
            sort_keys=True,
            ensure_ascii=False,
        )
        sha256_hex = hashlib.sha256(canonical_payload.encode("utf-8")).hexdigest()

        result: dict[str, Any] = {
            "label": label,
            "runner": runner,
            "repo_path": str(cwd),
            "test_args": test_args,
            "exit_code": proc.returncode,
            "passed": proc.returncode == 0,
            "duration_ms": duration_ms,
            "sha256": sha256_hex,
            "stdout_excerpt": sanitize_untrusted_text(clean_stdout[-3000:], 3000)["clean_text"],
            "stderr_excerpt": sanitize_untrusted_text(clean_stderr[-1500:], 1500)["clean_text"],
        }

        if persist_evidence and self.db and project_id:
            ev_id = f"ev-{sha256_hex[:20]}"
            now = utc_now()
            req_raw = json.dumps(
                {"runner": runner, "repo_path": str(cwd), "test_args": test_args, "finding_id": finding_id},
                sort_keys=True,
                ensure_ascii=False,
            )
            resp_raw = clean_stdout[-8000:] + ("\n--- STDERR ---\n" + clean_stderr[-2000:] if clean_stderr else "")
            req_sha = hashlib.sha256(req_raw.encode("utf-8")).hexdigest()
            resp_sha = hashlib.sha256(resp_raw.encode("utf-8")).hexdigest()
            with self.db.tx() as conn:
                conn.execute(
                    """INSERT OR REPLACE INTO evidence_records(
                         ev_id, project_id, sha256, request_sha256, response_sha256,
                         identity_context, resource_owner, state_delta, file_dir, note,
                         integrity_verified, created_at, provenance, attested_tx_count, host_tx_sha256
                       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        ev_id,
                        project_id,
                        sha256_hex,
                        req_sha,
                        resp_sha,
                        f"isolated_test_oracle:{runner}",
                        finding_id or label,
                        f"exit_code={proc.returncode}, passed={proc.returncode == 0}, duration_ms={duration_ms}",
                        str(cwd),
                        f"{label} ({runner})",
                        1,
                        now,
                        "isolated_test_oracle",
                        1,
                        sha256_hex,
                    ),
                )
            result["evidence_id"] = ev_id

        return result
