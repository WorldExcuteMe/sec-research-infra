"""Structural AST / Control-Flow Guard Outlier Matrix (Execution-First v2.2).

Replaces regex guesswork with real syntax parsers:
- Python: stdlib `ast` (Django/DRF ViewSets, APIViews, StageViews, FastAPI/Flask routes, fail-open bare excepts)
- Go: real `go/parser` + `go/ast` via local Go toolchain (with explicit fallback telemetry if Go is unavailable)
- Rust & TypeScript/JS: comment/string-aware balanced-brace function body extractor

Computes peer-group guard parity matrices and flags high-signal outlier handlers
missing guards enforced by sibling handlers, plus dangerous anti-guards.
"""
from __future__ import annotations

import ast
import json
import os
import re
import shutil
import subprocess
import tempfile
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from sec_research.security.sanitizer import sanitize_untrusted_text

SKIP_DIRS = frozenset({
    ".git", ".venv", "venv", "node_modules", "vendor", "dist", "build", "target",
    "__pycache__", "migrations", "locale", "locales", "static", "assets",
    "gen-go", "gen-py", "gen-ts", "testdata", "fixtures", "mocks", "docs", "website",
})

TEST_FILE_RE = re.compile(r"(^test_|_test\.(go|py|rs|ts|js)$|\.test\.(ts|tsx|js|jsx)$|\.spec\.(ts|tsx|js|jsx)$|/tests?/)", re.IGNORECASE)

# Canonical guard semantic families (prefix / identifier matching on real AST call names)
GUARD_NAME_RE = re.compile(
    r"(perm|permission|auth|login|role|rbac|abac|acl|policy|owner|tenant|scope|"
    r"check|verify|validate|assert|require|enforce|allowlist|whitelist|blocklist|"
    r"normalize|canonical|sanitize|is_safe|is_internal|is_trusted|can_manage|can_access|"
    r"has_perm|has_object|filter_for_user|get_object_or_404|select_for_update|atomic|"
    r"csrf|rate_limit|throttle|revoke|constant_time|compare_digest|signature|audience|issuer|"
    r"setup_required|account_initialization_required|is_admin|is_editor|get_app_model|get_dataset)",
    re.IGNORECASE,
)

ANTI_GUARD_PATTERNS = {
    "AllowAny": "Explicit AllowAny permission class disables authz on endpoint",
    "csrf_exempt": "Explicit @csrf_exempt disables CSRF verification",
    "permission_classes=[]": "Empty permission_classes list disables DRF permission checks",
    "authentication_classes=[]": "Empty authentication_classes list disables DRF authentication",
    "fail_open_except": "Exception handler returns True / allows access on error (potential fail-open)",
}

PYTHON_VIEW_BASES = (
    "ViewSet", "ModelViewSet", "ReadOnlyModelViewSet", "GenericViewSet",
    "APIView", "GenericAPIView", "View", "StageView", "ChallengeStageView",
    "FlowExecutorView", "PolicyView", "RedirectView", "TemplateView",
    "Resource", "MethodView", "BaseResource", "AppResource", "DatasetResource",
)

PYTHON_HANDLER_METHODS = frozenset({
    "get", "post", "put", "patch", "delete", "head", "dispatch",
    "list", "retrieve", "create", "update", "partial_update", "destroy",
    "get_queryset", "get_object", "get_challenge", "challenge_valid", "challenge_invalid",
    "populate_response", "execute", "handle",
})

TRIVIAL_HANDLER_RE = re.compile(
    r"^(health|healthz|ready|readyz|live|livez|ping|metrics|version|status|options|__init__|setup|teardown)$",
    re.IGNORECASE,
)

GO_AST_EXTRACTOR_SRC = r'''package main

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

type HandlerRec struct {
	Language    string   `json:"language"`
	File        string   `json:"file"`
	Line        int      `json:"line"`
	PeerGroup   string   `json:"peer_group"`
	Handler     string   `json:"handler"`
	Receiver    string   `json:"receiver"`
	Calls       []string `json:"calls"`
	Routes      []string `json:"routes"`
	AntiGuards  []string `json:"anti_guards"`
	LineCount   int      `json:"line_count"`
}

func exprName(e ast.Expr) string {
	switch v := e.(type) {
	case *ast.Ident:
		return v.Name
	case *ast.SelectorExpr:
		left := exprName(v.X)
		if left != "" {
			return left + "." + v.Sel.Name
		}
		return v.Sel.Name
	case *ast.StarExpr:
		return exprName(v.X)
	case *ast.IndexExpr:
		return exprName(v.X)
	default:
		return ""
	}
}

func skipDir(name string) bool {
	switch name {
	case ".git", "vendor", "node_modules", "dist", "build", "testdata", "mocks", "gen-go":
		return true
	}
	return false
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: ast_dump <dir>")
		os.Exit(2)
	}
	root := os.Args[1]
	fset := token.NewFileSet()
	out := make([]HandlerRec, 0, 128)
	routeMap := make(map[string][]string)

	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if skipDir(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return nil
		}
		pkgDir := filepath.ToSlash(filepath.Dir(rel))

		// First pass: capture router registrations (e.g. r.GET("/x", p.handleX), mux.HandleFunc(...))
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			m := sel.Sel.Name
			if m == "GET" || m == "POST" || m == "PUT" || m == "PATCH" || m == "DELETE" || m == "Handle" || m == "HandleFunc" || m == "Any" {
				if len(call.Args) >= 2 {
					routePath := ""
					if lit, ok := call.Args[0].(*ast.BasicLit); ok {
						routePath = strings.Trim(lit.Value, "\"`")
					}
					lastArg := exprName(call.Args[len(call.Args)-1])
					if routePath != "" && lastArg != "" {
						parts := strings.Split(lastArg, ".")
						hname := parts[len(parts)-1]
						routeMap[pkgDir+"::"+hname] = append(routeMap[pkgDir+"::"+hname], m+" "+routePath)
					}
				}
			}
			return true
		})

		// Second pass: inspect functions and methods
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			recv := ""
			if fn.Recv != nil && len(fn.Recv.List) > 0 {
				recv = exprName(fn.Recv.List[0].Type)
			}
			name := fn.Name.Name
			routes := routeMap[pkgDir+"::"+name]
			isHandler := len(routes) > 0
			lower := strings.ToLower(name)
			if strings.HasPrefix(lower, "handle") || strings.HasPrefix(lower, "serve") ||
				lower == "bind" || lower == "search" {
				isHandler = true
			}
			if !isHandler {
				continue
			}

			callsSeen := make(map[string]bool)
			calls := make([]string, 0, 16)
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch v := n.(type) {
				case *ast.CallExpr:
					cn := exprName(v.Fun)
					if cn != "" && !callsSeen[cn] {
						callsSeen[cn] = true
						calls = append(calls, cn)
					}
				case *ast.SelectorExpr:
					sn := v.Sel.Name
					if sn == "DeleteAt" || sn == "ResourceType" || sn == "AllowList" || sn == "IsAdmin" || sn == "SchemeAdmin" {
						full := exprName(v)
						if !callsSeen[full] {
							callsSeen[full] = true
							calls = append(calls, full)
						}
					}
				}
				return true
			})
			startPos := fset.Position(fn.Pos())
			endPos := fset.Position(fn.End())
			peerGroup := rel
			if recv != "" {
				peerGroup = rel + "::" + recv
			}
			out = append(out, HandlerRec{
				Language:   "go",
				File:       rel,
				Line:       startPos.Line,
				PeerGroup:  peerGroup,
				Handler:    name,
				Receiver:   recv,
				Calls:      calls,
				Routes:     routes,
				AntiGuards: []string{},
				LineCount:  endPos.Line - startPos.Line + 1,
			})
		}
		return nil
	})
	enc := json.NewEncoder(os.Stdout)
	_ = enc.Encode(out)
}
'''


def find_go_binary() -> str | None:
    """Locate the Go binary reliably on Windows, macOS, and Linux."""
    found = shutil.which("go")
    if found:
        return found
    candidates = [
        r"C:\Program Files\Go\bin\go.exe",
        r"C:\Go\bin\go.exe",
        "/usr/local/go/bin/go",
        "/opt/homebrew/bin/go",
    ]
    for c in candidates:
        if Path(c).exists():
            return c
    return None


def _normalize_guard_symbol(raw_call: str) -> str:
    """Normalize receiver/module prefixes while preserving semantically distinct guard names."""
    parts = [p for p in raw_call.split(".") if p and p not in ("self", "cls", "this", "p", "a", "h", "s", "r", "c")]
    if not parts:
        return raw_call
    if len(parts) >= 2 and parts[-2] in ("transaction", "policy", "rbac", "auth", "access", "accesscontrol", "session"):
        return f"{parts[-2]}.{parts[-1]}"
    return parts[-1]


def _extract_guard_set(calls: list[str], extra_guards: list[str] | None = None) -> list[str]:
    guards: set[str] = set()
    for c in calls:
        norm = _normalize_guard_symbol(c)
        if GUARD_NAME_RE.search(norm) or GUARD_NAME_RE.search(c):
            guards.add(norm)
    for g in extra_guards or []:
        if g:
            guards.add(g)
    return sorted(guards)


def _iter_source_files(root: Path, exts: tuple[str, ...], max_files: int) -> list[Path]:
    files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in sorted(dirnames) if d not in SKIP_DIRS and not d.startswith(".")]
        for fname in sorted(filenames):
            if not fname.endswith(exts):
                continue
            fpath = Path(dirpath) / fname
            rel_posix = fpath.relative_to(root).as_posix()
            if TEST_FILE_RE.search(rel_posix):
                continue
            files.append(fpath)
            if len(files) >= max_files:
                return files
    return files


def _ast_expr_name(node: ast.AST | None) -> str:
    if node is None:
        return ""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        left = _ast_expr_name(node.value)
        return f"{left}.{node.attr}" if left else node.attr
    if isinstance(node, ast.Call):
        return _ast_expr_name(node.func)
    if isinstance(node, ast.Subscript):
        return _ast_expr_name(node.value)
    return ""


def _has_fail_open_except(func_node: ast.AST) -> bool:
    """Detect exception handlers that return True / allow-status on broad Exception/BaseException."""
    for node in ast.walk(func_node):
        if not isinstance(node, ast.ExceptHandler):
            continue
        is_broad = node.type is None or _ast_expr_name(node.type) in ("Exception", "BaseException")
        if not is_broad:
            continue
        for stmt in node.body:
            if isinstance(stmt, ast.Return):
                if isinstance(stmt.value, ast.Constant) and stmt.value.value is True:
                    return True
                if isinstance(stmt.value, ast.Call):
                    cname = _ast_expr_name(stmt.value.func)
                    if "PolicyResult" in cname:
                        for arg in stmt.value.args:
                            if isinstance(arg, ast.Constant) and arg.value is True:
                                return True
                        for kw in stmt.value.keywords:
                            if kw.arg in ("passing", "allowed", "valid") and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                                return True
    return False


def _analyze_python_files(root: Path, max_files: int) -> list[dict[str, Any]]:
    handlers: list[dict[str, Any]] = []
    for fpath in _iter_source_files(root, (".py",), max_files):
        rel = fpath.relative_to(root).as_posix()
        try:
            src = fpath.read_text(encoding="utf-8", errors="replace")
            tree = ast.parse(src, filename=rel)
        except (SyntaxError, ValueError, OSError):
            continue

        pkg_dir = Path(rel).parent.as_posix()

        for node in tree.body:
            if isinstance(node, ast.ClassDef):
                bases = [_ast_expr_name(b).split(".")[-1] for b in node.bases]
                is_view_class = any(any(vb in b for vb in PYTHON_VIEW_BASES) for b in bases)
                class_guards: list[str] = []
                class_anti: list[str] = []

                # Inspect class-level decorators
                for dec in node.decorator_list:
                    dname = _ast_expr_name(dec)
                    if dname:
                        if "csrf_exempt" in dname:
                            class_anti.append("csrf_exempt")
                        elif GUARD_NAME_RE.search(dname):
                            class_guards.append(f"@{_normalize_guard_symbol(dname)}")

                # Inspect class-level DRF / Django security attributes
                for stmt in node.body:
                    if isinstance(stmt, ast.Assign):
                        for tgt in stmt.targets:
                            tname = _ast_expr_name(tgt)
                            if tname in ("permission_classes", "authentication_classes", "rbac_permissions", "filter_backends", "method_decorators"):
                                is_view_class = True
                                if isinstance(stmt.value, (ast.List, ast.Tuple)):
                                    vals = [_ast_expr_name(elt) for elt in stmt.value.elts if _ast_expr_name(elt)]
                                    if not vals and tname in ("permission_classes", "authentication_classes"):
                                        class_anti.append(f"{tname}=[]")
                                    for v in vals:
                                        short = v.split(".")[-1]
                                        if short == "AllowAny":
                                            class_anti.append("AllowAny")
                                        else:
                                            class_guards.append(f"{tname}:{short}")
                                elif isinstance(stmt.value, ast.Dict):
                                    class_guards.append(f"{tname}:dict")

                if not is_view_class:
                    continue

                # Determine peer group by primary view base + package top directory
                primary_base = bases[0] if bases else "View"
                top_pkg = "/".join(pkg_dir.split("/")[:3])
                peer_group = f"py:{top_pkg}::{primary_base}"

                # Collect method handlers
                for stmt in node.body:
                    if not isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        continue
                    decs = [_ast_expr_name(d) for d in stmt.decorator_list if _ast_expr_name(d)]
                    is_action = any(d.endswith("action") or "permission" in d.lower() or "route" in d.lower() for d in decs)
                    if stmt.name not in PYTHON_HANDLER_METHODS and not is_action:
                        continue

                    calls: list[str] = []
                    extra_guards = list(class_guards)
                    anti = list(class_anti)

                    for d in stmt.decorator_list:
                        dname = _ast_expr_name(d)
                        if "csrf_exempt" in dname:
                            anti.append("csrf_exempt")
                        if dname and GUARD_NAME_RE.search(dname):
                            extra_guards.append(f"@{_normalize_guard_symbol(dname)}")
                        if isinstance(d, ast.Call):
                            for kw in d.keywords:
                                if kw.arg == "permission_classes":
                                    if isinstance(kw.value, (ast.List, ast.Tuple)):
                                        pvals = [_ast_expr_name(e).split(".")[-1] for e in kw.value.elts if _ast_expr_name(e)]
                                        if not pvals:
                                            anti.append("permission_classes=[]")
                                        for pv in pvals:
                                            if pv == "AllowAny":
                                                anti.append("AllowAny")
                                            else:
                                                extra_guards.append(f"action_perm:{pv}")

                    for sub in ast.walk(stmt):
                        if isinstance(sub, ast.Call):
                            cn = _ast_expr_name(sub.func)
                            if cn:
                                calls.append(cn)
                        elif isinstance(sub, ast.Attribute) and sub.attr in ("is_authenticated", "is_superuser", "is_staff", "pending_user", "current_tenant_id", "is_admin_or_owner", "is_editor"):
                            calls.append(sub.attr)

                    if _has_fail_open_except(stmt):
                        anti.append("fail_open_except")

                    handlers.append({
                        "language": "python",
                        "file": rel,
                        "line": stmt.lineno,
                        "peer_group": peer_group,
                        "handler": f"{node.name}.{stmt.name}",
                        "routes": [d for d in decs if "action" in d or "route" in d],
                        "guards": _extract_guard_set(calls, extra_guards),
                        "anti_guards": sorted(set(anti)),
                        "call_count": len(calls),
                    })

            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                decs = [_ast_expr_name(d) for d in node.decorator_list if _ast_expr_name(d)]
                is_route = any(
                    any(k in d.lower() for k in (".get", ".post", ".put", ".patch", ".delete", ".route", "api_view", "require_http"))
                    for d in decs
                )
                if not is_route:
                    continue
                calls: list[str] = []
                extra_guards: list[str] = []
                anti: list[str] = []
                for d in decs:
                    if "csrf_exempt" in d:
                        anti.append("csrf_exempt")
                    elif GUARD_NAME_RE.search(d):
                        extra_guards.append(f"@{_normalize_guard_symbol(d)}")
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Call):
                        cn = _ast_expr_name(sub.func)
                        if cn:
                            calls.append(cn)
                if _has_fail_open_except(node):
                    anti.append("fail_open_except")
                handlers.append({
                    "language": "python",
                    "file": rel,
                    "line": node.lineno,
                    "peer_group": f"py:{pkg_dir}::route_fn",
                    "handler": node.name,
                    "routes": decs,
                    "guards": _extract_guard_set(calls, extra_guards),
                    "anti_guards": sorted(set(anti)),
                    "call_count": len(calls),
                })

    return handlers


def _extract_balanced_block(src: str, open_brace_idx: int) -> str:
    """Extract a brace-balanced body ignoring // comments, /* */ comments, and quoted strings."""
    n = len(src)
    depth = 0
    i = open_brace_idx
    in_str: str | None = None
    in_line_comment = False
    in_block_comment = False
    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
            i += 1
            continue
        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                i += 2
                continue
            i += 1
            continue
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch == "/" and nxt == "/":
            in_line_comment = True
            i += 2
            continue
        if ch == "/" and nxt == "*":
            in_block_comment = True
            i += 2
            continue
        if ch in ('"', "'", "`"):
            in_str = ch
            i += 1
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return src[open_brace_idx : i + 1]
        i += 1
    return src[open_brace_idx : min(n, open_brace_idx + 4000)]


CALL_IDENT_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*|::[A-Za-z_][A-Za-z0-9_]*){0,2})\s*\(")
RUST_FN_RE = re.compile(r"(?m)^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:<[^>]*>)?\s*\([^)]*\)(?:\s*->\s*[^{]+)?\s*\{")
TS_HANDLER_RE = re.compile(
    r"(?m)(?:(?:ipcMain\.handle|ipcMain\.on|router\.(?:get|post|put|patch|delete)|app\.(?:get|post|put|patch|delete))\(\s*['\"`]([^'\"`]+)['\"`]|"
    r"(?:public\s+|private\s+|protected\s+)?(?:async\s+)?((?:handle|on|validate|check|verify|open)[A-Za-z0-9_]*)\s*\([^)]*\)(?:\s*:[^{]+)?\s*\{)"
)


def _analyze_go_files(root: Path, max_files: int) -> tuple[list[dict[str, Any]], str]:
    go_files = _iter_source_files(root, (".go",), max_files)
    if not go_files:
        return [], "none"
    go_bin = find_go_binary()
    if go_bin:
        try:
            with tempfile.TemporaryDirectory(prefix="sec_res_go_ast_") as td:
                helper = Path(td) / "ast_dump.go"
                helper.write_text(GO_AST_EXTRACTOR_SRC, encoding="utf-8")
                go_tmp = Path(td) / "gotmp"
                go_cache = Path(td) / "gocache"
                go_tmp.mkdir(exist_ok=True)
                go_cache.mkdir(exist_ok=True)
                go_env = {**os.environ, "GOTMPDIR": str(go_tmp), "GOCACHE": str(go_cache)}
                proc = subprocess.run(
                    [go_bin, "run", str(helper), str(root)],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=30,
                    shell=False,
                    env=go_env,
                )
                if proc.returncode == 0 and proc.stdout.strip():
                    raw = json.loads(proc.stdout)
                    out: list[dict[str, Any]] = []
                    for r in raw:
                        calls = r.get("calls") or []
                        out.append({
                            "language": "go",
                            "file": r.get("file", ""),
                            "line": int(r.get("line", 0)),
                            "peer_group": f"go:{r.get('peer_group', '')}",
                            "handler": r.get("handler", ""),
                            "routes": r.get("routes") or [],
                            "guards": _extract_guard_set(calls),
                            "anti_guards": r.get("anti_guards") or [],
                            "call_count": len(calls),
                        })
                    return out, "go/parser"
        except (subprocess.SubprocessError, OSError, json.JSONDecodeError):
            pass

    # Fallback: balanced-brace Go extractor
    go_fn_re = re.compile(r"(?m)^func\s+(?:\([^)]*\s+\*?([A-Za-z0-9_]+)\)\s+)?([A-Za-z0-9_]+)\s*\([^)]*\)[^{]*\{")
    handlers: list[dict[str, Any]] = []
    for fpath in go_files:
        rel = fpath.relative_to(root).as_posix()
        src = fpath.read_text(encoding="utf-8", errors="replace")
        pkg_dir = Path(rel).parent.as_posix()
        for m in go_fn_re.finditer(src):
            recv, name = m.group(1) or "", m.group(2)
            if not re.match(r"^(handle|serve|bind|search|auth|verify|validate|check)", name, re.IGNORECASE):
                continue
            body = _extract_balanced_block(src, m.end() - 1)
            calls = CALL_IDENT_RE.findall(body)
            line = src.count("\n", 0, m.start()) + 1
            pg = f"go:{rel}::{recv}" if recv else f"go:{rel}"
            handlers.append({
                "language": "go",
                "file": rel,
                "line": line,
                "peer_group": pg,
                "handler": name,
                "routes": [],
                "guards": _extract_guard_set(calls),
                "anti_guards": [],
                "call_count": len(calls),
            })
    return handlers, "brace_fallback"


def _analyze_rust_files(root: Path, max_files: int) -> list[dict[str, Any]]:
    handlers: list[dict[str, Any]] = []
    for fpath in _iter_source_files(root, (".rs",), max_files):
        rel = fpath.relative_to(root).as_posix()
        src = fpath.read_text(encoding="utf-8", errors="replace")
        pkg_dir = Path(rel).parent.as_posix()
        for m in RUST_FN_RE.finditer(src):
            fname = m.group(1)
            body = _extract_balanced_block(src, m.end() - 1)
            calls = [c.replace("::", ".") for c in CALL_IDENT_RE.findall(body)]
            line = src.count("\n", 0, m.start()) + 1
            anti: list[str] = []
            if "unsafe {" in body:
                anti.append("unsafe_block")
            handlers.append({
                "language": "rust",
                "file": rel,
                "line": line,
                "peer_group": f"rs:{pkg_dir}",
                "handler": fname,
                "routes": [],
                "guards": _extract_guard_set(calls),
                "anti_guards": anti,
                "call_count": len(calls),
            })
    return handlers


def _analyze_ts_js_files(root: Path, max_files: int) -> list[dict[str, Any]]:
    handlers: list[dict[str, Any]] = []
    for fpath in _iter_source_files(root, (".ts", ".tsx", ".js", ".jsx"), max_files):
        rel = fpath.relative_to(root).as_posix()
        src = fpath.read_text(encoding="utf-8", errors="replace")
        pkg_dir = Path(rel).parent.as_posix()
        for m in TS_HANDLER_RE.finditer(src):
            name = m.group(1) or m.group(2)
            brace_idx = src.find("{", m.end() - 1)
            if brace_idx == -1 or brace_idx - m.end() > 240:
                continue
            body = _extract_balanced_block(src, brace_idx)
            calls = CALL_IDENT_RE.findall(body)
            line = src.count("\n", 0, m.start()) + 1
            handlers.append({
                "language": "typescript",
                "file": rel,
                "line": line,
                "peer_group": f"ts:{pkg_dir}",
                "handler": name,
                "routes": [m.group(1)] if m.group(1) else [],
                "guards": _extract_guard_set(calls),
                "anti_guards": [],
                "call_count": len(calls),
            })
    return handlers


class ASTGuardMatrixAnalyzer:
    """Builds real AST-backed Handler × Security Guard matrices and surfaces peer-group outliers."""

    def analyze(
        self,
        repo_path: str | Path,
        *,
        subpath: str | None = None,
        languages: list[str] | None = None,
        min_peer_group_size: int = 3,
        min_guard_coverage: float = 0.60,
        max_files_per_lang: int = 400,
        top_outliers: int = 35,
    ) -> dict[str, Any]:
        base = Path(repo_path).resolve()
        if not base.exists():
            raise FileNotFoundError(f"Repository path not found: {base}")
        target = (base / subpath).resolve() if subpath else base
        if not target.exists():
            raise FileNotFoundError(f"Subpath not found inside repository: {target}")
        # Prevent escaping outside repo_path via ../
        try:
            target.relative_to(base)
        except ValueError as exc:
            raise ValueError("subpath must stay inside repo_path") from exc

        wanted = set(l.lower() for l in (languages or ["python", "go", "rust", "typescript"]))
        handlers: list[dict[str, Any]] = []
        backends: dict[str, str] = {}

        if "python" in wanted:
            py_h = _analyze_python_files(target, max_files_per_lang)
            handlers.extend(py_h)
            backends["python"] = "stdlib_ast"
        if "go" in wanted:
            go_h, go_backend = _analyze_go_files(target, max_files_per_lang)
            handlers.extend(go_h)
            backends["go"] = go_backend
        if "rust" in wanted:
            rs_h = _analyze_rust_files(target, max_files_per_lang)
            handlers.extend(rs_h)
            backends["rust"] = "balanced_brace"
        if "typescript" in wanted or "ts" in wanted or "js" in wanted:
            ts_h = _analyze_ts_js_files(target, max_files_per_lang)
            handlers.extend(ts_h)
            backends["typescript"] = "balanced_brace"

        # Group handlers by peer_group
        groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for h in handlers:
            groups[h["peer_group"]].append(h)

        outliers: list[dict[str, Any]] = []
        anti_guard_findings: list[dict[str, Any]] = []

        for h in handlers:
            if h["anti_guards"]:
                for ag in h["anti_guards"]:
                    anti_guard_findings.append({
                        "file": h["file"],
                        "line": h["line"],
                        "handler": sanitize_untrusted_text(h["handler"], 120)["clean_text"],
                        "language": h["language"],
                        "anti_guard": ag,
                        "reason": ANTI_GUARD_PATTERNS.get(ag, f"Risky anti-guard pattern '{ag}'"),
                    })

        for pg, members in groups.items():
            if len(members) < min_peer_group_size:
                continue
            guard_counts: Counter[str] = Counter()
            for m in members:
                for g in set(m["guards"]):
                    guard_counts[g] += 1

            total = len(members)
            dominant_guards = [
                (g, cnt) for g, cnt in guard_counts.items()
                if cnt >= 2 and (cnt / total) >= min_guard_coverage
            ]
            if not dominant_guards:
                continue

            for m in members:
                short_name = m["handler"].split(".")[-1]
                if TRIVIAL_HANDLER_RE.match(short_name):
                    continue
                m_guards = set(m["guards"])
                missing = []
                for g, cnt in dominant_guards:
                    if g not in m_guards:
                        missing.append({
                            "guard": g,
                            "peer_coverage": f"{cnt}/{total}",
                            "coverage_ratio": round(cnt / total, 3),
                        })
                if missing:
                    missing.sort(key=lambda x: -x["coverage_ratio"])
                    enforcing_peers = [
                        p["handler"] for p in members
                        if missing[0]["guard"] in p["guards"]
                    ][:6]
                    score = round(sum(x["coverage_ratio"] for x in missing) * (1.0 + 0.1 * min(total, 10)), 2)
                    outliers.append({
                        "outlier_score": score,
                        "language": m["language"],
                        "file": m["file"],
                        "line": m["line"],
                        "peer_group": pg,
                        "handler": sanitize_untrusted_text(m["handler"], 120)["clean_text"],
                        "routes": m["routes"][:3],
                        "missing_guards": missing[:6],
                        "observed_guards": m["guards"][:10],
                        "enforcing_peers": enforcing_peers,
                    })

        outliers.sort(key=lambda x: (-x["outlier_score"], x["file"], x["line"]))
        by_lang = Counter(h["language"] for h in handlers)

        return {
            "repo_path": str(base),
            "subpath": subpath or ".",
            "parser_backends": backends,
            "handlers_analyzed": len(handlers),
            "handlers_by_language": dict(by_lang),
            "peer_groups_analyzed": sum(1 for v in groups.values() if len(v) >= min_peer_group_size),
            "outlier_count": len(outliers),
            "anti_guard_count": len(anti_guard_findings),
            "top_outliers": outliers[:top_outliers],
            "anti_guard_findings": anti_guard_findings[:25],
            "epistemic_note": "AST guard parity outliers are deterministic structural leads; confirm call-chain reachability and run an executable verification oracle before staging findings.",
        }
