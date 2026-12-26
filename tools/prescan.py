#!/usr/bin/env python3
"""Deterministic 0-token pre-scan engine (pure stdlib + optional ast-grep/semgrep/codeql).

Runs cross-language ast-grep rules from rules/ast-grep/*.yml (filtering out tests,
vendor, node_modules, .git, and generated artifacts) and extracts a concise
Entrypoint -> Auth/Middleware -> Sink surface map across Go, Python, Java,
JS/TS, C#, and Rust.

Outputs under <out> (default: verify/cases/<slug>/audit/):
  - prescan_hits.json
  - surface_map.md  (<= 200 lines)
"""

from __future__ import annotations

import argparse
import collections
import datetime as dt
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
from typing import Any

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

ROOT = pathlib.Path(__file__).resolve().parents[1]
CASES = ROOT / "verify" / "cases"
RULES_DIR = ROOT / "rules" / "ast-grep"

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "vendor", "third_party", "third-party",
    "external", "dist", "build", "target", "out", "__pycache__", ".venv", "venv",
    ".mypy_cache", ".pytest_cache", "coverage", ".next", ".turbo", "generated",
    "gen", "proto_gen", "pb", "docs", "doc", "examples", "example", "demo", "demos",
    "fixtures", "fixture", "testdata", "mocks", "__mocks__", "tests", "test",
    "__tests__", "spec", "specs", "e2e", "benchmark", "benchmarks", "static", "assets",
}

TEST_DIR_SUFFIXES = (
    ".tests", ".test", ".testsupport", ".testfixtures",
    ".sampleloadtest", ".integrationtests", ".unittests",
)


def is_skip_dir_name(name: str) -> bool:
    low = name.lower()
    return low in SKIP_DIRS or low.endswith(TEST_DIR_SUFFIXES)

CODE_EXTS = {
    ".go", ".py", ".java", ".kt", ".js", ".jsx", ".mjs", ".cjs",
    ".ts", ".tsx", ".cs", ".rs",
}

GENERATED_PATTERNS = (
    ".pb.go", "_pb2.py", "_pb2_grpc.py", ".min.js", ".generated.",
    ".gen.go", "_gen.go", ".d.ts", ".bundle.js",
)

RULE_LANG_MAP: list[tuple[str, set[str]]] = [
    ("go.yml", {".go"}),
    ("python.yml", {".py"}),
    ("java.yml", {".java"}),
    ("js_ts.yml", {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"}),
    ("csharp.yml", {".cs"}),
]

# Fast deterministic Entrypoint -> Auth/Middleware -> Sink extractors
ENTRYPOINT_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("http", re.compile(
        r"(?:\b(?:HandleFunc|Handle|ListenAndServe|ServeHTTP)\s*\("
        r"|\.(?:GET|POST|PUT|DELETE|PATCH|Any|Get|Post|Put|Delete|Patch|route)\s*\("
        r"|@(?:app|router|bp|api)\.(?:route|get|post|put|delete|patch|websocket)\s*\("
        r"|@(?:GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping|RequestMapping)\b"
        r"|\[(?:HttpGet|HttpPost|HttpPut|HttpDelete|HttpPatch|Route)\b"
        r"|\bMap(?:Get|Post|Put|Delete|Patch|Controllers)\s*\("
        r"|#\[(?:get|post|put|delete|patch)\s*\()"
    )),
    ("grpc", re.compile(
        r"(?:\bRegister[A-Z]\w*Server\s*\("
        r"|\badd_[A-Z]\w*Servicer_to_server\s*\("
        r"|\bMapGrpcService\s*<"
        r"|\bBindService\s*\("
        r"|\bServiceDesc\b)"
    )),
    ("k8s_reconcile", re.compile(
        r"(?:\bfunc\s*\([^)]+\)\s*(?:Reconcile|SetupWithManager|SetupWebhookWithManager|"
        r"ValidateCreate|ValidateUpdate|ValidateDelete|Default|Observe|Create|Update|Delete)\s*\("
        r"|\bctrl\.NewControllerManagedBy\s*\("
        r"|\bctrl\.NewWebhookManagedBy\s*\()"
    )),
    ("cli_rpc", re.compile(
        r"(?:\bcobra\.Command\b"
        r"|@(?:click\.command|click\.group)\b"
        r"|\bArgumentParser\s*\("
        r"|\b(?:OperationContract|ServiceContract)\b"
        r"|\brpc\.Register(?:Name)?\s*\("
        r"|\bJsonRpc\b)"
    )),
]

AUTH_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("auth_mw", re.compile(
        r"(?:\b(?:Auth(?:n|z|enticate|orize|Middleware|Required)?|"
        r"Require(?:Auth|Role|Permission|Admin|Scope)|"
        r"Check(?:Permission|Access|Preconditions|Auth|Role|Token|Scope)|"
        r"Verify(?:Token|JWT|Signature|Origin|CSRF|Webhook)|"
        r"Has(?:Permission|Role|Scope)|"
        r"PermissionRequired|RBAC|PermitAll|AllowAnonymous|PreAuthorize|Secured)\b"
        r"|\.(?:Use|middleware)\s*\([^)]*(?:auth|jwt|csrf|cors|rbac|perm|session))",
        re.IGNORECASE,
    )),
]

RUST_SINK_RE = re.compile(
    r"\b(?:Command::new|tokio::process::Command::new|std::fs::(?:write|create|remove_dir_all)|"
    r"Archive::unpack|ZipArchive|danger_accept_invalid_certs)\b"
)

# Max raw hits stored per rule ID in JSON to prevent bloat on huge repos.
MAX_HITS_PER_RULE_IN_JSON = 120


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def is_excluded_rel(rel_posix: str) -> bool:
    low = rel_posix.lower()
    parts = low.split("/")
    if any(is_skip_dir_name(p) or (p.startswith(".") and p not in {".github"}) for p in parts[:-1]):
        return True
    name = parts[-1]
    if name.endswith(("_test.go", "_test.py", "_test.rs", "_spec.rb", "test.java", "tests.java", "tests.cs", "test.cs", "fixture.cs")):
        return True
    if name.startswith("test_") and name.endswith(".py"):
        return True
    if ".test." in name or ".spec." in name:
        return True
    if any(pat in low for pat in GENERATED_PATTERNS):
        return True
    return False


def collect_prod_files(src: pathlib.Path) -> tuple[list[tuple[pathlib.Path, str]], set[str]]:
    files: list[tuple[pathlib.Path, str]] = []
    exts: set[str] = set()
    for root_dir, dirnames, filenames in os.walk(src):
        rel_dir = pathlib.Path(root_dir).relative_to(src)
        dirnames[:] = sorted(
            d for d in dirnames
            if not is_skip_dir_name(d) and not d.startswith(".")
        )
        for fn in sorted(filenames):
            fpath = pathlib.Path(root_dir) / fn
            ext = fpath.suffix.lower()
            if ext not in CODE_EXTS:
                continue
            rel = (rel_dir / fn).as_posix() if rel_dir != pathlib.Path(".") else fn
            if is_excluded_rel(rel):
                continue
            files.append((fpath, rel))
            exts.add(ext)
    return files, exts


def find_ast_grep() -> str | None:
    found = shutil.which("ast-grep") or shutil.which("sg")
    if found:
        return found
    local = pathlib.Path.home() / ".local" / "bin" / "ast-grep"
    if local.is_file() and os.access(local, os.X_OK):
        return str(local)
    return None


def run_ast_grep(
    src: pathlib.Path,
    present_exts: set[str],
    rules_dir: pathlib.Path,
) -> dict[str, Any]:
    sg_bin = find_ast_grep()
    if not sg_bin:
        print(
            "[prescan] WARN: ast-grep not found; skipping AST rules "
            "(install via ~/.local/bin or bash tools/bootstrap_remote.sh).",
            file=sys.stderr,
        )
        return {"status": "skipped_missing", "tool": None, "counts_by_rule": {}, "filtered_hits": [], "errors": []}

    counts_all: collections.Counter[str] = collections.Counter()
    counts_kept: collections.Counter[str] = collections.Counter()
    kept_by_rule: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    rules_run: list[str] = []
    errors: list[str] = []

    for rule_name, rule_exts in RULE_LANG_MAP:
        if not (present_exts & rule_exts):
            continue
        rule_path = rules_dir / rule_name
        if not rule_path.is_file():
            errors.append(f"missing rule file: {rule_path}")
            continue
        rules_run.append(rule_name)
        cmd = [sg_bin, "scan", "-r", str(rule_path), "--json=compact", str(src)]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180, check=False)
        except Exception as exc:
            errors.append(f"{rule_name}: {type(exc).__name__}: {exc}")
            continue

        # ast-grep exits 0 (no error-level hits), 1 (error-level hits found), >=2 (parse/CLI error)
        if proc.returncode not in (0, 1):
            msg = (proc.stderr or proc.stdout).strip().splitlines()
            snippet = msg[0][:200] if msg else f"exit={proc.returncode}"
            errors.append(f"{rule_name}: rc={proc.returncode} {snippet}")
            continue

        raw = proc.stdout.strip()
        if not raw:
            continue
        try:
            matches = json.loads(raw)
        except json.JSONDecodeError as exc:
            errors.append(f"{rule_name}: invalid JSON output ({exc})")
            continue

        for m in matches:
            rid = str(m.get("ruleId", "unknown"))
            counts_all[rid] += 1
            raw_file = str(m.get("file", ""))
            try:
                rel = pathlib.Path(raw_file).resolve().relative_to(src.resolve()).as_posix()
            except ValueError:
                rel = raw_file.replace("\\", "/")
            if is_excluded_rel(rel):
                continue
            counts_kept[rid] += 1
            if len(kept_by_rule[rid]) < MAX_HITS_PER_RULE_IN_JSON:
                start_line = int(m.get("range", {}).get("start", {}).get("line", 0)) + 1
                lines_txt = str(m.get("lines") or m.get("text") or "").strip()
                snippet = " ".join(lines_txt.splitlines())[:180]
                kept_by_rule[rid].append({
                    "rule_id": rid,
                    "severity": m.get("severity", "info"),
                    "language": m.get("language", ""),
                    "file": rel,
                    "line": start_line,
                    "snippet": snippet,
                    "message": m.get("message", ""),
                })

    flat_hits: list[dict[str, Any]] = []
    sev_rank = {"error": 0, "warning": 1, "info": 2, "hint": 3}
    for rid in sorted(kept_by_rule):
        flat_hits.extend(kept_by_rule[rid])
    flat_hits.sort(key=lambda h: (sev_rank.get(str(h["severity"]).lower(), 9), h["rule_id"], h["file"], h["line"]))

    return {
        "status": "ok" if not errors else "partial",
        "tool": sg_bin,
        "rules_run": rules_run,
        "raw_total": sum(counts_all.values()),
        "filtered_total": sum(counts_kept.values()),
        "counts_by_rule": dict(sorted(counts_kept.items())),
        "hits": flat_hits,
        "truncated_rules": sorted(
            rid for rid, cnt in counts_kept.items() if cnt > MAX_HITS_PER_RULE_IN_JSON
        ),
        "errors": errors,
    }


def extract_surface(src: pathlib.Path, prod_files: list[tuple[pathlib.Path, str]]) -> dict[str, Any]:
    entrypoints: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    auth_guards: list[dict[str, Any]] = []
    rust_sinks: list[dict[str, Any]] = []

    ep_caps = {"http": 120, "grpc": 60, "k8s_reconcile": 120, "cli_rpc": 60}
    ep_counts: collections.Counter[str] = collections.Counter()
    auth_count = 0

    for fpath, rel in prod_files:
        try:
            raw = fpath.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw[:2048]:
            continue
        text = raw.decode("utf-8", errors="replace")
        is_rust = fpath.suffix.lower() == ".rs"
        for lineno, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith(("//", "#", "/*", "*")):
                continue
            for kind, rx in ENTRYPOINT_PATTERNS:
                if rx.search(line):
                    ep_counts[kind] += 1
                    if len(entrypoints[kind]) < ep_caps[kind]:
                        entrypoints[kind].append({
                            "file": rel,
                            "line": lineno,
                            "snippet": stripped[:140],
                        })
            for _, arx in AUTH_PATTERNS:
                if arx.search(line):
                    auth_count += 1
                    if len(auth_guards) < 120:
                        auth_guards.append({
                            "file": rel,
                            "line": lineno,
                            "snippet": stripped[:140],
                        })
            if is_rust and RUST_SINK_RE.search(line) and len(rust_sinks) < 80:
                rust_sinks.append({
                    "file": rel,
                    "line": lineno,
                    "snippet": stripped[:140],
                })

    # File-level Entrypoint -> Auth -> Sink co-occurrence view
    ep_files: dict[str, set[str]] = collections.defaultdict(set)
    for kind, items in entrypoints.items():
        for it in items:
            ep_files[it["file"]].add(kind)
    auth_files = {it["file"] for it in auth_guards}
    return {
        "entrypoint_totals": dict(sorted(ep_counts.items())),
        "entrypoints": dict(sorted(entrypoints.items())),
        "auth_guard_total": auth_count,
        "auth_guards": auth_guards,
        "rust_sinks": rust_sinks,
        "entrypoint_files_without_local_auth": sorted(f for f in ep_files if f not in auth_files)[:50],
    }


def run_optional_semgrep(src: pathlib.Path, out_dir: pathlib.Path) -> dict[str, Any]:
    bin_path = shutil.which("semgrep")
    if not bin_path:
        print(
            "[prescan] WARN: semgrep not installed; skipping "
            "(install hint: bash tools/bootstrap_remote.sh --stack semgrep).",
            file=sys.stderr,
        )
        return {"status": "skipped_missing", "hint": "bash tools/bootstrap_remote.sh --stack semgrep"}
    out_file = out_dir / "semgrep_results.json"
    cmd = [
        bin_path, "scan", "--config", "p/security-audit", "--json", "--quiet",
        "--exclude", "*_test.go", "--exclude", "tests", "--exclude", "vendor",
        "--exclude", "node_modules", "-o", str(out_file), str(src),
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300, check=False)
        findings = 0
        if out_file.is_file():
            data = json.loads(out_file.read_text(encoding="utf-8", errors="replace"))
            findings = len(data.get("results", []))
        return {"status": "ok" if proc.returncode == 0 else f"exit_{proc.returncode}", "findings": findings, "output": str(out_file)}
    except Exception as exc:
        return {"status": "error", "error": f"{type(exc).__name__}: {exc}"}


def run_optional_codeql(src: pathlib.Path, out_dir: pathlib.Path) -> dict[str, Any]:
    bin_path = shutil.which("codeql")
    if not bin_path:
        print(
            "[prescan] WARN: codeql not installed; skipping "
            "(install hint: bash tools/bootstrap_remote.sh --stack codeql).",
            file=sys.stderr,
        )
        return {"status": "skipped_missing", "hint": "bash tools/bootstrap_remote.sh --stack codeql"}
    return {
        "status": "available_manual",
        "binary": bin_path,
        "hint": f"Run `{bin_path} database create {out_dir / 'codeql-db'} --language=<lang> --source-root={src}` when deep taint queries are needed.",
    }


def render_surface_map(
    src: pathlib.Path,
    prod_count: int,
    present_exts: set[str],
    ag: dict[str, Any],
    surface: dict[str, Any],
    semgrep: dict[str, Any] | None,
    codeql: dict[str, Any] | None,
) -> str:
    lines: list[str] = [
        "# Pre-Scan Surface Map",
        "",
        f"- **Source**: `{src}`",
        f"- **Prod files scanned**: `{prod_count}` | **Extensions**: `{', '.join(sorted(present_exts)) or 'none'}`",
        f"- **ast-grep status**: `{ag.get('status')}` (raw=`{ag.get('raw_total', 0)}`, filtered=`{ag.get('filtered_total', 0)}`)",
    ]
    if semgrep is not None:
        lines.append(f"- **semgrep**: `{semgrep.get('status')}`")
    if codeql is not None:
        lines.append(f"- **codeql**: `{codeql.get('status')}`")

    lines.extend(["", "## 1. AST-Grep Rule Counts", ""])
    counts = ag.get("counts_by_rule") or {}
    if counts:
        lines.append("| Rule | Hits |")
        lines.append("|---|---:|")
        for rid, cnt in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:30]:
            trunc = " (capped)" if rid in (ag.get("truncated_rules") or []) else ""
            lines.append(f"| `{rid}` | {cnt}{trunc} |")
    else:
        lines.append("_No ast-grep rule hits._")

    lines.extend(["", "## 2. High-Signal AST Hits (error / warning sample)", ""])
    high_hits = [h for h in (ag.get("hits") or []) if h.get("severity") in ("error", "warning")]
    # Prioritize error hits, then diversify across rules (up to 45 lines).
    per_rule_shown: collections.Counter[str] = collections.Counter()
    shown: list[dict[str, Any]] = []
    for h in high_hits:
        cap = 12 if h.get("severity") == "error" else 5
        if per_rule_shown[h["rule_id"]] >= cap:
            continue
        per_rule_shown[h["rule_id"]] += 1
        shown.append(h)
        if len(shown) >= 45:
            break
    if shown:
        for h in shown:
            lines.append(f"- `[{h['severity']}] {h['rule_id']}` `{h['file']}:{h['line']}` — `{h['snippet'][:100]}`")
    else:
        lines.append("_No error/warning AST hits._")

    lines.extend(["", "## 3. Entrypoint -> Auth/Middleware Summary", ""])
    ep_totals = surface.get("entrypoint_totals") or {}
    if ep_totals:
        lines.append("- **Entrypoint totals**: " + ", ".join(f"`{k}`={v}" for k, v in ep_totals.items()))
    else:
        lines.append("- **Entrypoint totals**: none matched")
    lines.append(f"- **Auth/guard lines matched**: `{surface.get('auth_guard_total', 0)}`")

    no_auth = surface.get("entrypoint_files_without_local_auth") or []
    if no_auth:
        lines.append("")
        lines.append("### Entrypoint files with no local auth/guard keyword (verify middleware chain)")
        for fp in no_auth[:25]:
            lines.append(f"- `{fp}`")

    lines.extend(["", "## 4. Representative Entrypoints", ""])
    ep_shown = 0
    for kind, items in (surface.get("entrypoints") or {}).items():
        for it in items[:10]:
            if ep_shown >= 35:
                break
            lines.append(f"- `[{kind}]` `{it['file']}:{it['line']}` — `{it['snippet'][:95]}`")
            ep_shown += 1

    rs = surface.get("rust_sinks") or []
    if rs:
        lines.extend(["", "## 5. Rust Sinks (sample)", ""])
        for it in rs[:15]:
            lines.append(f"- `{it['file']}:{it['line']}` — `{it['snippet'][:95]}`")

    errs = ag.get("errors") or []
    if errs:
        lines.extend(["", "## Notes / Warnings", ""])
        for e in errs[:10]:
            lines.append(f"- {e}")

    # Hard cap <= 200 lines
    if len(lines) > 199:
        lines = lines[:197] + ["", "_(truncated to 200 lines; full data in prescan_hits.json)_"]
    return "\n".join(lines) + "\n"


def parse_args() -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="Deterministic 0-token pre-scan engine (ast-grep + surface map).")
    ap.add_argument("--case", type=str, default=None, help="Case slug under verify/cases/<slug>.")
    ap.add_argument("--src", type=pathlib.Path, default=None, help="Source repo path.")
    ap.add_argument("--out", type=pathlib.Path, default=None, help="Output directory (defaults to case audit/).")
    ap.add_argument("--rules-dir", type=pathlib.Path, default=RULES_DIR, help="Directory holding ast-grep YAML rules.")
    ap.add_argument("--semgrep", action="store_true", help="Optionally run semgrep if installed.")
    ap.add_argument("--codeql", action="store_true", help="Optionally check/hint CodeQL CLI if installed.")
    return ap.parse_args()


def main() -> int:
    args = parse_args()
    if args.case:
        case_dir = CASES / args.case
        if not case_dir.is_dir():
            print(f"ERROR: case directory not found: {case_dir}", file=sys.stderr)
            return 2
        if args.src is None:
            src_root = case_dir / "src"
            cands = sorted(p for p in src_root.iterdir() if p.is_dir()) if src_root.is_dir() else []
            if not cands:
                print(f"ERROR: no source repo found under {src_root}", file=sys.stderr)
                return 2
            src = cands[0].resolve()
        else:
            src = args.src.resolve()
        out_dir = (args.out or (case_dir / "audit")).resolve()
    else:
        if args.src is None or args.out is None:
            print("ERROR: pass either --case <slug> or both --src <dir> --out <dir>", file=sys.stderr)
            return 2
        src = args.src.resolve()
        out_dir = args.out.resolve()

    if not src.is_dir():
        print(f"ERROR: source directory not found: {src}", file=sys.stderr)
        return 2
    out_dir.mkdir(parents=True, exist_ok=True)

    prod_files, present_exts = collect_prod_files(src)
    ag = run_ast_grep(src, present_exts, args.rules_dir.resolve())
    surface = extract_surface(src, prod_files)
    semgrep = run_optional_semgrep(src, out_dir) if args.semgrep else None
    codeql = run_optional_codeql(src, out_dir) if args.codeql else None

    payload: dict[str, Any] = {
        "schema_version": "v6.0",
        "generated_utc": utc_now(),
        "source_path": str(src),
        "prod_file_count": len(prod_files),
        "extensions": sorted(present_exts),
        "ast_grep": ag,
        "surface": surface,
    }
    if semgrep is not None:
        payload["semgrep"] = semgrep
    if codeql is not None:
        payload["codeql"] = codeql

    hits_path = out_dir / "prescan_hits.json"
    hits_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    map_md = render_surface_map(src, len(prod_files), present_exts, ag, surface, semgrep, codeql)
    map_path = out_dir / "surface_map.md"
    map_path.write_text(map_md, encoding="utf-8")

    print(
        f"[prescan] files={len(prod_files)} | exts={','.join(sorted(present_exts)) or '-'} "
        f"| ast-grep={ag.get('status')} (hits={ag.get('filtered_total', 0)}) "
        f"| ep={sum((surface.get('entrypoint_totals') or {}).values())} "
        f"| map_lines={len(map_md.splitlines())}"
    )
    print(f"[prescan] wrote {hits_path} and {map_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
