#!/usr/bin/env python3
"""Zero-scanner structural repo cartographer & bounded-chunk builder (stdlib only).

Writes pure structural exploration artifacts (no sink regexes, no risk scores):
  - chunks.json   (bounded 3k-6k LOC chunks for >=25k repos, or whole_repo)
  - repo_map.md   (directory LOC breakdown, chunk table, SECURITY.md summary)
  - scope.md      (only when SECURITY.md / security.txt is found)
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import sys
from collections import defaultdict
from typing import Any

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

ROOT = pathlib.Path(__file__).resolve().parents[1]
CASES = ROOT / "verify" / "cases"

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "vendor", "third_party", "third-party",
    "external", "dist", "build", "target", "out", "__pycache__", ".venv", "venv",
    ".mypy_cache", ".pytest_cache", "coverage", ".next", ".turbo", "generated",
    "gen", "proto_gen", "pb", "docs", "doc", "examples", "example", "demo", "demos",
    "fixtures", "fixture", "testdata", "mocks", "__mocks__", "i18n", "locales",
    "migrations_archive", "static", "assets", "public", "images", "fonts",
}
TEST_DIR_NAMES = {"test", "tests", "__tests__", "spec", "specs", "e2e", "it", "benchmark", "benchmarks"}
TEST_DIR_SUFFIXES = (
    ".tests", ".test", ".testsupport", ".testfixtures",
    ".sampleloadtest", ".integrationtests", ".unittests",
)
CODE_EXTS = {
    ".py", ".go", ".rs", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs",
    ".java", ".kt", ".cs", ".c", ".cc", ".cpp", ".h", ".hpp",
    ".rb", ".php", ".sol", ".sh",
}
GENERATED_PATTERNS = (
    ".pb.go", "_pb2.py", "_pb2_grpc.py", ".min.js", ".generated.",
    ".gen.go", ".g.dart", "_gen.go", ".d.ts", ".bundle.js",
)
SOURCE_ROOT_CANDIDATES = {
    "src", "pkg", "internal", "server", "cmd", "api", "app", "lib",
    "crates", "modules", "services", "core", "backend", "channels", "packages",
}
BOUNTY_URL_RE = re.compile(
    r"https?://(?:www\.)?(?:bugcrowd\.com|hackerone\.com|intigriti\.com)/[A-Za-z0-9_./-]+",
    re.IGNORECASE,
)


def is_test_dir_name(name: str) -> bool:
    low = name.lower()
    return low in TEST_DIR_NAMES or low.endswith(TEST_DIR_SUFFIXES)


def is_test_path(rel_posix: str) -> bool:
    parts = rel_posix.lower().split("/")
    if any(is_test_dir_name(p) for p in parts[:-1]):
        return True
    name = parts[-1]
    if name.endswith(("_test.go", "_test.py", "_test.rs", "_spec.rb", "test.java", "tests.java", "tests.cs", "test.cs", "fixture.cs")):
        return True
    if name.startswith("test_") and name.endswith(".py"):
        return True
    return ".test." in name or ".spec." in name


def is_generated_path(rel_posix: str) -> bool:
    low = rel_posix.lower()
    return any(pat in low for pat in GENERATED_PATTERNS)


def count_prod_loc(text: str) -> int:
    return sum(
        1 for line in text.splitlines()
        if (s := line.strip()) and not s.startswith(("//", "#", "/*", "*", "*/"))
    )


def cluster_key(rel_posix: str) -> str:
    parts = rel_posix.split("/")
    if len(parts) <= 1:
        return "root"
    if parts[0].lower() in SOURCE_ROOT_CANDIDATES and len(parts) >= 3:
        return "/".join(parts[:2])
    if parts[0].lower() in SOURCE_ROOT_CANDIDATES:
        return parts[0]
    if len(parts) >= 3 and parts[1].lower() in SOURCE_ROOT_CANDIDATES:
        return "/".join(parts[:3])
    return parts[0]


def extract_security_scope(src: pathlib.Path) -> tuple[list[str], list[str], str]:
    found: list[pathlib.Path] = []
    for d in (src, src / ".github", src / ".well-known", src / "docs"):
        if not d.is_dir():
            continue
        try:
            entries = sorted(d.iterdir())
        except OSError:
            continue
        for p in entries:
            if not p.is_file():
                continue
            low = p.name.lower()
            if d == src / "docs":
                if low.startswith("security") and low.endswith((".md", ".txt", ".rst")):
                    found.append(p)
            elif low in {"security.md", "security.txt", "security.rst", "security"}:
                found.append(p)
    sources, urls, excerpts, seen = [], [], [], set()
    for p in found:
        rp = p.resolve()
        if rp in seen:
            continue
        seen.add(rp)
        try:
            text = p.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            continue
        rel = p.relative_to(src).as_posix()
        sources.append(rel)
        for u in BOUNTY_URL_RE.findall(text):
            cleaned = u.rstrip(").,;]>'\"")
            if cleaned not in urls:
                urls.append(cleaned)
        if len(excerpts) < 4:
            excerpts.append(f"## {rel}\n\n{text[:1200]}")
    return sources, urls, "\n\n".join(excerpts)[:2400]


def scan_repo(src: pathlib.Path) -> tuple[list[tuple[str, int, str]], int, int]:
    prod_files: list[tuple[str, int, str]] = []
    test_files = skipped_files = 0
    for root_dir, dirnames, filenames in os.walk(src):
        rel_dir = pathlib.Path(root_dir).relative_to(src)
        kept_dirs = []
        for d in sorted(dirnames):
            dl = d.lower()
            if d.startswith(".") or dl in SKIP_DIRS:
                continue
            if is_test_dir_name(dl):
                for _, _, tfiles in os.walk(pathlib.Path(root_dir) / d):
                    test_files += len(tfiles)
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs
        for fn in sorted(filenames):
            fpath = pathlib.Path(root_dir) / fn
            rel = (rel_dir / fn).as_posix() if rel_dir != pathlib.Path(".") else fn
            if fpath.suffix.lower() not in CODE_EXTS or is_generated_path(rel):
                skipped_files += 1
                continue
            if is_test_path(rel):
                test_files += 1
                continue
            try:
                raw = fpath.read_bytes()
            except OSError:
                continue
            if b"\x00" in raw[:2048]:
                skipped_files += 1
                continue
            loc = count_prod_loc(raw.decode("utf-8", errors="replace"))
            if loc > 0:
                prod_files.append((rel, loc, cluster_key(rel)))
    return sorted(prod_files), test_files, skipped_files


def make_chunk(idx: int, name: str, files: list[tuple[str, int, str]]) -> dict[str, Any]:
    paths = sorted(p for p, _, _ in files)
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:28] or "cluster"
    return {
        "chunk_id": f"chunk-{idx:02d}-{slug}",
        "cluster": name,
        "loc": sum(loc for _, loc, _ in files),
        "file_count": len(paths),
        "files": paths,
    }


def build_chunks(
    prod_files: list[tuple[str, int, str]], small_threshold: int, min_loc: int, max_loc: int,
) -> tuple[str, list[dict[str, Any]]]:
    if sum(loc for _, loc, _ in prod_files) < small_threshold:
        return "whole_repo", [make_chunk(1, "whole-repo", prod_files)]
    clusters: dict[str, list[tuple[str, int, str]]] = defaultdict(list)
    for item in prod_files:
        clusters[item[2]].append(item)
    groups: list[tuple[str, list[tuple[str, int, str]]]] = []
    for cname in sorted(clusters):
        cfiles = sorted(clusters[cname], key=lambda x: (str(pathlib.PurePosixPath(x[0]).parent), x[0]))
        if sum(loc for _, loc, _ in cfiles) <= max_loc:
            groups.append((cname, cfiles))
            continue
        buf: list[tuple[str, int, str]] = []
        buf_loc = 0
        part = 1
        for item in cfiles:
            if buf and buf_loc + item[1] > max_loc:
                groups.append((f"{cname}-p{part}", buf))
                part += 1
                buf, buf_loc = [], 0
            buf.append(item)
            buf_loc += item[1]
        if buf:
            groups.append((f"{cname}-p{part}", buf))
    packed: list[tuple[str, list[tuple[str, int, str]]]] = []
    buf_name, buf_files, buf_loc = "", [], 0
    for gname, gfiles in sorted(groups, key=lambda x: x[0]):
        gloc = sum(loc for _, loc, _ in gfiles)
        if gloc >= min_loc:
            if buf_files:
                packed.append((buf_name, buf_files))
                buf_name, buf_files, buf_loc = "", [], 0
            packed.append((gname, gfiles))
            continue
        if buf_files and buf_loc + gloc > max_loc:
            packed.append((buf_name, buf_files))
            buf_name, buf_files, buf_loc = "", [], 0
        if not buf_files:
            buf_name = gname
        elif buf_name != gname and not buf_name.endswith("+"):
            buf_name = f"{buf_name}+"
        buf_files.extend(gfiles)
        buf_loc += gloc
    if buf_files:
        packed.append((buf_name or "misc", buf_files))
    return "chunked", [make_chunk(i, name, files) for i, (name, files) in enumerate(packed, 1)]


def resolve_paths(args: argparse.Namespace) -> tuple[pathlib.Path, pathlib.Path | None]:
    src = args.src.resolve() if args.src else None
    out_dir = args.out_dir.resolve() if args.out_dir else None
    if args.case:
        case_dir = CASES / args.case
        if src is None:
            repo_dir = case_dir / "src" / "repo"
            if repo_dir.is_dir():
                src = repo_dir
            elif (case_dir / "src").is_dir():
                dirs = sorted(p for p in (case_dir / "src").iterdir() if p.is_dir())
                if dirs:
                    src = dirs[0]
        if out_dir is None:
            out_dir = case_dir / "audit"
    if src is None or not src.is_dir():
        raise SystemExit("Error: pass --case <slug> or --src <existing_repo_dir>.")
    return src, out_dir


def render_map(
    src_name: str, mode: str, prod_files: list[tuple[str, int, str]], test_files: int,
    skipped_files: int, chunks: list[dict[str, Any]], scope_sources: list[str], bounty_urls: list[str],
) -> str:
    total_loc = sum(loc for _, loc, _ in prod_files)
    by_cluster: dict[str, tuple[int, int]] = defaultdict(lambda: (0, 0))
    for _, loc, cluster in prod_files:
        fc, cl = by_cluster[cluster]
        by_cluster[cluster] = (fc + 1, cl + loc)
    lines = [
        f"# Repo Map: {src_name}", "",
        f"- Mode: `{mode}` | Prod files: `{len(prod_files)}` | Prod LOC: `{total_loc}`",
        f"- Stripped test files: `{test_files}` | Skipped/non-code: `{skipped_files}` | Chunks: `{len(chunks)}`",
    ]
    if scope_sources:
        lines.append(f"- Security policy: {', '.join(f'`{s}`' for s in scope_sources)}" + (f" ({', '.join(bounty_urls)})" if bounty_urls else ""))
    lines += ["", "## Directory LOC Breakdown", "", "| Cluster | Files | Prod LOC |", "|---|---:|---:|"]
    for cluster, (fc, cl) in sorted(by_cluster.items(), key=lambda x: (-x[1][1], x[0])):
        lines.append(f"| `{cluster}` | {fc} | {cl} |")
    lines += ["", "## Exploration Chunks", "", "| Chunk ID | Cluster | Files | Prod LOC |", "|---|---|---:|---:|"]
    for c in chunks:
        lines.append(f"| `{c['chunk_id']}` | `{c['cluster']}` | {c['file_count']} | {c['loc']} |")
    return "\n".join(lines) + "\n"


def main() -> None:
    ap = argparse.ArgumentParser(description="Zero-scanner structural repo cartographer & chunker (stdlib only).")
    ap.add_argument("--case", default=None, help="Case slug under verify/cases/<slug>.")
    ap.add_argument("--src", type=pathlib.Path, default=None, help="Repository path override.")
    ap.add_argument("--out-dir", type=pathlib.Path, default=None, help="Output directory (defaults to case audit/ when --case is set).")
    ap.add_argument("--small-threshold", type=int, default=25000)
    ap.add_argument("--min-loc", type=int, default=3000)
    ap.add_argument("--max-loc", type=int, default=6000)
    args = ap.parse_args()
    src, out_dir = resolve_paths(args)
    prod_files, test_files, skipped_files = scan_repo(src)
    mode, chunks = build_chunks(prod_files, args.small_threshold, args.min_loc, args.max_loc)
    scope_sources, bounty_urls, scope_excerpt = extract_security_scope(src)
    summary_md = render_map(src.name, mode, prod_files, test_files, skipped_files, chunks, scope_sources, bounty_urls)
    if out_dir is None:
        print(summary_md, end="")
        return
    out_dir.mkdir(parents=True, exist_ok=True)
    payload = {
        "mode": mode,
        "total_prod_files": len(prod_files),
        "total_prod_loc": sum(loc for _, loc, _ in prod_files),
        "stripped_test_files": test_files,
        "skipped_files": skipped_files,
        "thresholds": {"small_threshold": args.small_threshold, "min_loc": args.min_loc, "max_loc": args.max_loc},
        "chunks": chunks,
    }
    (out_dir / "chunks.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    (out_dir / "repo_map.md").write_text(summary_md, encoding="utf-8")
    if scope_sources:
        header = ["# Security Scope Summary", "", f"Sources: {', '.join(f'`{s}`' for s in scope_sources)}"]
        if bounty_urls:
            header += ["Bounty URLs: " + ", ".join(bounty_urls)]
        (out_dir / "scope.md").write_text("\n".join(header) + "\n\n" + scope_excerpt + "\n", encoding="utf-8")
    print(f"[repo_map] {mode} | prod_files={len(prod_files)} | prod_loc={payload['total_prod_loc']} | tests_stripped={test_files} | chunks={len(chunks)} -> {out_dir}")


if __name__ == "__main__":
    main()
