#!/usr/bin/env python3
"""Deterministic Wave-0 Attack-Surface Compressor, 3 Anti-Routine Radars,
Soft Temperature Check, and Adaptive Trust-Boundary Slicer (stdlib only).

Writes structured audit state under verify/cases/<slug>/audit/:
  - collision_exclusions.json  (recent <=30d security Issues/PRs + latest release tag)
  - wave0_radars.md            (Top Critical Sinks, Test-Blindspots, Short-Circuits)
  - manifest.json              (adaptive slices: full-repo <25k ProdLOC, else 2k-5k LOC)
  - ledger.json                (completion gate state; preserves DONE slices on rerun)
  - primitives.jsonl           (append-only cross-slice composable primitives e_i)
  - hardened_assumptions.md    (project-local falsified-FP log)
  - invariant_pack.md          (template for Wave 0.5 15-25 line Shared Invariant Pack)
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import pathlib
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict
from typing import Any

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

ROOT = pathlib.Path(__file__).resolve().parents[1]
CASES = ROOT / "verify" / "cases"
BACKLOG = ROOT / "backlog"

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


def is_test_dir_name(name: str) -> bool:
    low = name.lower()
    return low in TEST_DIR_NAMES or low.endswith(TEST_DIR_SUFFIXES)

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

# Radar 1: Terminal authority / high-impact sinks
SINK_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("exec/cmd", re.compile(r"\b(?:os/exec|exec\.Command|subprocess\.|os\.system|popen|Command::new|Runtime\.getRuntime\(\)\.exec|ProcessBuilder|child_process|eval\(|exec\()")),
    ("deser", re.compile(r"\b(?:pickle\.loads?|yaml\.load\(|yaml\.unsafe_load|ObjectInputStream|BinaryFormatter|gob\.NewDecoder|unserialize\(|Marshal\.load)")),
    ("sql-raw", re.compile(r"\b(?:executeRaw|rawQuery|RawSql|CreateQuery|QueryRow|ExecContext|cursor\.execute\(|f\"SELECT |f'SELECT )")),
    ("file-write/archive", re.compile(r"\b(?:tarfile|zipfile|filepath\.Join|os\.Create|os\.OpenFile|os\.Symlink|shutil\.copy|extractall|unzip|untar|writeFile)")),
    ("session/jwt", re.compile(r"\b(?:jwt\.|SignWith|VerifyToken|createSession|mintToken|issueToken|SetCookie|oauth|oidc|saml|pkce|nonce)\b", re.IGNORECASE)),
    ("role/rbac", re.compile(r"\b(?:hasPermission|checkPermission|setRole|assignRole|addMember|rbac|acl|policy|tenant_id|tenantId|org_id|orgId|sudo|impersonat\w*)\b", re.IGNORECASE)),
    ("cluster/trust", re.compile(r"\b(?:InsecureSkipVerify|verify\s*=\s*False|TLSClientConfig|kubeconfig|trustStore|SigLevel|AllowInsecure|skipVerify)\b")),
    ("ssrf/proxy", re.compile(r"\b(?:http\.Get|http\.NewRequest|httputil\.ReverseProxy|requests\.get|urllib\.request|fetch\(|axios\.|redirect|proxy_pass|webhook)\b", re.IGNORECASE)),
]

# Radar 2: Non-mainline lifecycle verbs
LIFECYCLE_RE = re.compile(
    r"\b(?:restore|sync|synchronize|import|export|migrate|migration|merge|batch|assign|"
    r"callback|webhook|plugin|hook|rollback|revert|fallback|upgrade|backfill|recover|reconcile)\b",
    re.IGNORECASE,
)

# Radar 3: Defensive comments / short-circuit bypass hotspots
SHORT_CIRCUIT_RE = re.compile(
    r"(?://|#|/\*|\*|\"\"\"|''').*\b(?:before|skip|exempt|otherwise|fallback|assume|trust|"
    r"already\s+(?:validated|checked|verified|sanitized)|guaranteed|cannot\s+happen|"
    r"bypass|workaround|legacy|compat(?:ibility)?|safe\s+here)\b",
    re.IGNORECASE,
)
EARLY_ALLOW_RE = re.compile(r"\b(?:return\s+(?:true|True|nil|None)\b|continue\b)")

# Temperature check: recent security-related GitHub Issues/PRs
SEC_TITLE_RE = re.compile(
    r"\b(?:security|cve-\d+|ghsa-|vuln\w*|bypass|auth[nz]?|ssrf|rce|inject\w*|"
    r"travers\w*|overflow|dos|oom|csrf|xss|smuggl\w*|privilege|idor|escalat\w*|spoof\w*|"
    r"disclosure|advisory|sandbox\s+escape|arbitrary\s+file)\b",
    re.IGNORECASE,
)


# Security policy parsing (SECURITY.md / SECURITY.txt / docs/security*.md)
BOUNTY_URL_RE = re.compile(
    r"https?://(?:www\.)?(?:bugcrowd\.com|hackerone\.com|intigriti\.com)/[A-Za-z0-9_./-]+",
    re.IGNORECASE,
)
POLICY_OUT_SECTION_RE = re.compile(
    r"(?:aren['’]t\s+interested|out[\s-]+of[\s-]+scope|not\s+(?:eligible|in\s+scope)|"
    r"non[- ]qualifying|exclusions?|excluded\s+vulnerabilit|does\s+not\s+qualify)",
    re.IGNORECASE,
)
POLICY_EXCLUSION_PATTERNS: dict[str, re.Pattern[str]] = {
    "excludes_dos": re.compile(
        r"\b(?:dos|ddos|denial[\s-]+of[\s-]+service|brute[\s-]?force|rate[\s-]?limit(?:ing)?)\b",
        re.IGNORECASE,
    ),
    "excludes_text_injection": re.compile(
        r"\b(?:text\s+injection|content\s+spoofing)\b",
        re.IGNORECASE,
    ),
    "excludes_descriptive_errors": re.compile(
        r"\b(?:descriptive\s+error|stack\s+trace|banner\s+(?:identification|grabbing)|version\s+disclosure)\b",
        re.IGNORECASE,
    ),
    "excludes_best_practices": re.compile(
        r"\b(?:missing\s+best\s+practice|http\s+security\s+headers|clickjacking|spf|dkim|dmarc|ssl/tls\s+config)\b",
        re.IGNORECASE,
    ),
    "excludes_social_engineering": re.compile(
        r"\b(?:social\s+engineering|phishing|vishing|smishing|physical\s+attack)\b",
        re.IGNORECASE,
    ),
    "excludes_theoretical": re.compile(
        r"\b(?:theoretical\s+vulnerabilit|can(?:'|no)t\s+demonstrate|without\s+(?:a\s+)?(?:poc|proof\s+of\s+concept))\b",
        re.IGNORECASE,
    ),
}


def parse_args() -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="Deterministic Wave-0 slicer and 3-radar generator (stdlib only).")
    ap.add_argument("--case", required=True, help="Case slug under verify/cases/<slug>.")
    ap.add_argument("--src", type=pathlib.Path, default=None, help="Source repo path (defaults to first dir in case src/).")
    ap.add_argument("--repo", type=str, default=None, help="Optional GitHub owner/repo for 5-second temperature check.")
    ap.add_argument("--slice-min-loc", type=int, default=2000)
    ap.add_argument("--slice-max-loc", type=int, default=5000)
    ap.add_argument("--small-repo-threshold", type=int, default=25000)
    ap.add_argument("--skip-temp-check", action="store_true")
    ap.add_argument("--skip-prescan", action="store_true", help="Skip automatic tools/prescan.py ast-grep + surface map pass.")
    ap.add_argument("--activate", action="store_true", help="Write backlog/active-audit.json to enable the Stop hook gate.")
    ap.add_argument("--max-forced", type=int, default=8, help="Safety cap for Stop hook forced continuations.")
    return ap.parse_args()


def parse_security_policy(src: pathlib.Path) -> dict[str, Any]:
    """Scan top-level, .github, .well-known, and docs for security policy files."""
    candidates: list[pathlib.Path] = []
    search_dirs = [src, src / ".github", src / ".well-known", src / "docs"]
    for d in search_dirs:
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
                    candidates.append(p)
            else:
                if low in {"security.md", "security.txt", "security.rst", "security"}:
                    candidates.append(p)

    # Deduplicate while preserving order
    seen: set[pathlib.Path] = set()
    ordered: list[pathlib.Path] = []
    for p in candidates:
        rp = p.resolve()
        if rp not in seen:
            seen.add(rp)
            ordered.append(p)

    policy: dict[str, Any] = {
        "schema_version": "v6.0",
        "checked_utc": utc_now(),
        "sources": [],
        "bounty_urls": [],
        "excerpt": "",
        "excludes_dos": False,
        "excludes_text_injection": False,
        "excludes_descriptive_errors": False,
        "excludes_best_practices": False,
        "excludes_social_engineering": False,
        "excludes_theoretical": False,
    }
    if not ordered:
        return policy

    bounty_urls: list[str] = []
    excerpts: list[str] = []
    for p in ordered[:4]:
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rel = p.relative_to(src).as_posix()
        policy["sources"].append(rel)
        for m in BOUNTY_URL_RE.findall(text):
            cleaned = m.rstrip(").,;]>'\"")
            if cleaned not in bounty_urls:
                bounty_urls.append(cleaned)

        m_sec = POLICY_OUT_SECTION_RE.search(text)
        excl_text = text[m_sec.start() :] if m_sec else text
        for flag, rx in POLICY_EXCLUSION_PATTERNS.items():
            if rx.search(excl_text):
                policy[flag] = True

        excerpts.append(f"--- {rel} ---\n{text.strip()[:900]}")

    policy["bounty_urls"] = bounty_urls
    policy["excerpt"] = "\n\n".join(excerpts)[:1800]
    return policy


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def get_gh_headers() -> tuple[dict[str, str], str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "lean-v5-wave0-radar",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token.strip()}"
        return headers, "env"
    try:
        p = subprocess.run(["gh", "auth", "token"], capture_output=True, text=True, timeout=5, check=False)
        t = p.stdout.strip()
        if p.returncode == 0 and t:
            headers["Authorization"] = f"Bearer {t}"
            return headers, "gh-cli"
    except Exception:
        pass
    return headers, "unauthenticated"


def gh_get_json(url: str, headers: dict[str, str], timeout: int = 12) -> Any:
    req = urllib.request.Request(url, headers=headers, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def run_temp_check(repo: str) -> dict[str, Any]:
    now = dt.datetime.now(dt.timezone.utc)
    cutoff = now - dt.timedelta(days=30)
    headers, auth_src = get_gh_headers()
    result: dict[str, Any] = {
        "repo": repo,
        "checked_utc": utc_now(),
        "auth": auth_src,
        "temperature": "unknown",
        "latest_release_tag": None,
        "recent_security_items": [],
        "exclusion_keywords": [],
        "advice": "",
    }
    try:
        issues_url = f"https://api.github.com/repos/{repo}/issues?state=all&sort=updated&direction=desc&per_page=40"
        items = gh_get_json(issues_url, headers)
        sec_items = []
        keywords: set[str] = set()
        if isinstance(items, list):
            for it in items:
                if not isinstance(it, dict):
                    continue
                title = str(it.get("title", ""))
                updated_s = str(it.get("updated_at", ""))
                try:
                    updated_dt = dt.datetime.fromisoformat(updated_s.replace("Z", "+00:00"))
                except Exception:
                    continue
                if updated_dt < cutoff:
                    continue
                m = SEC_TITLE_RE.findall(title)
                if m:
                    is_pr = "pull_request" in it
                    sec_items.append({
                        "number": it.get("number"),
                        "kind": "pr" if is_pr else "issue",
                        "state": it.get("state"),
                        "title": title,
                        "updated_at": updated_s,
                        "url": it.get("html_url"),
                        "matched": sorted({k.lower() for k in m}),
                    })
                    for k in m:
                        keywords.add(k.lower())
        result["recent_security_items"] = sec_items
        result["exclusion_keywords"] = sorted(keywords)
        if len(sec_items) >= 4:
            result["temperature"] = "hot"
            result["advice"] = (
                "Recent (<30d) security activity detected. Do NOT blindly abort deep audits — "
                "add these reported handlers/areas to your exclusion check and pivot into untouched subsystems or deeper chains."
            )
        elif sec_items:
            result["temperature"] = "warm"
            result["advice"] = "A few recent security items exist; verify collision against each before escalating."
        else:
            result["temperature"] = "cool"
            result["advice"] = "No recent security sweep visible in latest 40 updated issues/PRs."

        try:
            rel = gh_get_json(f"https://api.github.com/repos/{repo}/releases/latest", headers)
            if isinstance(rel, dict) and rel.get("tag_name"):
                result["latest_release_tag"] = rel["tag_name"]
        except Exception:
            try:
                tags = gh_get_json(f"https://api.github.com/repos/{repo}/tags?per_page=1", headers)
                if isinstance(tags, list) and tags and isinstance(tags[0], dict):
                    result["latest_release_tag"] = tags[0].get("name")
            except Exception:
                pass
    except Exception as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
        result["advice"] = "Temperature check unavailable offline; mark GitHub collision channel Unverified until queried."
    return result


def is_test_path(rel_posix: str) -> bool:
    low = rel_posix.lower()
    parts = low.split("/")
    if any(is_test_dir_name(p) for p in parts[:-1]):
        return True
    name = parts[-1]
    if name.endswith(("_test.go", "_test.py", "_test.rs", "_spec.rb", "test.java", "tests.java", "tests.cs", "test.cs", "fixture.cs")):
        return True
    if name.startswith("test_") and name.endswith(".py"):
        return True
    if ".test." in name or ".spec." in name:
        return True
    return False


def is_generated_path(rel_posix: str) -> bool:
    low = rel_posix.lower()
    return any(pat in low for pat in GENERATED_PATTERNS)


def count_prod_loc(text: str) -> int:
    loc = 0
    for line in text.splitlines():
        s = line.strip()
        if not s:
            continue
        if s.startswith(("//", "#", "/*", "*", "*/")):
            continue
        loc += 1
    return loc


def normalize_stem(filename: str) -> str:
    stem = pathlib.PurePosixPath(filename).stem.lower()
    for suffix in ("_test", ".test", ".spec", "test", "tests", "_spec"):
        if stem.endswith(suffix) and len(stem) > len(suffix) + 1:
            stem = stem[: -len(suffix)]
    if stem.startswith("test_") and len(stem) > 6:
        stem = stem[5:]
    return re.sub(r"[^a-z0-9]", "", stem)


def cluster_key(rel_posix: str) -> str:
    parts = rel_posix.split("/")
    if len(parts) <= 1:
        return "root"
    if parts[0].lower() in SOURCE_ROOT_CANDIDATES and len(parts) >= 3:
        return "/".join(parts[:2])
    if parts[0].lower() in SOURCE_ROOT_CANDIDATES and len(parts) == 2:
        return parts[0]
    if len(parts) >= 3 and parts[1].lower() in SOURCE_ROOT_CANDIDATES:
        return "/".join(parts[:3])
    return parts[0]


def scan_repo(src: pathlib.Path) -> tuple[list[dict[str, Any]], int, int]:
    prod_files: list[dict[str, Any]] = []
    test_stems: set[str] = set()
    skipped_files = 0
    test_files = 0

    raw_prod_paths: list[tuple[pathlib.Path, str]] = []
    for root_dir, dirnames, filenames in os.walk(src):
        rel_dir = pathlib.Path(root_dir).relative_to(src)
        kept_dirs = []
        for d in dirnames:
            dl = d.lower()
            if d.startswith(".") or dl in SKIP_DIRS:
                continue
            if is_test_dir_name(dl):
                # Harvest test stems without walking huge fixtures blindly.
                for _, _, tfiles in os.walk(pathlib.Path(root_dir) / d):
                    for tf in tfiles:
                        test_files += 1
                        test_stems.add(normalize_stem(tf))
                continue
            kept_dirs.append(d)
        dirnames[:] = sorted(kept_dirs)

        for fn in sorted(filenames):
            fpath = pathlib.Path(root_dir) / fn
            rel = (rel_dir / fn).as_posix() if rel_dir != pathlib.Path(".") else fn
            ext = fpath.suffix.lower()
            if ext not in CODE_EXTS or is_generated_path(rel):
                skipped_files += 1
                continue
            if is_test_path(rel):
                test_files += 1
                test_stems.add(normalize_stem(fn))
                continue
            raw_prod_paths.append((fpath, rel))

    for fpath, rel in raw_prod_paths:
        try:
            raw = fpath.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw[:2048]:
            skipped_files += 1
            continue
        text = raw.decode("utf-8", errors="replace")
        loc = count_prod_loc(text)
        if loc == 0:
            continue

        sink_tags: dict[str, int] = {}
        for label, rx in SINK_RULES:
            hits = len(rx.findall(text))
            if hits:
                sink_tags[label] = hits
        sink_total = sum(sink_tags.values())

        lifecycle_hits = len(LIFECYCLE_RE.findall(rel)) + min(len(LIFECYCLE_RE.findall(text)), 8)
        untested = normalize_stem(fpath.name) not in test_stems
        blindspot_score = (2 if untested else 0) + (2 if lifecycle_hits >= 3 else (1 if lifecycle_hits > 0 else 0))

        lines = text.splitlines()
        short_circuit_hits = 0
        for idx, line in enumerate(lines):
            if SHORT_CIRCUIT_RE.search(line):
                window = "\n".join(lines[idx : idx + 5])
                if EARLY_ALLOW_RE.search(window):
                    short_circuit_hits += 1

        risk = sink_total * 2 + blindspot_score * 3 + short_circuit_hits * 4
        prod_files.append({
            "path": rel,
            "loc": loc,
            "cluster": cluster_key(rel),
            "sinks": sink_tags,
            "sink_hits": sink_total,
            "untested": untested,
            "lifecycle_hits": lifecycle_hits,
            "blindspot_hits": blindspot_score,
            "short_circuit_hits": short_circuit_hits,
            "risk": risk,
        })

    return prod_files, test_files, skipped_files


def make_slice_record(idx: int, name: str, files: list[dict[str, Any]], mode: str, priority: str) -> dict[str, Any]:
    loc = sum(f["loc"] for f in files)
    sink_hits = sum(f["sink_hits"] for f in files)
    blindspot_hits = sum(f["blindspot_hits"] for f in files)
    sc_hits = sum(f["short_circuit_hits"] for f in files)
    risk = sum(f["risk"] for f in files)
    slug_part = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:28] or "cluster"
    return {
        "slice_id": f"slice-{idx:02d}-{slug_part}",
        "cluster": name,
        "mode": mode,
        "priority": priority,
        "recommended_model": "inherit" if priority == "P0" else "flash",
        "loc": loc,
        "file_count": len(files),
        "sink_hits": sink_hits,
        "blindspot_hits": blindspot_hits,
        "short_circuit_hits": sc_hits,
        "risk_score": risk,
        "files": [f["path"] for f in sorted(files, key=lambda x: (-x["risk"], x["path"]))],
    }


def build_slices(
    prod_files: list[dict[str, Any]],
    small_threshold: int,
    min_loc: int,
    max_loc: int,
) -> tuple[str, list[dict[str, Any]]]:
    total_loc = sum(f["loc"] for f in prod_files)
    if total_loc < small_threshold:
        return "full_repo_dual_lens", [make_slice_record(1, "full-repo", prod_files, "full_repo_dual_lens", "P0")]

    clusters: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for f in prod_files:
        clusters[f["cluster"]].append(f)

    raw_groups: list[tuple[str, list[dict[str, Any]]]] = []
    for cname, cfiles in sorted(clusters.items()):
        cfiles_sorted = sorted(cfiles, key=lambda x: (str(pathlib.PurePosixPath(x["path"]).parent), -x["risk"]))
        cloc = sum(f["loc"] for f in cfiles_sorted)
        if cloc <= max_loc:
            raw_groups.append((cname, cfiles_sorted))
            continue
        # Split oversized cluster preserving directory locality.
        chunk: list[dict[str, Any]] = []
        chunk_loc = 0
        part = 1
        for f in cfiles_sorted:
            if chunk and chunk_loc + f["loc"] > max_loc:
                raw_groups.append((f"{cname}-p{part}", chunk))
                part += 1
                chunk = []
                chunk_loc = 0
            chunk.append(f)
            chunk_loc += f["loc"]
        if chunk:
            raw_groups.append((f"{cname}-p{part}", chunk))

    # Merge tiny sibling groups into bounded slices up to max_loc.
    packed: list[tuple[str, list[dict[str, Any]]]] = []
    buf_name = ""
    buf_files: list[dict[str, Any]] = []
    buf_loc = 0
    for gname, gfiles in sorted(raw_groups, key=lambda item: sum(f["risk"] for f in item[1]), reverse=True):
        gloc = sum(f["loc"] for f in gfiles)
        if gloc >= min_loc:
            packed.append((gname, gfiles))
            continue
        if buf_files and buf_loc + gloc > max_loc:
            packed.append((buf_name, buf_files))
            buf_name = gname
            buf_files = list(gfiles)
            buf_loc = gloc
        else:
            if not buf_files:
                buf_name = f"{gname}-bundle"
            buf_files.extend(gfiles)
            buf_loc += gloc
    if buf_files:
        packed.append((buf_name or "misc", buf_files))

    # Assign P0 to top 50% by risk or any slice with strong sink/short-circuit density.
    risks = sorted((sum(f["risk"] for f in gf) for _, gf in packed), reverse=True)
    median_risk = risks[len(risks) // 2] if risks else 0

    slices: list[dict[str, Any]] = []
    for idx, (gname, gfiles) in enumerate(
        sorted(packed, key=lambda item: sum(f["risk"] for f in item[1]), reverse=True),
        start=1,
    ):
        g_risk = sum(f["risk"] for f in gfiles)
        g_sinks = sum(f["sink_hits"] for f in gfiles)
        g_sc = sum(f["short_circuit_hits"] for f in gfiles)
        priority = "P0" if (g_risk >= median_risk or g_sinks >= 10 or g_sc >= 3) else "P1"
        slices.append(make_slice_record(idx, gname, gfiles, "bounded_slice", priority))

    return "sliced_trust_boundary", slices


def render_radars_md(prod_files: list[dict[str, Any]], total_loc: int, mode: str, test_files: int, skipped_files: int) -> str:
    top_sinks = sorted((f for f in prod_files if f["sink_hits"] > 0), key=lambda x: -x["sink_hits"])[:20]
    top_blind = sorted((f for f in prod_files if f["blindspot_hits"] > 0), key=lambda x: (-x["blindspot_hits"], -x["sink_hits"]))[:20]
    top_sc = sorted((f for f in prod_files if f["short_circuit_hits"] > 0), key=lambda x: (-x["short_circuit_hits"], -x["risk"]))[:20]

    lines = [
        "# Wave-0 确定性三雷达报告",
        "",
        f"- **有效 ProdLOC**：`{total_loc}`（生产文件 `{len(prod_files)}`｜已剥离测试 `{test_files}` / 生成与非代码 `{skipped_files}`）",
        f"- **切片模式**：`{mode}`",
        "",
        "## 雷达 1：Critical Sink Map（Top 20）",
        "",
        "| 文件 | LOC | Sink 命中 | 类别 |",
        "|---|---:|---:|---|",
    ]
    for f in top_sinks:
        cats = ", ".join(f"{k}:{v}" for k, v in sorted(f["sinks"].items(), key=lambda kv: -kv[1]))
        lines.append(f"| `{f['path']}` | {f['loc']} | {f['sink_hits']} | `{cats}` |")
    if not top_sinks:
        lines.append("| _无命中_ | 0 | 0 | - |")

    lines.extend([
        "",
        "## 雷达 2：Test-Blindspot & Non-Mainline Lifecycle Map（Top 20）",
        "",
        "| 文件 | LOC | 未覆盖单测 | 生命周期词命中 | Sink |",
        "|---|---:|:---:|---:|---:|",
    ])
    for f in top_blind:
        lines.append(f"| `{f['path']}` | {f['loc']} | {'YES' if f['untested'] else 'no'} | {f['lifecycle_hits']} | {f['sink_hits']} |")
    if not top_blind:
        lines.append("| _无命中_ | 0 | - | 0 | 0 |")

    lines.extend([
        "",
        "## 雷达 3：Short-Circuit & Defensive-Comment Hotspots（Top 20）",
        "",
        "| 文件 | LOC | 防御注释+早放行命中 | Sink |",
        "|---|---:|---:|---:|",
    ])
    for f in top_sc:
        lines.append(f"| `{f['path']}` | {f['loc']} | {f['short_circuit_hits']} | {f['sink_hits']} |")
    if not top_sc:
        lines.append("| _无命中_ | 0 | 0 | 0 |")

    return "\n".join(lines) + "\n"


def main() -> int:
    args = parse_args()
    case_dir = CASES / args.case
    if not case_dir.is_dir():
        print(f"ERROR: case directory not found: {case_dir} (run case.py new first)", file=sys.stderr)
        return 2

    if args.src is not None:
        src = args.src.resolve()
    else:
        src_root = case_dir / "src"
        candidates = sorted(p for p in src_root.iterdir() if p.is_dir()) if src_root.is_dir() else []
        if not candidates:
            print(f"ERROR: no source repo found under {src_root} (pass --src or run case.py pin)", file=sys.stderr)
            return 2
        src = candidates[0]

    audit_dir = case_dir / "audit"
    audit_dir.mkdir(parents=True, exist_ok=True)

    # Phase 0A: Soft temperature check
    if args.repo and not args.skip_temp_check:
        temp = run_temp_check(args.repo)
    else:
        temp = {
            "repo": args.repo,
            "checked_utc": utc_now(),
            "temperature": "skipped",
            "latest_release_tag": None,
            "recent_security_items": [],
            "exclusion_keywords": [],
            "advice": "Pass --repo owner/repo to run the 5-second GitHub temperature check.",
        }
    (audit_dir / "collision_exclusions.json").write_text(json.dumps(temp, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    # Phase 0A.5: Security policy parsing (SECURITY.md / SECURITY.txt / docs/security*.md)
    policy = parse_security_policy(src)
    (audit_dir / "scope_policy.json").write_text(json.dumps(policy, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    # Phase 0B-0C: Compress & run 3 radars
    prod_files, test_files, skipped_files = scan_repo(src)
    total_loc = sum(f["loc"] for f in prod_files)

    # Phase 0D: Adaptive slicing
    mode, slices = build_slices(
        prod_files,
        small_threshold=args.small_repo_threshold,
        min_loc=args.slice_min_loc,
        max_loc=args.slice_max_loc,
    )

    manifest = {
        "schema_version": "v5.0",
        "generated_utc": utc_now(),
        "case": args.case,
        "repo": args.repo,
        "source_path": str(src),
        "total_prod_loc": total_loc,
        "prod_file_count": len(prod_files),
        "stripped_test_files": test_files,
        "stripped_other_files": skipped_files,
        "small_repo_threshold": args.small_repo_threshold,
        "mode": mode,
        "slice_count": len(slices),
        "slices": slices,
    }
    manifest_path = audit_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    radars_md = render_radars_md(prod_files, total_loc, mode, test_files, skipped_files)
    (audit_dir / "wave0_radars.md").write_text(radars_md, encoding="utf-8")

    # Phase 0E: Deterministic 0-token pre-scan (ast-grep + surface map)
    prescan_status = "skipped"
    if not args.skip_prescan:
        prescan_script = ROOT / "tools" / "prescan.py"
        if prescan_script.is_file():
            env = dict(os.environ)
            local_bin = str(pathlib.Path.home() / ".local" / "bin")
            if local_bin not in env.get("PATH", ""):
                env["PATH"] = f"{local_bin}:{env.get('PATH', '')}"
            try:
                proc = subprocess.run(
                    [sys.executable, str(prescan_script), "--src", str(src), "--out", str(audit_dir)],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=240,
                    check=False,
                )
                if proc.stdout.strip():
                    print(proc.stdout.strip())
                if proc.stderr.strip():
                    print(proc.stderr.strip(), file=sys.stderr)
                prescan_status = "ok" if proc.returncode == 0 else f"warn_rc_{proc.returncode}"
            except Exception as exc:
                print(f"[wave0] WARN: prescan failed ({type(exc).__name__}: {exc}); continuing.", file=sys.stderr)
                prescan_status = "warn_error"
        else:
            print(f"[wave0] WARN: {prescan_script} missing; skipping prescan.", file=sys.stderr)
            prescan_status = "skipped_missing"

    # Preserve completed slice entries, candidates, and extra metadata when rerunning wave0_slice.py.
    ledger_path = audit_dir / "ledger.json"
    old_ledger: dict[str, Any] = {}
    existing_slices: dict[str, Any] = {}
    existing_candidates: list[Any] = []
    if ledger_path.exists():
        try:
            old_ledger = json.loads(ledger_path.read_text(encoding="utf-8"))
            if isinstance(old_ledger, dict):
                existing_slices = old_ledger.get("slices", {}) or {}
                existing_candidates = old_ledger.get("candidates", []) or []
        except Exception:
            old_ledger = {}
    new_slices_map: dict[str, Any] = {}
    for s in slices:
        sid = s["slice_id"]
        prev = existing_slices.get(sid)
        if isinstance(prev, dict) and (prev.get("status") == "DONE" or prev.get("items")):
            new_slices_map[sid] = prev
        else:
            new_slices_map[sid] = {"status": "PENDING", "items": [], "model": None, "summary": ""}
    # Retain any previously DONE slices even if re-slicing altered slice IDs.
    for old_sid, old_entry in existing_slices.items():
        if old_sid not in new_slices_map and isinstance(old_entry, dict) and old_entry.get("status") == "DONE":
            new_slices_map[old_sid] = old_entry
    ledger = {k: v for k, v in old_ledger.items() if k not in {"slices", "candidates", "updated_utc"}} if isinstance(old_ledger, dict) else {}
    ledger.setdefault("schema_version", "v5.0")
    ledger["updated_utc"] = utc_now()
    ledger["slices"] = new_slices_map
    ledger["candidates"] = existing_candidates
    ledger_path.write_text(json.dumps(ledger, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    primitives_path = audit_dir / "primitives.jsonl"
    if not primitives_path.exists():
        primitives_path.write_text("", encoding="utf-8")

    hardened_path = audit_dir / "hardened_assumptions.md"
    if not hardened_path.exists():
        hardened_path.write_text(
            f"# Hardened Assumptions & Falsified Hypotheses ({args.case})\n\n"
            "Project-local memory only (prevents repeated false positives across slices).\n\n",
            encoding="utf-8",
        )

    inv_path = audit_dir / "invariant_pack.md"
    if not inv_path.exists():
        inv_path.write_text(
            "# Shared Project Invariant Pack (TODO: Wave 0.5 — keep 15-25 lines)\n\n"
            "- Roles / RBAC hierarchy:\n"
            "- Tenant / org isolation keys:\n"
            "- Core state-machine invariants:\n"
            "- Ownership / provenance / cache contracts:\n"
            "- Latest Final release / deployment boundary:\n",
            encoding="utf-8",
        )

    if args.activate:
        BACKLOG.mkdir(parents=True, exist_ok=True)
        active = {
            "status": "in_progress",
            "case": args.case,
            "manifest_path": manifest_path.relative_to(ROOT).as_posix(),
            "ledger_path": ledger_path.relative_to(ROOT).as_posix(),
            "max_forced_continuations": args.max_forced,
            "activated_utc": utc_now(),
        }
        (BACKLOG / "active-audit.json").write_text(json.dumps(active, indent=2) + "\n", encoding="utf-8")

    p0 = sum(1 for s in slices if s["priority"] == "P0")
    p1 = sum(1 for s in slices if s["priority"] == "P1")
    print(
        f"[wave0] case={args.case} | prod_loc={total_loc} | files={len(prod_files)} "
        f"| mode={mode} | slices={len(slices)} (P0={p0}, P1={p1}) | temp={temp['temperature']} "
        f"| policy_sources={len(policy['sources'])} | prescan={prescan_status}"
    )
    print(f"[wave0] wrote {audit_dir}")
    if args.activate:
        print(f"[wave0] activated Stop-hook gate -> backlog/active-audit.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
