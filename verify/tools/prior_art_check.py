#!/usr/bin/env python3
"""Search public GitHub code for a report's unique identifiers.

This is a pre-verification prior-art check. It looks for exact identifiers in
public repositories and highlights audit/writeup/PoC-like paths. It is not a
substitute for issue/PR/CVE searches or for reading the candidate reports.

Examples:
  python3 verify/tools/prior_art_check.py <slug> \
      --query asymmetric_eddsa_cosigner_server \
      --query eddsa_sign_offline \
      --query store_presigning_data

Requires an authenticated GitHub CLI (`gh auth status`) because GitHub code
search is authenticated and rate-limited.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
CASES = ROOT / "verify" / "cases"
SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")

DOC_SUFFIXES = (".md", ".markdown", ".rst", ".adoc", ".txt", ".html", ".htm", ".org")
WRITEUP_PATH_HINTS = {
    "audit",
    "audits",
    "audit-report",
    "audit-reports",
    "bug-bounty",
    "bug-bounties",
    "finding",
    "findings",
    "poc",
    "pocs",
    "report",
    "reports",
    "security-research",
    "security-research-notebook",
    "writeup",
    "writeups",
}


def utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def fail(message: str, code: int = 2) -> int:
    print(f"prior_art_check.py: {message}", file=sys.stderr)
    return code


def read_queries(args: argparse.Namespace) -> list[str]:
    raw: list[str] = []
    raw.extend(args.query or [])
    if args.queries_file:
        path = Path(args.queries_file)
        if not path.is_file():
            raise ValueError(f"queries file does not exist: {path}")
        for line in path.read_text(encoding="utf-8-sig").splitlines():
            value = line.strip()
            if value and not value.startswith("#"):
                raw.append(value)
    out: list[str] = []
    seen: set[str] = set()
    for value in raw:
        value = value.strip()
        if value and value not in seen:
            out.append(value)
            seen.add(value)
    return out


def github_query(term: str) -> str:
    if term.startswith("raw:"):
        return term[4:].strip()
    return f'"{term}"'


def derive_target_repo(case_dir: Path) -> str | None:
    lock = case_dir / "target.lock.json"
    if not lock.is_file():
        return None
    try:
        data = json.loads(lock.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    for source in data.get("sources") or []:
        repo = str(source.get("repo") or "")
        match = re.search(r"github\.com[/:]([^/]+)/([^/#?]+?)(?:\.git)?/?$", repo)
        if match:
            return f"{match.group(1)}/{match.group(2)}"
    return None


def classify(repo: dict, path: str, target_repo: str | None) -> str:
    full_name = str(repo.get("full_name") or "")
    if target_repo and full_name.lower() == target_repo.lower():
        return "target_repo"
    if repo.get("fork"):
        return "fork"
    lower_path = path.lower()
    parts = lower_path.split("/")
    name = parts[-1] if parts else lower_path
    if name.endswith(DOC_SUFFIXES):
        return "writeup_candidate"
    if any(part in WRITEUP_PATH_HINTS for part in parts[:-1]):
        return "writeup_candidate"
    if any(hint in name for hint in ("audit", "finding", "writeup", "vulnerability", "poc")):
        return "writeup_candidate"
    return "other_source"


def normalize_item(item: dict, target_repo: str | None) -> dict:
    repo = item.get("repository") or {}
    path = str(item.get("path") or "")
    return {
        "class": classify(repo, path, target_repo),
        "fork": bool(repo.get("fork")),
        "html_url": item.get("html_url"),
        "path": path,
        "repository": repo.get("full_name"),
        "repository_url": repo.get("html_url"),
    }


def gh_search(query: str, per_page: int, retries: int) -> tuple[dict | None, str | None]:
    gh = shutil.which("gh")
    if not gh:
        return None, "gh executable not found; install and authenticate GitHub CLI"
    cmd = [
        gh,
        "api",
        "-X",
        "GET",
        "search/code",
        "-f",
        f"q={query}",
        "-f",
        f"per_page={per_page}",
    ]
    last_error = ""
    for attempt in range(retries + 1):
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        if proc.returncode == 0:
            try:
                return json.loads(proc.stdout), None
            except json.JSONDecodeError as exc:
                return None, f"invalid JSON from gh: {exc}"
        last_error = (proc.stderr or proc.stdout or "").strip()
        lowered = last_error.lower()
        retryable = "rate limit" in lowered or "secondary rate" in lowered or "timed out" in lowered
        if retryable and attempt < retries:
            time.sleep(10 * (attempt + 1))
            continue
        break
    return None, last_error or "gh search/code failed"


def build_markdown(result: dict, max_list: int) -> str:
    lines = [
        "# Public prior-art check",
        "",
        f"- Generated: {result['generated_utc']}",
        f"- Case: `{result['slug']}`",
        f"- Target repository: `{result['target_repo'] or 'unknown'}`",
        "- Scope: public GitHub code search only. This does not cover private",
        "  reports, HackerOne/Bugcrowd non-public reports, issues/PRs outside",
        "  code search, mailing lists, or web pages outside GitHub.",
        "",
        "## Queries",
        "",
    ]
    for entry in result["queries"]:
        if entry.get("error"):
            lines.append(
                f"- `{entry['input']}` → GitHub query `{entry['github_query']}`: "
                f"ERROR: {entry['error']}"
            )
        else:
            lines.append(
                f"- `{entry['input']}` → GitHub query `{entry['github_query']}`: "
                f"total_count={entry['total_count']}, fetched={entry['fetched']}"
                + (" (incomplete_results)" if entry.get("incomplete_results") else "")
            )

    groups = result["grouped"]
    lines += ["", "## Possible third-party writeups / audit docs", ""]
    writeups = groups.get("writeup_candidate", [])
    if not writeups:
        lines.append("- No candidate writeup paths found in the fetched results.")
    for entry in writeups[:max_list]:
        lines.append(
            f"- [{entry['repository']}/{entry['path']}]({entry['html_url']}) "
            f"via `{', '.join(entry['queries'])}`"
        )
    if len(writeups) > max_list:
        lines.append(f"- ... {len(writeups) - max_list} more in results.json")

    lines += ["", "## Other non-fork public source occurrences", ""]
    other = groups.get("other_source", [])
    if not other:
        lines.append("- None found in the fetched results.")
    for entry in other[:max_list]:
        lines.append(
            f"- [{entry['repository']}/{entry['path']}]({entry['html_url']}) "
            f"via `{', '.join(entry['queries'])}`"
        )
    if len(other) > max_list:
        lines.append(f"- ... {len(other) - max_list} more in results.json")

    lines += [
        "",
        "## Target repository / forks",
        "",
        f"- Target repository matches: {len(groups.get('target_repo', []))}",
        f"- Fork matches: {len(groups.get('fork', []))}",
        "",
        "## Required follow-up",
        "",
        "1. Read every candidate writeup and compare the exact mechanism, target",
        "   commit, preconditions, and claimed triage status.",
        "2. Check issue/PR history and CVE/GHSA/vendor tracker separately.",
        "3. Record links, publication dates, and whether the report is an audit",
        "   note, worked PoC, disclosed bounty report, or just source code.",
        "4. Do not treat code search completeness as proof of novelty; GitHub code",
        "   search is limited and excludes private/non-public reports.",
        "",
    ]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("slug")
    parser.add_argument(
        "--query",
        action="append",
        default=[],
        help="Exact identifier/string to quote and search; prefix with raw: for a raw GitHub query",
    )
    parser.add_argument(
        "--queries-file",
        help="file with one query per line (blank lines and # comments ignored)",
    )
    parser.add_argument(
        "--target-repo",
        help="owner/repo of the target; default: derive from target.lock.json",
    )
    parser.add_argument(
        "--per-page",
        type=int,
        default=100,
        help="results fetched per query (GitHub maximum is 100)",
    )
    parser.add_argument("--retries", type=int, default=2)
    parser.add_argument("--sleep", type=float, default=2.0, help="delay between queries, seconds")
    parser.add_argument("--max-list", type=int, default=30)
    parser.add_argument(
        "--out",
        help="output directory (relative to the case); default runs/public-prior-art-<UTC>",
    )
    args = parser.parse_args()

    try:
        if not SLUG_RE.fullmatch(args.slug) or ".." in args.slug:
            raise ValueError("invalid case slug")
        case_dir = (CASES / args.slug).resolve()
        if not case_dir.is_dir():
            raise ValueError(f"case does not exist: {case_dir}")
        if not 1 <= args.per_page <= 100:
            raise ValueError("--per-page must be between 1 and 100")
        queries = read_queries(args)
        if not queries:
            raise ValueError("provide at least one --query or --queries-file")
        if args.out:
            out_dir = Path(args.out)
            if not out_dir.is_absolute():
                out_dir = case_dir / out_dir
        else:
            stamp = utc_now().strftime("%Y%m%dT%H%M%SZ")
            out_dir = case_dir / "runs" / f"public-prior-art-{stamp}"
        out_dir = out_dir.resolve()
        if out_dir != case_dir and case_dir not in out_dir.parents:
            raise ValueError("--out must stay inside the case directory")
    except ValueError as exc:
        return fail(str(exc))

    gh = shutil.which("gh")
    if not gh:
        return fail("gh executable not found; install GitHub CLI and authenticate")

    target_repo = args.target_repo or derive_target_repo(case_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    raw_dir = out_dir / "raw"
    raw_dir.mkdir(exist_ok=True)

    generated = utc_now()
    result = {
        "generated_utc": generated.isoformat(timespec="seconds").replace("+00:00", "Z"),
        "slug": args.slug,
        "target_repo": target_repo,
        "queries": [],
        "grouped": {
            "writeup_candidate": [],
            "other_source": [],
            "target_repo": [],
            "fork": [],
        },
    }
    grouped: dict[str, dict[str, dict]] = {key: {} for key in result["grouped"]}
    errors = 0
    elapsed_sleep_used = False

    for index, term in enumerate(queries, start=1):
        if elapsed_sleep_used and args.sleep > 0:
            time.sleep(args.sleep)
        elapsed_sleep_used = True
        gh_query = github_query(term)
        raw, error = gh_search(gh_query, args.per_page, args.retries)
        raw_path = raw_dir / f"query-{index:02d}.json"
        if raw is not None:
            raw_path.write_text(json.dumps(raw, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        entry = {
            "input": term,
            "github_query": gh_query,
            "error": error,
            "total_count": None,
            "fetched": 0,
            "incomplete_results": False,
            "raw_file": raw_path.name if raw is not None else None,
        }
        if error:
            errors += 1
            result["queries"].append(entry)
            continue
        try:
            items = raw.get("items") or []
            entry["total_count"] = raw.get("total_count")
            entry["fetched"] = len(items)
            entry["incomplete_results"] = bool(raw.get("incomplete_results"))
            for item in items:
                normalized = normalize_item(item, target_repo)
                key = normalized["html_url"] or f"{normalized['repository']}/{normalized['path']}"
                bucket = grouped[normalized["class"]]
                if key not in bucket:
                    bucket[key] = {**normalized, "queries": []}
                if term not in bucket[key]["queries"]:
                    bucket[key]["queries"].append(term)
        except (AttributeError, TypeError) as exc:
            entry["error"] = f"unexpected GitHub response shape: {exc}"
            errors += 1
        result["queries"].append(entry)

    for key, values in grouped.items():
        result["grouped"][key] = sorted(
            values.values(), key=lambda value: (str(value.get("repository")), str(value.get("path")))
        )

    (out_dir / "results.json").write_text(
        json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    (out_dir / "summary.md").write_text(build_markdown(result, args.max_list), encoding="utf-8")

    print(f"output dir: {out_dir.relative_to(ROOT).as_posix()}")
    print(
        "counts: "
        + ", ".join(f"{key}={len(values)}" for key, values in result["grouped"].items())
    )
    for entry in result["queries"]:
        if entry["error"]:
            print(f"query failed: {entry['input']}: {entry['error']}", file=sys.stderr)
    if errors == len(queries):
        return 2
    if errors:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
