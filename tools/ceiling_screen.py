#!/usr/bin/env python3
"""Critical Ceiling Screener (pure stdlib).

Ranks candidate open-source bug-bounty repositories into Tier S / A / B / C by
Critical/High vulnerability ceiling using at most 2 GitHub REST requests per repo
(metadata + root directory listing), respecting X-RateLimit-Remaining gracefully.

Signals scored:
  1. Unauth network / HTTP / REST / RPC / WebSocket / P2P surface  (0-25)
  2. Auth / OAuth / OIDC / SAML / RBAC / multi-tenant control plane (0-25)
  3. Script / code / template / package / archive / deploy engine   (0-25)
  4. Native / binary / protocol parser / deserialization            (0-20)
  5. Bounty ceiling ($Xk) + activity/temperature adjustment         (-15..+20)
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
import urllib.request
from typing import Any

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

ROOT = pathlib.Path(__file__).resolve().parents[1]

SURFACE_RULES: list[tuple[str, int, re.Pattern[str]]] = [
    (
        "network_rpc",
        25,
        re.compile(
            r"\b(?:http|rest|proxy|server|daemon|api|rpc|grpc|websocket|ws|p2p|"
            r"consensus|mempool|agent|distributed|gateway|endpoint|webhook|ingress|registry)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "auth_rbac",
        25,
        re.compile(
            r"\b(?:auth|oauth|oauth2|oidc|saml|pkce|jwt|sso|rbac|multi[- ]?tenant|"
            r"permission|approval|secret|token|crypto|wallet|identity|governance|operator|k8s|kubernetes)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "exec_template_pkg",
        25,
        re.compile(
            r"\b(?:script|code|template|plugin|package|archive|extract|unzip|deploy|"
            r"execution|backup|restore|migration|sync|export|import|runner|hook|sql|query|shell|process)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "parser_deser_native",
        20,
        re.compile(
            r"\b(?:parser|protocol|framing|stream|memory|serializ\w*|deserializ\w*|"
            r"schema|binary|codec|c\+\+|rust|unsafe|tls|protobuf|thrift|xml|yaml|pickle)\b",
            re.IGNORECASE,
        ),
    ),
]

ROOT_SIGNAL_NAMES = {
    "server", "api", "cmd", "controllers", "plugins", "webhooks", "auth", "proxy",
    "rpc", "protocol", "parser", "engine", "core", "src", "internal", "pkg",
    "dockerfile", "docker-compose.yml", "docker-compose.yaml", "go.mod", "cargo.toml",
    "pom.xml", "build.gradle", "pyproject.toml", "package.json",
}

BOUNTY_RE = re.compile(r"\$\s*([\d,]+(?:\.\d+)?)\s*([kKmM])?")


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def get_gh_headers() -> tuple[dict[str, str], str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "lean-v6-ceiling-screen",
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


def gh_get(url: str, headers: dict[str, str], timeout: int = 10) -> tuple[Any, int | None, str | None]:
    """Return (json_data, remaining_rate_limit, error_str)."""
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            rem_raw = resp.headers.get("X-RateLimit-Remaining")
            rem = int(rem_raw) if rem_raw and rem_raw.isdigit() else None
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
            return data, rem, None
    except urllib.error.HTTPError as exc:
        rem_raw = exc.headers.get("X-RateLimit-Remaining") if exc.headers else None
        rem = int(rem_raw) if rem_raw and rem_raw.isdigit() else None
        return None, rem, f"HTTP {exc.code}"
    except Exception as exc:
        return None, None, f"{type(exc).__name__}: {exc}"


def parse_bounty_usd(text: str) -> int:
    vals: list[int] = []
    for num_s, mult in BOUNTY_RE.findall(text or ""):
        try:
            v = float(num_s.replace(",", ""))
        except ValueError:
            continue
        if mult and mult.lower() == "k":
            v *= 1000
        elif mult and mult.lower() == "m":
            v *= 1_000_000
        vals.append(int(v))
    return max(vals) if vals else 0


def bounty_points(usd: int) -> int:
    if usd >= 25000:
        return 20
    if usd >= 10000:
        return 16
    if usd >= 5000:
        return 12
    if usd >= 2000:
        return 8
    if usd >= 1000:
        return 5
    return 2 if usd > 0 else 0


def load_candidates(
    targets_path: pathlib.Path,
    screen_json: pathlib.Path | None,
    extras: list[str],
    max_repos: int,
) -> list[dict[str, Any]]:
    by_repo: dict[str, dict[str, Any]] = {}

    if targets_path.is_file():
        data = json.loads(targets_path.read_text(encoding="utf-8"))
        if isinstance(data, list):
            for it in data:
                if not isinstance(it, dict) or not it.get("repo"):
                    continue
                if it.get("enabled") is False:
                    continue
                repo = str(it["repo"]).strip()
                by_repo[repo.lower()] = {
                    "repo": repo,
                    "source": "radar_targets",
                    "platform": str(it.get("platform", "")),
                    "program": str(it.get("program", "")),
                    "language": str(it.get("language", "")),
                    "focus": str(it.get("focus", "")),
                    "bounty_usd": parse_bounty_usd(str(it.get("program", ""))),
                }

    if screen_json and screen_json.is_file():
        try:
            sdata = json.loads(screen_json.read_text(encoding="utf-8"))
            items = sdata if isinstance(sdata, list) else (
                sdata.get("candidates") or sdata.get("shortlist") or sdata.get("programs") or []
            )
            for it in items:
                if not isinstance(it, dict):
                    continue
                repos: list[str] = []
                if it.get("repo"):
                    repos.append(str(it["repo"]))
                raw_refs: list[Any] = []
                for field in ("repos", "code_assets", "in_scope"):
                    vals = it.get(field)
                    if isinstance(vals, (list, tuple)):
                        raw_refs.extend(vals)
                for r in raw_refs:
                    m = re.search(r"github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)", str(r))
                    if m:
                        slug = m.group(1).removesuffix(".git").rstrip(".")
                        owner, name = slug.split("/", 1)
                        if (
                            name
                            and owner.lower() not in {"orgs", "users", "topics", "sponsors", "settings", "marketplace"}
                            and slug not in repos
                        ):
                            repos.append(slug)
                for repo in repos:
                    key = repo.lower()
                    if key in by_repo:
                        continue
                    prog = str(it.get("name") or it.get("program") or "")
                    bounty_txt = str(it.get("max_bounty") or it.get("bounty_range") or prog)
                    by_repo[key] = {
                        "repo": repo,
                        "source": "screen_json",
                        "platform": str(it.get("platform", "")),
                        "program": prog,
                        "language": str(it.get("language", "")),
                        "focus": str(it.get("focus") or it.get("summary") or ""),
                        "bounty_usd": parse_bounty_usd(bounty_txt),
                    }
        except Exception as exc:
            print(f"[ceiling_screen] WARN: failed parsing {screen_json}: {exc}", file=sys.stderr)

    for raw in extras:
        repo = raw.strip().removeprefix("https://github.com/").removesuffix(".git").strip("/")
        if "/" in repo and repo.lower() not in by_repo:
            by_repo[repo.lower()] = {
                "repo": repo,
                "source": "extra",
                "platform": "",
                "program": "",
                "language": "",
                "focus": "",
                "bounty_usd": 0,
            }

    return list(by_repo.values())[:max_repos]


def score_repo(entry: dict[str, Any]) -> dict[str, Any]:
    blob = " ".join(
        str(entry.get(k, ""))
        for k in ("repo", "program", "language", "focus", "description", "topics_str", "root_entries_str")
    )
    breakdown: dict[str, int] = {}
    matched_tags: list[str] = []
    for name, cap, rx in SURFACE_RULES:
        hits = sorted({m.lower() for m in rx.findall(blob)})
        if not hits:
            breakdown[name] = 0
            continue
        # Scaled smoothly: 1 hit ~45%, 2 hits ~70%, 3+ hits ~85-100%
        pts = min(cap, int(round(cap * min(1.0, 0.30 + 0.22 * len(hits)))))
        breakdown[name] = pts
        matched_tags.extend(hits[:3])

    b_pts = bounty_points(int(entry.get("bounty_usd", 0)))
    breakdown["bounty"] = b_pts

    act_adj = 0
    if entry.get("archived"):
        act_adj -= 20
    pushed_at = str(entry.get("pushed_at") or "")
    if pushed_at:
        try:
            pdt = dt.datetime.fromisoformat(pushed_at.replace("Z", "+00:00"))
            age_days = (dt.datetime.now(dt.timezone.utc) - pdt).days
            entry["days_since_push"] = age_days
            if age_days <= 30:
                act_adj += 8
            elif age_days <= 120:
                act_adj += 4
            elif age_days > 365:
                act_adj -= 8
        except Exception:
            pass
    breakdown["activity"] = act_adj

    # Language ceiling nuance for memory-unsafe/server runtimes
    lang_low = str(entry.get("language", "")).lower()
    if any(k in lang_low for k in ("c++", "c/", "rust", "go", "java", "c#")):
        pass  # Already well represented via SURFACE_RULES

    raw_score = sum(breakdown.values())
    score = max(0, min(100, raw_score))
    if score >= 75:
        tier = "S"
    elif score >= 55:
        tier = "A"
    elif score >= 35:
        tier = "B"
    else:
        tier = "C"

    entry["score"] = score
    entry["tier"] = tier
    entry["score_breakdown"] = breakdown
    entry["signals"] = sorted(set(matched_tags))[:8]
    return entry


def render_md(results: list[dict[str, Any]], auth_src: str, rate_rem: int | None) -> str:
    lines = [
        "# Critical Ceiling Shortlist",
        "",
        f"- **Generated**: `{utc_now()}` | **Repos**: `{len(results)}` | **GitHub auth**: `{auth_src}` | **Rate remaining**: `{rate_rem if rate_rem is not None else 'unknown'}`",
        "- **Tiers**: `S` (>=75) | `A` (55-74) | `B` (35-54) | `C` (<35)",
        "",
        "| Rank | Tier | Score | Repo | Lang | Bounty | Stars | Push(d) | GH Status | SECURITY.md | Key Signals |",
        "|---:|:---:|---:|---|---|---:|---:|---:|---|:---:|---|",
    ]
    for idx, r in enumerate(results, start=1):
        bounty = f"${r['bounty_usd']:,}" if r.get("bounty_usd") else "-"
        stars = str(r.get("stars")) if r.get("stars") is not None else "-"
        age = str(r.get("days_since_push")) if r.get("days_since_push") is not None else "-"
        sec_md = "yes" if r.get("has_security_md") else ("?" if r.get("github_status", "").startswith("Unverified") else "no")
        sigs = ", ".join(r.get("signals", [])[:5]) or "-"
        lines.append(
            f"| {idx} | **{r['tier']}** | {r['score']} | `{r['repo']}` | {r.get('language') or '-'} | "
            f"{bounty} | {stars} | {age} | {r.get('github_status', 'ok')} | {sec_md} | `{sigs}` |"
        )
    return "\n".join(lines) + "\n"


def parse_args() -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="Score OSS bounty repos by Critical vulnerability ceiling.")
    ap.add_argument("--targets", type=pathlib.Path, default=ROOT / "tools" / "radar_targets.json")
    ap.add_argument("--screen-json", type=pathlib.Path, default=ROOT / "backlog" / "screen-scope-candidates.json")
    ap.add_argument("--extra", nargs="*", default=[], help="Extra GitHub owner/repo targets.")
    ap.add_argument("--out", type=pathlib.Path, default=ROOT / "backlog" / "ceiling-shortlist.md")
    ap.add_argument("--json-out", type=pathlib.Path, default=ROOT / "backlog" / "ceiling-shortlist.json")
    ap.add_argument("--max-repos", type=int, default=16)
    ap.add_argument("--offline", action="store_true", help="Skip GitHub API calls and score local metadata only.")
    return ap.parse_args()


def main() -> int:
    args = parse_args()
    candidates = load_candidates(args.targets, args.screen_json, args.extra, args.max_repos)
    headers, auth_src = get_gh_headers()
    rate_remaining: int | None = None
    rate_limited = False

    for c in candidates:
        repo = c["repo"]
        if args.offline:
            c["github_status"] = "Unverified (offline)"
            continue
        if rate_limited:
            c["github_status"] = "Unverified (rate_limit)"
            continue

        # Request 1: Repository metadata
        meta, rem, err = gh_get(f"https://api.github.com/repos/{repo}", headers)
        if rem is not None:
            rate_remaining = rem
        if err or not isinstance(meta, dict):
            if err and ("403" in err or "429" in err):
                rate_limited = True
                c["github_status"] = f"Unverified (rate_limit/{err})"
            else:
                c["github_status"] = f"Unverified ({err or 'error'})"
            continue

        c["stars"] = meta.get("stargazers_count")
        c["archived"] = bool(meta.get("archived"))
        c["pushed_at"] = meta.get("pushed_at")
        c["open_issues"] = meta.get("open_issues_count")
        c["description"] = meta.get("description") or ""
        c["topics"] = meta.get("topics") or []
        c["topics_str"] = " ".join(c["topics"])
        if not c.get("language") and meta.get("language"):
            c["language"] = str(meta["language"])
        c["github_status"] = "ok"

        if rate_remaining is not None and rate_remaining <= 2:
            rate_limited = True
            c["root_entries_str"] = ""
            c["has_security_md"] = False
            continue

        # Request 2: Root directory listing (checks SECURITY.md + architectural folders in 1 call)
        contents, rem2, err2 = gh_get(f"https://api.github.com/repos/{repo}/contents/", headers)
        if rem2 is not None:
            rate_remaining = rem2
        if err2 or not isinstance(contents, list):
            if err2 and ("403" in err2 or "429" in err2):
                rate_limited = True
            c["root_entries_str"] = ""
            c["has_security_md"] = False
        else:
            names = [str(it.get("name", "")) for it in contents if isinstance(it, dict)]
            low_names = {n.lower() for n in names}
            c["has_security_md"] = "security.md" in low_names or "security.txt" in low_names
            c["root_entries_str"] = " ".join(n for n in names if n.lower() in ROOT_SIGNAL_NAMES)

        if rate_remaining is not None and rate_remaining <= 1:
            rate_limited = True

    scored = [score_repo(c) for c in candidates]
    # Clean temporary helper strings from JSON output
    for r in scored:
        r.pop("topics_str", None)
        r.pop("root_entries_str", None)
    scored.sort(key=lambda r: (-r["score"], -int(r.get("bounty_usd", 0)), r["repo"].lower()))

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.json_out.parent.mkdir(parents=True, exist_ok=True)
    md = render_md(scored, auth_src, rate_remaining)
    args.out.write_text(md, encoding="utf-8")
    args.json_out.write_text(
        json.dumps(
            {
                "schema_version": "v6.0",
                "generated_utc": utc_now(),
                "auth": auth_src,
                "rate_limit_remaining": rate_remaining,
                "results": scored,
            },
            indent=2,
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )

    print(md)
    print(f"[ceiling_screen] wrote {args.out} and {args.json_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
