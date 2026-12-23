#!/usr/bin/env python3
"""Read-only Fresh-Commit Radar (v2) for frontier 0-day invariant research.

Queries the GitHub REST API (with Atom fallback when rate-limited) for recently
merged commits in configured open-source bounty targets, scores them by
freshness and architectural-boundary / state-machine risk signals, flags
repositories enrolled in anthropics/oss-scanner, and optionally exports a
noise-filtered, diff-level Markdown bundle (--dump-diffs N) ready for parallel
invariant review.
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
import xml.etree.ElementTree as ET
from typing import Any


# Ensure Unicode commit titles render cleanly on Windows GBK consoles.
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")


# High-signal keywords aligned with deep semantic / state-machine / boundary bugs.
RISK_KEYWORDS: list[tuple[str, int, str]] = [
    ("state", 2, r"\bstate(s|ful|machine)?\b"),
    ("sync", 2, r"\bsync(ing|ed|hroniz\w*)?\b"),
    ("rollback/revert", 3, r"\b(rollback|revert|undo|compensat\w*)\b"),
    ("cancel/abort", 3, r"\b(cancel\w*|abort\w*|timeout\w*)\b"),
    ("retry/backoff", 2, r"\b(retry|retries|retrying|backoff|idempoten\w*)\b"),
    ("cache", 2, r"\b(cache|caching|cached|evict\w*|invalidat\w*)\b"),
    ("parse/decode", 3, r"\b(pars(e|er|ing)|decod(e|er|ing)|deserial\w*|unmarshal\w*)\b"),
    ("serialize", 2, r"\b(serializ\w*|encod(e|er|ing)|marshal\w*|framing)\b"),
    ("overflow/bounds", 3, r"\b(overflow|underflow|wrap|saturat\w*|bound(s|ary)?|truncat\w*|limit\w*)\b"),
    ("lock/race", 3, r"\b(lock(s|ing)?|deadlock|race|atomic|concurren\w*|mutex)\b"),
    ("auth/token", 3, r"\b(auth(n|z|enticat\w*|oriz\w*)?|token\w*|jwt|oauth|oidc|saml|session\w*|sso|pkce|nonce)\b"),
    ("acl/rbac", 3, r"\b(acl|rbac|perm(ission)?s?|role(s)?|policy|policies|tenant\w*|scope(s)?|access)\b"),
    ("redirect/proxy", 3, r"\b(redirect\w*|proxy|proxies|ssrf|forward\w*|origin|cors|csrf|url)\b"),
    ("sandbox/exec", 3, r"\b(sandbox\w*|command|exec\w*|subprocess|script\w*|runner)\b"),
    ("path/archive", 3, r"\b(path|symlink|traversal|archive|extract\w*|unzip|untar|zip|tar|filename|temp)\b"),
    ("verify/crypto", 3, r"\b(verif\w*|validat\w*|sign(ature|ed|ing)?|tls|ssl|cert\w*|crypto\w*|hash|digest|hmac)\b"),
    ("protocol", 2, r"\b(protocol|handshake|capabilit\w*|schema|rpc|grpc|websocket)\b"),
    ("upgrade/migration", 3, r"\b(upgrade|migrat\w*|legacy|fallback|compat\w*|deprecat\w*|backfill)\b"),
    ("refactor", 2, r"\brefactor(s|ed|ing)?\b"),
    ("edge-case/guard", 2, r"\b(edge[\s-]?case|guard|check|assert|invariant|fallback)\b"),
    ("memory/queue", 2, r"\b(memory|oom|buffer|queue|stream\w*|chunk\w*|recurs\w*|depth)\b"),
    ("sql/query", 2, r"\b(sql|query|queries|index|transaction|tx)\b"),
    ("secret/credential", 2, r"\b(secret\w*|cred(ential)?s?|key(chain|ring)?|pass(word|phrase))\b"),
    ("plugin/hook", 2, r"\b(plugin\w*|hook\w*|extension\w*|webhook\w*)\b"),
]

COMPILED_RISK = [(label, weight, re.compile(pattern, re.IGNORECASE)) for label, weight, pattern in RISK_KEYWORDS]

NOISE_PATTERNS: list[tuple[str, int, re.Pattern[str]]] = [
    ("dependabot/deps", -5, re.compile(r"\b(dependabot|renovate|bump\s+\S+\s+from|chore\(deps\)|build\(deps\)|update\s+dependencies)\b", re.IGNORECASE)),
    ("docs/typo", -4, re.compile(r"^(docs(\([^)]*\))?:|update\s+readme|fix\s+typo|typo\b|javadoc|docstring)", re.IGNORECASE)),
    ("test-only", -2, re.compile(r"^(test(\([^)]*\))?:|tests?:)", re.IGNORECASE)),
    ("style/chore", -3, re.compile(r"^(style|chore|format|lint|ci)(\([^)]*\))?:", re.IGNORECASE)),
    ("release-meta", -3, re.compile(r"^(release\s+v?\d|chore\(release\)|prepare\s+release|version\s+bump)", re.IGNORECASE)),
    ("i18n", -3, re.compile(r"\b(translat\w*|i18n|l10n|weblate|crowdin)\b", re.IGNORECASE)),
]

# Deterministic noise-file filters for --dump-diffs.
NOISE_EXTS: set[str] = {
    ".md", ".mdx", ".rst", ".txt",
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".woff", ".woff2", ".ttf",
    ".css", ".scss", ".less",
    ".snap", ".lock", ".po", ".pot",
}
NOISE_BASENAMES: set[str] = {
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
    "go.sum", "cargo.lock", "poetry.lock", "composer.lock",
}
NOISE_PATH_SEGMENTS: set[str] = {
    "test", "tests", "__tests__", "spec", "specs",
    "fixture", "fixtures", "testdata", "mocks", "__mocks__",
    "docs", "doc", "i18n", "locales",
}

MAX_PATCH_LINES_PER_FILE = 120
MAX_PATCH_CHARS_PER_FILE = 6000
MAX_PATCH_CHARS_PER_COMMIT = 18000


def parse_args() -> argparse.Namespace:
    default_config = pathlib.Path(__file__).resolve().parent / "radar_targets.json"
    parser = argparse.ArgumentParser(
        description="Read-only GitHub fresh-commit radar (v2) with optional diff-level bundle output."
    )
    parser.add_argument(
        "--config",
        type=pathlib.Path,
        default=default_config,
        help="Path to target JSON list (default: tools/radar_targets.json).",
    )
    parser.add_argument(
        "--days",
        type=int,
        default=14,
        help="Lookback window in days (default: 14).",
    )
    parser.add_argument(
        "--per-repo",
        type=int,
        default=15,
        help="Maximum commits to fetch per repository (default: 15, max: 100).",
    )
    parser.add_argument(
        "--top",
        type=int,
        default=25,
        help="Maximum ranked commits to display in the summary table (default: 25).",
    )
    parser.add_argument(
        "--platform",
        type=str,
        default=None,
        help="Optional case-insensitive substring filter on platform (e.g. Bugcrowd).",
    )
    parser.add_argument(
        "--repo",
        type=str,
        default=None,
        help="Optional case-insensitive substring filter on owner/repo.",
    )
    parser.add_argument(
        "--details",
        type=int,
        default=0,
        help="Optional: fetch changed file paths for the top N scored commits (uses extra API quota).",
    )
    parser.add_argument(
        "--dump-diffs",
        type=int,
        default=0,
        help="Fetch and pack noise-filtered logic diffs for up to N top commits into a Markdown bundle.",
    )
    parser.add_argument(
        "--diffs-out",
        type=pathlib.Path,
        default=None,
        help="Output path for the diff bundle (default: sibling of --out or backlog/radar-diffs-latest.md).",
    )
    parser.add_argument(
        "--include-oss-scanner-diffs",
        action="store_true",
        help="When dumping diffs, also include commits older than 7 days from oss-scanner-enrolled repos.",
    )
    parser.add_argument(
        "--out",
        type=pathlib.Path,
        default=None,
        help="Optional path to write the Markdown report (UTF-8).",
    )
    parser.add_argument(
        "--include-disabled",
        action="store_true",
        help="Also scan targets marked with enabled=false.",
    )
    parser.add_argument(
        "--skip-oss-scanner",
        action="store_true",
        help="Skip the single GitHub API check against anthropics/oss-scanner/projects.",
    )
    return parser.parse_args()


def get_auth_headers() -> tuple[dict[str, str], str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "zero-day-fresh-commit-radar",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token.strip()}"
        return headers, "env TOKEN"

    try:
        proc = subprocess.run(
            ["gh", "auth", "token"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        gh_token = proc.stdout.strip()
        if proc.returncode == 0 and gh_token:
            headers["Authorization"] = f"Bearer {gh_token}"
            return headers, "gh CLI"
    except Exception:
        pass

    return headers, "未认证（60 req/hr）"


def fetch_commits_via_atom(repo: str, since_dt: dt.datetime, per_repo: int, timeout: int = 20) -> list[dict[str, Any]]:
    atom_url = f"https://github.com/{repo}/commits.atom"
    req = urllib.request.Request(
        atom_url,
        headers={"User-Agent": "zero-day-fresh-commit-radar", "Accept": "application/atom+xml"},
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        xml_bytes = resp.read()

    root = ET.fromstring(xml_bytes)
    ns = {"a": "http://www.w3.org/2005/Atom"}
    results: list[dict[str, Any]] = []
    for entry in root.findall("a:entry", ns):
        entry_id = (entry.findtext("a:id", default="", namespaces=ns) or "").strip()
        sha = entry_id.rsplit("/", 1)[-1] if "/" in entry_id else ""
        title = (entry.findtext("a:title", default="", namespaces=ns) or "").strip()
        updated = (entry.findtext("a:updated", default="", namespaces=ns) or "").strip()
        link_el = entry.find("a:link", ns)
        html_url = link_el.attrib.get("href", f"https://github.com/{repo}/commit/{sha}") if link_el is not None else f"https://github.com/{repo}/commit/{sha}"

        if updated:
            try:
                commit_dt = parse_iso_utc(updated)
                if commit_dt < since_dt:
                    continue
            except Exception:
                pass

        results.append(
            {
                "sha": sha,
                "html_url": html_url,
                "commit": {
                    "message": title,
                    "committer": {"date": updated},
                },
            }
        )
        if len(results) >= per_repo:
            break
    return results


def fetch_json(url: str, headers: dict[str, str], timeout: int = 20) -> tuple[Any, dict[str, str]]:
    req = urllib.request.Request(url, headers=headers, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", errors="replace")
        resp_headers = {k.lower(): v for k, v in resp.headers.items()}
        return json.loads(raw), resp_headers


def fetch_oss_scanner_projects(
    headers: dict[str, str], timeout: int = 20
) -> tuple[dict[str, str] | None, str, dict[str, str]]:
    """Fetch enrolled project directory names from anthropics/oss-scanner."""
    url = "https://api.github.com/repos/anthropics/oss-scanner/contents/projects"
    try:
        payload, resp_headers = fetch_json(url, headers, timeout=timeout)
        if not isinstance(payload, list):
            return None, "unavailable (unexpected payload)", resp_headers

        project_map: dict[str, str] = {}
        count = 0
        for item in payload:
            if not isinstance(item, dict) or item.get("type") != "dir":
                continue
            name = str(item.get("name", "")).strip()
            if not name:
                continue
            count += 1
            lower_name = name.lower()
            project_map[lower_name] = name
            project_map[lower_name.replace("_", "-")] = name

        return project_map, f"已同步 {count} 个已接入项目", resp_headers
    except Exception as e:
        return None, f"unavailable ({type(e).__name__})", {}


def match_oss_scanner(entry: dict[str, Any], project_map: dict[str, str] | None) -> str | None:
    if project_map is None:
        return None
    override = str(entry.get("oss_scanner_name", "")).strip()
    if override:
        key = override.lower()
        return project_map.get(key) or project_map.get(key.replace("_", "-"))
    repo = entry["repo"]
    owner, short = (repo.split("/", 1)[0].lower(), repo.split("/", 1)[1].lower()) if "/" in repo else ("", repo.lower())
    candidates = [short, short.replace("_", "-")]
    if owner:
        candidates.extend([
            f"{owner}-{short}",
            f"{owner}-{short}".replace("_", "-"),
            f"{owner}_{short}",
            f"{owner}_{short}".replace("_", "-"),
        ])
    for cand in candidates:
        if cand in project_map:
            return project_map[cand]
    return None


def parse_iso_utc(value: str) -> dt.datetime:
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    parsed = dt.datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc)


def sanitize_md_cell(text: str, max_len: int = 88) -> str:
    cleaned = " ".join(text.replace("|", "\\|").split())
    if len(cleaned) > max_len:
        cleaned = cleaned[: max_len - 1].rstrip() + "…"
    return cleaned


def is_noise_file(file_obj: dict[str, Any]) -> bool:
    """Return True if a changed file is docs/assets/lockfiles/tests/empty patch."""
    filename = str(file_obj.get("filename", "")).strip()
    if not filename:
        return True
    if not file_obj.get("patch"):
        return True

    lower = filename.replace("\\", "/").lower()
    basename = lower.rsplit("/", 1)[-1]
    if basename in NOISE_BASENAMES:
        return True

    suffix = pathlib.PurePosixPath(basename).suffix
    if suffix in NOISE_EXTS:
        return True

    if basename.endswith("_test.go") or ".test." in basename or ".spec." in basename:
        return True

    parts = lower.split("/")[:-1]
    if any(seg in NOISE_PATH_SEGMENTS for seg in parts):
        return True

    return False


def truncate_patch(patch: str, max_lines: int = MAX_PATCH_LINES_PER_FILE, max_chars: int = MAX_PATCH_CHARS_PER_FILE) -> tuple[str, bool]:
    lines = patch.splitlines()
    truncated = False
    if len(lines) > max_lines:
        lines = lines[:max_lines]
        truncated = True
    text = "\n".join(lines)
    if len(text) > max_chars:
        text = text[:max_chars].rstrip()
        truncated = True
    if truncated:
        text += "\n... (patch truncated)"
    return text, truncated


def score_commit(message: str, age_days: float) -> tuple[int, list[str]]:
    first_line = message.splitlines()[0] if message else ""
    body_text = message[:800] if message else ""
    signals: list[str] = []
    score = 0

    if age_days <= 3.0:
        score += 3
        signals.append("fresh<=3d")
    elif age_days <= 7.0:
        score += 2
        signals.append("fresh<=7d")
    elif age_days <= 14.0:
        score += 1
        signals.append("fresh<=14d")

    matched_kw_weight = 0
    matched_labels: list[str] = []
    for label, weight, regex in COMPILED_RISK:
        if regex.search(first_line):
            matched_kw_weight += weight
            matched_labels.append(label)
        elif regex.search(body_text):
            matched_kw_weight += max(1, weight - 1)
            matched_labels.append(f"{label}*")

    score += min(matched_kw_weight, 14)
    signals.extend(matched_labels[:5])

    for label, penalty, regex in NOISE_PATTERNS:
        if regex.search(first_line):
            score += penalty
            signals.append(label)

    if re.match(r"^Merge pull request #\d+", first_line) and len(matched_labels) == 0:
        score -= 1

    return score, signals


def render_markdown(
    *,
    now_utc: dt.datetime,
    days: int,
    auth_source: str,
    rate_remaining: str,
    oss_scanner_status: str,
    oss_scanner_loaded: bool,
    repo_summaries: list[dict[str, Any]],
    ranked_commits: list[dict[str, Any]],
    top_n: int,
    diffs_out_path: pathlib.Path | None = None,
    diffs_count: int = 0,
) -> str:
    since_str = (now_utc - dt.timedelta(days=days)).strftime("%Y-%m-%d")
    lines: list[str] = [
        "# Fresh-Commit 雷达报告 (v2)",
        "",
        f"- **扫描时间（UTC）**：`{now_utc.strftime('%Y-%m-%d %H:%M:%S')}`",
        f"- **时间窗口**：最近 `{days}` 天（自 `{since_str}` 起）",
        f"- **GitHub 认证**：`{auth_source}` ｜ 剩余额度：`{rate_remaining}`",
        f"- **OSS Scanner 避坑库**：{oss_scanner_status}",
        f"- **命中仓库数**：`{len(repo_summaries)}` ｜ 抓取提交总数：`{sum(r['count'] for r in repo_summaries)}`",
    ]
    if diffs_out_path is not None:
        lines.append(f"- **精简后端 Diff 包**：`{diffs_out_path}`（共 `{diffs_count}` 个提交）")

    lines.extend(
        [
            "",
            "## 一、高信号新鲜提交榜单（Top " + str(min(top_n, len(ranked_commits))) + "）",
            "",
            "> 评分说明：`fresh<=3d(+3) / <=7d(+2) / <=14d(+1)` + 边界/状态机/回滚/解析/鉴权/重构关键词（上限 +14，带 `*` 表示命中正文而非标题）- 依赖/文档/纯测试噪声。若仓库标注 `⚠️OSS-S`，表示已接入 `anthropics/oss-scanner`（提示老代码撞车风险高、仅宜看 `<=7d` 新提交或跨仓边界）。点击 SHA 直达 GitHub diff。",
            "",
        ]
    )

    display = ranked_commits[:top_n]
    if not display:
        lines.append("_当前时间窗口内未抓取到可排序的新提交。_")
    else:
        lines.extend(
            [
                "| 分数 | 日期 (天前) | 仓库 | SHA | 提交标题 | 风险信号 |",
                "|---:|---:|---|---|---|---|",
            ]
        )
        for item in display:
            sha_link = f"[`{item['short_sha']}`]({item['url']})"
            sig_text = ", ".join(item["signals"]) if item["signals"] else "-"
            repo_cell = f"`{item['repo']}` ⚠️OSS-S" if item.get("oss_scanner_match") else f"`{item['repo']}`"
            lines.append(
                f"| **{item['score']}** | {item['date']} ({item['age_days']:.1f}d) | {repo_cell} | {sha_link} | {sanitize_md_cell(item['title'])} | `{sanitize_md_cell(sig_text, 48)}` |"
            )

        detailed = [item for item in display if item.get("files")]
        if detailed:
            lines.extend(["", "### 附：Top 提交改动文件明细", ""])
            for item in detailed:
                files_preview = ", ".join(f"`{f}`" for f in item["files"][:12])
                more = f" 等共 {len(item['files'])} 个文件" if len(item["files"]) > 12 else ""
                lines.append(f"- **`{item['repo']}` [`{item['short_sha']}`]({item['url']})**：{files_preview}{more}")

    lines.extend(
        [
            "",
            "## 二、仓库活跃度与状态汇总",
            "",
            "| 仓库 | 平台 | 语言 | 新提交数 | OSS Scanner | 状态 |",
            "|---|---|---|---:|---|---|",
        ]
    )
    for r in repo_summaries:
        matched = r.get("oss_scanner_match")
        if matched:
            oss_cell = f"[⚠️ 已接入](https://github.com/anthropics/oss-scanner/tree/main/projects/{matched})"
        elif oss_scanner_loaded:
            oss_cell = "✅ 未接入"
        else:
            oss_cell = "-"
        lines.append(
            f"| `{r['repo']}` | {r['platform']} | {r.get('language', '-')} | {r['count']} | {oss_cell} | {r['status']} |"
        )

    lines.extend(
        [
            "",
            "## 三、建议研究动作",
            "",
            "1. 优先从 **`✅ 未接入`** `oss-scanner` 的仓库里挑选 **涉及状态机 / 跨层校验 / 回滚 / 协议变更 / 非安全重构** 的 1–2 个新鲜提交；若选中 **`⚠️ 已接入`** 目标，只看 `<= 7d` 新提交或跨仓边界。",
            "2. 对照 `backlog/radar-diffs-latest.md` 写 5 行威胁边界与核心不变量，直接找证明断裂点与跨层 Permission Drift。",
            "3. 先查 Issues / PRs 确认无 prior art，再在本地拉起最小单测证实（正向断言 + 负向对照 + 最小补丁回归）。",
            "",
        ]
    )
    return "\n".join(lines)


def collect_diff_bundle(
    *,
    ranked_commits: list[dict[str, Any]],
    limit: int,
    headers: dict[str, str],
    include_oss_scanner_diffs: bool,
    rate_remaining: str,
) -> tuple[list[dict[str, Any]], int, str]:
    """Fetch detail diffs for up to `limit` commits retaining substantive logic files."""
    if limit <= 0:
        return [], 0, rate_remaining

    candidates = [
        c for c in ranked_commits
        if include_oss_scanner_diffs or (not c.get("oss_scanner_match")) or c["age_days"] <= 7.0
    ]
    # Preserve score order; non-oss-scanner commits are naturally prioritized when equal.
    max_fetches = max(limit * 3, 15)
    fetches = 0
    bundle: list[dict[str, Any]] = []

    for item in candidates:
        if len(bundle) >= limit or fetches >= max_fetches:
            break
        fetches += 1
        detail_url = f"https://api.github.com/repos/{item['repo']}/commits/{item['sha']}"
        try:
            detail, resp_headers = fetch_json(detail_url, headers)
            if "x-ratelimit-remaining" in resp_headers:
                rate_remaining = resp_headers["x-ratelimit-remaining"]
        except Exception as e:
            print(f"WARN: detail fetch failed for {item['repo']}@{item['short_sha']}: {type(e).__name__}", file=sys.stderr)
            continue

        all_files = detail.get("files") or []
        if not isinstance(all_files, list):
            continue

        kept_files: list[dict[str, Any]] = []
        filtered_count = 0
        commit_chars = 0
        commit_truncated = False

        for f in all_files:
            if not isinstance(f, dict) or is_noise_file(f):
                filtered_count += 1
                continue
            raw_patch = str(f.get("patch", ""))
            patch_text, file_truncated = truncate_patch(raw_patch)
            if commit_chars >= MAX_PATCH_CHARS_PER_COMMIT:
                commit_truncated = True
                filtered_count += 1
                continue
            remaining_budget = MAX_PATCH_CHARS_PER_COMMIT - commit_chars
            if len(patch_text) > remaining_budget:
                patch_text = patch_text[:remaining_budget].rstrip() + "\n... (commit diff budget reached)"
                commit_truncated = True
            commit_chars += len(patch_text)
            kept_files.append(
                {
                    "filename": f.get("filename", ""),
                    "status": f.get("status", "modified"),
                    "additions": f.get("additions", 0),
                    "deletions": f.get("deletions", 0),
                    "patch": patch_text,
                    "truncated": file_truncated,
                }
            )

        if not kept_files:
            continue

        bundle.append(
            {
                **item,
                "kept_files": kept_files,
                "filtered_count": filtered_count,
                "total_files": len(all_files),
                "commit_truncated": commit_truncated,
            }
        )

    return bundle, fetches, rate_remaining


def render_diff_bundle(
    *,
    now_utc: dt.datetime,
    days: int,
    bundle: list[dict[str, Any]],
    fetches: int,
    include_oss_scanner_diffs: bool,
) -> str:
    policy = "含全部仓库（`--include-oss-scanner-diffs`）" if include_oss_scanner_diffs else "优先非 `oss-scanner` 仓库（已接入仓仅含 `<=7d` 提交）"
    lines: list[str] = [
        "# Fresh-Commit 精简后端 Diff 包 (v2)",
        "",
        f"- **生成时间（UTC）**：`{now_utc.strftime('%Y-%m-%d %H:%M:%S')}`",
        f"- **时间窗口**：最近 `{days}` 天",
        f"- **筛选策略**：{policy}",
        f"- **收录提交**：`{len(bundle)}`（共拉取 `{fetches}` 次提交详情）",
        f"- **去噪规则**：已过滤文档/静态资源/锁文件/单测/fixture/i18n 与空 patch；单文件上限 `{MAX_PATCH_LINES_PER_FILE}` 行 / `{MAX_PATCH_CHARS_PER_FILE}` 字符，单提交上限 `{MAX_PATCH_CHARS_PER_COMMIT}` 字符。",
        "",
    ]
    if not bundle:
        lines.append("_未命中包含有效后端逻辑 diff 的提交。_")
        return "\n".join(lines) + "\n"

    for idx, item in enumerate(bundle, start=1):
        oss_badge = f" ⚠️OSS-S (`{item['oss_scanner_match']}`)" if item.get("oss_scanner_match") else " ✅未接入 OSS-S"
        sig_text = ", ".join(item["signals"]) if item["signals"] else "-"
        lines.extend(
            [
                f"---",
                "",
                f"## {idx}. `{item['repo']}` [`{item['short_sha']}`]({item['url']}) — Score **{item['score']}**{oss_badge}",
                "",
                f"- **日期**：{item['date']}（{item['age_days']:.1f}d 前） ｜ **平台**：{item['platform']}",
                f"- **标题**：{item['title']}",
                f"- **风险信号**：`{sig_text}`",
                f"- **文件**：保留 `{len(item['kept_files'])}` / 总计 `{item['total_files']}`（已过滤噪声/超预算 `{item['filtered_count']}`）",
                "",
            ]
        )
        for f in item["kept_files"]:
            lines.extend(
                [
                    f"### `{f['filename']}` ({f['status']}, +{f['additions']}/-{f['deletions']})",
                    "```diff",
                    f["patch"],
                    "```",
                    "",
                ]
            )
    return "\n".join(lines)


def main() -> int:
    args = parse_args()
    if not args.config.exists():
        print(f"ERROR: Config file not found: {args.config}", file=sys.stderr)
        return 1

    targets_raw = json.loads(args.config.read_text(encoding="utf-8"))
    if not isinstance(targets_raw, list):
        print("ERROR: radar_targets.json must be a JSON array.", file=sys.stderr)
        return 1

    targets: list[dict[str, Any]] = []
    for entry in targets_raw:
        if not args.include_disabled and not entry.get("enabled", True):
            continue
        if args.platform and args.platform.lower() not in str(entry.get("platform", "")).lower():
            continue
        if args.repo and args.repo.lower() not in str(entry.get("repo", "")).lower():
            continue
        targets.append(entry)

    if not targets:
        print("No matching targets selected.", file=sys.stderr)
        return 0

    now_utc = dt.datetime.now(dt.timezone.utc)
    since_dt = now_utc - dt.timedelta(days=args.days)
    since_iso = since_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    default_per_repo = max(1, min(args.per_repo, 100))

    headers, auth_source = get_auth_headers()
    rate_remaining = "unknown"
    if args.skip_oss_scanner:
        oss_scanner_map: dict[str, str] | None = None
        oss_scanner_status = "已跳过（`--skip-oss-scanner`）"
    else:
        oss_scanner_map, oss_scanner_status, oss_headers = fetch_oss_scanner_projects(headers)
        if "x-ratelimit-remaining" in oss_headers:
            rate_remaining = oss_headers["x-ratelimit-remaining"]

    repo_summaries: list[dict[str, Any]] = []
    ranked_commits: list[dict[str, Any]] = []

    def append_commits(
        repo: str, platform: str, oss_scanner_match: str | None, commits: list[dict[str, Any]]
    ) -> None:
        for c in commits:
            sha = c.get("sha", "")
            commit_obj = c.get("commit", {}) or {}
            message = commit_obj.get("message", "") or ""
            title = message.splitlines()[0] if message else "(no message)"
            date_str = (commit_obj.get("committer") or commit_obj.get("author") or {}).get("date", "")
            if date_str:
                commit_dt = parse_iso_utc(date_str)
                age_days = max(0.0, (now_utc - commit_dt).total_seconds() / 86400.0)
                short_date = commit_dt.strftime("%Y-%m-%d")
            else:
                age_days = float(args.days)
                short_date = "-"

            score, signals = score_commit(message, age_days)
            ranked_commits.append(
                {
                    "score": score,
                    "repo": repo,
                    "platform": platform,
                    "oss_scanner_match": oss_scanner_match,
                    "sha": sha,
                    "short_sha": sha[:8],
                    "url": c.get("html_url", f"https://github.com/{repo}/commit/{sha}"),
                    "title": title,
                    "date": short_date,
                    "age_days": age_days,
                    "signals": signals,
                }
            )

    for entry in targets:
        repo = entry["repo"]
        platform = entry.get("platform", "-")
        language = entry.get("language", "-")
        oss_match = match_oss_scanner(entry, oss_scanner_map)
        entry_per_repo = max(1, min(int(entry.get("per_repo", default_per_repo)), 100))
        query = urllib.parse.urlencode({"since": since_iso, "per_page": entry_per_repo})
        url = f"https://api.github.com/repos/{repo}/commits?{query}"

        try:
            commits, resp_headers = fetch_json(url, headers)
            if "x-ratelimit-remaining" in resp_headers:
                rate_remaining = resp_headers["x-ratelimit-remaining"]
            if not isinstance(commits, list):
                repo_summaries.append(
                    {
                        "repo": repo,
                        "platform": platform,
                        "language": language,
                        "count": 0,
                        "oss_scanner_match": oss_match,
                        "status": "unexpected payload",
                    }
                )
                continue

            repo_summaries.append(
                {
                    "repo": repo,
                    "platform": platform,
                    "language": language,
                    "count": len(commits),
                    "oss_scanner_match": oss_match,
                    "status": "ok",
                }
            )
            append_commits(repo, platform, oss_match, commits)
        except urllib.error.HTTPError as e:
            if e.headers and "x-ratelimit-remaining" in e.headers:
                rate_remaining = e.headers.get("x-ratelimit-remaining", rate_remaining)
            if e.code == 404:
                repo_summaries.append(
                    {
                        "repo": repo,
                        "platform": platform,
                        "language": language,
                        "count": 0,
                        "oss_scanner_match": oss_match,
                        "status": "ERROR 404 (not found / renamed)",
                    }
                )
            elif e.code in (403, 429):
                try:
                    atom_commits = fetch_commits_via_atom(repo, since_dt, entry_per_repo)
                    repo_summaries.append(
                        {
                            "repo": repo,
                            "platform": platform,
                            "language": language,
                            "count": len(atom_commits),
                            "oss_scanner_match": oss_match,
                            "status": "ok (atom fallback)",
                        }
                    )
                    append_commits(repo, platform, oss_match, atom_commits)
                except Exception as atom_err:
                    repo_summaries.append(
                        {
                            "repo": repo,
                            "platform": platform,
                            "language": language,
                            "count": 0,
                            "oss_scanner_match": oss_match,
                            "status": f"ERROR {e.code} (rate limited; atom fallback failed: {type(atom_err).__name__})",
                        }
                    )
            else:
                repo_summaries.append(
                    {
                        "repo": repo,
                        "platform": platform,
                        "language": language,
                        "count": 0,
                        "oss_scanner_match": oss_match,
                        "status": f"ERROR HTTP {e.code}",
                    }
                )
        except Exception as e:
            repo_summaries.append(
                {
                    "repo": repo,
                    "platform": platform,
                    "language": language,
                    "count": 0,
                    "oss_scanner_match": oss_match,
                    "status": f"ERROR {type(e).__name__}: {e}",
                }
            )

    ranked_commits.sort(
        key=lambda x: (x["score"], not bool(x.get("oss_scanner_match")), -x["age_days"]),
        reverse=True,
    )

    # Optional per-commit file lookup (strictly bounded by --details N)
    if args.details > 0:
        for item in ranked_commits[: args.details]:
            detail_url = f"https://api.github.com/repos/{item['repo']}/commits/{item['sha']}"
            try:
                detail, resp_headers = fetch_json(detail_url, headers)
                if "x-ratelimit-remaining" in resp_headers:
                    rate_remaining = resp_headers["x-ratelimit-remaining"]
                files = [f.get("filename", "") for f in detail.get("files", []) if f.get("filename")]
                item["files"] = files
            except Exception as e:
                item["files"] = [f"(detail fetch failed: {type(e).__name__})"]

    # Optional diff-level bundle (--dump-diffs N)
    diffs_out_path: pathlib.Path | None = None
    diffs_count = 0
    if args.dump_diffs > 0:
        if args.diffs_out is not None:
            diffs_out_path = args.diffs_out
        elif args.out is not None:
            diffs_out_path = args.out.parent / "radar-diffs-latest.md"
        else:
            repo_root = pathlib.Path(__file__).resolve().parent.parent
            diffs_out_path = repo_root / "backlog" / "radar-diffs-latest.md"

        bundle, fetches, rate_remaining = collect_diff_bundle(
            ranked_commits=ranked_commits,
            limit=args.dump_diffs,
            headers=headers,
            include_oss_scanner_diffs=args.include_oss_scanner_diffs,
            rate_remaining=rate_remaining,
        )
        diffs_count = len(bundle)
        diff_report = render_diff_bundle(
            now_utc=now_utc,
            days=args.days,
            bundle=bundle,
            fetches=fetches,
            include_oss_scanner_diffs=args.include_oss_scanner_diffs,
        )
        diffs_out_path.parent.mkdir(parents=True, exist_ok=True)
        diffs_out_path.write_text(diff_report, encoding="utf-8")

    report = render_markdown(
        now_utc=now_utc,
        days=args.days,
        auth_source=auth_source,
        rate_remaining=rate_remaining,
        oss_scanner_status=oss_scanner_status,
        oss_scanner_loaded=oss_scanner_map is not None,
        repo_summaries=repo_summaries,
        ranked_commits=ranked_commits,
        top_n=args.top,
        diffs_out_path=diffs_out_path,
        diffs_count=diffs_count,
    )

    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(report, encoding="utf-8")

    print(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
