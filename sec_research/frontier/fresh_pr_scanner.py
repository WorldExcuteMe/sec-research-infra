"""Fresh-PR Zero-Day-Delta Scanner: time-weighted, security-boundary-aware PR & commit triage.

Prioritizes 0-14 day freshly merged PRs and incomplete-fix sibling targets over
saturated legacy code in crowded public repositories. All external git/GitHub
strings are treated strictly as UNTRUSTED_DATA and sanitized before output.
"""
from __future__ import annotations

import json
import re
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from sec_research.security.sanitizer import sanitize_untrusted_text
from sec_research.storage.db import ResearchDB, utc_now

FRESHNESS_TIERS: list[tuple[int, str, float]] = [
    (7, "hot_0_7d", 3.0),
    (14, "fresh_8_14d", 2.2),
    (30, "warm_15_30d", 1.2),
]
STALE_TIER = ("stale_gt_30d", 0.3)

BOUNDARY_RULES: dict[str, tuple[str, ...]] = {
    "authn_sso_oauth": (
        "oauth", "oidc", "saml", "jwt", "jwk", "jwks", "sso", "login", "mfa",
        "webauthn", "totp", "passkey", "kerberos", "ldap", "scim", "session",
        "cookie", "token", "authn", "authenticate", "signature", "x509", "cert",
        "pkce", "introspect", "userinfo", "device_code", "backchannel",
    ),
    "authz_rbac_abac": (
        "rbac", "abac", "acl", "perm", "permission", "role", "policy", "policies",
        "delegate", "delegation", "admin", "tenant", "ownership", "access_control",
        "impersonat", "bypass", "enforce", "allowlist", "denylist", "scope",
        "authorize", "authorization", "entitlement", "object_perm",
    ),
    "flow_state_machine": (
        "flow", "stage", "enroll", "recovery", "invitation", "invite", "bind",
        "challenge", "approval", "state", "transition", "webhook", "callback",
        "redirect", "deeplink", "magic", "prompt", "captcha", "consent",
    ),
    "proxy_ssrf_parser": (
        "proxy", "outpost", "forward", "upstream", "url", "uri", "host", "origin",
        "ssrf", "fetch", "header", "csp", "cors", "csrf", "sanitize", "escape",
        "normalize", "parse", "template", "eval", "exec", "expr", "cel", "xpath",
        "xml", "smuggl", "cache", "middleware",
    ),
    "secrets_redaction_isolation": (
        "secret", "credential", "password", "apikey", "api_key", "mask", "redact",
        "reconcile", "delete", "revoke", "sandbox", "artifact", "upload", "archive",
        "symlink", "traversal", "path", "file", "crypto", "encrypt", "decrypt",
    ),
}

SECURITY_FIX_RE = re.compile(
    r"\b(fix|fixes|fixed|security|harden|hardening|cve-\d{4}-\d+|ghsa-|prevent|restrict|"
    r"block|enforce|sanitize|redact|validate|bypass|leak|reconcile|protect|mitigat|"
    r"check|escape|verify|forbid|deny|disallow|vuln|xss|ssrf|csrf|idor|sqli|rce)\b",
    re.IGNORECASE,
)

NOISE_TITLE_RE = re.compile(
    r"(^(chore\(deps|build\(deps|deps\(|docs(\(|:)|website(\(|:)|i18n|l10n|translat|"
    r"ci(\(|:)|test(\(|:)|style(\(|:)|refactor\(tests|bump |update dependency|crowdin|"
    r"release v?\d|merge pull request #\d+ from .*/dependabot|merge pull request #\d+ from .*/renovate)"
    r"|:\s*bump\s+\S+\s+from\s+|help text|duration format hint|icon maintenance)",
    re.IGNORECASE,
)

NOISE_PATH_FRAGMENTS = (
    "/tests/", "/test/", "__tests__/", "/docs/", "/website/", "/locale/", "/locales/",
    "/translations/", "/.github/", "/storybook/", "/e2e/", "/cypress/",
)
NOISE_PATH_SUFFIXES = (
    "_test.go", "_test.py", ".test.ts", ".test.tsx", ".test.js", ".spec.ts", ".spec.js",
    ".md", ".mdx", ".po", ".pot", ".json.lock", ".lock", "package-lock.json",
    "yarn.lock", "pnpm-lock.yaml", "go.sum", "poetry.lock", "uv.lock", ".snap", ".svg", ".png",
)

HIGH_RISK_PATH_RE = re.compile(
    r"(auth|oauth|oidc|saml|rbac|abac|policy|policies|perm|role|flow|stage|provider|"
    r"proxy|outpost|middleware|session|token|jwt|ldap|scim|tenant|admin|api|views|"
    r"crypto|cert|security|access|webhook|redirect|url|parser|mcp|sandbox|file)",
    re.IGNORECASE,
)

PR_NUM_RE = re.compile(r"\(#(\d+)\)")


def classify_freshness(age_days: float) -> tuple[str, float]:
    """Map commit/PR age in days to a Zero-Day-Delta freshness tier and score multiplier."""
    d = max(0.0, float(age_days))
    for max_days, tier, mult in FRESHNESS_TIERS:
        if d <= max_days:
            return tier, mult
    return STALE_TIER


def _is_noise_path(path: str) -> bool:
    norm = "/" + path.replace("\\", "/").lstrip("/").lower()
    if any(frag in norm for frag in NOISE_PATH_FRAGMENTS):
        return True
    if norm.endswith(NOISE_PATH_SUFFIXES):
        return True
    base = norm.rsplit("/", 1)[-1]
    if base.startswith("test_") and base.endswith(".py"):
        return True
    return False


def _match_boundaries(text: str) -> list[str]:
    low = text.lower()
    matched = []
    for name, kws in BOUNDARY_RULES.items():
        if any(k in low for k in kws):
            matched.append(name)
    return matched


def score_commit_candidate(
    *,
    sha: str,
    title: str,
    committed_at: datetime,
    changed_files: list[str],
    lines_changed: int = 0,
    now: datetime | None = None,
    pr_number: int | None = None,
) -> dict[str, Any]:
    """Score a single commit/PR by freshness decay, security surface, and incomplete-fix signals."""
    ref_now = now or datetime.now(timezone.utc)
    if committed_at.tzinfo is None:
        committed_at = committed_at.replace(tzinfo=timezone.utc)
    age_days = round(max(0.0, (ref_now - committed_at).total_seconds() / 86400.0), 2)
    freshness_tier, freshness_mult = classify_freshness(age_days)

    san_title = sanitize_untrusted_text(title or "")
    clean_title = san_title["clean_text"].strip()
    pi_flagged = bool(san_title["injection_detected"])

    clean_files: list[str] = []
    for f in changed_files:
        sf = sanitize_untrusted_text(f)
        if sf["injection_detected"]:
            pi_flagged = True
        clean_files.append(sf["clean_text"].strip())

    code_files = [f for f in clean_files if f and not _is_noise_path(f)]
    high_risk_files = [f for f in code_files if HIGH_RISK_PATH_RE.search(f)]
    all_noise_files = bool(clean_files) and not code_files
    is_noise_title = bool(NOISE_TITLE_RE.search(clean_title))

    title_boundaries = _match_boundaries(clean_title)
    file_boundaries = _match_boundaries(" ".join(code_files))
    matched_boundaries = sorted(set(title_boundaries) | set(file_boundaries))

    has_sec_fix_kw = bool(SECURITY_FIX_RE.search(clean_title))
    incomplete_fix_hunt = bool(has_sec_fix_kw and (high_risk_files or matched_boundaries) and not all_noise_files)

    base_score = 0.0
    if not all_noise_files and not is_noise_title:
        base_score += 1.0
        base_score += min(3.5, len(matched_boundaries) * 1.1)
        base_score += min(3.0, len(high_risk_files) * 0.6)
        if incomplete_fix_hunt:
            base_score += 2.5
        # Medium-sized logic diffs (20-800 lines) are highest audit ROI; giant refactors slightly penalized
        if 20 <= lines_changed <= 800:
            base_score += 0.8
        elif lines_changed > 2500:
            base_score -= 0.6
    else:
        base_score = 0.1 if (matched_boundaries and not all_noise_files) else 0.0

    priority_score = round(max(0.0, base_score * freshness_mult), 2)

    if pr_number is None:
        m = PR_NUM_RE.search(clean_title)
        if m:
            pr_number = int(m.group(1))

    hints: list[str] = []
    if incomplete_fix_hunt:
        hints.append("INCOMPLETE_FIX_HUNT: Inspect sibling endpoints, alternate auth branches, and unanchored/cached paths adjacent to this fresh fix.")
    if "authn_sso_oauth" in matched_boundaries:
        hints.append("Verify token/audience/issuer/redirect_uri/origin binding and state/PKCE parity across all auth entrypoints.")
    if "authz_rbac_abac" in matched_boundaries:
        hints.append("Build subject x object x operation matrix; check delegated-admin, cross-tenant, and shared ID namespace isolation.")
    if "flow_state_machine" in matched_boundaries:
        hints.append("Model stage preconditions and skip/replay/cross-flow transitions; verify session-bound state cannot be re-entered out of order.")
    if "proxy_ssrf_parser" in matched_boundaries:
        hints.append("Check parser/normalization differentials, redirect hooks, host/origin mismatches, and denylist bypasses.")
    if "secrets_redaction_isolation" in matched_boundaries:
        hints.append("Check post-revocation/post-deletion persistence, masked secret restoration, and unanchored snapshots.")
    if freshness_tier == "stale_gt_30d":
        hints.append("STALE_WARNING: Commit is >30 days old; elevated duplicate risk on public bug bounty repositories.")

    return {
        "sha": sha[:12],
        "full_sha": sha,
        "pr_number": pr_number,
        "committed_at": committed_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "age_days": age_days,
        "freshness_tier": freshness_tier,
        "freshness_multiplier": freshness_mult,
        "priority_score": priority_score,
        "incomplete_fix_hunt": incomplete_fix_hunt,
        "crowded_duplicate_risk": freshness_tier == "stale_gt_30d",
        "is_noise": all_noise_files or is_noise_title,
        "sanitized_title": clean_title,
        "matched_boundaries": matched_boundaries,
        "code_files_count": len(code_files),
        "high_risk_files": high_risk_files[:12],
        "lines_changed": lines_changed,
        "audit_hints": hints,
        "prompt_injection_flagged": pi_flagged,
    }


class FreshPRZeroDayDeltaScanner:
    """Scans local git repos or GitHub repos for high-value 0-14 day security-boundary PRs."""

    def __init__(self, db: ResearchDB | None = None):
        self.db = db

    def scan_local_repo(
        self,
        repo_path: str | Path,
        *,
        since_days: int = 14,
        limit: int = 25,
        min_score: float = 1.0,
        include_noise: bool = False,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        root = Path(repo_path).resolve()
        if not (root / ".git").exists():
            raise ValueError(f"Not a git repository: {root}")

        ref_now = now or datetime.now(timezone.utc)
        since_dt = ref_now - timedelta(days=max(1, int(since_days)))
        since_iso = since_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

        # Resolve repo HEAD & remote name safely
        head_sha = self._git(root, ["rev-parse", "--short=12", "HEAD"]).strip()
        remote_url = ""
        try:
            remote_url = sanitize_untrusted_text(self._git(root, ["remote", "get-url", "origin"]).strip())["clean_text"]
        except Exception:
            remote_url = str(root.name)

        # Single fast git log call with machine-parseable delimiters + numstat
        raw = self._git(
            root,
            [
                "log",
                f"--since={since_iso}",
                "--no-merges",
                "--date=iso-strict",
                "--pretty=format:===COMMIT===%n%H%x1f%cI%x1f%s",
                "--numstat",
            ],
        )

        candidates: list[dict[str, Any]] = []
        blocks = [b for b in raw.split("===COMMIT===\n") if b.strip()]
        for blk in blocks:
            lines = blk.splitlines()
            if not lines:
                continue
            header = lines[0].split("\x1f", 2)
            if len(header) < 3:
                continue
            sha, iso_date, subject = header
            try:
                committed_at = datetime.fromisoformat(iso_date.replace("Z", "+00:00"))
            except ValueError:
                committed_at = ref_now

            changed_files: list[str] = []
            lines_changed = 0
            for stat_line in lines[1:]:
                if not stat_line.strip():
                    continue
                parts = stat_line.split("\t")
                if len(parts) >= 3:
                    add_s, del_s, fpath = parts[0], parts[1], parts[2]
                    if add_s.isdigit():
                        lines_changed += int(add_s)
                    if del_s.isdigit():
                        lines_changed += int(del_s)
                    changed_files.append(fpath)

            scored = score_commit_candidate(
                sha=sha,
                title=subject,
                committed_at=committed_at,
                changed_files=changed_files,
                lines_changed=lines_changed,
                now=ref_now,
            )
            if not include_noise and scored["is_noise"]:
                continue
            if scored["priority_score"] >= min_score:
                candidates.append(scored)

        candidates.sort(key=lambda x: (x["priority_score"], x["incomplete_fix_hunt"], -x["age_days"]), reverse=True)
        top = candidates[: max(1, int(limit))]
        return self._summarize(
            source="local_git",
            target=remote_url or str(root),
            head_sha=head_sha,
            since_days=since_days,
            total_scanned=len(blocks),
            candidates=top,
            all_qualified=len(candidates),
        )

    def scan_github_repo(
        self,
        repo_full_name: str,
        *,
        since_days: int = 14,
        limit: int = 25,
        min_score: float = 1.0,
        include_noise: bool = False,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo_full_name.strip()):
            raise ValueError(f"Invalid GitHub repository identifier: {repo_full_name!r}")

        ref_now = now or datetime.now(timezone.utc)
        since_dt = ref_now - timedelta(days=max(1, int(since_days)))
        since_iso = since_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

        # Pull recent commits via gh CLI (read-only)
        p = subprocess.run(
            ["gh", "api", f"repos/{repo_full_name}/commits?since={since_iso}&per_page=50"],
            capture_output=True, text=True, timeout=25, encoding="utf-8", errors="replace",
        )
        if p.returncode != 0:
            raise RuntimeError(f"gh api failed for {repo_full_name}: {p.stderr.strip()[:300]}")
        commits = json.loads(p.stdout)
        if not isinstance(commits, list):
            commits = []

        # Fetch per-commit files only for non-noise commits (bounded to 30 API calls)
        candidates: list[dict[str, Any]] = []
        detail_budget = 30
        for item in commits:
            sha = item.get("sha", "")
            c_obj = item.get("commit", {}) or {}
            subject = (c_obj.get("message") or "").splitlines()[0] if c_obj.get("message") else ""
            date_s = ((c_obj.get("committer") or {}).get("date")) or ((c_obj.get("author") or {}).get("date")) or utc_now()
            try:
                committed_at = datetime.fromisoformat(date_s.replace("Z", "+00:00"))
            except ValueError:
                committed_at = ref_now

            if not include_noise and NOISE_TITLE_RE.search(subject):
                continue

            changed_files: list[str] = []
            lines_changed = 0
            if detail_budget > 0 and sha:
                detail_budget -= 1
                dp = subprocess.run(
                    ["gh", "api", f"repos/{repo_full_name}/commits/{sha}"],
                    capture_output=True, text=True, timeout=20, encoding="utf-8", errors="replace",
                )
                if dp.returncode == 0:
                    detail = json.loads(dp.stdout)
                    for f in detail.get("files") or []:
                        if f.get("filename"):
                            changed_files.append(str(f["filename"]))
                        lines_changed += int(f.get("changes") or 0)

            scored = score_commit_candidate(
                sha=sha,
                title=subject,
                committed_at=committed_at,
                changed_files=changed_files,
                lines_changed=lines_changed,
                now=ref_now,
            )
            if not include_noise and scored["is_noise"]:
                continue
            if scored["priority_score"] >= min_score:
                candidates.append(scored)

        candidates.sort(key=lambda x: (x["priority_score"], x["incomplete_fix_hunt"], -x["age_days"]), reverse=True)
        top = candidates[: max(1, int(limit))]
        head_sha = (commits[0].get("sha", "")[:12]) if commits else ""
        return self._summarize(
            source="github_api",
            target=repo_full_name,
            head_sha=head_sha,
            since_days=since_days,
            total_scanned=len(commits),
            candidates=top,
            all_qualified=len(candidates),
        )

    def scan(
        self,
        target: str,
        *,
        since_days: int = 14,
        limit: int = 25,
        min_score: float = 1.0,
        include_noise: bool = False,
    ) -> dict[str, Any]:
        """Auto-detect local git repository path vs GitHub `owner/repo` and run Fresh-PR scan."""
        p = Path(target)
        if p.exists() and (p / ".git").exists():
            return self.scan_local_repo(
                p, since_days=since_days, limit=limit, min_score=min_score, include_noise=include_noise
            )
        return self.scan_github_repo(
            target, since_days=since_days, limit=limit, min_score=min_score, include_noise=include_noise
        )

    @staticmethod
    def _git(cwd: Path, args: list[str]) -> str:
        p = subprocess.run(
            ["git", "-C", str(cwd), *args],
            capture_output=True, text=True, timeout=30, encoding="utf-8", errors="replace",
        )
        if p.returncode != 0:
            raise RuntimeError(f"git {' '.join(args)} failed: {p.stderr.strip()[:300]}")
        return p.stdout

    @staticmethod
    def _summarize(
        *,
        source: str,
        target: str,
        head_sha: str,
        since_days: int,
        total_scanned: int,
        candidates: list[dict[str, Any]],
        all_qualified: int,
    ) -> dict[str, Any]:
        tier_counts: dict[str, int] = {}
        incomplete_fix_count = 0
        boundary_counts: dict[str, int] = {}
        for c in candidates:
            tier_counts[c["freshness_tier"]] = tier_counts.get(c["freshness_tier"], 0) + 1
            if c["incomplete_fix_hunt"]:
                incomplete_fix_count += 1
            for b in c["matched_boundaries"]:
                boundary_counts[b] = boundary_counts.get(b, 0) + 1
        return {
            "generated_at": utc_now(),
            "source": source,
            "target": target,
            "head_sha": head_sha,
            "since_days": since_days,
            "total_commits_scanned": total_scanned,
            "qualified_candidates": all_qualified,
            "returned_candidates": len(candidates),
            "incomplete_fix_hunt_targets": incomplete_fix_count,
            "freshness_tier_distribution": tier_counts,
            "boundary_distribution": boundary_counts,
            "candidates": candidates,
        }
