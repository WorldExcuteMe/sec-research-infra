"""Pre-Audit ROI Funnel, Anti-Collision Gate & Unified Web2/DeFi Target Ledger (v3.0).

Eliminates wasted audit hours and duplicate submissions before cloning or reading code:
1. AuditTargetLedger: tracks all 140+ Web2 repositories & 70+ DeFi protocols already audited,
   reported, submitted, archived, or excluded.
2. PreAuditROIGate (Step 0):
   - Dedup check against AuditTargetLedger
   - SECURITY.md Anti-AI policy & GitHub PVR / bounty channel inspection
   - Open PR / Issue collision scan (30d security fix collisions like Dokploy PR #6025)
   - Dockerfile vs Compose/published image drift check (Ragflow drift protection)
"""
from __future__ import annotations

import hashlib
import os
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

from sec_research.config import WORKSPACE_ROOT, get_proxy_url
from sec_research.storage.db import ResearchDB, utc_now

DEFAULT_REGISTRY_MD = WORKSPACE_ROOT / "docs" / "selection" / "audited-projects-registry.md"

ANTI_AI_PATTERNS = re.compile(
    r"(?:(?:no|prohibit|ban|forbid|reject|do\s+not\s+(?:submit|accept)|not\s+accepting)\s+(?:\w+\s+){0,2}ai[\s-](?:generated|assisted)|"
    r"ai[\s-]generated\s+(?:reports?|submissions?)\s+(?:are|will\s+be)\s+(?:rejected|ignored|banned|closed)|"
    r"no\s+llm\s+slop|zero[\s-]tolerance\s+for\s+ai)",
    re.IGNORECASE,
)

PVR_PATTERNS = re.compile(
    r"(?:security/advisories/new|private\s+vulnerability\s+reporting|huntr\.com|hackerone\.com|"
    r"bugcrowd\.com|immunefi\.com|intigriti\.com|yeswehack\.com|security@)",
    re.IGNORECASE,
)

PR_COLLISION_RE = re.compile(
    r"\b(?:security|cve|ghsa|advisory|authz|rbac|bypass|escape|symlink|privilege|ssrf|rce|xss|csrf|tenant|saml|oidc)\b",
    re.IGNORECASE,
)


def _canonical_key(target: str, ecosystem: str = "web2") -> str:
    raw = (target or "").strip().lower()
    raw = re.sub(r"^https?://(?:www\.)?github\.com/", "", raw).strip("/")
    raw = re.sub(r"\s*\([^)]*\)\s*$", "", raw).strip()
    raw = re.sub(r"\s*\*closed\*\s*$", "", raw).strip()
    return f"{ecosystem}:{raw}"


class AuditTargetLedger:
    """Persistent Web2 + DeFi deduplication ledger backed by SQLite."""

    def __init__(self, db: ResearchDB | None = None):
        self.db = db or ResearchDB()

    def record(
        self,
        *,
        repo_or_protocol: str,
        ecosystem: str = "web2",
        status: str = "audited_clean",
        highest_cvss: float | None = None,
        findings_summary: str = "",
        exclusion_reason: str = "",
        notes: str = "",
    ) -> dict[str, Any]:
        eco = "defi_evm" if ecosystem.lower() in ("defi", "defi_evm", "evm") else "web2"
        key = _canonical_key(repo_or_protocol, eco)
        tid = f"tgt-{hashlib.sha1(key.encode('utf-8')).hexdigest()[:12]}"
        now = utc_now()
        with self.db.tx() as conn:
            conn.execute(
                """INSERT INTO audit_target_ledger(
                     target_id, ecosystem, repo_or_protocol, canonical_key, status,
                     highest_cvss, findings_summary, exclusion_reason, audited_at, notes
                   ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(canonical_key) DO UPDATE SET
                     status=excluded.status,
                     highest_cvss=COALESCE(excluded.highest_cvss, audit_target_ledger.highest_cvss),
                     findings_summary=CASE WHEN excluded.findings_summary != '' THEN excluded.findings_summary ELSE audit_target_ledger.findings_summary END,
                     exclusion_reason=CASE WHEN excluded.exclusion_reason != '' THEN excluded.exclusion_reason ELSE audit_target_ledger.exclusion_reason END,
                     notes=CASE WHEN excluded.notes != '' THEN excluded.notes ELSE audit_target_ledger.notes END,
                     audited_at=excluded.audited_at""",
                (
                    tid, eco, repo_or_protocol.strip(), key, status,
                    highest_cvss, findings_summary, exclusion_reason, now, notes,
                ),
            )
        return {"target_id": tid, "canonical_key": key, "ecosystem": eco, "status": status}

    def lookup(self, target: str, ecosystem: str | None = None) -> dict[str, Any]:
        ecos = [ecosystem] if ecosystem else ["web2", "defi_evm"]
        with self.db.tx() as conn:
            for eco in ecos:
                norm_eco = "defi_evm" if eco in ("defi", "defi_evm", "evm") else "web2"
                key = _canonical_key(target, norm_eco)
                row = conn.execute(
                    "SELECT * FROM audit_target_ledger WHERE canonical_key = ?", (key,)
                ).fetchone()
                if row:
                    return {"found": True, "entry": dict(row)}
                short_name = key.split(":", 1)[1].split("/")[-1]
                row2 = conn.execute(
                    "SELECT * FROM audit_target_ledger WHERE ecosystem = ? AND (lower(repo_or_protocol) = ? OR canonical_key LIKE ?)",
                    (norm_eco, short_name, f"%/{short_name}"),
                ).fetchone()
                if row2:
                    return {"found": True, "entry": dict(row2)}
        return {"found": False, "entry": None}

    def summary(self) -> dict[str, Any]:
        with self.db.tx() as conn:
            total = int(conn.execute("SELECT COUNT(*) FROM audit_target_ledger").fetchone()[0])
            rows = conn.execute(
                "SELECT ecosystem, status, COUNT(*) AS cnt FROM audit_target_ledger GROUP BY ecosystem, status ORDER BY ecosystem, cnt DESC"
            ).fetchall()
        breakdown: dict[str, dict[str, int]] = {"web2": {}, "defi_evm": {}}
        for r in rows:
            breakdown.setdefault(r["ecosystem"], {})[r["status"]] = int(r["cnt"])
        return {"total": total, "by_ecosystem_status": breakdown}

    def seed_from_registry_markdown(self, md_path: Path | str | None = None) -> dict[str, Any]:
        path = Path(md_path) if md_path else DEFAULT_REGISTRY_MD
        if not path.exists():
            return {"seeded": 0, "total_in_db": self.summary()["total"]}

        text = path.read_text(encoding="utf-8")
        section = ""
        subsection = ""
        seeded = 0

        def _extract_cvss(s: str) -> float | None:
            nums = [float(m) for m in re.findall(r"\b([7-9]\.\d|10\.0)\b", s)]
            return max(nums) if nums else None

        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            if line.startswith("## "):
                section = line
                subsection = ""
                continue
            if line.startswith("### "):
                subsection = line
                continue

            # Web2 Reported bullets (`- `repo/name` — ...` or `repo1 & repo2`)
            if "一、开源 Web2" in section and "### 1." in subsection and line.startswith("- "):
                if "—" in line and " & " in line.split("—", 1)[0]:
                    left, summary_txt = line[2:].split("—", 1)
                    repos = [m.strip("` ") for m in left.split("&")]
                    for r in repos:
                        self.record(
                            repo_or_protocol=r, ecosystem="web2", status="reported_high_med",
                            highest_cvss=_extract_cvss(summary_txt), findings_summary=summary_txt.strip(),
                        )
                        seeded += 1
                    continue
                m = re.match(r"^-\s+`([^`]+)`\s*(?:—\s*(.*))?$", line)
                if m:
                    repo = m.group(1).strip()
                    desc = (m.group(2) or "").strip()
                    low_repo = repo.lower()
                    if low_repo == "tooljet/tooljet":
                        st = "submitted"
                    elif low_repo == "kubesphere/kubesphere":
                        st = "archived"
                    elif _extract_cvss(desc) and _extract_cvss(desc) >= 9.0:
                        st = "reported_critical"
                    else:
                        st = "reported_high_med"
                    self.record(
                        repo_or_protocol=repo, ecosystem="web2", status=st,
                        highest_cvss=_extract_cvss(desc), findings_summary=desc,
                    )
                    seeded += 1
            # Web2 Audited Clean
            elif "一、开源 Web2" in section and "### 2." in subsection and line.startswith("- "):
                for repo in re.findall(r"`([^`]+)`", line):
                    self.record(repo_or_protocol=repo, ecosystem="web2", status="audited_clean")
                    seeded += 1
            # Web2 Excluded
            elif "一、开源 Web2" in section and "### 3." in subsection and not line.startswith("#"):
                for repo in re.findall(r"`([^`]+)`", line):
                    self.record(
                        repo_or_protocol=repo, ecosystem="web2", status="excluded",
                        exclusion_reason="Anti-AI policy / archived / restricted disclosure",
                    )
                    seeded += 1
            # DeFi sections
            elif "二、DeFi" in section and not line.startswith("#"):
                if "### 1." in subsection and line.startswith("- "):
                    st = "archived" if "已归档" in line else "active_watch"
                    body = line.split("：", 1)[-1]
                    for name in [x.strip() for x in body.split(",") if x.strip()]:
                        self.record(repo_or_protocol=name, ecosystem="defi_evm", status=st, notes="Robinhood Chain 4663")
                        seeded += 1
                elif "### 2." in subsection and line.startswith("- "):
                    closed_wave = "closed" in line.lower()
                    body = line.split("：", 1)[-1]
                    for raw_item in [x.strip() for x in body.split(",") if x.strip()]:
                        item_closed = closed_wave or ("closed" in raw_item.lower())
                        clean_name = re.sub(r"\*?\([^)]*\)\*?", "", raw_item).replace("*closed*", "").strip()
                        if clean_name:
                            self.record(
                                repo_or_protocol=clean_name, ecosystem="defi_evm",
                                status="archived" if item_closed else "active_watch",
                                notes="BSC / Global EVM Wave 1",
                            )
                            seeded += 1
                elif "### 3." in subsection and line.startswith("- "):
                    body = line.split("：", 1)[-1]
                    for raw_item in [x.strip() for x in body.split(",") if x.strip()]:
                        clean_name = re.sub(r"`?\[[^\]]+\]`?", "", raw_item)
                        clean_name = re.sub(r"\([^)]*\)", "", clean_name).strip()
                        if not clean_name:
                            continue
                        if "-C0" in raw_item:
                            st = "reported_critical"
                        elif "-H0" in raw_item:
                            st = "reported_high_med"
                        else:
                            st = "audited_clean"
                        self.record(
                            repo_or_protocol=clean_name, ecosystem="defi_evm",
                            status=st, findings_summary=raw_item if st.startswith("reported") else "",
                        )
                        seeded += 1
                elif "### 4." in subsection and not line.startswith("---"):
                    for name in [x.strip() for x in line.split(",") if x.strip()]:
                        self.record(
                            repo_or_protocol=name, ecosystem="defi_evm", status="excluded",
                            exclusion_reason="DeFi skip/excluded dedup list",
                        )
                        seeded += 1

        return {"seeded": seeded, "total_in_db": self.summary()["total"]}


class PreAuditROIGate:
    """Runs Step-0 ROI, policy, collision & image-drift checks before deep single-repo auditing."""

    def __init__(self, db: ResearchDB | None = None):
        self.db = db or ResearchDB()
        self.ledger = AuditTargetLedger(self.db)

    def _inspect_local_repo(self, repo_path: Path) -> dict[str, Any]:
        sec_text = ""
        for rel in ("SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md"):
            p = repo_path / rel
            if p.exists():
                sec_text = p.read_text(encoding="utf-8", errors="replace")
                break

        # Detect Dockerfile vs docker-compose image drift signals
        drift_warnings: list[str] = []
        dockerfiles = list(repo_path.glob("Dockerfile*"))[:4]
        compose_files = list(repo_path.glob("*compose*.y*ml"))[:4]
        if dockerfiles and compose_files:
            for cf in compose_files:
                ctxt = cf.read_text(encoding="utf-8", errors="replace")
                for m in re.finditer(r"image:\s*([^\s#]+)", ctxt):
                    img = m.group(1)
                    if ":latest" in img or ("build:" not in ctxt and "/" in img):
                        drift_warnings.append(
                            f"{cf.name} references prebuilt image `{img}`; verify published digest matches local Dockerfile (ragflow-drift guard)."
                        )
                        break

        # Check recent git commits (30d) for security fixes if .git exists
        recent_sec_commits: list[str] = []
        if (repo_path / ".git").exists():
            try:
                proc = subprocess.run(
                    ["git", "-C", str(repo_path), "log", "--since=30 days ago", "--oneline", "-n", "40"],
                    capture_output=True, text=True, timeout=8, shell=False,
                )
                if proc.returncode == 0:
                    for ln in proc.stdout.splitlines():
                        if PR_COLLISION_RE.search(ln):
                            recent_sec_commits.append(ln.strip())
            except Exception:
                pass

        return {
            "security_md_text": sec_text,
            "drift_warnings": drift_warnings,
            "recent_sec_commits": recent_sec_commits[:8],
        }

    def _fetch_online_signals(self, target: str) -> dict[str, Any]:
        if "/" not in target:
            return {}
        owner, repo = target.strip().split("/", 1)
        repo = repo.split("/")[0]
        proxy = get_proxy_url()
        client_kwargs: dict[str, Any] = {"timeout": 10.0, "follow_redirects": True}
        if proxy:
            client_kwargs["proxy"] = proxy
        token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or ""
        headers = {"Accept": "application/vnd.github+json", "User-Agent": "sec-research-infra/3.0"}
        if token:
            headers["Authorization"] = f"Bearer {token}"

        sec_text = ""
        open_prs: list[dict[str, str]] = []
        pvr_enabled: bool | None = None
        archived = False
        pushed_at = ""
        adv_count: int | None = None
        try:
            with httpx.Client(**client_kwargs) as client:
                r_meta = client.get(f"https://api.github.com/repos/{owner}/{repo}", headers=headers)
                if r_meta.status_code == 200:
                    meta = r_meta.json()
                    archived = bool(meta.get("archived", False))
                    pushed_at = str(meta.get("pushed_at", "") or "")
                    sec_an = meta.get("security_and_analysis") or {}
                    if isinstance(sec_an, dict) and "private_vulnerability_reporting" in sec_an:
                        pvr_enabled = sec_an["private_vulnerability_reporting"].get("status") == "enabled"
                r_adv = client.get(
                    f"https://api.github.com/repos/{owner}/{repo}/security-advisories?per_page=5",
                    headers=headers,
                )
                if r_adv.status_code == 200 and isinstance(r_adv.json(), list):
                    adv_count = len(r_adv.json())
                for cand in (
                    f"https://raw.githubusercontent.com/{owner}/{repo}/HEAD/SECURITY.md",
                    f"https://raw.githubusercontent.com/{owner}/{repo}/HEAD/.github/SECURITY.md",
                ):
                    r_sec = client.get(cand, headers={"User-Agent": "sec-research-infra/3.0"})
                    if r_sec.status_code == 200 and r_sec.text.strip():
                        sec_text = r_sec.text
                        break
                r_prs = client.get(
                    f"https://api.github.com/repos/{owner}/{repo}/pulls?state=open&per_page=25",
                    headers=headers,
                )
                if r_prs.status_code == 200:
                    open_prs = [
                        {"number": str(pr.get("number", "")), "title": pr.get("title", "")}
                        for pr in r_prs.json()
                    ]
        except Exception:
            pass
        return {
            "security_md_text": sec_text,
            "open_prs": open_prs,
            "pvr_enabled": pvr_enabled,
            "archived": archived,
            "pushed_at": pushed_at,
            "published_advisories_count": adv_count,
        }

    def evaluate(
        self,
        target: str,
        *,
        ecosystem: str = "web2",
        repo_path: str | Path | None = None,
        security_md_text: str | None = None,
        open_prs: list[dict[str, Any]] | None = None,
        check_online: bool = False,
        archived: bool | None = None,
        pushed_at: str | None = None,
    ) -> dict[str, Any]:
        warnings: list[str] = []
        blockers: list[str] = []
        score = 80

        # Check 1: Dedup Ledger
        dedup = self.ledger.lookup(target, ecosystem=ecosystem)
        if dedup["found"]:
            entry = dedup["entry"]
            st = entry["status"]
            if st == "excluded":
                return {
                    "target": target,
                    "verdict": "SKIP_POLICY_OR_LOW_ROI",
                    "roi_score": 0,
                    "dedup_hit": entry,
                    "blockers": [f"Target is excluded in ledger: {entry.get('exclusion_reason') or st}"],
                    "warnings": [],
                }
            if st in ("audited_clean", "reported_critical", "submitted", "archived"):
                return {
                    "target": target,
                    "verdict": "SKIP_ALREADY_AUDITED",
                    "roi_score": 5,
                    "dedup_hit": entry,
                    "blockers": [f"Target already recorded in ledger with status `{st}`."],
                    "warnings": [],
                }
            warnings.append(f"Target present in ledger as `{st}`; avoid duplicate findings.")
            score -= 15

        local_info = self._inspect_local_repo(Path(repo_path)) if repo_path else {}
        online_info = self._fetch_online_signals(target) if check_online else {}

        is_archived = archived if archived is not None else bool(online_info.get("archived", False))
        if is_archived:
            return {
                "target": target,
                "verdict": "SKIP_POLICY_OR_LOW_ROI",
                "roi_score": 0,
                "dedup_hit": dedup.get("entry"),
                "archived": True,
                "blockers": ["Repository is archived on GitHub."],
                "warnings": warnings,
            }

        pushed_str = pushed_at if pushed_at is not None else str(online_info.get("pushed_at", "") or "")
        is_stale = False
        if pushed_str:
            try:
                pushed_dt = datetime.fromisoformat(pushed_str.replace("Z", "+00:00"))
                if pushed_dt.tzinfo is None:
                    pushed_dt = pushed_dt.replace(tzinfo=timezone.utc)
                age_days = (datetime.now(timezone.utc) - pushed_dt).days
                if age_days > 180:
                    is_stale = True
                    warnings.append(
                        f"Repository appears stale (last push {age_days} days ago on {pushed_str[:10]}); high risk of unresponsive security inbox."
                    )
                    score -= 35
            except ValueError:
                pass

        sec_md = security_md_text if security_md_text is not None else (
            local_info.get("security_md_text") or online_info.get("security_md_text") or ""
        )
        prs = open_prs if open_prs is not None else online_info.get("open_prs", [])

        # Check 2: Anti-AI Policy & PVR Availability
        anti_ai_hit = bool(ANTI_AI_PATTERNS.search(sec_md)) if sec_md else False
        has_pvr_or_bounty = bool(PVR_PATTERNS.search(sec_md)) if sec_md else False
        if anti_ai_hit:
            blockers.append("SECURITY.md contains explicit Anti-AI / no-AI-report policy.")
            return {
                "target": target,
                "verdict": "SKIP_POLICY_OR_LOW_ROI",
                "roi_score": 0,
                "dedup_hit": dedup.get("entry"),
                "anti_ai_policy": True,
                "has_pvr_or_bounty": has_pvr_or_bounty,
                "blockers": blockers,
                "warnings": warnings,
            }
        if sec_md and not has_pvr_or_bounty:
            warnings.append("SECURITY.md found without clear PVR/bounty channel — verify private reporting exists before deep work.")
            score -= 15
        elif has_pvr_or_bounty:
            score += 10

        # Check 3: Open PR Collision
        colliding_prs: list[str] = []
        for pr in prs or []:
            title = str(pr.get("title", ""))
            if PR_COLLISION_RE.search(title):
                colliding_prs.append(f"PR #{pr.get('number', '?')}: {title}")
        if colliding_prs:
            warnings.append(
                f"Active open PRs touch security surfaces ({len(colliding_prs)} matches) — verify no fix collision before claiming."
            )
            score -= 20

        # Check 4: Dockerfile vs Compose Drift & Recent Security Commits
        drift_warnings = local_info.get("drift_warnings", [])
        if drift_warnings:
            warnings.extend(drift_warnings)
            score -= 10
        if local_info.get("recent_sec_commits"):
            warnings.append(
                f"Recent 30d git commits mention security keywords ({len(local_info['recent_sec_commits'])}); inspect patches for sibling gaps."
            )

        score = max(0, min(100, score))
        if score < 40 and is_stale:
            verdict = "SKIP_POLICY_OR_LOW_ROI"
        elif is_stale or colliding_prs or len(warnings) >= 2:
            verdict = "WARN_VERIFY_COLLISION"
        else:
            verdict = "GO_DEEP_SINGLE_REPO"
        return {
            "target": target,
            "ecosystem": ecosystem,
            "verdict": verdict,
            "roi_score": score,
            "dedup_hit": dedup.get("entry"),
            "archived": is_archived,
            "pushed_at": pushed_str,
            "is_stale": is_stale,
            "published_advisories_count": online_info.get("published_advisories_count"),
            "anti_ai_policy": anti_ai_hit,
            "has_pvr_or_bounty": has_pvr_or_bounty,
            "colliding_prs": colliding_prs,
            "drift_warnings": drift_warnings,
            "recent_sec_commits": local_info.get("recent_sec_commits", []),
            "blockers": blockers,
            "warnings": warnings,
        }
