"""Unified Security Intelligence Connector Framework.

Supports:
- P0 Authoritative: NVD CVE 2.0, CISA KEV, FIRST EPSS, OSV, GitHub GHSA, GitHub Patch Commits
- P1 Academic: arXiv (cs.CR/SE/PL/NI/AI/DC), OpenAlex Top Venues (with CCF/CORE metadata)
- Features: incremental cursor checkpointing, deduplication, multi-source preservation,
  conflict detection, raw immutable archiving, retry with backoff, sync logs, alerting.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import time
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx

from sec_research.config import MODULE_DIRS, get_nvd_api_key, get_proxy_url
from sec_research.intel.venues import ARXIV_CATEGORIES, classify_venue, is_security_relevant_paper, score_paper_relevance
from sec_research.storage.db import ResearchDB, sha256_text, utc_now

DEFAULT_SOURCES = [
    {
        "source_id": "nvd_cve",
        "name": "NVD CVE 2.0 API",
        "source_type": "vulnerability_api",
        "endpoint": "https://services.nvd.nist.gov/rest/json/cves/2.0",
        "auth_mode": "env:NVD_API_KEY(optional)",
        "rate_limit_rps": 0.6,
        "sync_frequency": "hourly",
        "data_license": "Public Domain (NIST)",
        "data_version": "2.0",
        "quality_tier": "Authoritative",
        "reliability_score": 0.95,
    },
    {
        "source_id": "cisa_kev",
        "name": "CISA Known Exploited Vulnerabilities",
        "source_type": "kev_catalog",
        "endpoint": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        "auth_mode": "none",
        "rate_limit_rps": 0.5,
        "sync_frequency": "daily",
        "data_license": "Public Domain (CISA)",
        "data_version": "1.0",
        "quality_tier": "Authoritative",
        "reliability_score": 0.98,
    },
    {
        "source_id": "first_epss",
        "name": "FIRST EPSS Probability Feed",
        "source_type": "epss_api",
        "endpoint": "https://api.first.org/data/v1/epss",
        "auth_mode": "none",
        "rate_limit_rps": 2.0,
        "sync_frequency": "daily",
        "data_license": "Public (FIRST)",
        "data_version": "v1",
        "quality_tier": "Authoritative",
        "reliability_score": 0.92,
    },
    {
        "source_id": "osv_vulns",
        "name": "OSV Open Source Vulnerabilities",
        "source_type": "osv_api",
        "endpoint": "https://api.osv.dev/v1/query",
        "auth_mode": "none",
        "rate_limit_rps": 5.0,
        "sync_frequency": "daily",
        "data_license": "CC-BY-4.0",
        "data_version": "v1",
        "quality_tier": "Authoritative",
        "reliability_score": 0.94,
    },
    {
        "source_id": "github_ghsa",
        "name": "GitHub Advisory Database (GHSA)",
        "source_type": "advisory_api",
        "endpoint": "https://api.github.com/advisories",
        "auth_mode": "gh_cli_or_env:GITHUB_TOKEN",
        "rate_limit_rps": 2.0,
        "sync_frequency": "hourly",
        "data_license": "CC-BY-4.0",
        "data_version": "2022-11-28",
        "quality_tier": "Authoritative",
        "reliability_score": 0.95,
    },
    {
        "source_id": "github_patches",
        "name": "GitHub Security Commits & Patch Diffs",
        "source_type": "patch_api",
        "endpoint": "https://api.github.com/repos",
        "auth_mode": "gh_cli_or_env:GITHUB_TOKEN",
        "rate_limit_rps": 2.0,
        "sync_frequency": "daily",
        "data_license": "Upstream Repo License",
        "data_version": "v3",
        "quality_tier": "Authoritative",
        "reliability_score": 0.95,
    },
    {
        "source_id": "arxiv_papers",
        "name": "arXiv Security & SE Preprints",
        "source_type": "academic_preprint",
        "endpoint": "https://export.arxiv.org/api/query",
        "auth_mode": "none",
        "rate_limit_rps": 0.33,
        "sync_frequency": "daily",
        "data_license": "arXiv License",
        "data_version": "Atom-1.0",
        "quality_tier": "Unverified",
        "reliability_score": 0.65,
    },
    {
        "source_id": "top_venues_index",
        "name": "Top Security & SE Venues Index (Crossref)",
        "source_type": "academic_venue_index",
        "endpoint": "https://api.crossref.org/works",
        "auth_mode": "none",
        "rate_limit_rps": 2.0,
        "sync_frequency": "weekly",
        "data_license": "CC0",
        "data_version": "v1",
        "quality_tier": "Peer-reviewed",
        "reliability_score": 0.93,
    },
    {
        "source_id": "openalex_venues",
        "name": "OpenAlex Top Security Venues (S&P/USENIX/CCS/NDSS + Abstracts)",
        "source_type": "academic_venue_index",
        "endpoint": "https://api.openalex.org/works",
        "auth_mode": "none",
        "rate_limit_rps": 3.0,
        "sync_frequency": "weekly",
        "data_license": "CC0",
        "data_version": "v1",
        "quality_tier": "Peer-reviewed",
        "reliability_score": 0.95,
    },
    {
        "source_id": "silent_fixes",
        "name": "OSS Silent Security Fix Radar (GitHub Commits without CVE)",
        "source_type": "silent_fix_radar",
        "endpoint": "https://api.github.com/repos",
        "auth_mode": "gh_cli_or_env:GITHUB_TOKEN",
        "rate_limit_rps": 1.0,
        "sync_frequency": "daily",
        "data_license": "Upstream Repo License",
        "data_version": "v3",
        "quality_tier": "Unverified",
        "reliability_score": 0.78,
    },
]

GH_COMMIT_RE = re.compile(r"https?://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/commit/([0-9a-fA-F]{7,40})")
GH_PULL_RE = re.compile(r"https?://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/pull/(\d+)")
SILENT_FIX_RE = re.compile(r"\b(authz|authorization|authentication|tenant|bypass|sanitize|canonical|traversal|ssrf|xss|csrf|sqli|injection|privilege|smuggl|toctou|race condition|security|escape|idor|bola|redirect|deserializ)\b", re.I)


def _reconstruct_openalex_abstract(inv_idx: dict | None) -> str:
    if not inv_idx or not isinstance(inv_idx, dict):
        return ""
    pos_map: dict[int, str] = {}
    for word, positions in inv_idx.items():
        for pos in positions:
            pos_map[pos] = word
    return " ".join(pos_map[i] for i in sorted(pos_map)) if pos_map else ""

GITHUB_REPO_RE = re.compile(r"https?://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)


def _get_github_token() -> str | None:
    tok = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if tok:
        return tok.strip()
    try:
        res = subprocess.run(["gh", "auth", "token"], capture_output=True, text=True, timeout=5)
        if res.returncode == 0 and res.stdout.strip():
            return res.stdout.strip()
    except Exception:
        pass
    return None


def _http_client(timeout: float = 25.0) -> httpx.Client:
    proxy = get_proxy_url()
    kwargs: dict[str, Any] = {
        "timeout": timeout,
        "follow_redirects": True,
        "headers": {"User-Agent": os.environ.get("SEC_RESEARCH_USER_AGENT", "AI-Security-Research-Infra/2.1 (Authorized Security Research)")},
    }
    if proxy:
        import inspect
        params = inspect.signature(httpx.Client.__init__).parameters
        kwargs["proxy" if "proxy" in params else "proxies"] = proxy
    return httpx.Client(**kwargs)


def _request_with_retry(
    client: httpx.Client,
    method: str,
    url: str,
    retries: int = 3,
    backoff: float = 1.5,
    **kwargs: Any,
) -> httpx.Response:
    last_exc: Exception | None = None
    for attempt in range(retries):
        try:
            resp = client.request(method, url, **kwargs)
            if resp.status_code in (429, 500, 502, 503, 504) and attempt < retries - 1:
                time.sleep(backoff * (2 ** attempt))
                continue
            resp.raise_for_status()
            return resp
        except Exception as exc:
            last_exc = exc
            if attempt < retries - 1:
                time.sleep(backoff * (2 ** attempt))
    raise RuntimeError(f"HTTP {method} {url} failed after {retries} retries: {last_exc}")


class IntelligenceSyncManager:
    """Orchestrates all intelligence connectors with checkpoints, dedup, and conflict tracking."""

    def __init__(self, db: ResearchDB | None = None):
        self.db = db or ResearchDB()
        self.register_default_sources()

    def register_default_sources(self) -> None:
        now = utc_now()
        with self.db.tx() as conn:
            for src in DEFAULT_SOURCES:
                conn.execute(
                    """INSERT INTO data_sources(
                         source_id, name, source_type, endpoint, auth_mode, rate_limit_rps,
                         sync_frequency, data_license, data_version, quality_tier, reliability_score, updated_at
                       ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                       ON CONFLICT(source_id) DO UPDATE SET
                         name=excluded.name, endpoint=excluded.endpoint, quality_tier=excluded.quality_tier,
                         reliability_score=excluded.reliability_score, updated_at=excluded.updated_at""",
                    (
                        src["source_id"], src["name"], src["source_type"], src["endpoint"],
                        src["auth_mode"], src["rate_limit_rps"], src["sync_frequency"],
                        src["data_license"], src["data_version"], src["quality_tier"],
                        src["reliability_score"], now,
                    ),
                )
        # Persist source manifest snapshot
        manifest_path = MODULE_DIRS["data_sources"] / "sources_manifest.json"
        manifest_path.write_text(json.dumps(DEFAULT_SOURCES, indent=2, ensure_ascii=False), encoding="utf-8")

    def list_sources(self) -> list[dict]:
        with self.db.tx() as conn:
            return [dict(r) for r in conn.execute("SELECT * FROM data_sources ORDER BY source_id").fetchall()]

    def _save_raw(self, conn, source_id: str, entity_type: str, external_id: str, payload: Any, source_url: str = "", published_at: str | None = None) -> str:
        raw_dir = MODULE_DIRS["vulnerability_records"] / "raw" / source_id
        if entity_type == "paper":
            raw_dir = MODULE_DIRS["academic_research"] / "raw" / source_id
        elif entity_type == "patch":
            raw_dir = MODULE_DIRS["patch_intelligence"] / "diffs"
        raw_dir.mkdir(parents=True, exist_ok=True)
        text = payload if isinstance(payload, str) else json.dumps(payload, ensure_ascii=False, indent=2)
        digest = sha256_text(text)
        safe_ext = re.sub(r"[^A-Za-z0-9_.-]+", "_", external_id)[:80]
        suffix = ".diff" if entity_type == "patch" else ".json"
        fpath = raw_dir / f"{safe_ext}_{digest[:10]}{suffix}"
        if not fpath.exists():
            fpath.write_text(text, encoding="utf-8")
        raw_id = f"{source_id}:{safe_ext}:{digest[:12]}"
        conn.execute(
            """INSERT OR IGNORE INTO raw_documents(raw_id, source_id, entity_type, external_id, source_url, file_path, sha256, untrusted, published_at, fetched_at)
               VALUES(?, ?, ?, ?, ?, ?, ?, 1, ?, ?)""",
            (raw_id, source_id, entity_type, external_id, source_url, str(fpath), digest, published_at, utc_now()),
        )
        return raw_id

    def _upsert_vuln(
        self,
        conn,
        *,
        source_id: str,
        external_id: str,
        cve_id: str | None,
        ghsa_id: str | None,
        osv_id: str | None,
        title: str,
        summary: str,
        severity: str,
        cvss_score: float | None,
        cvss_vector: str | None = None,
        component: str = "",
        published_at: str | None = None,
        modified_at: str | None = None,
        source_urls: list[str] | None = None,
        cwes: list[str] | None = None,
        packages: list[dict] | None = None,
        is_kev: int = 0,
        kev_due_date: str | None = None,
        status: str = "active",
        raw_id: str | None = None,
    ) -> tuple[str, str, int]:
        """Deduplicate & merge multi-source vulnerability records while preserving conflicts."""
        now = utc_now()
        norm_sev = (severity or "unknown").lower()
        vuln_id = (cve_id or ghsa_id or osv_id or external_id).upper()

        existing = None
        if cve_id:
            existing = conn.execute("SELECT * FROM vulnerabilities WHERE cve_id=?", (cve_id.upper(),)).fetchone()
        if not existing and ghsa_id:
            existing = conn.execute("SELECT * FROM vulnerabilities WHERE ghsa_id=?", (ghsa_id,)).fetchone()
        if not existing:
            existing = conn.execute("SELECT * FROM vulnerabilities WHERE vuln_id=?", (vuln_id,)).fetchone()

        conflicts = 0
        if existing:
            vuln_id = existing["vuln_id"]
            # Conflict detection: preserve differing severities rather than silent overwrite
            if existing["severity"] not in ("", "unknown") and norm_sev not in ("", "unknown") and existing["severity"] != norm_sev:
                cid = f"conf:{vuln_id}:severity:{source_id}"
                conn.execute(
                    """INSERT OR IGNORE INTO data_conflicts(conflict_id, entity_type, entity_id, field_name, source_a, value_a, source_b, value_b, detected_at)
                       VALUES(?, 'vulnerability', ?, 'severity', 'aggregated', ?, ?, ?, ?)""",
                    (cid, vuln_id, existing["severity"], source_id, norm_sev, now),
                )
                conflicts += 1
            urls = sorted(set(json.loads(existing["source_urls_json"] or "[]")) | set(source_urls or []))
            merged_facts = json.loads(existing["disclosed_facts_json"] or "{}")
            merged_facts[source_id] = {"external_id": external_id, "severity": norm_sev, "cvss": cvss_score, "status": status}
            conn.execute(
                """UPDATE vulnerabilities SET
                     cve_id=COALESCE(cve_id, ?), ghsa_id=COALESCE(ghsa_id, ?), osv_id=COALESCE(osv_id, ?),
                     summary=CASE WHEN length(summary) < length(?) THEN ? ELSE summary END,
                     component=CASE WHEN component='' THEN ? ELSE component END,
                     cvss_score=COALESCE(cvss_score, ?), cvss_vector=COALESCE(cvss_vector, ?),
                     severity=CASE WHEN severity IN ('','unknown') THEN ? ELSE severity END,
                     is_kev=MAX(is_kev, ?), kev_due_date=COALESCE(kev_due_date, ?),
                     modified_at=COALESCE(?, modified_at),
                     source_urls_json=?, disclosed_facts_json=?, updated_at=?
                   WHERE vuln_id=?""",
                (
                    cve_id.upper() if cve_id else None, ghsa_id, osv_id,
                    summary, summary, component, cvss_score, cvss_vector, norm_sev,
                    is_kev, kev_due_date, modified_at,
                    json.dumps(urls, ensure_ascii=False), json.dumps(merged_facts, ensure_ascii=False), now, vuln_id,
                ),
            )
            action = "updated"
        else:
            facts = {source_id: {"external_id": external_id, "severity": norm_sev, "cvss": cvss_score, "status": status}}
            conn.execute(
                """INSERT INTO vulnerabilities(
                     vuln_id, cve_id, ghsa_id, osv_id, title, summary, component,
                     cvss_score, cvss_vector, severity, is_kev, kev_due_date, status,
                     published_at, modified_at, disclosed_facts_json, source_urls_json,
                     quality_tier, lifecycle_state, created_at, updated_at
                   ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Authoritative', 'raw_ingested', ?, ?)""",
                (
                    vuln_id, cve_id.upper() if cve_id else None, ghsa_id, osv_id,
                    title[:300] or vuln_id, summary[:4000], component[:200],
                    cvss_score, cvss_vector, norm_sev, is_kev, kev_due_date, status,
                    published_at, modified_at, json.dumps(facts, ensure_ascii=False),
                    json.dumps(sorted(set(source_urls or [])), ensure_ascii=False), now, now,
                ),
            )
            action = "inserted"

        # Preserve per-source record
        src_exists = conn.execute(
            "SELECT id FROM vuln_source_records WHERE vuln_id=? AND source_id=? AND external_id=?",
            (vuln_id, source_id, external_id),
        ).fetchone()
        if src_exists and action == "updated":
            action = "dedup"
        conn.execute(
            """INSERT INTO vuln_source_records(vuln_id, source_id, external_id, severity, cvss_score, status, summary, affected_json, source_url, raw_id, fetched_at)
               VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(vuln_id, source_id, external_id) DO UPDATE SET
                 severity=excluded.severity, cvss_score=excluded.cvss_score, status=excluded.status,
                 summary=excluded.summary, fetched_at=excluded.fetched_at""",
            (
                vuln_id, source_id, external_id, norm_sev, cvss_score, status, summary[:2000],
                json.dumps(packages or [], ensure_ascii=False), (source_urls or [""])[0], raw_id, now,
            ),
        )

        for cwe in cwes or []:
            cwe_u = cwe.upper()
            if not cwe_u.startswith("CWE-"):
                continue
            conn.execute("INSERT OR IGNORE INTO cwes(cwe_id, name) VALUES(?, ?)", (cwe_u, cwe_u))
            conn.execute("INSERT OR IGNORE INTO vuln_cwes(vuln_id, cwe_id) VALUES(?, ?)", (vuln_id, cwe_u))
            self.db.add_relation(conn, vuln_id, "vulnerability", cwe_u, "cwe", "classified_as", source_ref=source_id)

        for pkg in packages or []:
            conn.execute(
                """INSERT OR IGNORE INTO vuln_affected_packages(vuln_id, ecosystem, package_name, affected_versions, fixed_version, source_id)
                   VALUES(?, ?, ?, ?, ?, ?)""",
                (
                    vuln_id, pkg.get("ecosystem", "unknown"), pkg.get("package", "unknown"),
                    pkg.get("affected", ""), pkg.get("fixed", ""), source_id,
                ),
            )

        self.db.upsert_fts(
            conn, vuln_id, "vulnerability",
            f"{vuln_id} {title}", f"{summary} {component}",
            " ".join(filter(None, [cve_id or "", ghsa_id or "", osv_id or "", norm_sev, *(cwes or [])])),
        )
        return vuln_id, action, conflicts

    def _run_sync(self, source_id: str, mode: str, worker) -> dict:
        run_id = f"sync-{source_id}-{uuid.uuid4().hex[:8]}"
        started = utc_now()
        with self.db.tx() as conn:
            src = dict(conn.execute("SELECT * FROM data_sources WHERE source_id=?", (source_id,)).fetchone())
            cursor_before = json.loads(src["cursor_json"] or "{}")
            conn.execute(
                "INSERT INTO sync_runs(run_id, source_id, mode, started_at, status, cursor_before) VALUES(?, ?, ?, ?, 'running', ?)",
                (run_id, source_id, mode, started, json.dumps(cursor_before)),
            )

        try:
            res = worker(cursor_before)
            cursor_after = res.get("cursor_after", cursor_before)
            finished = utc_now()
            with self.db.tx() as conn:
                conn.execute(
                    """UPDATE sync_runs SET finished_at=?, status='success', fetched_count=?, inserted_count=?,
                         updated_count=?, dedup_count=?, conflict_count=?, cursor_after=? WHERE run_id=?""",
                    (
                        finished, res.get("fetched", 0), res.get("inserted", 0), res.get("updated", 0),
                        res.get("dedup", 0), res.get("conflicts", 0), json.dumps(cursor_after), run_id,
                    ),
                )
                conn.execute(
                    """UPDATE data_sources SET last_sync_at=?, last_success_at=?, cursor_json=?, failure_count=0, updated_at=?
                       WHERE source_id=?""",
                    (finished, finished, json.dumps(cursor_after), finished, source_id),
                )
            log_file = MODULE_DIRS["sync_logs"] / f"{run_id}.json"
            summary = {"run_id": run_id, "source_id": source_id, "status": "success", **res, "started_at": started, "finished_at": finished}
            log_file.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
            return summary
        except Exception as exc:
            finished = utc_now()
            with self.db.tx() as conn:
                fail_cnt = int(conn.execute("SELECT failure_count FROM data_sources WHERE source_id=?", (source_id,)).fetchone()[0]) + 1
                alert = 1 if fail_cnt >= 2 else 0
                conn.execute(
                    "UPDATE sync_runs SET finished_at=?, status='failed', error_message=?, alert_raised=? WHERE run_id=?",
                    (finished, str(exc)[:1000], alert, run_id),
                )
                conn.execute(
                    "UPDATE data_sources SET last_sync_at=?, failure_count=?, updated_at=? WHERE source_id=?",
                    (finished, fail_cnt, finished, source_id),
                )
            summary = {"run_id": run_id, "source_id": source_id, "status": "failed", "error": str(exc), "alert_raised": bool(alert)}
            (MODULE_DIRS["sync_logs"] / f"{run_id}.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
            return summary

    # ------------------------------------------------------------------
    # Concrete Connectors
    # ------------------------------------------------------------------
    def sync_nvd(self, limit: int = 20, days_back: int = 7) -> dict:
        def worker(cursor: dict) -> dict:
            end_dt = datetime.now(timezone.utc)
            start_str = cursor.get("last_mod_end") or (end_dt - timedelta(days=days_back)).strftime("%Y-%m-%dT%H:%M:%S.000")
            end_str = end_dt.strftime("%Y-%m-%dT%H:%M:%S.000")
            headers = {}
            api_key = get_nvd_api_key()
            if api_key:
                headers["apiKey"] = api_key
            params = {"lastModStartDate": start_str, "lastModEndDate": end_str, "resultsPerPage": limit}
            with _http_client() as client:
                data = _request_with_retry(client, "GET", "https://services.nvd.nist.gov/rest/json/cves/2.0", params=params, headers=headers).json()
            vulns = data.get("vulnerabilities", [])
            ins = upd = dup = conf = 0
            with self.db.tx() as conn:
                for item in vulns:
                    cve = item.get("cve", {})
                    cid = cve.get("id", "")
                    if not cid:
                        continue
                    descs = cve.get("descriptions", [])
                    summary = next((d["value"] for d in descs if d.get("lang") == "en"), "")
                    metrics = cve.get("metrics", {})
                    cvss_score = None
                    cvss_vec = None
                    sev = "unknown"
                    for mk in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40"):
                        if metrics.get(mk):
                            m0 = metrics[mk][0].get("cvssData", {})
                            cvss_score = m0.get("baseScore")
                            cvss_vec = m0.get("vectorString")
                            sev = (m0.get("baseSeverity") or metrics[mk][0].get("baseSeverity") or "unknown").lower()
                            break
                    cwes = []
                    for w in cve.get("weaknesses", []):
                        for wd in w.get("description", []):
                            val = wd.get("value", "")
                            if val.startswith("CWE-"):
                                cwes.append(val)
                    refs = [r.get("url", "") for r in cve.get("references", []) if r.get("url")]
                    raw_id = self._save_raw(conn, "nvd_cve", "vulnerability", cid, cve, f"https://nvd.nist.gov/vuln/detail/{cid}", cve.get("published"))
                    _, act, c = self._upsert_vuln(
                        conn, source_id="nvd_cve", external_id=cid, cve_id=cid, ghsa_id=None, osv_id=None,
                        title=f"{cid}: {summary[:110]}", summary=summary, severity=sev, cvss_score=cvss_score,
                        cvss_vector=cvss_vec, published_at=cve.get("published"), modified_at=cve.get("lastModified"),
                        source_urls=[f"https://nvd.nist.gov/vuln/detail/{cid}", *refs[:5]], cwes=cwes,
                        status=(cve.get("vulnStatus") or "active").lower(), raw_id=raw_id,
                    )
                    ins += act == "inserted"; upd += act == "updated"; dup += act == "dedup"; conf += c
            return {"fetched": len(vulns), "inserted": ins, "updated": upd, "dedup": dup, "conflicts": conf, "cursor_after": {"last_mod_end": end_str}}

        return self._run_sync("nvd_cve", "incremental", worker)

    def sync_cisa_kev(self, limit: int = 30) -> dict:
        def worker(cursor: dict) -> dict:
            with _http_client() as client:
                try:
                    data = _request_with_retry(client, "GET", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", retries=1).json()
                except Exception:
                    data = _request_with_retry(client, "GET", "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json").json()
            entries = sorted(data.get("vulnerabilities", []), key=lambda x: x.get("dateAdded", ""), reverse=True)[:limit]
            ins = upd = dup = conf = 0
            with self.db.tx() as conn:
                for e in entries:
                    cid = e.get("cveID", "")
                    if not cid:
                        continue
                    raw_id = self._save_raw(conn, "cisa_kev", "vulnerability", cid, e, "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", e.get("dateAdded"))
                    comp = f"{e.get('vendorProject', '')} {e.get('product', '')}".strip()
                    _, act, c = self._upsert_vuln(
                        conn, source_id="cisa_kev", external_id=cid, cve_id=cid, ghsa_id=None, osv_id=None,
                        title=e.get("vulnerabilityName") or cid, summary=e.get("shortDescription", ""),
                        severity="high", cvss_score=None, component=comp, published_at=e.get("dateAdded"),
                        source_urls=["https://www.cisa.gov/known-exploited-vulnerabilities-catalog"],
                        cwes=e.get("cwes", []), is_kev=1, kev_due_date=e.get("dueDate"), raw_id=raw_id,
                    )
                    ins += act == "inserted"; upd += act == "updated"; dup += act == "dedup"; conf += c
            return {"fetched": len(entries), "inserted": ins, "updated": upd, "dedup": dup, "conflicts": conf, "cursor_after": {"catalogVersion": data.get("catalogVersion")}}

        return self._run_sync("cisa_kev", "incremental", worker)

    def sync_epss(self, batch_limit: int = 250) -> dict:
        """Backfill EPSS scores for all CVEs missing epss_score first, chunked cleanly."""
        def worker(cursor: dict) -> dict:
            with self.db.tx() as conn:
                cves = [
                    r["cve_id"]
                    for r in conn.execute(
                        "SELECT cve_id FROM vulnerabilities WHERE cve_id IS NOT NULL AND epss_score IS NULL ORDER BY is_kev DESC, updated_at DESC LIMIT ?",
                        (batch_limit,),
                    ).fetchall()
                ]
                if not cves:
                    cves = [
                        r["cve_id"]
                        for r in conn.execute(
                            "SELECT cve_id FROM vulnerabilities WHERE cve_id IS NOT NULL ORDER BY updated_at DESC LIMIT ?",
                            (min(batch_limit, 80),),
                        ).fetchall()
                    ]
            if not cves:
                return {"fetched": 0, "inserted": 0, "updated": 0, "dedup": 0, "conflicts": 0, "cursor_after": cursor}
            fetched = upd = 0
            with _http_client() as client:
                for i in range(0, len(cves), 75):
                    chunk = cves[i:i + 75]
                    data = _request_with_retry(client, "GET", "https://api.first.org/data/v1/epss", params={"cve": ",".join(chunk)}).json()
                    rows = data.get("data", [])
                    fetched += len(rows)
                    with self.db.tx() as conn:
                        for r in rows:
                            cid = (r.get("cve") or "").upper()
                            if not cid:
                                continue
                            conn.execute(
                                "UPDATE vulnerabilities SET epss_score=?, epss_percentile=?, updated_at=? WHERE cve_id=?",
                                (float(r.get("epss", 0)), float(r.get("percentile", 0)), utc_now(), cid),
                            )
                            upd += 1
            return {"fetched": fetched, "inserted": 0, "updated": upd, "dedup": 0, "conflicts": 0, "cursor_after": {"last_batch": len(cves), "at": utc_now()}}

        return self._run_sync("first_epss", "enrichment", worker)

    def sync_ghsa(self, limit: int = 20) -> dict:
        def worker(cursor: dict) -> dict:
            headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
            tok = _get_github_token()
            if tok:
                headers["Authorization"] = f"Bearer {tok}"
            with _http_client() as client:
                items = _request_with_retry(
                    client, "GET", "https://api.github.com/advisories",
                    params={"per_page": limit, "type": "reviewed", "sort": "updated", "direction": "desc"},
                    headers=headers,
                ).json()
            ins = upd = dup = conf = 0
            with self.db.tx() as conn:
                for a in items:
                    ghsa_id = a.get("ghsa_id")
                    cve_id = a.get("cve_id")
                    if not ghsa_id:
                        continue
                    pkgs = []
                    for v in a.get("vulnerabilities", []) or []:
                        p = v.get("package") or {}
                        pkgs.append({
                            "ecosystem": p.get("ecosystem", "unknown"),
                            "package": p.get("name", "unknown"),
                            "affected": v.get("vulnerable_version_range", ""),
                            "fixed": (v.get("first_patched_version") or ""),
                        })
                    cwes = [c.get("cwe_id", "") for c in (a.get("cwes") or []) if c.get("cwe_id")]
                    refs = list(a.get("references") or [])
                    if a.get("html_url"):
                        refs.insert(0, a["html_url"])
                    cvss = (a.get("cvss") or {}).get("score")
                    cvss_vec = (a.get("cvss") or {}).get("vector_string")
                    comp = pkgs[0]["package"] if pkgs else ""
                    raw_id = self._save_raw(conn, "github_ghsa", "vulnerability", ghsa_id, a, a.get("html_url", ""), a.get("published_at"))
                    _, act, c = self._upsert_vuln(
                        conn, source_id="github_ghsa", external_id=ghsa_id, cve_id=cve_id, ghsa_id=ghsa_id, osv_id=None,
                        title=a.get("summary") or ghsa_id, summary=a.get("description") or a.get("summary") or "",
                        severity=(a.get("severity") or "unknown").lower(), cvss_score=cvss, cvss_vector=cvss_vec,
                        component=comp, published_at=a.get("published_at"), modified_at=a.get("updated_at"),
                        source_urls=refs[:10], cwes=cwes, packages=pkgs, raw_id=raw_id,
                    )
                    ins += act == "inserted"; upd += act == "updated"; dup += act == "dedup"; conf += c
            newest = items[0].get("updated_at") if items else cursor.get("last_updated_at")
            return {"fetched": len(items), "inserted": ins, "updated": upd, "dedup": dup, "conflicts": conf, "cursor_after": {"last_updated_at": newest}}

        return self._run_sync("github_ghsa", "incremental", worker)

    def sync_osv(self, packages: list[tuple[str, str]] | None = None, limit_per_pkg: int = 8) -> dict:
        targets = packages or [
            ("PyPI", "django"), ("PyPI", "fastapi"), ("PyPI", "langchain-core"), ("PyPI", "authlib"),
            ("npm", "next"), ("npm", "express"), ("npm", "jsonwebtoken"),
            ("Go", "github.com/gin-gonic/gin"), ("Go", "k8s.io/kubernetes"),
            ("Maven", "org.springframework.security:spring-security-core"),
        ]

        def worker(cursor: dict) -> dict:
            fetched = ins = upd = dup = conf = 0
            with _http_client() as client:
                for eco, pkg_name in targets:
                    data = _request_with_retry(
                        client, "POST", "https://api.osv.dev/v1/query",
                        json={"package": {"ecosystem": eco, "name": pkg_name}},
                    ).json()
                    vulns = sorted(data.get("vulns", []), key=lambda x: x.get("modified", ""), reverse=True)[:limit_per_pkg]
                    fetched += len(vulns)
                    with self.db.tx() as conn:
                        for v in vulns:
                            osv_id = v.get("id", "")
                            if not osv_id:
                                continue
                            aliases = v.get("aliases") or []
                            cve_id = next((a for a in aliases if a.startswith("CVE-")), None)
                            ghsa_id = next((a for a in aliases if a.startswith("GHSA-")), None)
                            if osv_id.startswith("GHSA-"):
                                ghsa_id = osv_id
                            refs = [r.get("url", "") for r in (v.get("references") or []) if r.get("url")]
                            db_spec = v.get("database_specific") or {}
                            sev = (db_spec.get("severity") or "unknown").lower()
                            cwes = db_spec.get("cwe_ids") or []
                            raw_id = self._save_raw(conn, "osv_vulns", "vulnerability", osv_id, v, f"https://osv.dev/vulnerability/{osv_id}", v.get("published"))
                            _, act, c = self._upsert_vuln(
                                conn, source_id="osv_vulns", external_id=osv_id, cve_id=cve_id, ghsa_id=ghsa_id, osv_id=osv_id,
                                title=v.get("summary") or f"{osv_id} ({pkg_name})", summary=v.get("details") or v.get("summary") or "",
                                severity=sev, cvss_score=None, component=f"{eco}:{pkg_name}",
                                published_at=v.get("published"), modified_at=v.get("modified"),
                                source_urls=[f"https://osv.dev/vulnerability/{osv_id}", *refs[:8]],
                                cwes=cwes, packages=[{"ecosystem": eco, "package": pkg_name, "affected": "", "fixed": ""}],
                                raw_id=raw_id,
                            )
                            ins += act == "inserted"; upd += act == "updated"; dup += act == "dedup"; conf += c
            return {"fetched": fetched, "inserted": ins, "updated": upd, "dedup": dup, "conflicts": conf, "cursor_after": {"synced_packages": len(targets), "at": utc_now()}}

        return self._run_sync("osv_vulns", "incremental", worker)

    def sync_github_patches(self, limit: int = 10) -> dict:
        """Scan stored vulnerability references for GitHub commit URLs and fetch real patch diffs."""
        def worker(cursor: dict) -> dict:
            with self.db.tx() as conn:
                rows = conn.execute("SELECT vuln_id, source_urls_json FROM vulnerabilities ORDER BY is_kev DESC, updated_at DESC LIMIT 350").fetchall()
                existing_shas = {r["commit_sha"] for r in conn.execute("SELECT commit_sha FROM patches").fetchall()}
            candidates: list[tuple[str, str, str, str]] = []
            pr_candidates: list[tuple[str, str, str, str]] = []
            seen = set()
            for r in rows:
                for u in json.loads(r["source_urls_json"] or "[]"):
                    m = GH_COMMIT_RE.search(u)
                    if m and m.group(2) not in existing_shas and (m.group(1), m.group(2)) not in seen:
                        seen.add((m.group(1), m.group(2)))
                        candidates.append((r["vuln_id"], m.group(1), m.group(2), u))
                    else:
                        pm = GH_PULL_RE.search(u)
                        if pm and (pm.group(1), f"pr:{pm.group(2)}") not in seen:
                            seen.add((pm.group(1), f"pr:{pm.group(2)}"))
                            pr_candidates.append((r["vuln_id"], pm.group(1), pm.group(2), u))
                    if len(candidates) >= limit:
                        break
                if len(candidates) >= limit:
                    break
            # Resolve PR URLs to merge/head commits if we still have budget
            if len(candidates) < limit and pr_candidates:
                hdrs = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
                tok = _get_github_token()
                if tok:
                    hdrs["Authorization"] = f"Bearer {tok}"
                with _http_client() as client:
                    for vid, repo, pr_num, pr_url in pr_candidates[: max(0, limit - len(candidates))]:
                        try:
                            pr_data = _request_with_retry(client, "GET", f"https://api.github.com/repos/{repo}/pulls/{pr_num}", headers=hdrs, retries=1).json()
                            sha = pr_data.get("merge_commit_sha") or (pr_data.get("head") or {}).get("sha")
                            if sha and sha not in existing_shas and (repo, sha) not in seen:
                                seen.add((repo, sha))
                                candidates.append((vid, repo, sha, f"https://github.com/{repo}/commit/{sha}"))
                        except Exception:
                            continue

            headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
            tok = _get_github_token()
            if tok:
                headers["Authorization"] = f"Bearer {tok}"

            ins = upd = dup = 0
            with _http_client() as client:
                for vuln_id, repo, sha, commit_url in candidates:
                    patch_id = f"patch:{repo}:{sha[:12]}"
                    with self.db.tx() as conn:
                        if conn.execute("SELECT 1 FROM patches WHERE patch_id=?", (patch_id,)).fetchone():
                            dup += 1
                            continue
                    try:
                        data = _request_with_retry(client, "GET", f"https://api.github.com/repos/{repo}/commits/{sha}", headers=headers).json()
                    except Exception:
                        continue
                    files = data.get("files") or []
                    changed = [f.get("filename", "") for f in files]
                    diff_chunks = [f"--- {f.get('filename')}\n{f.get('patch', '')}" for f in files if f.get("patch")]
                    diff_text = "\n\n".join(diff_chunks)
                    msg = (data.get("commit") or {}).get("message", "")
                    authored = ((data.get("commit") or {}).get("author") or {}).get("date")
                    tests = [fn for fn in changed if "test" in fn.lower() or "spec" in fn.lower()]
                    added_lines = [ln[1:] for ln in diff_text.splitlines() if ln.startswith("+") and not ln.startswith("+++")]
                    added_text = "\n".join(added_lines).lower()
                    constraints = []
                    if any(k in added_text for k in ("authorize", "permission", "role", "is_admin", "owner", "tenant", "can_access")):
                        constraints.append("Added authorization / ownership / role check")
                    if any(k in added_text for k in ("sanitize", "escape", "validate", "allowlist", "whitelist", "normalize", "abspath")):
                        constraints.append("Added input validation / canonicalization / allowlist")
                    if any(k in added_text for k in ("csrf", "nonce", "state", "lock", "atomic", "transaction")):
                        constraints.append("Added state / anti-replay / concurrency constraint")

                    with self.db.tx() as conn:
                        self._save_raw(conn, "github_patches", "patch", f"{repo}_{sha[:12]}", diff_text or msg, commit_url, authored)
                        diff_dir = MODULE_DIRS["patch_intelligence"] / "diffs"
                        diff_path = str(next(diff_dir.glob(f"*{sha[:12]}*.diff"), ""))
                        now = utc_now()
                        conn.execute(
                            """INSERT INTO patches(
                                 patch_id, vuln_id, repo_full_name, commit_sha, commit_url, commit_message,
                                 authored_at, diff_path, changed_files_json, added_constraints_json,
                                 added_tests_json, disclosed_facts_json, lifecycle_state, created_at, updated_at
                               ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'raw_ingested', ?, ?)""",
                            (
                                patch_id, vuln_id, repo, sha, commit_url, msg[:1000], authored, diff_path,
                                json.dumps(changed, ensure_ascii=False), json.dumps(constraints, ensure_ascii=False),
                                json.dumps(tests, ensure_ascii=False),
                                json.dumps({"files_count": len(changed), "tests_added": len(tests)}, ensure_ascii=False),
                                now, now,
                            ),
                        )
                        self.db.add_relation(conn, vuln_id, "vulnerability", patch_id, "patch", "fixed_by", source_ref="github_patches", evidence=commit_url)
                        self.db.upsert_fts(conn, patch_id, "patch", f"{vuln_id} {repo} {msg.splitlines()[0] if msg else sha[:12]}", f"{msg}\n{' '.join(changed)}\n{' '.join(constraints)}", f"patch {vuln_id}")
                        ins += 1
            return {"fetched": len(candidates), "inserted": ins, "updated": upd, "dedup": dup, "conflicts": 0, "cursor_after": {"last_at": utc_now()}}

        return self._run_sync("github_patches", "incremental", worker)

    def sync_arxiv(self, max_results: int = 40, categories: tuple[str, ...] = ARXIV_CATEGORIES) -> dict:
        """Fetch security-focused arXiv preprints with strict noise filtering (no broad ti:LLM/ti:API noise)."""
        def worker(cursor: dict) -> dict:
            queries = [
                (
                    "cat:cs.CR AND (ti:vulnerability OR ti:security OR ti:authorization OR ti:fuzzing "
                    "OR ti:patch OR ti:exploit OR ti:attack OR ti:API OR ti:LLM OR ti:agent OR ti:cloud OR ti:web OR abs:CVE)",
                    max(10, int(max_results * 0.7)),
                ),
                (
                    "(cat:cs.SE OR cat:cs.PL OR cat:cs.NI OR cat:cs.AI OR cat:cs.DC) AND "
                    "(ti:vulnerability OR ti:fuzzing OR ti:exploit OR ti:\"prompt injection\" OR ti:jailbreak "
                    "OR ti:\"supply chain\" OR ti:\"access control\" OR ti:authorization OR abs:CVE)",
                    max(8, int(max_results * 0.3)),
                ),
            ]
            ns = {"a": "http://www.w3.org/2005/Atom", "arxiv": "http://arxiv.org/schemas/atom"}
            entries = []
            seen_ids: set[str] = set()
            with _http_client(timeout=35.0) as client:
                for q, lim in queries:
                    params = {"search_query": q, "start": 0, "max_results": lim, "sortBy": "submittedDate", "sortOrder": "descending"}
                    xml_text = _request_with_retry(client, "GET", "https://export.arxiv.org/api/query", params=params).text
                    root = ET.fromstring(xml_text)
                    for e in root.findall("a:entry", ns):
                        raw_id_url = (e.findtext("a:id", "", ns) or "").strip()
                        arxiv_id = raw_id_url.rsplit("/", 1)[-1].split("v")[0]
                        if arxiv_id and arxiv_id not in seen_ids:
                            seen_ids.add(arxiv_id)
                            entries.append(e)
                    time.sleep(1.0)
            ins = upd = dup = skipped_noise = 0
            with self.db.tx() as conn:
                for e in entries:
                    raw_id_url = (e.findtext("a:id", "", ns) or "").strip()
                    arxiv_id = raw_id_url.rsplit("/", 1)[-1].split("v")[0]
                    if not arxiv_id:
                        continue
                    paper_id = f"arxiv:{arxiv_id}"
                    title = re.sub(r"\s+", " ", (e.findtext("a:title", "", ns) or "")).strip()
                    abstract = re.sub(r"\s+", " ", (e.findtext("a:summary", "", ns) or "")).strip()
                    published = (e.findtext("a:published", "", ns) or "").strip()
                    authors = [(a.findtext("a:name", "", ns) or "").strip() for a in e.findall("a:author", ns)]
                    prim_cat = e.find("arxiv:primary_category", ns)
                    area = prim_cat.attrib.get("term", "cs.CR") if prim_cat is not None else "cs.CR"
                    vmeta = classify_venue("arXiv")
                    if not is_security_relevant_paper(title, abstract, vmeta, area=area):
                        skipped_noise += 1
                        continue
                    repo_m = GITHUB_REPO_RE.search(abstract)
                    code_repo = repo_m.group(0) if repo_m else ""
                    cves = sorted(set(m.upper() for m in CVE_RE.findall(f"{title} {abstract}")))
                    rel_score = score_paper_relevance(title, abstract, vmeta, has_code=bool(code_repo))

                    exists = conn.execute("SELECT 1 FROM papers WHERE paper_id=?", (paper_id,)).fetchone()
                    now = utc_now()
                    if exists:
                        dup += 1
                        continue
                    self._save_raw(conn, "arxiv_papers", "paper", arxiv_id, {"arxiv_id": arxiv_id, "title": title, "abstract": abstract, "authors": authors, "published": published, "url": raw_id_url}, raw_id_url, published)
                    conn.execute(
                        """INSERT INTO papers(
                             paper_id, arxiv_id, title, authors_json, published_at, venue, venue_type,
                             ccf_rank, core_rank, research_area, abstract, fulltext_status, source_url,
                             code_repo, has_artifact, related_cves_json, relevance_score, quality_tier,
                             lifecycle_state, created_at, updated_at
                           ) VALUES(?, ?, ?, ?, ?, 'arXiv', 'preprint', 'N/A', 'N/A', ?, ?, 'abstract_only', ?, ?, ?, ?, ?, 'Unverified', 'raw_ingested', ?, ?)""",
                        (
                            paper_id, arxiv_id, title, json.dumps(authors, ensure_ascii=False), published,
                            area, abstract, raw_id_url, code_repo, 1 if code_repo else 0,
                            json.dumps(cves, ensure_ascii=False), rel_score, now, now,
                        ),
                    )
                    for cid in cves:
                        self.db.add_relation(conn, paper_id, "paper", cid, "vulnerability", "references_cve", source_ref="arxiv_papers")
                    self.db.upsert_fts(conn, paper_id, "paper", title, abstract, f"arxiv {area} abstract_only")
                    ins += 1
            return {"fetched": len(entries), "inserted": ins, "updated": upd, "dedup": dup, "conflicts": 0, "cursor_after": {"last_at": utc_now(), "skipped_noise": skipped_noise}}

        return self._run_sync("arxiv_papers", "incremental", worker)

    def sync_top_venues(self, limit: int = 50) -> dict:
        """Index peer-reviewed top security & SE/Web venue papers via Crossref API (strictly CCF-A/B filtered)."""
        target_venues = [
            ("IEEE Symposium on Security and Privacy", "vulnerability security authorization web API cloud LLM fuzzing"),
            ("ACM SIGSAC Conference on Computer and Communications Security", "vulnerability security authorization web API cloud LLM fuzzing"),
            ("Network and Distributed System Security", "vulnerability security authorization web API cloud LLM fuzzing"),
            ("USENIX Security", "vulnerability security authorization web API cloud LLM fuzzing"),
            ("International Conference on Software Engineering", "vulnerability security patch fuzzing static analysis"),
            ("ACM Web Conference", "security vulnerability authorization privacy API phishing"),
            ("Automated Software Engineering", "vulnerability security patch fuzzing"),
        ]
        per_venue = max(6, limit // len(target_venues) + 2)

        def worker(cursor: dict) -> dict:
            fetched = ins = dup = skipped_noise = 0
            with _http_client(timeout=30.0) as client:
                for venue_query, topic_query in target_venues:
                    params = {
                        "query.container-title": venue_query,
                        "query.bibliographic": topic_query,
                        "filter": "from-pub-date:2024-01-01,type:proceedings-article",
                        "sort": "relevance",
                        "rows": per_venue,
                    }
                    try:
                        data = _request_with_retry(client, "GET", "https://api.crossref.org/works", params=params).json()
                    except Exception:
                        continue
                    works = (data.get("message") or {}).get("items", [])
                    fetched += len(works)
                    with self.db.tx() as conn:
                        for w in works:
                            doi = (w.get("DOI") or "").strip()
                            titles = w.get("title") or []
                            title = re.sub(r"\s+", " ", (titles[0] if titles else "")).strip()
                            if not doi or not title:
                                continue
                            containers = w.get("container-title") or []
                            venue_raw = containers[0] if containers else ""
                            vmeta = classify_venue(venue_raw)
                            # Strictly keep only verified CCF-A/B top venues
                            if vmeta.get("ccf_rank") not in ("A", "B"):
                                skipped_noise += 1
                                continue
                            abstract = re.sub(r"<[^>]+>", " ", w.get("abstract") or "").strip()
                            if not is_security_relevant_paper(title, abstract, vmeta):
                                skipped_noise += 1
                                continue
                            paper_id = f"doi:{doi.lower()}"
                            if conn.execute("SELECT 1 FROM papers WHERE paper_id=?", (paper_id,)).fetchone():
                                dup += 1
                                continue
                            authors = [
                                f"{a.get('given', '')} {a.get('family', '')}".strip()
                                for a in (w.get("author") or [])[:10]
                            ]
                            rel_score = score_paper_relevance(title, abstract, vmeta, has_code=False)
                            parts = ((w.get("published") or {}).get("date-parts") or [[2025]])[0]
                            pub_date = "-".join(str(x).zfill(2) for x in parts)
                            src_url = w.get("URL") or f"https://doi.org/{doi}"
                            fulltext_status = "abstract_only" if abstract else "metadata_only"
                            now = utc_now()
                            self._save_raw(conn, "top_venues_index", "paper", doi, {"doi": doi, "title": title, "venue": venue_raw, "abstract": abstract}, src_url, pub_date)
                            conn.execute(
                                """INSERT INTO papers(
                                     paper_id, doi, title, authors_json, published_at, venue, venue_type,
                                     ccf_rank, core_rank, research_area, abstract, fulltext_status, source_url,
                                     relevance_score, quality_tier, lifecycle_state, created_at, updated_at
                                   ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'raw_ingested', ?, ?)""",
                                (
                                    paper_id, doi, title, json.dumps(authors, ensure_ascii=False), pub_date,
                                    vmeta["venue"], vmeta["venue_type"], vmeta["ccf_rank"], vmeta["core_rank"],
                                    vmeta.get("area", "security"), abstract, fulltext_status, src_url, rel_score,
                                    vmeta["quality_tier"], now, now,
                                ),
                            )
                            self.db.upsert_fts(conn, paper_id, "paper", title, f"{venue_raw} {abstract}", f"{vmeta['venue_type']} ccf:{vmeta['ccf_rank']} {fulltext_status}")
                            ins += 1
            return {"fetched": fetched, "inserted": ins, "updated": 0, "dedup": dup, "conflicts": 0, "cursor_after": {"last_at": utc_now(), "skipped_noise": skipped_noise}}

        return self._run_sync("top_venues_index", "incremental", worker)

    def sync_openalex_venues(self, limit: int = 40) -> dict:
        """Fetch top security venues (USENIX Security, IEEE S&P, ACM CCS, NDSS) with full abstracts via OpenAlex source IDs."""
        venue_targets = [
            ("USENIX Security Symposium", "USENIX Security"),
            ("IEEE Symposium on Security and Privacy", "IEEE Symposium on Security and Privacy"),
            ("ACM CCS", "ACM SIGSAC Conference on Computer and Communications Security"),
            ("NDSS", "Network and Distributed System Security Symposium"),
        ]
        per_v = max(6, limit // len(venue_targets) + 2)

        def worker(cursor: dict) -> dict:
            fetched = ins = upd = dup = skipped_noise = 0
            resolved_sources: list[tuple[str, str]] = []
            with _http_client(timeout=30.0) as client:
                for canonical, qname in venue_targets:
                    try:
                        sdata = _request_with_retry(
                            client, "GET", "https://api.openalex.org/sources",
                            params={"search": qname, "per-page": 3}, retries=2,
                        ).json()
                        for s in sdata.get("results") or []:
                            sname = s.get("display_name") or ""
                            if classify_venue(sname).get("ccf_rank") in ("A", "B"):
                                sid = (s.get("id") or "").rsplit("/", 1)[-1]
                                if sid:
                                    resolved_sources.append((canonical, sid))
                                    break
                    except Exception:
                        continue

                for canonical, sid in resolved_sources:
                    params = {
                        "filter": f"primary_location.source.id:{sid},from_publication_date:2024-01-01,has_abstract:true",
                        "per-page": per_v,
                        "sort": "publication_date:desc",
                    }
                    try:
                        data = _request_with_retry(client, "GET", "https://api.openalex.org/works", params=params).json()
                    except Exception:
                        continue
                    works = data.get("results") or []
                    fetched += len(works)
                    vmeta = classify_venue(canonical)
                    with self.db.tx() as conn:
                        for w in works:
                            title = re.sub(r"\s+", " ", (w.get("display_name") or w.get("title") or "")).strip()
                            if not title:
                                continue
                            abstract = _reconstruct_openalex_abstract(w.get("abstract_inverted_index"))
                            if not abstract:
                                skipped_noise += 1
                                continue
                            raw_doi = (w.get("doi") or "").replace("https://doi.org/", "").strip()
                            oa_id = (w.get("id") or "").rsplit("/", 1)[-1]
                            paper_id = f"doi:{raw_doi.lower()}" if raw_doi else f"openalex:{oa_id.lower()}"
                            oa_url = ((w.get("open_access") or {}).get("oa_url") or "")
                            arxiv_m = re.search(r"arxiv\.org/(?:abs|pdf)/(\d{4}\.\d{4,5})", oa_url)
                            arxiv_id = arxiv_m.group(1) if arxiv_m else None
                            existing = conn.execute("SELECT paper_id, abstract FROM papers WHERE paper_id=?", (paper_id,)).fetchone()
                            if existing:
                                if not (existing["abstract"] or "").strip() and abstract:
                                    conn.execute(
                                        "UPDATE papers SET abstract=?, fulltext_status=CASE WHEN fulltext_status='metadata_only' THEN 'abstract_only' ELSE fulltext_status END, arxiv_id=COALESCE(arxiv_id, ?), updated_at=? WHERE paper_id=?",
                                        (abstract, arxiv_id, utc_now(), paper_id),
                                    )
                                    self.db.upsert_fts(conn, paper_id, "paper", title, f"{vmeta['venue']} {abstract}", f"{vmeta['venue_type']} ccf:{vmeta['ccf_rank']} abstract_only")
                                    upd += 1
                                else:
                                    dup += 1
                                continue
                            authors = [
                                ((a.get("author") or {}).get("display_name") or "").strip()
                                for a in (w.get("authorships") or [])[:10]
                            ]
                            authors = [a for a in authors if a]
                            pub_date = w.get("publication_date") or str(w.get("publication_year") or "2025")
                            src_url = oa_url or (f"https://doi.org/{raw_doi}" if raw_doi else w.get("id", ""))
                            rel_score = score_paper_relevance(title, abstract, vmeta, has_code=False)
                            now = utc_now()
                            self._save_raw(conn, "openalex_venues", "paper", raw_doi or oa_id, {"doi": raw_doi, "openalex_id": oa_id, "title": title, "venue": canonical, "abstract": abstract, "cited_by_count": w.get("cited_by_count", 0)}, src_url, pub_date)
                            conn.execute(
                                """INSERT INTO papers(
                                     paper_id, arxiv_id, doi, title, authors_json, published_at, venue, venue_type,
                                     ccf_rank, core_rank, research_area, abstract, fulltext_status, source_url,
                                     relevance_score, quality_tier, lifecycle_state, created_at, updated_at
                                   ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'abstract_only', ?, ?, ?, 'raw_ingested', ?, ?)""",
                                (
                                    paper_id, arxiv_id, raw_doi or None, title, json.dumps(authors, ensure_ascii=False), pub_date,
                                    vmeta["venue"], vmeta["venue_type"], vmeta["ccf_rank"], vmeta["core_rank"],
                                    vmeta.get("area", "security"), abstract, src_url, rel_score,
                                    vmeta["quality_tier"], now, now,
                                ),
                            )
                            self.db.upsert_fts(conn, paper_id, "paper", title, f"{vmeta['venue']} {abstract}", f"{vmeta['venue_type']} ccf:{vmeta['ccf_rank']} abstract_only")
                            ins += 1
            return {"fetched": fetched, "inserted": ins, "updated": upd, "dedup": dup, "conflicts": 0, "cursor_after": {"last_at": utc_now(), "resolved_sources": resolved_sources, "skipped_noise": skipped_noise}}

        return self._run_sync("openalex_venues", "incremental", worker)

    def backfill_paper_abstracts(self, limit: int = 50) -> dict:
        """Backfill missing abstracts & arXiv IDs on DOI papers using OpenAlex batch DOI lookup."""
        with self.db.tx() as conn:
            rows = conn.execute(
                "SELECT paper_id, doi, title, venue, venue_type, ccf_rank FROM papers WHERE doi IS NOT NULL AND (abstract IS NULL OR trim(abstract)='') LIMIT ?",
                (limit,),
            ).fetchall()
        if not rows:
            return {"checked": 0, "backfilled": 0, "arxiv_linked": 0}
        backfilled = arxiv_linked = 0
        with _http_client(timeout=30.0) as client:
            for i in range(0, len(rows), 20):
                chunk = rows[i:i + 20]
                doi_filter = "|".join(f"https://doi.org/{r['doi']}" for r in chunk)
                try:
                    data = _request_with_retry(
                        client, "GET", "https://api.openalex.org/works",
                        params={"filter": f"doi:{doi_filter}", "per-page": 25},
                    ).json()
                except Exception:
                    continue
                by_doi = {}
                for w in data.get("results") or []:
                    d = (w.get("doi") or "").replace("https://doi.org/", "").lower().strip()
                    if d:
                        by_doi[d] = w
                with self.db.tx() as conn:
                    for r in chunk:
                        w = by_doi.get((r["doi"] or "").lower().strip())
                        if not w:
                            continue
                        abstract = _reconstruct_openalex_abstract(w.get("abstract_inverted_index"))
                        oa_url = ((w.get("open_access") or {}).get("oa_url") or "")
                        arxiv_m = re.search(r"arxiv\.org/(?:abs|pdf)/(\d{4}\.\d{4,5})", oa_url)
                        arxiv_id = arxiv_m.group(1) if arxiv_m else None
                        if abstract or arxiv_id:
                            vmeta = classify_venue(r["venue"] or "")
                            new_score = score_paper_relevance(r["title"], abstract, vmeta, has_code=False)
                            conn.execute(
                                """UPDATE papers SET
                                     abstract=CASE WHEN ? != '' THEN ? ELSE abstract END,
                                     fulltext_status=CASE WHEN ? != '' AND fulltext_status='metadata_only' THEN 'abstract_only' ELSE fulltext_status END,
                                     arxiv_id=COALESCE(arxiv_id, ?),
                                     relevance_score=MAX(relevance_score, ?),
                                     updated_at=?
                                   WHERE paper_id=?""",
                                (abstract, abstract, abstract, arxiv_id, new_score, utc_now(), r["paper_id"]),
                            )
                            if abstract:
                                self.db.upsert_fts(conn, r["paper_id"], "paper", r["title"], f"{r['venue']} {abstract}", f"{r['venue_type']} ccf:{r['ccf_rank']} abstract_only")
                                backfilled += 1
                            if arxiv_id:
                                arxiv_linked += 1
        return {"checked": len(rows), "backfilled": backfilled, "arxiv_linked": arxiv_linked}

    def sync_silent_fixes(self, repos: list[str] | None = None, per_repo: int = 15) -> dict:
        """Monitor core OSS repos for security-semantic commits without CVE IDs (Silent Fix Radar)."""
        targets = repos or [
            "django/django",
            "fastapi/fastapi",
            "vercel/next.js",
            "spring-projects/spring-security",
            "modelcontextprotocol/python-sdk",
        ]

        def worker(cursor: dict) -> dict:
            headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
            tok = _get_github_token()
            if tok:
                headers["Authorization"] = f"Bearer {tok}"
            fetched = ins = dup = 0
            with _http_client(timeout=25.0) as client:
                for repo in targets:
                    try:
                        commits = _request_with_retry(
                            client, "GET", f"https://api.github.com/repos/{repo}/commits",
                            params={"per_page": per_repo}, headers=headers, retries=1,
                        ).json()
                    except Exception:
                        continue
                    if not isinstance(commits, list):
                        continue
                    fetched += len(commits)
                    with self.db.tx() as conn:
                        for c in commits:
                            sha = c.get("sha", "")
                            raw_msg = ((c.get("commit") or {}).get("message") or "").strip()
                            from sec_research.security.sanitizer import sanitize_untrusted_text
                            san_msg = sanitize_untrusted_text(raw_msg, max_len=2000)
                            msg = san_msg["text"]
                            first_line = msg.splitlines()[0] if msg else ""
                            if not sha or not SILENT_FIX_RE.search(first_line):
                                continue
                            if CVE_RE.search(msg):
                                continue  # Already has CVE, not a silent fix
                            patch_id = f"silent:{repo.replace('/', '_')}:{sha[:12]}"
                            if conn.execute("SELECT 1 FROM patches WHERE patch_id=?", (patch_id,)).fetchone():
                                dup += 1
                                continue
                            commit_url = c.get("html_url") or f"https://github.com/{repo}/commit/{sha}"
                            authored = ((c.get("commit") or {}).get("author") or {}).get("date")
                            self._save_raw(conn, "silent_fixes", "patch", f"{repo}_{sha[:12]}", {"repo": repo, "sha": sha, "message": msg, "url": commit_url}, commit_url, authored)
                            now = utc_now()
                            conn.execute(
                                """INSERT INTO patches(
                                     patch_id, vuln_id, repo_full_name, commit_sha, commit_url, commit_message,
                                     authored_at, diff_path, changed_files_json, added_constraints_json,
                                     added_tests_json, disclosed_facts_json, lifecycle_state, created_at, updated_at
                                   ) VALUES(?, NULL, ?, ?, ?, ?, ?, '', '[]', '[]', '[]', ?, 'raw_ingested', ?, ?)""",
                                (
                                    patch_id, repo, sha, commit_url, msg[:1000], authored,
                                    json.dumps({"silent_fix_candidate": True, "matched_headline": first_line[:200], "prompt_injection_flagged": san_msg["flagged"]}, ensure_ascii=False),
                                    now, now,
                                ),
                            )
                            self.db.upsert_fts(conn, patch_id, "patch", f"[SILENT-FIX] {repo} {first_line[:100]}", msg, "silent_fix_candidate")
                            ins += 1
            return {"fetched": fetched, "inserted": ins, "updated": 0, "dedup": dup, "conflicts": 0, "cursor_after": {"repos": len(targets), "at": utc_now()}}

        return self._run_sync("silent_fixes", "incremental", worker)

    def sync_all(self, quick: bool = True) -> list[dict]:
        """Run incremental sync across all registered P0 + P1 sources."""
        lim = 12 if quick else 30
        results = [
            self.sync_nvd(limit=lim),
            self.sync_cisa_kev(limit=lim),
            self.sync_ghsa(limit=lim),
            self.sync_osv(limit_per_pkg=4 if quick else 10),
            self.sync_epss(batch_limit=40),
            self.sync_github_patches(limit=6 if quick else 15),
            self.sync_arxiv(max_results=lim),
            self.sync_top_venues(limit=lim),
        ]
        return results
