"""Defensive Critical CNA Structural Pattern Corpus (v2.5).

Catalogs published historical Critical (CVSS >= 9.0) GitHub Security Advisories as
purely analytical structural metadata (`entry_surface -> boundary_crossed -> sink_category`
and defensive remediation patterns) to guide static hardening audits and benchmark design.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

from sec_research.config import WORKSPACE_ROOT
from sec_research.storage.db import ResearchDB, utc_now

DEFAULT_CRITICAL_SEED = WORKSPACE_ROOT / "knowledge" / "critical_cna_corpus_seed.json"

DEFAULT_CRITICAL_REPOS: tuple[str, ...] = (
    "langgenius/dify",
    "n8n-io/n8n",
    "open-webui/open-webui",
    "grafana/grafana",
    "vercel/next.js",
    "directus/directus",
    "outline/outline",
    "vitejs/vite",
    "langchain-ai/langchain",
    "argoproj/argo-cd",
    "keycloak/keycloak",
    "FlowiseAI/Flowise",
)


def classify_critical_structure(cwes: list[str], title: str, desc: str) -> dict[str, str]:
    """Classify a Critical advisory into entry_surface, boundary_crossed, sink_category, and remediation."""
    low = f"{title}\n{desc}".lower()
    cwe_set = {c.strip().upper() for c in cwes if c}

    if re.search(r"\b(unauthenticated|pre-auth|without authentication|anonymous|public endpoint|no authentication)\b", low):
        entry = "preauth_http"
    elif re.search(r"\b(sandbox|code node|expression|template|jinja|vm2|ast|script)\b", low):
        entry = "low_priv_sandbox"
    elif re.search(r"\b(middleware|proxy|nginx|traefik|header|rewrite|redirect|routing)\b", low):
        entry = "proxy_middleware"
    elif re.search(r"\b(webhook|callback|oauth|sso|saml|jwt|oidc|token)\b", low):
        entry = "auth_token_flow"
    else:
        entry = "authenticated_api"

    if (cwe_set & {"CWE-287", "CWE-306", "CWE-288", "CWE-863", "CWE-862"}) or re.search(
        r"\b(auth.*bypass|bypass.*auth|middleware bypass|authentication bypass)\b", low
    ):
        boundary = "authn_bypass"
    elif re.search(r"\b(sandbox escape|escape.*sandbox|code execution|expression injection|ssti|template injection)\b", low):
        boundary = "sandbox_escape"
    elif (cwe_set & {"CWE-22", "CWE-23", "CWE-73"}) or re.search(
        r"\b(path traversal|directory traversal|arbitrary file|zip slip)\b", low
    ):
        boundary = "path_canonicalization"
    elif (cwe_set & {"CWE-502"}) or re.search(r"\b(deserializ|pickle|yaml\.load|prototype pollution)\b", low):
        boundary = "deserialization_boundary"
    elif (cwe_set & {"CWE-444", "CWE-601", "CWE-918"}) or re.search(r"\b(smuggling|parser|ssrf|host header)\b", low):
        boundary = "parser_differential"
    else:
        boundary = "input_validation_boundary"

    if (cwe_set & {"CWE-94", "CWE-95", "CWE-96", "CWE-1336"}) or re.search(
        r"\b(rce|remote code execution|arbitrary code|eval|ssti)\b", low
    ):
        sink = "rce_code_exec"
    elif (cwe_set & {"CWE-78", "CWE-77"}) or re.search(r"\b(command injection|os command|shell execution)\b", low):
        sink = "command_exec"
    elif (cwe_set & {"CWE-22", "CWE-434"}) or re.search(r"\b(arbitrary file write|arbitrary file read|file upload)\b", low):
        sink = "arbitrary_file_rw"
    elif (cwe_set & {"CWE-89"}) or re.search(r"\b(sql injection|sqli)\b", low):
        sink = "sql_injection"
    elif (cwe_set & {"CWE-287", "CWE-269", "CWE-863"}) or re.search(
        r"\b(privilege escalation|account takeover|admin access|authentication bypass)\b", low
    ):
        sink = "privilege_escalation"
    elif (cwe_set & {"CWE-918"}) or "ssrf" in low:
        sink = "ssrf_internal"
    else:
        sink = "other_critical_sink"

    rem_map = {
        "authn_bypass": "Enforce authentication at a canonical non-bypassable middleware layer and reject unnormalized paths/headers.",
        "sandbox_escape": "Isolate untrusted code/expression execution in OS/container sandboxes with no host filesystem, env, or dangerous builtins.",
        "path_canonicalization": "Canonicalize paths with realpath/resolve and verify containment within an allowed base directory before file I/O.",
        "deserialization_boundary": "Replace unsafe deserializers with strict schema-validated JSON/safe loaders and freeze prototype chains.",
        "parser_differential": "Normalize URLs/headers consistently across proxy and application layers and validate outbound destinations against allowlists.",
        "input_validation_boundary": "Use parameterized APIs, strict allowlist validation, and least-privilege execution contexts.",
    }
    return {
        "entry_surface": entry,
        "boundary_crossed": boundary,
        "sink_category": sink,
        "remediation_pattern": rem_map[boundary],
    }


def _clean_defensive_summary(title: str, desc: str) -> str:
    """Strip code blocks/payloads and retain only a concise defensive prose summary."""
    no_code = re.sub(r"```.*?```", "", desc or "", flags=re.DOTALL)
    lines = [
        ln.strip()
        for ln in no_code.splitlines()
        if ln.strip() and not ln.strip().startswith(("#", "|", "![", "<img"))
    ]
    joined = re.sub(r"\s+", " ", " ".join(lines)).strip()
    return (joined[:360] + ("..." if len(joined) > 360 else "")) or title


class CriticalCorpusStore:
    """SQLite + FTS5 store for defensive Critical (CVSS >= 9.0) structural patterns."""

    def __init__(self, db: ResearchDB | None = None):
        self.db = db or ResearchDB()

    def upsert_items(self, items: list[dict[str, Any]]) -> dict[str, int]:
        now = utc_now()
        inserted = 0
        updated = 0
        with self.db.tx() as conn:
            for it in items:
                ghsa_id = (it.get("ghsa_id") or "").strip()
                if not ghsa_id:
                    continue
                exists = conn.execute(
                    "SELECT 1 FROM critical_cna_patterns WHERE ghsa_id = ?", (ghsa_id,)
                ).fetchone()
                cwes = it.get("cwes") or []
                conn.execute(
                    """
                    INSERT INTO critical_cna_patterns (
                        ghsa_id, cve_id, repo, html_url, published_at,
                        cvss_score, cvss_vector, cwes_json, title,
                        entry_surface, boundary_crossed, sink_category,
                        defensive_summary, remediation_pattern, imported_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(ghsa_id) DO UPDATE SET
                        cve_id=excluded.cve_id,
                        repo=excluded.repo,
                        html_url=excluded.html_url,
                        published_at=excluded.published_at,
                        cvss_score=excluded.cvss_score,
                        cvss_vector=excluded.cvss_vector,
                        cwes_json=excluded.cwes_json,
                        title=excluded.title,
                        entry_surface=excluded.entry_surface,
                        boundary_crossed=excluded.boundary_crossed,
                        sink_category=excluded.sink_category,
                        defensive_summary=excluded.defensive_summary,
                        remediation_pattern=excluded.remediation_pattern,
                        imported_at=excluded.imported_at
                    """,
                    (
                        ghsa_id,
                        it.get("cve_id") or "",
                        it.get("repo") or "unknown",
                        it.get("html_url") or "",
                        it.get("published_at") or "",
                        float(it.get("cvss_score") or 9.0),
                        it.get("cvss_vector") or "",
                        json.dumps(cwes, ensure_ascii=False),
                        it.get("title") or ghsa_id,
                        it.get("entry_surface") or "authenticated_api",
                        it.get("boundary_crossed") or "input_validation_boundary",
                        it.get("sink_category") or "other_critical_sink",
                        it.get("defensive_summary") or "",
                        it.get("remediation_pattern") or "",
                        now,
                    ),
                )
                conn.execute("DELETE FROM critical_cna_patterns_fts WHERE ghsa_id = ?", (ghsa_id,))
                conn.execute(
                    """
                    INSERT INTO critical_cna_patterns_fts (
                        ghsa_id, repo, cwes, entry_surface, boundary_crossed,
                        sink_category, title, defensive_summary, remediation_pattern
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        ghsa_id,
                        it.get("repo") or "",
                        " ".join(cwes),
                        it.get("entry_surface") or "",
                        it.get("boundary_crossed") or "",
                        it.get("sink_category") or "",
                        it.get("title") or "",
                        it.get("defensive_summary") or "",
                        it.get("remediation_pattern") or "",
                    ),
                )
                if exists:
                    updated += 1
                else:
                    inserted += 1
        return {"inserted": inserted, "updated": updated, "total_processed": inserted + updated}

    def seed_from_json(self, seed_path: str | Path | None = None) -> dict[str, Any]:
        fp = Path(seed_path) if seed_path else DEFAULT_CRITICAL_SEED
        if not fp.exists():
            return {"seeded": False, "reason": f"Seed file not found: {fp}", "inserted": 0, "updated": 0}
        items = json.loads(fp.read_text(encoding="utf-8"))
        res = self.upsert_items(items)
        return {"seeded": True, "source": str(fp), **res, "total_in_db": self.stats()["total"]}

    def sync_from_github(self, repos: list[str] | None = None, *, per_repo: int = 30) -> dict[str, Any]:
        """Fetch live published Critical (CVSS >= 9.0) GHSAs as defensive structural metadata."""
        import httpx

        ua = os.environ.get(
            "SEC_RESEARCH_USER_AGENT",
            "AI-Security-Research-Infra/2.5 (Authorized Security Research)",
        )
        headers = {"User-Agent": ua, "Accept": "application/vnd.github+json"}
        gh_token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
        if gh_token:
            headers["Authorization"] = f"Bearer {gh_token}"

        target_repos = list(repos or DEFAULT_CRITICAL_REPOS)
        collected: list[dict[str, Any]] = []
        errors: list[str] = []
        with httpx.Client(timeout=20.0, headers=headers, follow_redirects=True) as client:
            for repo in target_repos:
                try:
                    resp = client.get(
                        f"https://api.github.com/repos/{repo}/security-advisories",
                        params={"per_page": min(max(per_repo, 1), 100)},
                    )
                    if resp.status_code != 200:
                        errors.append(f"{repo}: HTTP {resp.status_code}")
                        continue
                    for adv in resp.json():
                        if adv.get("state") != "published":
                            continue
                        sev = (adv.get("severity") or "").lower()
                        cvss_obj = adv.get("cvss") or {}
                        score = cvss_obj.get("score")
                        if sev != "critical" and (score is None or float(score) < 9.0):
                            continue
                        cwes = [
                            c.get("cwe_id")
                            for c in (adv.get("cwes") or [])
                            if isinstance(c, dict) and c.get("cwe_id")
                        ]
                        title = (adv.get("summary") or "").strip()
                        desc = (adv.get("description") or "").strip()
                        st = classify_critical_structure(cwes, title, desc)
                        collected.append(
                            {
                                "ghsa_id": adv.get("ghsa_id") or "",
                                "cve_id": adv.get("cve_id") or "",
                                "repo": repo,
                                "html_url": adv.get("html_url") or "",
                                "published_at": adv.get("published_at") or "",
                                "cvss_score": float(score) if score is not None else 9.0,
                                "cvss_vector": cvss_obj.get("vector_string") or "",
                                "cwes": cwes,
                                "title": title,
                                **st,
                                "defensive_summary": _clean_defensive_summary(title, desc),
                            }
                        )
                except Exception as exc:
                    errors.append(f"{repo}: {exc}")

        res = self.upsert_items(collected)
        return {
            "repos_queried": len(target_repos),
            "criticals_found": len(collected),
            **res,
            "errors": errors,
            "total_in_db": self.stats()["total"],
        }

    def stats(self) -> dict[str, Any]:
        with self.db.tx() as conn:
            total = conn.execute("SELECT COUNT(*) FROM critical_cna_patterns").fetchone()[0]
            by_boundary = {
                r["boundary_crossed"]: r["cnt"]
                for r in conn.execute(
                    "SELECT boundary_crossed, COUNT(*) AS cnt FROM critical_cna_patterns GROUP BY boundary_crossed ORDER BY cnt DESC"
                ).fetchall()
            }
            by_sink = {
                r["sink_category"]: r["cnt"]
                for r in conn.execute(
                    "SELECT sink_category, COUNT(*) AS cnt FROM critical_cna_patterns GROUP BY sink_category ORDER BY cnt DESC"
                ).fetchall()
            }
            by_entry = {
                r["entry_surface"]: r["cnt"]
                for r in conn.execute(
                    "SELECT entry_surface, COUNT(*) AS cnt FROM critical_cna_patterns GROUP BY entry_surface ORDER BY cnt DESC"
                ).fetchall()
            }
        return {
            "total": total,
            "by_entry_surface": by_entry,
            "by_boundary_crossed": by_boundary,
            "by_sink_category": by_sink,
        }

    def query_patterns(
        self,
        *,
        entry_surface: str | None = None,
        boundary_crossed: str | None = None,
        sink_category: str | None = None,
        query: str = "",
        limit: int = 10,
    ) -> list[dict[str, Any]]:
        if self.stats()["total"] == 0 and DEFAULT_CRITICAL_SEED.exists():
            self.seed_from_json()

        clauses: list[str] = []
        params: list[Any] = []
        if entry_surface:
            clauses.append("entry_surface = ?")
            params.append(entry_surface)
        if boundary_crossed:
            clauses.append("boundary_crossed = ?")
            params.append(boundary_crossed)
        if sink_category:
            clauses.append("sink_category = ?")
            params.append(sink_category)

        where_sql = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        with self.db.tx() as conn:
            rows = conn.execute(
                f"SELECT * FROM critical_cna_patterns{where_sql} ORDER BY cvss_score DESC, ghsa_id ASC LIMIT ?",
                (*params, limit * 3),
            ).fetchall()

            fts_ids: set[str] = set()
            toks = re.findall(r"[A-Za-z0-9_-]{3,}", query or "")[:8]
            if toks:
                fts_q = " OR ".join(f'"{t}"' for t in toks)
                try:
                    fts_ids = {
                        r["ghsa_id"]
                        for r in conn.execute(
                            "SELECT ghsa_id FROM critical_cna_patterns_fts WHERE critical_cna_patterns_fts MATCH ? LIMIT 25",
                            (fts_q,),
                        ).fetchall()
                    }
                except Exception:
                    fts_ids = set()

        out = []
        for r in rows:
            item = {
                "ghsa_id": r["ghsa_id"],
                "cve_id": r["cve_id"],
                "repo": r["repo"],
                "html_url": r["html_url"],
                "cvss_score": r["cvss_score"],
                "cwes": json.loads(r["cwes_json"] or "[]"),
                "title": r["title"],
                "entry_surface": r["entry_surface"],
                "boundary_crossed": r["boundary_crossed"],
                "sink_category": r["sink_category"],
                "defensive_summary": r["defensive_summary"],
                "remediation_pattern": r["remediation_pattern"],
                "_fts_match": r["ghsa_id"] in fts_ids,
            }
            out.append(item)

        out.sort(key=lambda x: (-int(x["_fts_match"]), -x["cvss_score"]))
        for x in out:
            x.pop("_fts_match", None)
        return out[:limit]
