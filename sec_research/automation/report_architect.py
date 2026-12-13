"""Archetype-Driven Security Report Architect, Exemplar Advisory Store, and Batch Diversity Linter (v2.4).

Solves the 'formulaic AI advisory' problem by replacing a single rigid five-section template with:
1. Six vulnerability-mechanism narrative archetypes (where bug epistemology dictates structure).
2. A curated real-world GHSA exemplar bank stored in SQLite + FTS5 for targeted few-shot reference.
3. A batch anti-homogenization linter (`lint_batch_diversity`) that flags cookie-cutter batches.
"""
from __future__ import annotations

import json
import math
import os
import re
from pathlib import Path
from typing import Any

from sec_research.config import WORKSPACE_ROOT
from sec_research.storage.db import ResearchDB, utc_now

DEFAULT_EXEMPLAR_SEED = WORKSPACE_ROOT / "knowledge" / "exemplar_advisories_seed.json"

DEFAULT_EXEMPLAR_REPOS: tuple[str, ...] = (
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
    "auth0/node-jsonwebtoken",
    "keycloak/keycloak",
)

# ── Six Narrative Archetypes (Epistemology-Driven Report Design) ─────────────

NARRATIVE_ARCHETYPES: dict[str, dict[str, Any]] = {
    "race_state_machine": {
        "name": "Concurrency / State Machine / TOCTOU",
        "cwes": ["CWE-362", "CWE-367", "CWE-662"],
        "keywords": r"\b(?:race|toctou|concurrent|idempoten|state machine|replay|single-use|mutex|lock|window|hsetnx)\b",
        "max_prose_words": 850,
        "recommended_evidence": [
            "Interleaving timeline showing Request/Worker A vs Request/Worker B across T1..T4",
            "Minimal 5-10 line upstream snippet showing the state write before authorization or missing filter",
            "Runnable concurrent reproduction script (asyncio/threading/parallel curl) with observed hit rate",
        ],
        "section_blueprints": [
            ["Root Cause", "Race Window", "Reproduction", "Impact & Scope", "Remediation"],
            ["Summary", "Interleaving Timeline", "Proof of Concept", "Fix Principles"],
            ["Vulnerability Overview", "Concurrency Sequence", "Reproducer", "Impact"],
        ],
        "fix_guidance": (
            "Prefer stating the exact locking/ordering invariants in 2-4 crisp sentences (or attach a full git-verified patch) "
            "rather than pasting an abbreviated diff that might break legitimate idempotency or concurrency semantics."
        ),
        "anti_boilerplate_tip": (
            "Weave tenant/ID preconditions naturally into the Impact prose instead of repeating bold 'Preconditions:' / 'Not affected:' blocks."
        ),
    },
    "authz_missing_guard": {
        "name": "Missing Authorization / RBAC Migration Gap / BOLA",
        "cwes": ["CWE-862", "CWE-863", "CWE-285", "CWE-639", "CWE-269", "CWE-284"],
        "keywords": r"\b(?:rbac|bola|idor|authorization|missing permission|role check|privilege escalation|decorator|no-op|bypass.*auth)\b",
        "max_prose_words": 700,
        "recommended_evidence": [
            "Direct 5-10 line upstream code contrast: guarded sibling route vs unguarded target route",
            "Minimal HTTP request/response differential between low-privilege caller and expected 403/404",
            "Explicit note on default vs enterprise feature flags (e.g. RBAC_ENABLED)",
        ],
        "section_blueprints": [
            ["Overview", "Guarded vs. Unguarded Routes", "Reproduction", "Impact", "Fix"],
            ["Summary", "Authorization Gap", "Steps to Reproduce", "Remediation"],
            ["Summary", "Affected Endpoints & Root Cause", "PoC", "Impact"],
        ],
        "fix_guidance": "Highlight the exact missing guard decorator/predicate and list every affected sibling route explicitly.",
        "anti_boilerplate_tip": "Lead with the concrete contrast between what the codebase enforces elsewhere and what this route omits.",
    },
    "credential_boundary_leak": {
        "name": "Credential Exfiltration / Trust-Boundary Crossing / SSRF",
        "cwes": ["CWE-918", "CWE-522", "CWE-532", "CWE-287", "CWE-306"],
        "keywords": r"\b(?:ssrf|bearer|credential|token leak|exfiltrat|cross-origin|api key|oauth token|write-only)\b",
        "max_prose_words": 650,
        "recommended_evidence": [
            "Trust-boundary flow showing where a protected secret meets caller-controlled destination/URL",
            "Observed outbound HTTP request captured on a local listener (redacted Authorization/secret header)",
            "Clarification of why existing SSRF/egress controls do not block public attacker listeners",
        ],
        "section_blueprints": [
            ["Summary", "Credential Flow", "Proof of Concept", "Impact", "Suggested Mitigation"],
            ["Overview", "Root Cause", "Captured Outbound Request", "Remediation"],
            ["Summary", "Details", "Reproduction", "Impact"],
        ],
        "fix_guidance": "Specify the exact origin/host binding or re-authentication rule required before reusing stored credentials.",
        "anti_boilerplate_tip": "Show the actual captured outbound request headers so the maintainer sees the leak immediately.",
    },
    "protocol_proxy_chain": {
        "name": "Protocol / Reverse-Proxy / Parser Differential Chain",
        "cwes": ["CWE-601", "CWE-444", "CWE-640", "CWE-345", "CWE-113", "CWE-290"],
        "keywords": r"\b(?:host header|open redirect|smuggling|proxy|nginx|redirect_uri|oauth.*callback|parser differential|crlf|url_root)\b",
        "max_prose_words": 750,
        "recommended_evidence": [
            "Hop-by-hop chain (Client -> Default Proxy Config -> Web Framework -> Downstream Handler)",
            "Exact file:line anchor in the project's default Nginx/reverse-proxy template",
            "End-to-end HTTP transcript proving the redirect/poisoning without requiring exotic IdP misconfiguration",
        ],
        "section_blueprints": [
            ["Summary", "End-to-End Request Chain", "Default Deployment Evidence", "Reproduction", "Mitigation"],
            ["Overview", "Hop-by-Hop Analysis", "PoC", "Affected Configurations", "Fix"],
            ["Summary", "Details", "Steps to Reproduce", "Workarounds & Fix"],
        ],
        "fix_guidance": "Address both application-level canonical origin derivation and single-use state/token invalidation.",
        "anti_boilerplate_tip": "Pre-empt the 'reverse-proxy misconfiguration' dismissal in paragraph 1 by citing the repo's default proxy config.",
    },
    "contract_secret_exposure": {
        "name": "Security Contract Violation / Secret Masking Bypass",
        "cwes": ["CWE-200", "CWE-312", "CWE-209", "CWE-497", "CWE-359"],
        "keywords": r"\b(?:plaintext|masking|secret|disclos|sensitive information|leak|exposure|unmasked|download_url)\b",
        "max_prose_words": 650,
        "recommended_evidence": [
            "Citation of the project's own masking/redaction contract (e.g. to_dict() / serializer)",
            "Exact JSON response or signed URL snippet showing plaintext secret exposure",
            "Clear explanation of why this violates least-privilege / write-only secret expectations",
        ],
        "section_blueprints": [
            ["Summary", "Expected Contract vs. Actual Behavior", "Reproduction", "Impact & Fix"],
            ["Overview", "Bypassed Masking Paths", "PoC", "Remediation"],
            ["Summary", "Root Cause", "Observed Response", "Suggested Fix"],
        ],
        "fix_guidance": "Point to the existing canonical masking helper in the codebase so maintainers can reuse it consistently.",
        "anti_boilerplate_tip": "Anchor the report in the project's own existing masking code so there is zero 'by design' ambiguity.",
    },
    "injection_deser_rce": {
        "name": "Injection / Path Traversal / Deserialization / RCE",
        "cwes": ["CWE-94", "CWE-78", "CWE-22", "CWE-79", "CWE-89", "CWE-502", "CWE-1321", "CWE-74"],
        "keywords": r"\b(?:rce|remote code execution|command injection|path traversal|xss|sql injection|prototype pollution|template injection|deserializ|arbitrary file)\b",
        "max_prose_words": 650,
        "recommended_evidence": [
            "Source-to-sink code snippet (5-12 lines) showing unsanitized input reaching the dangerous sink",
            "Minimal harmless proof payload (e.g. id/marker file/DOM alert) and exact HTTP/CLI reproducer",
            "Clear blast radius (container user, sandbox boundary, or stored vs reflected scope)",
        ],
        "section_blueprints": [
            ["Summary", "Vulnerable Sink", "Proof of Concept", "Impact", "Patch"],
            ["Overview", "Source-to-Sink Trace", "Reproduction", "Mitigation"],
            ["Summary", "Details and PoC", "Impact"],
        ],
        "fix_guidance": "Recommend safe parameterized/canonicalized APIs rather than fragile denylist regexes.",
        "anti_boilerplate_tip": "Keep the sink snippet short and let the minimal payload + observed output do the talking.",
    },
}


def classify_report_archetype(
    *,
    cwe_ids: list[str] | None = None,
    title: str = "",
    summary: str = "",
    details: str = "",
) -> dict[str, Any]:
    """Classify a vulnerability into the best-fit narrative archetype based on CWE and mechanism text."""
    cwe_set = {c.strip().upper() for c in (cwe_ids or []) if c and c.strip()}
    blob = f"{title}\n{summary}\n{details}".lower()

    scores: dict[str, int] = {}
    reasons: dict[str, list[str]] = {}
    for arch_id, spec in NARRATIVE_ARCHETYPES.items():
        score = 0
        arch_reasons: list[str] = []
        matched_cwes = [c for c in spec["cwes"] if c in cwe_set]
        if matched_cwes:
            score += 4 * len(matched_cwes)
            arch_reasons.append(f"matched_cwes={matched_cwes}")
        kw_hits = re.findall(spec["keywords"], blob, flags=re.IGNORECASE)
        if kw_hits:
            uniq_kw = sorted({k.lower() for k in kw_hits})
            score += min(len(uniq_kw) * 2, 8)
            arch_reasons.append(f"keywords={uniq_kw[:5]}")
        scores[arch_id] = score
        reasons[arch_id] = arch_reasons

    best_arch = max(scores, key=lambda k: scores[k])
    if scores[best_arch] == 0:
        best_arch = "authz_missing_guard"
        reasons[best_arch] = ["fallback_default"]

    spec = NARRATIVE_ARCHETYPES[best_arch]
    return {
        "archetype": best_arch,
        "name": spec["name"],
        "confidence_score": scores[best_arch],
        "reasons": reasons[best_arch],
        "max_prose_words": spec["max_prose_words"],
        "recommended_evidence": spec["recommended_evidence"],
        "section_blueprints": spec["section_blueprints"],
        "fix_guidance": spec["fix_guidance"],
        "anti_boilerplate_tip": spec["anti_boilerplate_tip"],
        "all_scores": scores,
    }


def _extract_advisory_dna(adv: dict[str, Any], repo: str) -> dict[str, Any]:
    """Extract structural DNA and craftsmanship score from a GitHub Security Advisory JSON object."""
    desc = (adv.get("description") or "").strip()
    title = (adv.get("summary") or "").strip()
    cwes = [c.get("cwe_id") for c in (adv.get("cwes") or []) if isinstance(c, dict) and c.get("cwe_id")]
    words = len(desc.split())
    headings = [m.group(2).strip() for m in re.finditer(r"^(#{1,4})\s+(.+)$", desc, re.MULTILINE)]
    code_blocks = re.findall(r"```([a-zA-Z0-9_-]*)\n(.*?)```", desc, re.DOTALL)
    has_code = len(code_blocks) > 0
    has_http_or_shell = any(
        lang.lower() in ("http", "bash", "sh", "shell", "curl", "python", "py", "js", "ts", "javascript", "go")
        for lang, _ in code_blocks
    )
    has_diff = any(lang.lower() == "diff" for lang, _ in code_blocks)
    has_file_anchor = bool(
        re.search(r"[A-Za-z0-9_./-]+\.(?:py|ts|tsx|js|jsx|go|rs|java|rb|php|c|cpp|yaml|yml|conf)(?::\d+)?", desc)
    )
    has_table = bool(re.search(r"^\|.+\|\s*\n\|[-: |]+\|", desc, re.MULTILINE))
    has_numbered_steps = bool(re.search(r"^\s*1\.\s+.+\n\s*2\.\s+", desc, re.MULTILINE))
    has_timeline = bool(re.search(r"(?:->|→|step\s+1|worker\s+1|request\s+1|timeline|sequence)", desc, re.IGNORECASE))

    craft = 0
    if 120 <= words <= 900:
        craft += 3
    elif 80 <= words <= 1400:
        craft += 1
    if has_code:
        craft += 2
    if has_http_or_shell:
        craft += 2
    if has_file_anchor:
        craft += 2
    if 2 <= len(headings) <= 7:
        craft += 2
    if has_numbered_steps or has_timeline:
        craft += 1
    if cwes:
        craft += 1
    if title and 30 <= len(title) <= 110:
        craft += 1

    first_para = desc.split("\n\n")[0].strip() if desc else ""
    if first_para.startswith("#"):
        opening_style = "section_headed"
    elif re.search(r"\b(when|if|during|in versions)\b", first_para[:120], re.IGNORECASE):
        opening_style = "condition_first"
    else:
        opening_style = "impact_or_mechanism_first"

    ev_patterns: list[str] = []
    if has_file_anchor:
        ev_patterns.append("source_code_anchor")
    if has_http_or_shell:
        ev_patterns.append("reproducible_command_or_http")
    if has_diff:
        ev_patterns.append("patch_diff")
    if has_timeline:
        ev_patterns.append("flow_or_timeline")
    if has_table:
        ev_patterns.append("compact_table")
    if not ev_patterns:
        ev_patterns.append("prose_explanation")

    arch = classify_report_archetype(cwe_ids=cwes, title=title, summary=desc[:400], details=desc)["archetype"]
    cvss_obj = adv.get("cvss") or {}
    return {
        "ghsa_id": adv.get("ghsa_id") or "",
        "cve_id": adv.get("cve_id") or "",
        "repo": repo,
        "html_url": adv.get("html_url") or "",
        "published_at": adv.get("published_at") or "",
        "severity": (adv.get("severity") or "").lower(),
        "cvss_score": cvss_obj.get("score"),
        "cvss_vector": cvss_obj.get("vector_string") or "",
        "cwes": cwes,
        "archetype": arch,
        "title": title,
        "word_count": words,
        "section_outline": headings[:8],
        "opening_style": opening_style,
        "evidence_patterns": ev_patterns,
        "has_code_block": has_code,
        "has_diff": has_diff,
        "has_table": has_table,
        "has_file_anchor": has_file_anchor,
        "craft_score": craft,
        "description": desc,
    }


# ── Curated Real-World Exemplar Store (SQLite + FTS5) ────────────────────────

class ExemplarAdvisoryStore:
    """Stores, indexes, and retrieves high-craft published GHSAs by archetype and CWE."""

    def __init__(self, db: ResearchDB | None = None):
        self.db = db or ResearchDB()

    def upsert_items(self, items: list[dict[str, Any]]) -> dict[str, int]:
        now = utc_now()
        inserted = 0
        updated = 0
        with self.db.tx() as conn:
            for it in items:
                ghsa_id = (it.get("ghsa_id") or "").strip()
                if not ghsa_id or not (it.get("description") or "").strip():
                    continue
                exists = conn.execute(
                    "SELECT 1 FROM exemplar_advisories WHERE ghsa_id = ?", (ghsa_id,)
                ).fetchone()
                cwes = it.get("cwes") or []
                outline = it.get("section_outline") or []
                ev_pat = it.get("evidence_patterns") or []
                conn.execute(
                    """
                    INSERT INTO exemplar_advisories (
                        ghsa_id, cve_id, repo, html_url, published_at, severity,
                        cvss_score, cvss_vector, cwes_json, archetype, title, word_count,
                        section_outline_json, opening_style, evidence_patterns_json,
                        has_code_block, has_diff, has_table, has_file_anchor,
                        craft_score, description, imported_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(ghsa_id) DO UPDATE SET
                        cve_id=excluded.cve_id,
                        repo=excluded.repo,
                        html_url=excluded.html_url,
                        published_at=excluded.published_at,
                        severity=excluded.severity,
                        cvss_score=excluded.cvss_score,
                        cvss_vector=excluded.cvss_vector,
                        cwes_json=excluded.cwes_json,
                        archetype=excluded.archetype,
                        title=excluded.title,
                        word_count=excluded.word_count,
                        section_outline_json=excluded.section_outline_json,
                        opening_style=excluded.opening_style,
                        evidence_patterns_json=excluded.evidence_patterns_json,
                        has_code_block=excluded.has_code_block,
                        has_diff=excluded.has_diff,
                        has_table=excluded.has_table,
                        has_file_anchor=excluded.has_file_anchor,
                        craft_score=excluded.craft_score,
                        description=excluded.description,
                        imported_at=excluded.imported_at
                    """,
                    (
                        ghsa_id,
                        it.get("cve_id") or "",
                        it.get("repo") or "unknown",
                        it.get("html_url") or "",
                        it.get("published_at") or "",
                        it.get("severity") or "",
                        it.get("cvss_score"),
                        it.get("cvss_vector") or "",
                        json.dumps(cwes, ensure_ascii=False),
                        it.get("archetype") or "authz_missing_guard",
                        it.get("title") or ghsa_id,
                        int(it.get("word_count") or len((it.get("description") or "").split())),
                        json.dumps(outline, ensure_ascii=False),
                        it.get("opening_style") or "",
                        json.dumps(ev_pat, ensure_ascii=False),
                        int(bool(it.get("has_code_block"))),
                        int(bool(it.get("has_diff"))),
                        int(bool(it.get("has_table"))),
                        int(bool(it.get("has_file_anchor"))),
                        int(it.get("craft_score") or 0),
                        it.get("description") or "",
                        now,
                    ),
                )
                conn.execute("DELETE FROM exemplar_advisories_fts WHERE ghsa_id = ?", (ghsa_id,))
                conn.execute(
                    """
                    INSERT INTO exemplar_advisories_fts (ghsa_id, repo, archetype, cwes, title, description)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        ghsa_id,
                        it.get("repo") or "",
                        it.get("archetype") or "",
                        " ".join(cwes),
                        it.get("title") or "",
                        it.get("description") or "",
                    ),
                )
                if exists:
                    updated += 1
                else:
                    inserted += 1
        return {"inserted": inserted, "updated": updated, "total_processed": inserted + updated}

    def seed_from_json(self, seed_path: str | Path | None = None) -> dict[str, Any]:
        fp = Path(seed_path) if seed_path else DEFAULT_EXEMPLAR_SEED
        if not fp.exists():
            return {"seeded": False, "reason": f"Seed file not found: {fp}", "inserted": 0, "updated": 0}
        items = json.loads(fp.read_text(encoding="utf-8"))
        res = self.upsert_items(items)
        return {"seeded": True, "source": str(fp), **res, "total_in_db": self.stats()["total"]}

    def sync_from_github(
        self,
        repos: list[str] | None = None,
        *,
        per_repo: int = 20,
        min_craft_score: int = 8,
        min_words: int = 90,
    ) -> dict[str, Any]:
        """Fetch live high-craft published GHSAs from GitHub public security-advisories API."""
        import httpx

        ua = os.environ.get(
            "SEC_RESEARCH_USER_AGENT",
            "AI-Security-Research-Infra/2.4 (Authorized Security Research)",
        )
        headers = {"User-Agent": ua, "Accept": "application/vnd.github+json"}
        gh_token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
        if gh_token:
            headers["Authorization"] = f"Bearer {gh_token}"

        target_repos = list(repos or DEFAULT_EXEMPLAR_REPOS)
        qualified: list[dict[str, Any]] = []
        errors: list[str] = []
        fetched = 0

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
                    rows = resp.json()
                    fetched += len(rows)
                    for adv in rows:
                        if adv.get("state") != "published":
                            continue
                        dna = _extract_advisory_dna(adv, repo)
                        if dna["word_count"] >= min_words and dna["craft_score"] >= min_craft_score:
                            qualified.append(dna)
                except Exception as exc:
                    errors.append(f"{repo}: {exc}")

        upsert_res = self.upsert_items(qualified)
        return {
            "repos_queried": len(target_repos),
            "fetched_raw": fetched,
            "qualified": len(qualified),
            **upsert_res,
            "errors": errors,
            "total_in_db": self.stats()["total"],
        }

    def stats(self) -> dict[str, Any]:
        with self.db.tx() as conn:
            total = conn.execute("SELECT COUNT(*) FROM exemplar_advisories").fetchone()[0]
            by_arch = {
                r["archetype"]: {"count": r["cnt"], "avg_words": round(r["avg_w"] or 0)}
                for r in conn.execute(
                    "SELECT archetype, COUNT(*) AS cnt, AVG(word_count) AS avg_w "
                    "FROM exemplar_advisories GROUP BY archetype ORDER BY cnt DESC"
                ).fetchall()
            }
            by_repo = {
                r["repo"]: r["cnt"]
                for r in conn.execute(
                    "SELECT repo, COUNT(*) AS cnt FROM exemplar_advisories GROUP BY repo ORDER BY cnt DESC"
                ).fetchall()
            }
        return {"total": total, "by_archetype": by_arch, "by_repo": by_repo}

    def retrieve_exemplars(
        self,
        *,
        archetype: str | None = None,
        cwe_ids: list[str] | None = None,
        query: str = "",
        repo_hint: str = "",
        limit: int = 3,
        max_excerpt_chars: int = 1200,
    ) -> list[dict[str, Any]]:
        """Retrieve diverse, high-craft real-world human GHSAs matching archetype/CWE/query."""
        # Auto-seed once if table is empty and seed JSON exists
        if self.stats()["total"] == 0 and DEFAULT_EXEMPLAR_SEED.exists():
            self.seed_from_json()

        cwe_set = {c.strip().upper() for c in (cwe_ids or []) if c and c.strip()}
        with self.db.tx() as conn:
            if archetype and archetype in NARRATIVE_ARCHETYPES:
                rows = conn.execute(
                    "SELECT * FROM exemplar_advisories WHERE archetype = ? ORDER BY craft_score DESC, word_count ASC",
                    (archetype,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM exemplar_advisories ORDER BY craft_score DESC, word_count ASC"
                ).fetchall()

            # Optional FTS boost when free-text query is provided
            fts_ids: set[str] = set()
            q_tokens = re.findall(r"[A-Za-z0-9_-]{3,}", query or "")[:8]
            if q_tokens:
                fts_q = " OR ".join(f'"{tok}"' for tok in q_tokens)
                try:
                    fts_rows = conn.execute(
                        "SELECT ghsa_id FROM exemplar_advisories_fts WHERE exemplar_advisories_fts MATCH ? LIMIT 20",
                        (fts_q,),
                    ).fetchall()
                    fts_ids = {r["ghsa_id"] for r in fts_rows}
                except Exception:
                    fts_ids = set()

        scored: list[tuple[float, dict[str, Any]]] = []
        for r in rows:
            item_cwes = set(json.loads(r["cwes_json"] or "[]"))
            score = float(r["craft_score"])
            if cwe_set and item_cwes.intersection(cwe_set):
                score += 4.0
            if r["ghsa_id"] in fts_ids:
                score += 2.5
            if repo_hint and repo_hint.lower() in (r["repo"] or "").lower():
                score += 1.5
            scored.append((score, dict(r)))

        scored.sort(key=lambda x: (-x[0], abs(x[1]["word_count"] - 420)))

        # Enforce repo diversity in returned exemplars so few-shot examples don't all come from 1 project
        picked: list[dict[str, Any]] = []
        seen_repos: set[str] = set()
        for _, row in scored:
            if len(picked) >= limit:
                break
            if row["repo"] in seen_repos and len(scored) > limit:
                continue
            seen_repos.add(row["repo"])
            desc = row["description"] or ""
            excerpt = desc[:max_excerpt_chars] + ("..." if len(desc) > max_excerpt_chars else "")
            picked.append(
                {
                    "ghsa_id": row["ghsa_id"],
                    "cve_id": row["cve_id"],
                    "repo": row["repo"],
                    "html_url": row["html_url"],
                    "severity": row["severity"],
                    "cvss_score": row["cvss_score"],
                    "cwes": json.loads(row["cwes_json"] or "[]"),
                    "archetype": row["archetype"],
                    "title": row["title"],
                    "word_count": row["word_count"],
                    "craft_score": row["craft_score"],
                    "section_outline": json.loads(row["section_outline_json"] or "[]"),
                    "opening_style": row["opening_style"],
                    "evidence_patterns": json.loads(row["evidence_patterns_json"] or "[]"),
                    "excerpt": excerpt,
                }
            )
        return picked

    def build_writing_brief(
        self,
        *,
        cwe_ids: list[str] | None = None,
        title: str = "",
        summary: str = "",
        details: str = "",
        repo_hint: str = "",
        exemplar_limit: int = 2,
    ) -> dict[str, Any]:
        """Generate an Archetype-Driven Writing Brief with curated real-world human exemplars."""
        classification = classify_report_archetype(
            cwe_ids=cwe_ids, title=title, summary=summary, details=details
        )
        exemplars = self.retrieve_exemplars(
            archetype=classification["archetype"],
            cwe_ids=cwe_ids,
            query=f"{title} {summary}",
            repo_hint=repo_hint,
            limit=exemplar_limit,
        )
        return {
            "archetype": classification["archetype"],
            "archetype_name": classification["name"],
            "classification_reasons": classification["reasons"],
            "max_prose_words": classification["max_prose_words"],
            "recommended_evidence": classification["recommended_evidence"],
            "section_blueprints": classification["section_blueprints"],
            "fix_guidance": classification["fix_guidance"],
            "anti_boilerplate_tip": classification["anti_boilerplate_tip"],
            "writer_editor_protocol": [
                "Pass 1 (Researcher Writer): Lead with the single sharpest invariant violation or contrast; quote 5-10 lines of real upstream code or an interleaving timeline instead of bare file:line bullets.",
                "Pass 2 (Maintainer-POV Editor): Strip repetitive boilerplate ('Preconditions:'/'Not affected:' blocks can be folded into natural Impact prose), verify PoC runs cleanly in one command, and replace speculative diffs with crisp fix invariants unless git-verified.",
            ],
            "curated_exemplars": exemplars,
        }


# ── Batch Anti-Homogenization Linter ─────────────────────────────────────────

_BOILERPLATE_MARKERS = (
    re.compile(r"\*\*Preconditions:\*\*", re.IGNORECASE),
    re.compile(r"\*\*Not affected:\*\*", re.IGNORECASE),
    re.compile(r"^###\s+Suggested Fix\b", re.MULTILINE | re.IGNORECASE),
)


def _extract_description_body(markdown_text: str) -> str:
    """Extract the maintainer-facing advisory description body from a form sheet or raw GHSA markdown."""
    # Single-Description layout (`## 2. Description *`)
    m_desc = re.search(
        r"^##\s+(?:2\.\s*)?Description\b.*?\n(.*?)(?=^##\s+|\Z)",
        markdown_text,
        flags=re.MULTILINE | re.DOTALL | re.IGNORECASE,
    )
    if m_desc:
        body = m_desc.group(1).strip()
        fenced = re.match(r"^(`{3,4})[a-zA-Z0-9_-]*\n(.*?)\n\1\s*$", body, flags=re.DOTALL)
        return fenced.group(2).strip() if fenced else body

    # Legacy multi-section layout (`## 2. Summary` .. `## 5. Impact`)
    parts = re.findall(
        r"^##\s+(?:[2-5]\.\s*)?(?:Summary|Details|Proof of concept|PoC|Impact)\b.*?\n(.*?)(?=^##\s+|\Z)",
        markdown_text,
        flags=re.MULTILINE | re.DOTALL | re.IGNORECASE,
    )
    if parts:
        cleaned = []
        for p in parts:
            p = p.strip()
            fenced = re.match(r"^(`{3,4})[a-zA-Z0-9_-]*\n(.*?)\n\1\s*$", p, flags=re.DOTALL)
            cleaned.append(fenced.group(2).strip() if fenced else p)
        return "\n\n".join(cleaned)

    return markdown_text.strip()


def _extract_headings_signature(body: str) -> tuple[str, ...]:
    # Strip fenced code blocks first so comments like `# step 1` aren't treated as Markdown headings
    no_code = re.sub(r"```.*?```", "", body, flags=re.DOTALL)
    heads = [
        re.sub(r"\s+", " ", m.group(1).strip().lower())
        for m in re.finditer(r"^#{1,4}\s+(.+)$", no_code, re.MULTILINE)
    ]
    return tuple(heads)


def _jaccard(a: set[str], b: set[str]) -> float:
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def lint_batch_diversity(paths: list[str | Path] | str | Path) -> dict[str, Any]:
    """Audit a batch of advisory drafts for cookie-cutter structural homogenization."""
    if isinstance(paths, (str, Path)):
        p = Path(paths)
        if p.is_dir():
            file_list = sorted(
                f for f in p.glob("*.md") if f.name.upper() not in ("INDEX.MD", "README.MD")
            )
        else:
            file_list = [p]
    else:
        file_list = [Path(x) for x in paths]

    file_list = [f for f in file_list if f.exists() and f.is_file()]
    if len(file_list) < 2:
        return {
            "file_count": len(file_list),
            "diverse_enough": True,
            "warnings": [],
            "metrics": {"note": "Need at least 2 advisory files to measure batch diversity."},
        }

    records: list[dict[str, Any]] = []
    for fp in file_list:
        raw = fp.read_text(encoding="utf-8", errors="replace")
        body = _extract_description_body(raw)
        body_no_code = re.sub(r"```.*?```", "", body, flags=re.DOTALL)
        headings = _extract_headings_signature(body)
        words = len(body_no_code.split())
        first_line = next(
            (ln.strip() for ln in body_no_code.splitlines() if ln.strip() and not ln.strip().startswith("#")),
            "",
        )
        opener = " ".join(first_line.lower().split()[:3])
        marker_hits = sum(1 for rx in _BOILERPLATE_MARKERS if rx.search(body))
        records.append(
            {
                "file": fp.name,
                "headings": list(headings),
                "heading_set": set(headings),
                "word_count": words,
                "opener_3w": opener,
                "boilerplate_markers": marker_hits,
            }
        )

    # Pairwise heading Jaccard similarity
    pair_sims: list[float] = []
    identical_skeleton_pairs = 0
    for i in range(len(records)):
        for j in range(i + 1, len(records)):
            sim = _jaccard(records[i]["heading_set"], records[j]["heading_set"])
            pair_sims.append(sim)
            if records[i]["headings"] == records[j]["headings"] and records[i]["headings"]:
                identical_skeleton_pairs += 1

    mean_heading_sim = round(sum(pair_sims) / max(len(pair_sims), 1), 3)
    unique_skeletons = len({tuple(r["headings"]) for r in records if r["headings"]})
    word_counts = [r["word_count"] for r in records]
    mean_words = sum(word_counts) / max(len(word_counts), 1)
    std_words = math.sqrt(sum((w - mean_words) ** 2 for w in word_counts) / max(len(word_counts), 1))
    word_cv = round(std_words / max(mean_words, 1.0), 3)

    all_have_boilerplate = all(r["boilerplate_markers"] >= 2 for r in records)
    unique_openers = len({r["opener_3w"] for r in records if r["opener_3w"]})

    warnings: list[dict[str, str]] = []
    if len(records) >= 3 and mean_heading_sim >= 0.85:
        warnings.append(
            {
                "code": "homogenized_section_skeleton",
                "message": (
                    f"Mean pairwise heading similarity is {mean_heading_sim:.2f} across {len(records)} drafts "
                    f"({unique_skeletons} unique skeletons). Vary section outlines by vulnerability archetype "
                    f"(e.g., timeline for races, code contrast for authz gaps, hop-by-hop for proxy chains)."
                ),
            }
        )
    if len(records) >= 3 and all_have_boilerplate:
        warnings.append(
            {
                "code": "repeated_boilerplate_blocks",
                "message": (
                    "Every draft in this batch repeats the same '**Preconditions:**' / '**Not affected:**' / '### Suggested Fix' "
                    "boilerplate pattern. Fold scope/preconditions naturally into prose on some advisories."
                ),
            }
        )
    if len(records) >= 4 and mean_words >= 100 and word_cv < 0.08:
        warnings.append(
            {
                "code": "uniform_word_count_cadence",
                "message": (
                    f"Prose word counts cluster too tightly (mean={mean_words:.0f}w, CV={word_cv:.3f}). "
                    "Let simple missing-guard bugs stay short (~200-300w) and complex races/chains expand naturally."
                ),
            }
        )
    if len(records) >= 3 and unique_openers <= max(1, len(records) // 3):
        warnings.append(
            {
                "code": "repetitive_opening_cadence",
                "message": "Multiple advisories start with the exact same opening phrase; vary opening hooks.",
            }
        )

    return {
        "file_count": len(records),
        "diverse_enough": len(warnings) == 0,
        "warning_count": len(warnings),
        "warnings": warnings,
        "metrics": {
            "mean_heading_jaccard": mean_heading_sim,
            "unique_section_skeletons": unique_skeletons,
            "identical_skeleton_pairs": identical_skeleton_pairs,
            "mean_prose_words": round(mean_words, 1),
            "prose_word_cv": word_cv,
            "unique_3w_openers": unique_openers,
        },
        "files": [
            {
                "file": r["file"],
                "headings": r["headings"],
                "word_count": r["word_count"],
                "boilerplate_markers": r["boilerplate_markers"],
            }
            for r in records
        ],
    }
