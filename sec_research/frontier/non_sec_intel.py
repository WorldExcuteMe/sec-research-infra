"""Non-Security Knowledge & Software Engineering Evolution Ingestor (§15).

Covers:
1. Software Architecture (Microservices, Event-driven, Multi-tenant, Edge)
2. Computer Systems (Database Transactions, Isolation Levels, Parsers/Runtimes)
3. Identity & Protocol Standards (RFC 9700 OAuth, OIDC, RFC 9110/9113 HTTP/2, GraphQL, OpenAPI)
4. Software Engineering Evolution (GitHub OSS commits, PRs, Releases, ADRs via `gh` CLI)
"""
from __future__ import annotations

import json
import subprocess

from sec_research.security.sanitizer import wrap_untrusted
from sec_research.storage.db import ResearchDB, utc_now

AUTHORITATIVE_NON_SEC_SEEDS: list[dict] = [
    {
        "doc_id": "nonsec:rfc9700_oauth2_bcp",
        "domain": "identity_protocols",
        "sub_topic": "OAuth 2.0",
        "title": "RFC 9700: Best Current Practice for OAuth 2.0 Security",
        "source_url": "https://datatracker.ietf.org/doc/html/rfc9700",
        "summary": "Mandates exact redirect_uri matching, PKCE, sender-constrained or audience-restricted tokens, and strict mix-up / CSRF protections.",
        "design_assumptions": ["Resource servers validate aud, iss, exp, and scope on every token", "Authorization servers bind authorization codes to client_id and redirect_uri"],
        "security_implications": ["Multi-service deployments sharing signing keys without aud checks enable cross-service token replay", "Lax redirect URI prefix matching leaks authorization codes"],
    },
    {
        "doc_id": "nonsec:rfc9113_http2_downgrade",
        "domain": "identity_protocols",
        "sub_topic": "HTTP/2 & Proxies",
        "title": "RFC 9113 / RFC 9110: HTTP/2 Framing & Intermediary Translation Semantics",
        "source_url": "https://datatracker.ietf.org/doc/html/rfc9113",
        "summary": "Defines binary HTTP/2 framing, pseudo-headers (:authority, :path, :method), and strict translation rules when forwarding to HTTP/1.1 backends.",
        "design_assumptions": ["Intermediaries reject malformed header names/values containing CRLF or conflicting Content-Length/Transfer-Encoding", "Edge and origin resolve authority and path identically"],
        "security_implications": ["Permissive H2->H1.1 downgrade enables request smuggling, response queue poisoning, and cache deception"],
    },
    {
        "doc_id": "nonsec:db_read_committed_isolation",
        "domain": "computer_systems",
        "sub_topic": "Distributed Transactions & DB Isolation",
        "title": "SQL Transaction Isolation Levels (Read Committed vs Serializable / Row Locks)",
        "source_url": "https://www.postgresql.org/docs/current/transaction-iso.html",
        "summary": "Default Read Committed isolation in PostgreSQL/MySQL/SQLite allows concurrent transactions to read identical pre-commit state unless explicit SELECT FOR UPDATE or atomic conditional UPDATE is used.",
        "design_assumptions": ["Application developers often assume check-then-act authorization or quota checks execute atomically"],
        "security_implications": ["Non-atomic ownership/quota/coupon checks suffer TOCTOU concurrency bypass under parallel requests"],
    },
    {
        "doc_id": "nonsec:event_driven_eventual_consistency",
        "domain": "software_architecture",
        "sub_topic": "Event-driven & Microservices",
        "title": "Event-Driven Microservices & Asynchronous Authorization Semantics",
        "source_url": "https://martinfowler.com/articles/201701-event-driven.html",
        "summary": "Decouples synchronous API intake from asynchronous message queue consumers, introducing temporal lag between permission check and state execution.",
        "design_assumptions": ["Synchronous intake checks remain valid when async workers eventually execute"],
        "security_implications": ["Role revocation, tenant deletion, or resource transfer occurring before worker execution can cause stale-permission mutations"],
    },
    {
        "doc_id": "nonsec:graphql_openapi_schema_drift",
        "domain": "identity_protocols",
        "sub_topic": "GraphQL & OpenAPI",
        "title": "GraphQL Object Graph Resolution vs OpenAPI Gateway Enforcement",
        "source_url": "https://spec.graphql.org/",
        "summary": "GraphQL exposes dynamic graph traversal and aliased batching behind a single endpoint, whereas OpenAPI gateways typically enforce path/verb-based access control.",
        "design_assumptions": ["Field-level resolvers enforce the same tenant/object ownership rules as top-level root queries"],
        "security_implications": ["Nested graph edges and batch mutations frequently bypass gateway-level or root-only authorization middleware"],
    },
]


class NonSecurityKnowledgeIngestor:
    def __init__(self, db: ResearchDB | None = None):
        self.db = db or ResearchDB()

    def seed_authoritative_standards(self) -> dict:
        now = utc_now()
        inserted = 0
        with self.db.tx() as conn:
            for item in AUTHORITATIVE_NON_SEC_SEEDS:
                conn.execute(
                    """INSERT INTO non_security_knowledge(
                         doc_id, domain, sub_topic, title, source_url, source_type, summary,
                         design_assumptions_json, security_implications_json, quality_tier,
                         lifecycle_state, fetched_at, updated_at
                       ) VALUES(?, ?, ?, ?, ?, 'standard_or_arch', ?, ?, ?, 'Authoritative', 'approved_prod', ?, ?)
                       ON CONFLICT(doc_id) DO UPDATE SET summary=excluded.summary, updated_at=excluded.updated_at""",
                    (
                        item["doc_id"], item["domain"], item["sub_topic"], item["title"], item["source_url"],
                        item["summary"], json.dumps(item["design_assumptions"], ensure_ascii=False),
                        json.dumps(item["security_implications"], ensure_ascii=False), now, now,
                    ),
                )
                self.db.upsert_fts(
                    conn, item["doc_id"], "non_security", item["title"],
                    f"{item['summary']} {' '.join(item['design_assumptions'] + item['security_implications'])}",
                    f"non_security {item['domain']} {item['sub_topic']}",
                )
                inserted += 1
        return {"seeded": inserted}

    def ingest_github_repo_evolution(self, repo_full_name: str, limit: int = 5) -> dict:
        """Ingest recent releases/security-relevant commits from a GitHub OSS repo via authenticated `gh` CLI."""
        res = subprocess.run(
            ["gh", "api", f"repos/{repo_full_name}/commits?per_page={limit}"],
            capture_output=True, text=True, timeout=20,
        )
        if res.returncode != 0:
            return {"repo": repo_full_name, "status": "failed", "error": (res.stderr or res.stdout)[:300]}
        commits = json.loads(res.stdout or "[]")
        now = utc_now()
        ingested = 0
        with self.db.tx() as conn:
            for c in commits[:limit]:
                sha = (c.get("sha") or "")[:12]
                msg = ((c.get("commit") or {}).get("message") or "").splitlines()[0]
                url = c.get("html_url") or ""
                san = wrap_untrusted(msg, f"github:{repo_full_name}@{sha}")
                did = f"se:{repo_full_name.lower()}:{sha}"
                conn.execute(
                    """INSERT INTO non_security_knowledge(
                         doc_id, domain, sub_topic, title, source_url, source_type, summary,
                         design_assumptions_json, security_implications_json, quality_tier,
                         lifecycle_state, fetched_at, updated_at
                       ) VALUES(?, 'software_engineering_evolution', ?, ?, ?, 'github_commit', ?, '[]', ?, 'Community-reported', 'candidate_staged', ?, ?)
                       ON CONFLICT(doc_id) DO NOTHING""",
                    (
                        did, repo_full_name, f"{repo_full_name}@{sha}: {msg[:120]}", url,
                        msg[:500], json.dumps([f"Prompt injection flagged: {san['flagged']}"]), now, now,
                    ),
                )
                self.db.upsert_fts(conn, did, "non_security", f"{repo_full_name} {msg[:100]}", msg, f"se_evolution {repo_full_name}")
                ingested += 1
        return {"repo": repo_full_name, "status": "success", "ingested": ingested}
