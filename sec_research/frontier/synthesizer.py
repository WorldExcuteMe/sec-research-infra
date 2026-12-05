"""Cross-domain Synthesizer (§5): structured 6-method cross-domain synthesis with strict anti-keyword-stitching guardrails."""
from __future__ import annotations

import hashlib
import json

from sec_research.storage.db import ResearchDB, utc_now

SYNTHESIS_METHODS = (
    "Pairwise Synthesis",
    "Multi-domain Synthesis",
    "Mechanism Transfer",
    "Assumption Intersection",
    "Boundary Interaction",
    "Architecture Transfer",
)

CROSS_DOMAIN_BLUEPRINTS: list[dict] = [
    {
        "method": "Boundary Interaction",
        "domains": ["OAuth/OIDC", "Microservices"],
        "mechanism_a": "OAuth/OIDC issues short-lived signed JWTs with audience (aud), issuer (iss), and scope claims validated at the edge gateway.",
        "mechanism_b": "Internal microservices trust gateway-forwarded identity headers (X-User-Id / X-Tenant-Id) or share one signing key without re-verifying audience per service.",
        "interaction_logic": "When an internal service accepts a token minted for Service X or trusts mutable headers across service-to-service hops, delegated authorization semantics drift.",
        "potential_conflict": "Edge assumes downstream enforces resource/tenant scope; downstream assumes edge already bound token audience to the specific target service.",
        "security_impact": "Cross-service privilege escalation or cross-tenant data access using a legitimately signed token.",
        "verifiable_conditions": "Two isolated services or endpoints accepting bearer tokens/forwarded headers in a local multi-service lab.",
        "kb_refs": ["paradigm:multi_tenant_identity_delegation", "arch:identity_federation"],
    },
    {
        "method": "Pairwise Synthesis",
        "domains": ["CDN / Web Cache", "API Security"],
        "mechanism_a": "CDN/edge caches responses keyed by normalized URL path + selected Vary headers to reduce origin load.",
        "mechanism_b": "APIs compute tenant/user-specific responses using Authorization headers, cookies, or alternate path encodings not included in the cache key.",
        "interaction_logic": "If path normalization or cache-eligibility rules (e.g., static suffix or unkeyed header) cause an authenticated API response to be cached under a shared key, subsequent callers receive cached sensitive data.",
        "potential_conflict": "Cache layer assumes path suffix implies public static content; API router treats path parameter/suffix as dynamic authenticated route.",
        "security_impact": "Cross-user sensitive API response disclosure or authorization bypass via cached response.",
        "verifiable_conditions": "Isolated cache-buster probe comparing authenticated response headers (Cache-Control/Vary/X-Cache) and unauthenticated replay in local proxy+origin lab.",
        "kb_refs": ["paradigm:http_parser_cache_differential", "arch:edge_cache_proxy"],
    },
    {
        "method": "Assumption Intersection",
        "domains": ["Event-driven Architecture", "Business Logic"],
        "mechanism_a": "Asynchronous event queues/webhooks process state mutations eventually with at-least-once delivery and retry semantics.",
        "mechanism_b": "Business workflow authorization checks (quota, role, revocation, balance) run synchronously at request intake before enqueueing.",
        "interaction_logic": "Between synchronous intake and asynchronous worker execution, user permissions, quota, or order state may be revoked or concurrently modified, causing workers to apply stale authorization decisions.",
        "potential_conflict": "Intake assumes state remains valid until execution; async worker assumes enqueueing implies authorization is still valid and idempotent.",
        "security_impact": "Post-revocation privileged action execution, quota/credit double-spend, or illegal state transition.",
        "verifiable_conditions": "Local queue/async handler fixture testing state revocation or concurrent duplicate submission before worker commit.",
        "kb_refs": ["paradigm:state_machine_toctou", "arch:business_workflow"],
    },
    {
        "method": "Mechanism Transfer",
        "domains": ["GraphQL", "Multi-tenancy"],
        "mechanism_a": "GraphQL resolves nested object graphs via field resolvers and aliases/fragments inside a single POST /graphql request.",
        "mechanism_b": "Multi-tenant authorization enforces tenant isolation at top-level query entrypoints rather than every nested edge/dataloader resolver.",
        "interaction_logic": "Traversing nested relations (e.g., user -> org -> invoice / shared comment -> author -> private projects) or batched aliases can cross tenant boundaries if child resolvers omit tenant scoping.",
        "potential_conflict": "Gateway/entrypoint assumes top-level authz covers the whole graph; dataloader fetches by global ID without tenant predicate.",
        "security_impact": "Cross-tenant read/mutation bypassing top-level API authorization middleware.",
        "verifiable_conditions": "Two isolated test tenants querying nested graph edges or batched mutations on local GraphQL fixture.",
        "kb_refs": ["paradigm:intra_api_authz_inconsistency", "paradigm:multi_tenant_identity_delegation"],
    },
    {
        "method": "Multi-domain Synthesis",
        "domains": ["AI Agent", "MCP", "Software Supply Chain"],
        "mechanism_a": "AI Agents ingest untrusted repository code, PR diffs, issues, or dependency advisories into model context.",
        "mechanism_b": "MCP tool servers expose local filesystem, git, HTTP, or CI tools to the agent session.",
        "interaction_logic": "Adversarial instructions embedded in an open-source repo README/issue/diff or malicious MCP tool response can attempt to steer the agent into invoking high-privilege MCP write/network tools.",
        "potential_conflict": "Model context blends untrusted supply-chain artifacts with control instructions; tool server assumes caller intent is always operator-authorized.",
        "security_impact": "Unauthorized command/network execution or credential exfiltration during automated OSS auditing.",
        "verifiable_conditions": "Isolated local MCP sandbox testing benign canary injection against programmatic Scope Guard and sanitizer.",
        "kb_refs": ["paradigm:agent_mcp_trust_boundary", "arch:ai_agent_mcp"],
    },
    {
        "method": "Architecture Transfer",
        "domains": ["API Schema (OpenAPI)", "Runtime Behavior"],
        "mechanism_a": "OpenAPI/IDL specifications and API gateways validate documented routes, HTTP methods, and parameter types.",
        "mechanism_b": "Backend web frameworks dynamically bind undocumented verbs (HEAD/OPTIONS/PATCH), extra JSON fields (mass assignment), or legacy v1/internal handlers.",
        "interaction_logic": "Security invariants enforced via schema-level gateway policies vanish on undocumented routes, alternate content-types (form vs JSON), or extra bound object fields.",
        "potential_conflict": "Schema-enforced gateway assumes all traffic matches documented spec; runtime framework accepts permissive fallback bindings.",
        "security_impact": "Bypass of gateway authorization, validation, or rate-limit policies via undocumented API surface.",
        "verifiable_conditions": "Differential probe comparing documented vs undocumented verb/content-type/field bindings on local FastAPI/Express fixture.",
        "kb_refs": ["paradigm:intra_api_authz_inconsistency", "arch:modern_api_gateway"],
    },
    {
        "method": "Mechanism Transfer",
        "domains": ["Database Transactions", "Authorization"],
        "mechanism_a": "Read-committed database transactions allow concurrent readers to observe pre-commit snapshots without row locks.",
        "mechanism_b": "Application authorization checks resource ownership/quota in a SELECT query before executing a separate UPDATE/INSERT.",
        "interaction_logic": "Concurrent requests pass the ownership/quota SELECT simultaneously before the first UPDATE commits, violating single-use or transfer-of-ownership invariants.",
        "potential_conflict": "Application assumes read-then-write check is serialized; database isolation level permits concurrent interleaving.",
        "security_impact": "Race-condition privilege retention or duplicate credit/resource consumption.",
        "verifiable_conditions": "Bounded concurrent probe in isolated local test account verifying atomic lock vs non-atomic handler.",
        "kb_refs": ["paradigm:state_machine_toctou"],
    },
]


class CrossDomainSynthesizer:
    def __init__(self, db: ResearchDB | None = None):
        self.db = db or ResearchDB()

    def validate_anti_stitching(self, item: dict) -> list[str]:
        """Enforce §5.4: reject superficial keyword stitching lacking mechanism interaction logic."""
        required = ("mechanism_a", "mechanism_b", "interaction_logic", "potential_conflict", "security_impact", "verifiable_conditions")
        issues = []
        for k in required:
            val = (item.get(k) or "").strip()
            if len(val) < 20:
                issues.append(f"Field '{k}' too brief or missing (min 20 chars to prevent keyword stitching)")
        if len(item.get("domains") or []) < 2:
            issues.append("Cross-domain synthesis requires at least 2 distinct domains")
        return issues

    def create_synthesis(self, item: dict) -> dict:
        method = item.get("method", "Pairwise Synthesis")
        if method not in SYNTHESIS_METHODS:
            raise ValueError(f"Unsupported synthesis method: {method}")
        issues = self.validate_anti_stitching(item)
        if issues:
            raise ValueError(f"Anti-keyword-stitching gate rejected synthesis: {'; '.join(issues)}")

        domains = item["domains"]
        sid = "syn:" + hashlib.sha1(f"{method}|{'|'.join(domains)}|{item['interaction_logic'][:60]}".encode()).hexdigest()[:12]
        now = utc_now()
        with self.db.tx() as conn:
            conn.execute(
                """INSERT INTO cross_domain_syntheses(
                     synth_id, method, domains_json, mechanism_a, mechanism_b, interaction_logic,
                     potential_conflict, security_impact, prior_art_coverage, verifiable_conditions,
                     source_knowledge_ids_json, confidence, lifecycle_state, created_at
                   ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'candidate_staged', ?)
                   ON CONFLICT(synth_id) DO UPDATE SET interaction_logic=excluded.interaction_logic""",
                (
                    sid, method, json.dumps(domains, ensure_ascii=False),
                    item["mechanism_a"], item["mechanism_b"], item["interaction_logic"],
                    item["potential_conflict"], item["security_impact"],
                    item.get("prior_art_coverage", "Potential Research Gap (must cross-check Prior Art Mapper)"),
                    item["verifiable_conditions"],
                    json.dumps(item.get("kb_refs", []), ensure_ascii=False),
                    float(item.get("confidence", 0.65)), now,
                ),
            )
            for ref in item.get("kb_refs", []):
                self.db.add_relation(conn, sid, "synthesis", ref, "knowledge", "synthesizes_from", source_ref="cross_domain_synthesizer")
            self.db.upsert_fts(conn, sid, "synthesis", f"{method}: {' x '.join(domains)}", f"{item['interaction_logic']} {item['potential_conflict']} {item['security_impact']}", f"cross_domain {' '.join(domains)}")
        return {"synth_id": sid, "method": method, "domains": domains, "security_impact": item["security_impact"]}

    def generate_candidates(self, focus_domains: list[str] | None = None) -> list[dict]:
        """Generate grounded cross-domain synthesis candidates filtered by optional target domains."""
        out = []
        focus_l = [d.lower() for d in (focus_domains or [])]
        for bp in CROSS_DOMAIN_BLUEPRINTS:
            if focus_l and not any(any(f in d.lower() for f in focus_l) for d in bp["domains"]):
                continue
            out.append(self.create_synthesis(bp))
        return out or [self.create_synthesis(bp) for bp in CROSS_DOMAIN_BLUEPRINTS[:4]]
