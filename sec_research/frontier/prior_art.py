"""Prior Art Mapper (§3): maps existing research boundaries before claiming any research gap."""
from __future__ import annotations

import hashlib
import json
from sec_research.kb.hybrid_search import HybridKnowledgeSearch
from sec_research.storage.db import ResearchDB, utc_now

AREA_LANDSCAPES: dict[str, dict] = {
    "API Security": {
        "sub_domains": [
            "Authentication", "Authorization", "Object Ownership", "Multi-tenancy",
            "API Gateway", "GraphQL", "REST", "State Management",
            "Cross-service Communication", "Identity Federation", "Business Workflow",
        ],
        "default_tools": ["schemathesis", "nuclei", "mitmproxy", "httpx", "katana"],
        "threat_models": ["Authenticated low-privilege caller", "Cross-tenant principal", "External unauthenticated API client"],
        "typical_uncovered": [
            "Cross-version (v1 vs v2) and REST-vs-GraphQL behavioral authorization divergence",
            "Async event-driven state mutation vs synchronous API authorization check",
            "Gateway path/header normalization discrepancy against internal microservice router",
        ],
    },
    "Identity & Authorization": {
        "sub_domains": ["OAuth 2.0", "OIDC", "SSO", "Token Audience", "Session Boundary", "Delegation", "Role Inheritance", "Multi-tenancy"],
        "default_tools": ["mitmproxy", "playwright", "nuclei"],
        "threat_models": ["Malicious RP/client", "Cross-tenant token replay", "Compromised low-priv delegated service"],
        "typical_uncovered": [
            "Cross-service token audience/scope drift in multi-hop microservice delegation",
            "Tenant context desync across subdomain, JWT claim, and request header",
        ],
    },
    "Modern Web Architecture": {
        "sub_domains": ["Reverse Proxy", "CDN", "Web Cache", "HTTP Parsing Differential", "Browser Boundary", "WebSocket", "SSR", "Edge Computing"],
        "default_tools": ["h2raw", "mitmproxy", "playwright", "httpx"],
        "threat_models": ["Unauthenticated network attacker", "Shared cache / multi-hop proxy intermediary"],
        "typical_uncovered": [
            "HTTP/2-to-HTTP/1.1 framing ambiguity combined with SSR hydration or edge cache keys",
            "Authentication header interaction with unkeyed CDN cache variants",
        ],
    },
    "AI Agent & MCP Security": {
        "sub_domains": ["Indirect Prompt Injection", "MCP Tool Permissions", "Context Isolation", "Cross-Agent Trust", "Tool Output Poisoning"],
        "default_tools": ["sanitizer", "scope_guard", "local_sandbox"],
        "threat_models": ["Malicious external document/repo/API data", "Over-privileged MCP tool server"],
        "typical_uncovered": [
            "Multi-hop cross-agent delegation escalating untrusted data into privileged MCP write tools",
            "Tool schema / output metadata poisoning bypassing prompt-only guardrails",
        ],
    },
    "Open-Source Supply Chain & Patch Security": {
        "sub_domains": ["Incomplete Patches", "Variant Discovery", "Dependency Confusion", "CI/CD Trust Boundary", "Archive/Path Handling"],
        "default_tools": ["bandit", "gh", "git-diff", "osv-scanner"],
        "threat_models": ["Untrusted PR/contributor", "Transitive package consumer", "Crafted archive/input to OSS library"],
        "typical_uncovered": [
            "Sibling APIs or alternate platform codepaths (Windows vs Linux) omitted by a CVE point-fix",
            "Downstream frameworks inheriting violated assumptions after upstream library security patches",
        ],
    },
}


class PriorArtMapper:
    def __init__(self, db: ResearchDB | None = None):
        self.db = db or ResearchDB()
        self.search = HybridKnowledgeSearch(self.db)

    def build_prior_art_map(self, research_area: str, focus_query: str = "") -> dict:
        """Compile a traceable Prior Art Map across papers, CVEs, patches, paradigms, methods, and tools."""
        area = research_area.strip()
        template = AREA_LANDSCAPES.get(area, {
            "sub_domains": [area],
            "default_tools": ["mitmproxy", "schemathesis", "bandit"],
            "threat_models": ["Untrusted external caller", "Authenticated low-privilege caller"],
            "typical_uncovered": [f"Cross-component invariant consistency in {area}", f"Cross-version security constraint drift in {area}"],
        })
        q = f"{area} {focus_query}".strip()
        hits = self.search.hybrid_query(q, limit=25, include_candidates=True)
        results = hits.get("results", [])

        papers = [r["doc_id"] for r in results if r["doc_type"] == "paper"]
        cves = [r["doc_id"] for r in results if r["doc_type"] == "vulnerability"]
        patches = [r["doc_id"] for r in results if r["doc_type"] == "patch"]
        paradigms = [r["doc_id"] for r in results if r["doc_type"] == "paradigm"]
        invariants = [r["doc_id"] for r in results if r["doc_type"] == "invariant"]

        with self.db.tx() as conn:
            methods = [r["method_id"] for r in conn.execute("SELECT method_id FROM research_methods LIMIT 15").fetchall()]
            non_sec = [r["doc_id"] for r in conn.execute("SELECT doc_id FROM non_security_knowledge LIMIT 10").fetchall()]
            neg_covered = [
                r["original_hypothesis"] for r in conn.execute(
                    "SELECT original_hypothesis FROM negative_knowledge WHERE category IN ('Previously Studied','Covered Research Area') LIMIT 10"
                ).fetchall()
            ]

        covered = []
        if cves:
            covered.append(f"Known disclosed vulnerabilities indexed ({len(cves)} matched CVEs/GHSAs)")
        if papers:
            covered.append(f"Academic literature indexed ({len(papers)} matched papers; check fulltext_status)")
        if paradigms:
            covered.append(f"Established/research-backed paradigms ({len(paradigms)} cards)")
        if patches:
            covered.append(f"Archived real security patch diffs ({len(patches)} patches)")
        if neg_covered:
            covered.append(f"Previously studied/covered negative-knowledge areas ({len(neg_covered)})")

        limitations = [
            "Local KB contains a bounded slice of global literature; absence in local KB is NEVER proof of global novelty.",
            "Papers marked abstract_only cannot confirm full experimental threat-model coverage.",
            "Single-endpoint tools miss cross-service, cross-version, and asynchronous state invariants.",
        ]
        # Never claim absolute novelty without multi-source confirmation: mark as Potential Research Gap
        potential_gaps = [
            {"gap": g, "status": "Potential Research Gap", "requires_external_prior_art_check": True}
            for g in template["typical_uncovered"]
        ]

        evidence_sources = sorted(set(papers[:5] + cves[:5] + patches[:5] + paradigms[:4] + invariants[:4] + non_sec[:3]))
        coverage_score = round(min(1.0, (len(papers) * 0.06 + len(cves) * 0.04 + len(patches) * 0.08 + len(paradigms) * 0.12)), 3)
        confidence = round(min(0.9, 0.35 + 0.05 * len(evidence_sources)), 3)

        map_id = "pam:" + hashlib.sha1(f"{area}|{focus_query}".lower().encode()).hexdigest()[:10]
        now = utc_now()
        with self.db.tx() as conn:
            conn.execute(
                """INSERT INTO prior_art_maps(
                     map_id, research_area, sub_domains_json, related_papers_json, related_cves_json,
                     related_patches_json, existing_methods_json, existing_tools_json, threat_models_json,
                     covered_conditions_json, uncovered_conditions_json, known_limitations_json,
                     potential_gaps_json, coverage_score, confidence, evidence_sources_json,
                     lifecycle_state, created_at, updated_at
                   ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'candidate_staged', ?, ?)
                   ON CONFLICT(map_id) DO UPDATE SET
                     related_papers_json=excluded.related_papers_json, related_cves_json=excluded.related_cves_json,
                     related_patches_json=excluded.related_patches_json, coverage_score=excluded.coverage_score,
                     confidence=excluded.confidence, evidence_sources_json=excluded.evidence_sources_json, updated_at=excluded.updated_at""",
                (
                    map_id, area,
                    json.dumps(template["sub_domains"], ensure_ascii=False),
                    json.dumps(papers, ensure_ascii=False),
                    json.dumps(cves, ensure_ascii=False),
                    json.dumps(patches, ensure_ascii=False),
                    json.dumps(methods, ensure_ascii=False),
                    json.dumps(template["default_tools"], ensure_ascii=False),
                    json.dumps(template["threat_models"], ensure_ascii=False),
                    json.dumps(covered, ensure_ascii=False),
                    json.dumps(template["typical_uncovered"], ensure_ascii=False),
                    json.dumps(limitations, ensure_ascii=False),
                    json.dumps(potential_gaps, ensure_ascii=False),
                    coverage_score, confidence,
                    json.dumps(evidence_sources, ensure_ascii=False), now, now,
                ),
            )
            for eid in evidence_sources[:8]:
                self.db.add_relation(conn, map_id, "prior_art_map", eid, "knowledge", "maps_prior_art", source_ref="prior_art_mapper")
            self.db.upsert_fts(conn, map_id, "prior_art_map", f"Prior Art Map: {area}", " ".join(template["sub_domains"] + template["typical_uncovered"]), f"prior_art {area}")

        return {
            "map_id": map_id,
            "research_area": area,
            "sub_domains": template["sub_domains"],
            "related_papers": papers,
            "related_cves": cves,
            "related_patches": patches,
            "existing_methods": methods,
            "existing_tools": template["default_tools"],
            "threat_models": template["threat_models"],
            "covered_conditions": covered,
            "uncovered_conditions": template["typical_uncovered"],
            "known_limitations": limitations,
            "potential_gaps": potential_gaps,
            "coverage_score": coverage_score,
            "confidence": confidence,
            "evidence_sources": evidence_sources,
        }
