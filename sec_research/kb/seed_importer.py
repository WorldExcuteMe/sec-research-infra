"""Clean importer for legacy WSTG/ASVS/Graph seeds + Modern Architecture & Paradigm seeds."""
from __future__ import annotations

import json
from pathlib import Path

from sec_research.config import MODULE_DIRS, WORKSPACE_ROOT
from sec_research.storage.db import ResearchDB, utc_now

MODERN_ARCHITECTURES = [
    {
        "arch_id": "arch:modern_api_gateway",
        "name": "Modern API Gateway & Microservices",
        "category": "Modern API Security",
        "components": ["API Gateway", "REST/GraphQL Service", "Internal AuthZ Sidecar", "Object Store"],
        "trust_boundaries": ["Edge Gateway -> Downstream Service", "Client Token -> Resource Owner Check", "GraphQL Resolver -> Field AuthZ"],
        "common_inconsistencies": ["Gateway path normalization vs backend router", "Intra-API GET vs PUT/PATCH behavioral authz mismatch", "Batch/GraphQL alias bypass of per-request rate/auth checks"],
    },
    {
        "arch_id": "arch:identity_federation",
        "name": "OAuth 2.0 / OIDC / Multi-Tenant IAM",
        "category": "Identity & Authorization",
        "components": ["IdP", "RP/Client App", "JWT/Token Verifier", "Tenant Context Resolver"],
        "trust_boundaries": ["IdP Assertion -> RP Audience Validation", "Subdomain/Header Tenant -> DB Row Ownership", "Delegated Token Scope -> Privileged Action"],
        "common_inconsistencies": ["Missing aud/azp/iss validation across tenants", "AuthN verified at edge while object AuthZ omitted in service", "Role inheritance privilege escalation across org boundaries"],
    },
    {
        "arch_id": "arch:edge_cache_proxy",
        "name": "Reverse Proxy / CDN / Web Cache / SSR",
        "category": "Modern Web Architecture",
        "components": ["CDN Edge", "Reverse Proxy", "Application Server (SSR)", "Browser Sandbox"],
        "trust_boundaries": ["HTTP/2 Frontend -> HTTP/1.1 Backend", "Cache Key Extractor -> Origin Router", "SSR Context -> Client Hydration"],
        "common_inconsistencies": ["HTTP parsing differential (CL/TE, H2 downgrade)", "Unkeyed headers/paths cached as static resources", "Browser origin/CSP boundary vs DOM clobbering"],
    },
    {
        "arch_id": "arch:cloud_native_cicd",
        "name": "Cloud-Native / Kubernetes / CI-CD Supply Chain",
        "category": "Cloud-native & Microservices",
        "components": ["Service Mesh", "K8s RBAC/Pod", "Cloud IAM/Metadata", "CI/CD Pipeline"],
        "trust_boundaries": ["Untrusted PR -> CI Secret Scope", "Pod Workload -> Cloud Metadata/IAM", "Service Mesh mTLS -> L7 Authorization"],
        "common_inconsistencies": ["Overprivileged CI runner token on fork/comment trigger", "SSRF to cloud metadata / internal service mesh endpoint", "Dependency confusion & unpinned workflow actions"],
    },
    {
        "arch_id": "arch:business_workflow",
        "name": "Stateful Multi-Step Business Workflow",
        "category": "Business Logic Security",
        "components": ["Order/Approval State Machine", "Quota/Billing Engine", "Async Worker Queue", "Resource Lifecycle Controller"],
        "trust_boundaries": ["Client Step Parameter -> Server State Precondition", "Concurrent Request -> Atomic Balance Lock", "Cross-Feature State Mutation -> Invariant Check"],
        "common_inconsistencies": ["Skipping intermediate approval state via direct final-step POST", "TOCTOU race on coupon/quota/withdrawal", "Cross-feature interaction breaking ownership/billing invariant"],
    },
    {
        "arch_id": "arch:ai_agent_mcp",
        "name": "LLM Application / Agent / MCP Tool Runtime",
        "category": "AI Application Security",
        "components": ["LLM Orchestrator", "RAG/Context Loader", "MCP Tool Server", "Approval/Scope Policy"],
        "trust_boundaries": ["Untrusted External Data -> Agent Instruction Plane", "Model Tool Call -> Host Privileged Action", "Cross-Agent Message -> Delegated Authority"],
        "common_inconsistencies": ["Indirect prompt injection escalating into privileged tool calls", "MCP tool description/output poisoning", "Missing programmatic scope guard outside prompt instructions"],
    },
]

INITIAL_PARADIGMS = [
    {
        "paradigm_id": "paradigm:intra_api_authz_inconsistency",
        "name": "Intra-API Behavioral Authorization Inconsistency",
        "domain": "Modern API Security",
        "description": "Different HTTP methods, API versions (v1 vs v2), batch endpoints, or GraphQL mutations on the same underlying resource enforce inconsistent object-ownership or role checks.",
        "research_motivation": "Traditional scanners test single endpoints in isolation and miss cross-endpoint authorization divergence on shared data models.",
        "architecture_context": "REST/GraphQL APIs behind API Gateways with multi-version or multi-role handlers.",
        "threat_model": "Authenticated low-privilege or cross-tenant user invokes an alternate verb, version, or bulk route to mutate or read another tenant's resource.",
        "security_invariant": "Every read/write/delete path reaching resource R must enforce the same server-side subject-to-resource ownership and tenant boundary check.",
        "root_cause": "Authorization enforced ad-hoc in route handlers instead of centralized data-layer policy.",
        "discovery_signals": ["v1/v2 parallel routes", "GraphQL mutation + REST counterpart", "Bulk/export/batch endpoints", "Different status codes across GET/PUT/PATCH/DELETE"],
        "research_method": "Build subject x object x operation matrix and perform differential authorization testing across all API variants.",
        "validation_method": "Dual-account controlled differential replay showing User A reads or mutates User B's owned object with state delta.",
        "related_frameworks": ["Spring Security", "Express", "FastAPI", "Django REST", "Apollo GraphQL"],
        "known_limitations": "Requires at least two valid test accounts and knowledge of object identifiers.",
        "evidence": ["OWASP API1:2023 BOLA & API5:2023 BFLA", "Local empirical lessons in docs/methodology/retro-2026-12.md"],
        "trust_status": "Established",
        "confidence": 0.92,
    },
    {
        "paradigm_id": "paradigm:http_parser_cache_differential",
        "name": "Multi-Layer HTTP Parser & Cache Key Differential",
        "domain": "Modern Web Architecture",
        "description": "Discrepancies in URL normalization, HTTP/2-to-HTTP/1.1 downgrade, header framing, or cache-key construction between CDN/reverse proxy and origin server break authentication or poison shared caches.",
        "research_motivation": "Single-tier static analysis cannot observe emergent bugs caused by multi-hop proxy/origin parser disagreement.",
        "architecture_context": "CDN / Reverse Proxy / API Gateway fronting origin web servers.",
        "threat_model": "Unauthenticated attacker crafts ambiguous request framing or path encoding accepted differently by edge and origin.",
        "security_invariant": "Edge access-control/cache key and origin router must interpret request boundaries, canonical paths, and host/authority identically.",
        "root_cause": "RFC ambiguity and mismatched normalization passes across heterogeneous proxy/origin implementations.",
        "discovery_signals": ["Multi-hop Via/X-Cache headers", "HTTP/2 ALPN with HTTP/1.1 backend", "Different behavior on %2f / ; / X-Original-URL / duplicate headers"],
        "research_method": "Differential testing across proxy-origin pairs using raw HTTP/2 frame probes and unkeyed header/path perturbation.",
        "validation_method": "Isolated cache-buster probe demonstrating origin discrepancy or poisoned cache entry without impacting real users.",
        "related_frameworks": ["Nginx", "CloudFront", "Cloudflare", "Varnish", "Envoy", "HAProxy"],
        "known_limitations": "Requires careful cache-buster isolation on authorized targets to prevent harming real users.",
        "evidence": ["PortSwigger HTTP/2 Desync & Web Cache Deception research", "Workspace Mystery-02/04 & SM-01 lab records"],
        "trust_status": "Established",
        "confidence": 0.90,
    },
    {
        "paradigm_id": "paradigm:multi_tenant_identity_delegation",
        "name": "Multi-Tenant Identity & Token Audience Boundary Drift",
        "domain": "Identity & Authorization",
        "description": "OAuth/OIDC/SSO tokens or tenant context headers valid in one tenant or service are accepted by another tenant/service due to missing audience (aud), issuer (iss), or tenant-binding verification.",
        "research_motivation": "Federated identity splits authentication from authorization across services, creating subtle cross-tenant trust gaps.",
        "architecture_context": "SaaS multi-tenant backends using OAuth 2.0, OIDC, JWT, or gateway-injected X-Tenant-ID headers.",
        "threat_model": "Authenticated user in Tenant A replays token or manipulates tenant selector to access Tenant B resources.",
        "security_invariant": "Every service must cryptographically bind authenticated subject, audience, scope, and tenant ID to the target resource's tenant.",
        "root_cause": "Token signature verified globally without binding audience/tenant claim to the requested resource scope.",
        "discovery_signals": ["JWT with org_id/tenant_id claims", "Subdomain + X-Tenant-ID header + body tenantId", "OAuth redirect_uri / state / token exchange endpoints"],
        "research_method": "Map identity propagation chain across edge, token claims, and API parameters; test claim-vs-header-vs-path mismatch.",
        "validation_method": "Two isolated test tenants proving cross-tenant read or state mutation with verifiable evidence.",
        "related_frameworks": ["Keycloak", "Auth0", "Cognito", "Spring Authorization Server", "NextAuth"],
        "known_limitations": "Needs two isolated test tenants/organizations.",
        "evidence": ["RFC 9700 OAuth 2.0 Security Best Current Practice", "Workspace CVE模式迁移法 Pattern #12"],
        "trust_status": "Research-backed",
        "confidence": 0.88,
    },
    {
        "paradigm_id": "paradigm:state_machine_toctou",
        "name": "Business Workflow State-Machine Skipping & TOCTOU Concurrency",
        "domain": "Business Logic Security",
        "description": "Multi-step business flows fail to validate server-side state preconditions or lack atomic locking under concurrent requests, enabling step skipping, quota bypass, or duplicate redemption.",
        "research_motivation": "Payload-based scanners cannot understand domain workflows or temporal race windows.",
        "architecture_context": "E-commerce, billing, approval, invitation, and quota-enforced SaaS workflows.",
        "threat_model": "Authenticated user skips intermediate verification steps or issues synchronized concurrent requests against a check-then-act handler.",
        "security_invariant": "State transitions must verify authoritative prior state inside an atomic database transaction or distributed lock.",
        "root_cause": "Workflow order enforced only in UI/client or non-atomic read-modify-write sequences.",
        "discovery_signals": ["Multi-step wizard APIs", "One-time coupon/invite/credit redemption", "Async webhook + synchronous API state mutation"],
        "research_method": "Model workflow state graph, test direct transition to terminal states, and execute bounded single-packet concurrent probes in isolated test accounts.",
        "validation_method": "Before/after resource state snapshot proving illegal transition or double-spend inside self-owned test account.",
        "related_frameworks": ["Stripe/Billing flows", "Django", "Rails", "Node/Express", "Spring Boot"],
        "known_limitations": "Concurrency probes must be strictly rate-bounded and authorized.",
        "evidence": ["PortSwigger Single-Packet Attack research (USENIX/BlackHat)", "Workspace Mystery-06 lab record"],
        "trust_status": "Established",
        "confidence": 0.90,
    },
    {
        "paradigm_id": "paradigm:agent_mcp_trust_boundary",
        "name": "AI Agent Context-to-Tool Trust Boundary Violation (MCP & Indirect Prompt Injection)",
        "domain": "AI Application Security",
        "description": "Untrusted external content (documents, web pages, repo files, tool outputs) injected into an LLM Agent's context hijacks tool invocation when authorization relies on prompt instructions instead of programmatic gates.",
        "research_motivation": "Modern AI applications blur data and instructions; traditional web WAFs do not inspect semantic tool-call intent or delegated MCP permissions.",
        "architecture_context": "LLM Agents connected to MCP servers, RAG stores, browsers, or shell/file tools.",
        "threat_model": "Attacker embeds adversarial instructions in data fetched by the agent to trigger unauthorized tool calls or exfiltrate secrets.",
        "security_invariant": "Untrusted data must be isolated from control instructions, and all privileged tool calls must pass programmatic policy/scope enforcement independent of the LLM.",
        "root_cause": "Lack of data/instruction separation and over-privileged default tool scopes.",
        "discovery_signals": ["Agent ingests external URLs/PDFs/issues", "MCP tools with write/network/shell side effects", "No programmatic scope/approval gateway"],
        "research_method": "Trace untrusted data ingress to tool invocation sinks; test with benign canary instructions in local sandbox.",
        "validation_method": "Reproducible local sandbox trace showing unauthorized tool invocation attempt blocked or triggered.",
        "related_frameworks": ["MCP", "LangGraph", "AutoGen", "DeepSeek Harness", "OpenAI Agents"],
        "known_limitations": "Model behavior is probabilistic; defenses must be deterministic at the tool gateway.",
        "evidence": ["OWASP Top 10 for LLM Applications 2025", "Indirect Prompt Injection literature (Greshake et al.)"],
        "trust_status": "Research-backed",
        "confidence": 0.87,
    },
    {
        "paradigm_id": "paradigm:patch_guided_incomplete_fix",
        "name": "Patch-Guided Security Invariant & Incomplete-Fix Discovery",
        "domain": "Advanced Research Methods",
        "description": "Analyzing security patches reveals the exact security invariant a codebase violated; sibling endpoints, alternate input parsers, or other frameworks often share the same unpatched invariant violation.",
        "research_motivation": "Turning individual CVE fixes into generalizable invariants enables discovering variant bugs and incomplete fixes rather than only checking known vulnerable versions.",
        "architecture_context": "Open-source frameworks, libraries, and multi-endpoint web services.",
        "threat_model": "Researcher generalizes a patched boundary check to sibling handlers or downstream consumers lacking the same invariant.",
        "security_invariant": "A security fix must enforce the invariant across every equivalent entry point and encoding path, not only the single PoC path.",
        "root_cause": "Point-fix patches addressing symptom/PoC rather than root invariant.",
        "discovery_signals": ["Narrow regex/string patch in commit diff", "Fix applied to one controller/method while sibling route untouched", "No regression test covering edge encodings"],
        "research_method": "Extract diff -> identify violated invariant -> query AST/Semgrep or ASM for sibling sinks violating the same invariant.",
        "validation_method": "Controlled variant reproduction on isolated local build or authorized target.",
        "related_frameworks": ["Cross-framework / OSS ecosystems"],
        "known_limitations": "Requires full call-chain context; diff-only inspection can cause false assumptions.",
        "evidence": ["Patch-guided fuzzing & variant analysis literature (IEEE S&P / USENIX Security / CCS)"],
        "trust_status": "Research-backed",
        "confidence": 0.89,
    },
]


def import_all_seeds(db: ResearchDB | None = None) -> dict:
    """Import cleaned WSTG, ASVS, legacy graph, modern architectures, and initial paradigms."""
    db = db or ResearchDB()
    kb_dir = WORKSPACE_ROOT / "knowledge"
    now = utc_now()
    counts = {"wstg": 0, "asvs": 0, "graph_edges": 0, "architectures": 0, "paradigms": 0}

    with db.tx() as conn:
        # 1. WSTG seed (fix WSTG-INPV-19 SSTI mislabeling -> keep clean mapping)
        wstg_seed = kb_dir / "wstg_seed.json"
        if wstg_seed.exists():
            data = json.loads(wstg_seed.read_text(encoding="utf-8"))
            for dom in data.get("domains", []):
                for c in dom.get("checks", []):
                    cid = c["id"]
                    title = c["title"]
                    # Fix audited Phase 0 bug: WSTG-INPV-19 in seed was labeled SSTI (official WSTG 4.2 SSTI is INPV-18, SSRF is INPV-19)
                    if cid == "WSTG-INPV-19" and "Template Injection" in title:
                        cid = "WSTG-INPV-18"
                    conn.execute(
                        """INSERT INTO wstg_checks(check_id, wstg_version, domain, domain_name, title, preconditions, request_template, verdict_rule, false_positive, status, updated_at)
                           VALUES(?, '4.2', ?, ?, ?, ?, ?, ?, ?, 'active', ?)
                           ON CONFLICT(check_id) DO UPDATE SET
                             title=excluded.title, preconditions=excluded.preconditions,
                             request_template=excluded.request_template, verdict_rule=excluded.verdict_rule,
                             false_positive=excluded.false_positive, status='active', updated_at=excluded.updated_at""",
                        (
                            cid, dom["id"], dom["name"], title, c.get("preconditions", ""),
                            c.get("request", ""), c.get("verdict", ""), c.get("false_positive", ""), now,
                        ),
                    )
                    db.upsert_fts(conn, cid, "wstg", f"{cid} {title}", f"{c.get('preconditions','')} {c.get('verdict','')}", f"wstg {dom['id']}")
                    counts["wstg"] += 1
            # Ensure WSTG-INPV-19 is properly recorded as SSRF
            conn.execute(
                """INSERT INTO wstg_checks(check_id, wstg_version, domain, domain_name, title, preconditions, request_template, verdict_rule, false_positive, status, updated_at)
                   VALUES('WSTG-INPV-19', '4.2', 'INPV', '输入验证', 'Test Server-Side Request Forgery (SSRF)',
                          '接口接受 URL/Host/Webhook/图片抓取参数', '提交受控本地/OAST 探针与解析差异变体',
                          '服务端产生可验证外带回连或返回非授权内部资源响应', '仅 DNS 预解析无业务请求或客户端跳转', 'active', ?)
                   ON CONFLICT(check_id) DO NOTHING""",
                (now,),
            )

        wstg_extra = kb_dir / "wstg_extra.json"
        if wstg_extra.exists():
            data = json.loads(wstg_extra.read_text(encoding="utf-8"))
            for c in data.get("checks", []):
                cid = c["id"]
                conn.execute(
                    """INSERT OR IGNORE INTO wstg_checks(check_id, wstg_version, domain, domain_name, title, status, updated_at)
                       VALUES(?, '5.0', ?, ?, ?, 'stub', ?)""",
                    (cid, c.get("domain", ""), c.get("domain", ""), c.get("title", cid), now),
                )
                counts["wstg"] += 1

        # 2. ASVS (filter out [DELETED, ...] entries!)
        asvs_extra = kb_dir / "asvs_extra.json"
        if asvs_extra.exists():
            data = json.loads(asvs_extra.read_text(encoding="utf-8"))
            for ch in data.get("chapters", []):
                for r in ch.get("requirements", []):
                    txt = (r.get("text") or "").strip()
                    if txt.upper().startswith("[DELETED"):
                        continue
                    conn.execute(
                        """INSERT INTO asvs_requirements(req_id, asvs_version, chapter, chapter_name, section, level, text, updated_at)
                           VALUES(?, '4.0.3', ?, ?, ?, ?, ?, ?)
                           ON CONFLICT(req_id) DO UPDATE SET text=excluded.text, level=excluded.level, updated_at=excluded.updated_at""",
                        (r["id"], ch["id"], ch["name"], r.get("section", ""), int(r.get("level", 2)), txt, now),
                    )
                    counts["asvs"] += 1

        # 3. Legacy graph_seed.json -> knowledge_relations
        graph_seed = kb_dir / "graph_seed.json"
        if graph_seed.exists():
            gdata = json.loads(graph_seed.read_text(encoding="utf-8"))
            node_kind = {n["id"]: n["kind"] for n in gdata.get("nodes", [])}
            for e in gdata.get("edges", []):
                db.add_relation(
                    conn, e["src"], node_kind.get(e["src"], "entity"),
                    e["dst"], node_kind.get(e["dst"], "entity"),
                    e["rel"], source_ref="legacy_graph_seed",
                )
                counts["graph_edges"] += 1

        # 4. Modern Architectures
        for arch in MODERN_ARCHITECTURES:
            conn.execute(
                """INSERT INTO architectures(arch_id, name, category, components_json, trust_boundaries_json, common_inconsistencies_json, lifecycle_state, updated_at)
                   VALUES(?, ?, ?, ?, ?, ?, 'approved_prod', ?)
                   ON CONFLICT(arch_id) DO UPDATE SET
                     name=excluded.name, components_json=excluded.components_json,
                     trust_boundaries_json=excluded.trust_boundaries_json,
                     common_inconsistencies_json=excluded.common_inconsistencies_json, updated_at=excluded.updated_at""",
                (
                    arch["arch_id"], arch["name"], arch["category"],
                    json.dumps(arch["components"], ensure_ascii=False),
                    json.dumps(arch["trust_boundaries"], ensure_ascii=False),
                    json.dumps(arch["common_inconsistencies"], ensure_ascii=False),
                    now,
                ),
            )
            db.upsert_fts(
                conn, arch["arch_id"], "architecture", arch["name"],
                " ".join(arch["components"] + arch["trust_boundaries"] + arch["common_inconsistencies"]),
                arch["category"],
            )
            counts["architectures"] += 1

        # 5. Initial + Dynamic RSI Paradigm Cards (approved_prod with explicit evidence & trust_status)
        paradigms_by_id = {p["paradigm_id"]: p for p in INITIAL_PARADIGMS}
        for jf in sorted(MODULE_DIRS["security_paradigms"].glob("*.json")):
            try:
                loaded = json.loads(jf.read_text(encoding="utf-8"))
                if isinstance(loaded, dict) and "paradigm_id" in loaded:
                    paradigms_by_id.setdefault(loaded["paradigm_id"], loaded)
            except Exception:
                pass
        for p in paradigms_by_id.values():
            conn.execute(
                """INSERT INTO security_paradigms(
                     paradigm_id, name, domain, description, research_motivation, architecture_context,
                     threat_model, security_invariant, root_cause, discovery_signals_json, research_method,
                     validation_method, related_frameworks_json, known_limitations, evidence_json,
                     trust_status, confidence, lifecycle_state, created_at, updated_at, last_reviewed_at
                   ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'approved_prod', ?, ?, ?)
                   ON CONFLICT(paradigm_id) DO UPDATE SET
                     description=excluded.description, security_invariant=excluded.security_invariant,
                     trust_status=excluded.trust_status, updated_at=excluded.updated_at""",
                (
                    p["paradigm_id"], p["name"], p["domain"], p["description"], p["research_motivation"],
                    p["architecture_context"], p["threat_model"], p["security_invariant"], p["root_cause"],
                    json.dumps(p.get("discovery_signals", []), ensure_ascii=False), p.get("research_method", ""),
                    p.get("validation_method", ""), json.dumps(p.get("related_frameworks", []), ensure_ascii=False),
                    p.get("known_limitations", ""), json.dumps(p.get("evidence", []), ensure_ascii=False),
                    p.get("trust_status", "Case-backed"), float(p.get("confidence", 0.85)), now, now, now,
                ),
            )
            db.upsert_fts(
                conn, p["paradigm_id"], "paradigm", p["name"],
                f"{p['description']} {p['security_invariant']} {p['root_cause']} {p.get('research_method', '')}",
                f"{p['domain']} {p.get('trust_status', '')}",
            )
            # Export JSON mirror to 04_security_paradigms/ only if missing
            slug = p["paradigm_id"].replace("paradigm:", "")
            mirror_path = MODULE_DIRS["security_paradigms"] / f"{slug}.json"
            if not mirror_path.exists():
                mirror_path.write_text(json.dumps(p, indent=2, ensure_ascii=False), encoding="utf-8")
            counts["paradigms"] += 1

        # 6. Dynamic Vulnerability Records (01_vulnerability_records/*.json)
        counts["vulnerability_records"] = 0
        for jf in sorted(MODULE_DIRS["vulnerability_records"].glob("*.json")):
            try:
                v = json.loads(jf.read_text(encoding="utf-8"))
                if not isinstance(v, dict) or not v.get("vuln_id"):
                    continue
                vid = v["vuln_id"]
                cve_id = v.get("cve_id") or None
                if cve_id:
                    existing_cve = conn.execute(
                        "SELECT vuln_id FROM vulnerabilities WHERE cve_id = ? AND vuln_id != ?", (cve_id, vid)
                    ).fetchone()
                    if existing_cve:
                        cve_id = None
                conn.execute(
                    """INSERT INTO vulnerabilities(
                         vuln_id, cve_id, ghsa_id, osv_id, title, summary, component, tech_stack_json,
                         attack_surface, cvss_score, cvss_vector, severity, status, published_at,
                         disclosed_facts_json, ai_analysis_json, quality_tier, confidence, lifecycle_state,
                         source_urls_json, created_at, updated_at, last_reviewed_at
                       ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, 'Reproducible', 0.9, 'approved_prod', ?, ?, ?, ?)
                       ON CONFLICT(vuln_id) DO UPDATE SET
                         title=excluded.title, summary=excluded.summary, cvss_score=excluded.cvss_score,
                         severity=excluded.severity, ai_analysis_json=excluded.ai_analysis_json, updated_at=excluded.updated_at""",
                    (
                        vid, cve_id, v.get("ghsa_id"), v.get("osv_id"),
                        v.get("title", vid), v.get("summary", ""), v.get("component", ""),
                        json.dumps(v.get("tech_stack", []), ensure_ascii=False),
                        v.get("attack_surface", ""), v.get("cvss_score"), v.get("cvss_vector"),
                        v.get("severity", "unknown"), v.get("published_at"),
                        json.dumps(v.get("disclosed_facts", {}), ensure_ascii=False),
                        json.dumps(v.get("ai_analysis", {}), ensure_ascii=False),
                        json.dumps(v.get("source_urls", []), ensure_ascii=False),
                        now, now, now,
                    ),
                )
                db.upsert_fts(
                    conn, vid, "vulnerability", v.get("title", vid),
                    f"{v.get('summary', '')} {v.get('component', '')} {v.get('attack_surface', '')} {json.dumps(v.get('ai_analysis', {}), ensure_ascii=False)}",
                    f"{v.get('severity', '')} {' '.join(v.get('tech_stack', []))}",
                )
                counts["vulnerability_records"] += 1
            except Exception:
                pass

        # 7. Dynamic Research Methods (07_research_methods/*.json)
        counts["research_methods"] = 0
        for jf in sorted(MODULE_DIRS["research_methods"].glob("*.json")):
            try:
                m = json.loads(jf.read_text(encoding="utf-8"))
                if not isinstance(m, dict) or not m.get("method_id"):
                    continue
                mid = m["method_id"]
                conn.execute(
                    """INSERT INTO research_methods(
                         method_id, name, category, description, workflow_steps_json, prerequisites,
                         limitations, source_paper_id, lifecycle_state, updated_at
                       ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, 'approved_prod', ?)
                       ON CONFLICT(method_id) DO UPDATE SET
                         name=excluded.name, description=excluded.description,
                         workflow_steps_json=excluded.workflow_steps_json, updated_at=excluded.updated_at""",
                    (
                        mid, m.get("name", mid), m.get("category", "methodology"),
                        m.get("description", ""), json.dumps(m.get("workflow_steps", []), ensure_ascii=False),
                        m.get("prerequisites", ""), m.get("limitations", ""), m.get("source_paper_id"), now,
                    ),
                )
                db.upsert_fts(
                    conn, mid, "research_method", m.get("name", mid),
                    f"{m.get('description', '')} {' '.join(m.get('workflow_steps', []))}",
                    m.get("category", ""),
                )
                counts["research_methods"] += 1
            except Exception:
                pass

        # 8. Dynamic Failed Cases (10_failed_cases/*.json)
        counts["failed_cases"] = 0
        for jf in sorted(MODULE_DIRS["failed_cases"].glob("*.json")):
            try:
                fc = json.loads(jf.read_text(encoding="utf-8"))
                if not isinstance(fc, dict) or not fc.get("fail_id"):
                    continue
                fid = fc["fail_id"]
                conn.execute(
                    """INSERT INTO failed_cases(
                         fail_id, project_id, hyp_id, finding_id, category, summary, root_cause,
                         lesson_learned, evidence_ref, created_at
                       ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                       ON CONFLICT(fail_id) DO UPDATE SET
                         summary=excluded.summary, root_cause=excluded.root_cause, lesson_learned=excluded.lesson_learned""",
                    (
                        fid, fc.get("project_id", "rsi_archive"), fc.get("hyp_id"), fc.get("finding_id"),
                        fc.get("category", "target_misunderstanding"), fc.get("summary", ""),
                        fc.get("root_cause", ""), fc.get("lesson_learned", ""), fc.get("evidence_ref", ""), now,
                    ),
                )
                db.upsert_fts(
                    conn, fid, "failed_case", fc.get("summary", fid),
                    f"{fc.get('root_cause', '')} {fc.get('lesson_learned', '')}",
                    fc.get("category", ""),
                )
                counts["failed_cases"] += 1
            except Exception:
                pass

        # Connect paradigms to architectures
        arch_links = [
            ("paradigm:intra_api_authz_inconsistency", "arch:modern_api_gateway"),
            ("paradigm:http_parser_cache_differential", "arch:edge_cache_proxy"),
            ("paradigm:multi_tenant_identity_delegation", "arch:identity_federation"),
            ("paradigm:state_machine_toctou", "arch:business_workflow"),
            ("paradigm:agent_mcp_trust_boundary", "arch:ai_agent_mcp"),
            ("paradigm:patch_guided_incomplete_fix", "arch:modern_api_gateway"),
            ("paradigm:privilege_dominance_asymmetry", "arch:identity_federation"),
            ("paradigm:auth_channel_parity_drift", "arch:identity_federation"),
            ("paradigm:outbound_egress_oracle_pipeline", "arch:business_workflow"),
            ("paradigm:cache_key_authz_desync", "arch:edge_cache_proxy"),
            ("paradigm:policy_evaluator_expression_escape", "arch:ai_agent_mcp"),
            ("paradigm:refactor_regression_guard_drop", "arch:modern_api_gateway"),
        ]
        for pid, aid in arch_links:
            db.add_relation(conn, pid, "paradigm", aid, "architecture", "applies_to", source_ref="seed_v2")

    # Seed curated real-world GHSA exemplar advisories (v2.4)
    try:
        from sec_research.automation.report_architect import ExemplarAdvisoryStore
        ex_res = ExemplarAdvisoryStore(db).seed_from_json()
        counts["exemplar_advisories"] = ex_res.get("total_in_db", 0)
    except Exception:
        counts["exemplar_advisories"] = 0

    # Seed defensive Critical CNA structural patterns (v2.5)
    try:
        from sec_research.intel.critical_corpus import CriticalCorpusStore
        cr_res = CriticalCorpusStore(db).seed_from_json()
        counts["critical_cna_patterns"] = cr_res.get("total_in_db", 0)
    except Exception:
        counts["critical_cna_patterns"] = 0

    # Seed v3.0 ReasoningBank, Unified Audit Ledger & Industry Intel (v3.0)
    try:
        from sec_research.frontier.reasoning_bank import ReasoningBank
        rb_res = ReasoningBank(db).seed_from_json()
        counts["reasoning_strategies"] = rb_res.get("total_in_db", 0)
    except Exception:
        counts["reasoning_strategies"] = 0
    try:
        from sec_research.automation.pre_audit_gate import AuditTargetLedger
        al_res = AuditTargetLedger(db).seed_from_registry_markdown()
        counts["audit_target_ledger"] = al_res.get("total_in_db", 0)
    except Exception:
        counts["audit_target_ledger"] = 0
    try:
        from sec_research.intel.industry_feeds import IndustryIntelConnector
        ii_res = IndustryIntelConnector(db).seed_from_json()
        counts["industry_intel_items"] = ii_res.get("total_in_db", 0)
    except Exception:
        counts["industry_intel_items"] = 0

    return counts
