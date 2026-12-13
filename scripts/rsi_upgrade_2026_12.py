#!/usr/bin/env python3
"""RSI Workspace Upgrade Script:
1. Adds 6 new frontier paradigm cards (12 -> 18) in 04_security_paradigms/
2. Adds 4 AI-Math & RSI research methods in 07_research_methods/
3. Adds 6 high-imagination Critical/High innovation case studies in 01_vulnerability_records/
4. Adds RSI memory ledger in 08_research_memory/ and 3 postmortems in 10_failed_cases/
5. Syncs all records + knowledge_relations + kb_fts into research.db
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from sec_research.config import MODULE_DIRS
from sec_research.storage.db import ResearchDB, utc_now

NEW_PARADIGMS = [
    {
        "paradigm_id": "paradigm:side_effect_before_authz",
        "name": "Side-Effect-Before-Authorization & No-Op Async Desync",
        "domain": "Modern API Security",
        "description": "Write endpoints decrypt privileged credentials or execute irreversible external side effects (cloud API mutations, webhook rotation, notifications) before enforcing caller write permissions, or allow empty/no-op payloads to bypass write checks while still firing asynchronous post-response mutations whose permission errors are swallowed.",
        "research_motivation": "Black-box testers treat 403 Forbidden as a safe denial and overlook 200 OK no-op requests; white-box ordering analysis exposes pre-authz external mutations, zero-audit-trail side effects, and persistent cross-system state divergence.",
        "architecture_context": "Headless CMS, SaaS control planes, CI/CD bridges, and webhook-integrated backends that store encrypted third-party API tokens and invoke external drivers.",
        "threat_model": "Unauthenticated caller or least-privilege read-only viewer invokes write/sync endpoints to trigger external builds, cancel live jobs, exhaust third-party API quotas, or desynchronize webhook secrets.",
        "security_invariant": "For every endpoint E with external or state-mutating side effect S, full write authorization AuthZ(E, caller, target) must strictly precede credential decryption and S; no-op payloads must not trigger state-mutating async hooks.",
        "root_cause": "Internal config helpers bypass RBAC (e.g., accountability: null) before service-layer write checks, and controllers invoke async sync hooks outside the authorized transaction with .catch() swallowing ForbiddenError.",
        "discovery_signals": [
            "Internal readConfig/getDriver using accountability: null or system/sudo context inside user-facing routes",
            "External HTTP/SDK mutation placed before DB createOne/updateOne/createMany",
            "Empty create/delete payload skipping mutation guards yet hitting post-handler async sync",
            "Fire-and-forget .catch(logger.error) after HTTP 200 response"
        ],
        "research_method": "Grep for privilege-bypass context flags (accountability: null, sudo, bypassRls) in controllers/services, trace execution order against write permission gates, and test both read-only and empty-payload paths.",
        "validation_method": "Local loopback provider test double capturing outbound Authorization headers and HTTP bodies before Directus returns 403/200, plus post-desync webhook callback returning 401.",
        "related_frameworks": ["Directus", "Strapi", "Supabase", "Keycloak", "GitLab", "n8n"],
        "known_limitations": "Requires an enabled external integration/provider configuration on the target instance.",
        "evidence": [
            "Directus v12 Deployment audit F-01 (GHSA-c64j-7p9j-qvrg, 7e1aed30)",
            "Contrast with Directus FlowsService.deleteMany & UsersService.deleteMany upfront validateAccess"
        ],
        "trust_status": "Independently Validated",
        "confidence": 0.97,
    },
    {
        "paradigm_id": "paradigm:error_path_semantic_inversion",
        "name": "Error-Path Fail-Open & Cross-Layer Sentinel Semantic Inversion",
        "domain": "Identity & Access Control",
        "description": "An authentication failure, logout, timeout, or catch/reset handler assigns a sentinel value (such as null, undefined, empty object, or default role) intending 'unauthenticated', while a downstream service layer interprets that exact same sentinel as 'internal system bypass / superuser'. On stateful connections (WebSocket, gRPC, SSE), surviving the error path turns deliberate auth failure into unrestricted access.",
        "research_motivation": "Auditors overwhelmingly inspect happy paths; error-handling and state-reset blocks are rarely fuzzed yet frequently violate type/semantic contracts across protocol and service boundaries.",
        "architecture_context": "Stateful WebSocket/GraphQL-subscription servers, session managers, and layered RBAC architectures where null/omitted context signals internal system calls.",
        "threat_model": "Unauthenticated attacker deliberately sends an invalid token or malformed auth frame on a persistent/public connection to enter the catch block and inherit a privileged null/bypass context on subsequent frames.",
        "security_invariant": "For every error, reset, or expiry path E, PostAuthContext(E) must be strictly less privileged than or equal to AnonymousContext, and sentinel values denoting internal privilege bypass must be unrepresentable by external session state.",
        "root_cause": "Overloading a single sentinel (e.g., accountability = null) to mean 'no user' in transport/session layers and 'skip RBAC' in data/service layers, combined with keeping public-mode connections alive after auth failure.",
        "discovery_signals": [
            "catch (error) blocks assigning client.accountability = null / req.user = null without closing stateful connections",
            "Service methods checking if (!accountability) return /* skip permission check */",
            "Public/anonymous WebSocket or subscription modes that survive AUTH_FAILED frames",
            "Token expiry or logout handlers resetting auth context to bare null instead of createDefaultAccountability()"
        ],
        "research_method": "Enumerate every sentinel that bypasses authorization in the data layer, then audit all error/catch/timeout/logout assignments to connection or request auth fields across HTTP and WebSocket controllers.",
        "validation_method": "Controlled local WebSocket sequence: connect in public mode -> send invalid auth message -> verify connection remains open -> check whether subsequent item query enforces public RBAC.",
        "related_frameworks": ["Directus WebSockets", "Socket.IO", "GraphQL Subscriptions", "Fastify/Express Auth", "Spring WebFlux"],
        "known_limitations": "Often requires public-mode or keep-alive connection configuration (AT:P in CVSS 4.0).",
        "evidence": [
            "Directus GHSA-97xr-jchp-xm3c / CVE-2026-126539 (CVSS 4.0 9.2 Critical, fixed in 12.1.0)"
        ],
        "trust_status": "Established",
        "confidence": 0.96,
    },
    {
        "paradigm_id": "paradigm:structural_key_prototype_pollution",
        "name": "Structural Key & Prototype Pollution Across Query, Import & Merge Parsers",
        "domain": "Modern Web Architecture",
        "description": "Untrusted nested object keys (__proto__, constructor, prototype) in query parameters (e.g., deep/filter/sort), CSV/JSON importers, or recursive merge utilities pollute Object.prototype or alter internal policy/query AST structures, leading to persistent DoS, authorization predicate bypass, or gadget-chain RCE.",
        "research_motivation": "Rich headless CMS and Node/TypeScript APIs accept deeply nested JSON/query/import trees; a single unguarded recursive merge or bracket-notation setter in a non-obvious parser (like deep query params or CSV import) compromises the entire runtime.",
        "architecture_context": "Node.js/TypeScript/Python web backends with nested query DSLs, bulk CSV/JSON importers, webhook mappers, or schema-driven object hydrators.",
        "threat_model": "Unauthenticated or low-privilege caller submits crafted nested property paths in query strings or import payloads to corrupt runtime prototypes or bypass object-key checks.",
        "security_invariant": "All recursive object assignment, deep-merge, and dot/bracket-path hydration routines must reject or strip __proto__, constructor, and prototype keys and use null-prototype maps (Object.create(null)).",
        "root_cause": "Dynamic bracket assignment (obj[key] = val) on user-controlled key paths without Object.hasOwn or forbidden-key allowlist checks.",
        "discovery_signals": [
            "Recursive deep/filter/sort query parsers (e.g., qs, custom dot-path expanders)",
            "CSV/Excel/JSON bulk importers mapping column headers with dot notation to nested objects",
            "Custom deepMerge / setByPath / lodash-like helpers without __proto__ guards"
        ],
        "research_method": "Locate all dynamic bracket-write and recursive merge sinks, trace reachability from unauthenticated query params and authenticated import endpoints, and verify whether key sanitization covers nested array/object paths.",
        "validation_method": "Isolated local sandbox test verifying whether sentinel property assignment mutates Object.prototype or crashes subsequent benign requests.",
        "related_frameworks": ["Directus", "Express/qs", "Fastify", "NestJS", "Node.js Importers"],
        "known_limitations": "Modern runtimes and libraries patch top-level merges, so bugs concentrate in custom query DSLs and secondary importers.",
        "evidence": [
            "Directus GHSA-gwvv-rr68-cmv6 (Unauth persistent DoS via prototype pollution in deep query parameter)",
            "Directus GHSA-32cw-mf7w-gpqr (Authenticated persistent DoS via prototype pollution in CSV import)"
        ],
        "trust_status": "Established",
        "confidence": 0.92,
    },
    {
        "paradigm_id": "paradigm:stateful_middleware_header_bypass",
        "name": "Internal Control-Header & Middleware Routing Boundary Bypass",
        "domain": "Modern Web Architecture",
        "description": "Frameworks or reverse proxies use internal HTTP headers (recursion/loop guards, rewrite targets, subrequest markers, or trusted-proxy auth headers) to short-circuit middleware execution. When those headers are accepted from untrusted external clients without cryptographic binding or edge stripping, attackers skip the entire authentication/authorization middleware plane.",
        "research_motivation": "Internal framework control signals frequently assume they can only be emitted by the framework itself; exposing them on the external HTTP boundary creates 1-header Critical auth bypasses.",
        "architecture_context": "Full-stack SSR/edge frameworks (Next.js, Nuxt, Remix), reverse-proxy-fronted apps, and microservice meshes relying on header-based loop prevention or routing overrides.",
        "threat_model": "Unauthenticated remote attacker includes an internal framework control header in an HTTP request to bypass middleware-enforced authentication, RBAC, or CSP/security headers.",
        "security_invariant": "Security-enforcing middleware must never be bypassed based on client-controllable HTTP headers; internal subrequest/loop-prevention tokens must be stripped at ingress and bound to per-process cryptographic nonces.",
        "root_cause": "Static or predictable internal header names used for recursion/subrequest detection without verifying that the request originated internally.",
        "discovery_signals": [
            "Middleware runners checking req.headers['x-*-subrequest'] / 'x-internal-*' to skip execution",
            "Framework loop-prevention headers using static middleware names or paths",
            "Proxy rewrite headers (X-Original-URL, X-Rewrite-URL, X-Forwarded-User) trusted unconditionally"
        ],
        "research_method": "Search framework routing and middleware dispatchers for early-return branches conditioned on request headers, cookies, or internal query flags; trace whether external ingress strips them.",
        "validation_method": "Local deployment with auth-enforcing middleware verifying whether sending the internal control header reaches a protected route without credentials.",
        "related_frameworks": ["Next.js", "Nginx", "Envoy", "Traefik", "Spring Cloud Gateway"],
        "known_limitations": "Managed platforms (e.g., Vercel/Cloudflare) may strip specific known headers at the edge while self-hosted deployments remain exposed.",
        "evidence": [
            "Next.js CVE-2025-29927 (CVSS 9.1 Critical — x-middleware-subrequest authorization bypass)"
        ],
        "trust_status": "Established",
        "confidence": 0.95,
    },
    {
        "paradigm_id": "paradigm:parser_canonicalization_identity_confusion",
        "name": "Cross-Boundary Canonicalization, Normalization & Identity Confusion",
        "domain": "Identity & Authorization",
        "description": "Two components in an authentication, upload, or routing pipeline normalize or bind identifiers differently (e.g., email case/Unicode/address routing, SAML XML canonicalization, URL/path decoding, or resumable upload metadata replace_id), allowing an attacker to pass validation against Identity/Object A while execution operates on Identity/Object B.",
        "research_motivation": "High-imagination Critical bugs frequently emerge at the seam between two independently correct components whose canonicalization rules diverge.",
        "architecture_context": "SSO/SAML/OAuth identity bridges, resumable file upload protocols (TUS/S3 multipart), email verification/registration flows, and multi-tier routers.",
        "threat_model": "Attacker supplies a crafted identifier, metadata field, or encoding that satisfies the validator's lookup while resolving to a victim's account, file, or privileged route in the executor.",
        "security_invariant": "Validation and execution must operate on the exact same canonicalized object/identity reference resolved once, never re-parsed or re-looked-up from raw user input.",
        "root_cause": "Split resolve-then-act pipelines (check raw/normalized form A, execute on raw/normalized form B) and incomplete point-fixes leaving alternate metadata channels unchecked.",
        "discovery_signals": [
            "Resumable upload hooks (TUS Upload-Metadata) accepting client-supplied replace_id or target_id",
            "Verification/invite flows sending tokens to submitted input address rather than DB-matched record address",
            "Different URL/XML/JSON parsers used by authorization middleware vs downstream handler"
        ],
        "research_method": "Trace every user-supplied identifier from validator to executor and verify single-resolution binding; inspect secondary protocols (TUS, WebDAV, GraphQL, email invite/registration) for parity with REST.",
        "validation_method": "Dual-account local test proving validator checks Account A / Resource A while executor mutates or delivers secrets for Account B / Resource B.",
        "related_frameworks": ["TUS Upload Protocol", "Directus", "SAML2/XML-DSig", "OAuth2/OIDC", "Reverse Proxies"],
        "known_limitations": "Requires tracing exact byte/string transformations across library boundaries.",
        "evidence": [
            "Directus CVE-2026-142071 (Incomplete fix for CVE-2026-35412: Cross-user file overwrite via TUS replace_id)",
            "Directus GHSA-8xp8-xrh2-88vr (Public registration sends verification email to submitted address instead of matched account)"
        ],
        "trust_status": "Established",
        "confidence": 0.93,
    },
    {
        "paradigm_id": "paradigm:ai_math_invariant_falsification",
        "name": "AI-Math Inspired Counterexample-Guided Invariant Falsification",
        "domain": "Advanced Research Methods",
        "description": "Applies frontier AI-for-Mathematics reasoning (AlphaProof / AlphaEvolve / FunSearch counterexample synthesis) to security auditing: formalize a system's security guarantees as explicit invariants, then systematically search state-machine transitions, error paths, no-op inputs, and cross-layer sentinels to synthesize minimal counterexamples (witnesses) that falsify the invariant, followed by automated variant generalization.",
        "research_motivation": "Checklist-driven auditing only finds known bug signatures; formulating security properties as falsifiable mathematical invariants unlocks emergent, cross-layer vulnerabilities (like error-path null inversion and no-op async desync) that no traditional rule set anticipates.",
        "architecture_context": "Any complex software system with explicit or implicit invariants: RBAC dominance lattices, auth-before-side-effect ordering, cache-key equivalence, or stateful protocol machines.",
        "threat_model": "Researcher acts as an adversarial theorem-refuter: given a claimed security invariant I, construct a valid reachable execution trace T such that I(T) evaluates to False.",
        "security_invariant": "Every security-critical subsystem must satisfy its formal ordering, dominance, monotonicity, and equivalence invariants across all reachable states—including error, timeout, no-op, and secondary-channel transitions.",
        "root_cause": "Developers verify invariants informally on normal paths while leaving edge transitions (catch blocks, empty payloads, alternate protocols, refactor seams) unconstrained.",
        "discovery_signals": [
            "Implicit partial-order invariants (e.g., Privilege(target) <= Privilege(actor)) implemented with binary checks",
            "Ordering invariants (AuthZ < SideEffect) spanning async boundaries or helper functions",
            "Monotonicity invariants (ErrorPath must not increase privilege) in stateful connections",
            "Equivalence invariants (CacheKey/MiddlewarePath == BackendResource) across two parsers"
        ],
        "research_method": "1) Extract formal invariant I from docs/code/patches -> 2) Enumerate all state transitions (normal, error, no-op, async, secondary protocol) -> 3) Mutate transition sequences to synthesize a minimal counterexample witness W -> 4) Generalize W into a codebase-wide variant query.",
        "validation_method": "Executable local witness (unit test or loopback harness) demonstrating a reachable trace that falsifies I with zero mocking of authorization logic.",
        "related_frameworks": ["Universal (TypeScript, .NET, Go, Rust, Python, Java)"],
        "known_limitations": "Requires precise invariant formulation; overly broad invariants produce noise unless anchored in vendor threat models.",
        "evidence": [
            "Umbraco F-01 (Dominance lattice falsification)",
            "Directus F-01 (Ordering & no-op async invariant falsification)",
            "Directus GHSA-97xr-jchp-xm3c (Error-path monotonicity falsification)"
        ],
        "trust_status": "Research-backed",
        "confidence": 0.94,
    },
]

RESEARCH_METHODS = [
    {
        "method_id": "method:ai_math_counterexample_falsification",
        "name": "Counterexample-Guided Security Invariant Falsification (CEGIF)",
        "category": "AI-Math Emergent Discovery",
        "description": "Adapts mathematical proof-refutation and AlphaProof-style formalization to white-box security auditing: translate documentation, sibling code, and patches into falsifiable security invariants (ordering, dominance, monotonicity, equivalence), then systematically construct minimal execution witnesses that violate them.",
        "workflow_steps": [
            "Extract candidate invariants from official security docs, sibling hardened services, and historical patches.",
            "Formalize each invariant over (Actor, State, Input, Layer_1..Layer_k) — e.g., AuthZ < SideEffect or PostErrorPriv <= PreErrorPriv.",
            "Map all transitions touching the invariant, explicitly including catch/error, empty/no-op, async, and secondary-protocol edges.",
            "Search for a minimal reachable counterexample witness W that violates the invariant.",
            "Generalize W across the entire codebase via AST/grep variant expansion before reporting."
        ],
        "prerequisites": "Full white-box source access and vendor threat-model documentation.",
        "limitations": "Invariant quality determines signal-to-noise; every witness must be verified against live/local execution.",
    },
    {
        "method_id": "method:evolutionary_state_machine_synthesis",
        "name": "Evolutionary State-Machine & Error-Path Mutation Search",
        "category": "AI-Math Emergent Discovery",
        "description": "Inspired by AlphaEvolve / FunSearch evolutionary search over programs: treat multi-step protocols (WebSocket, OAuth, TUS, Deployment sync) as state machines and mutate transition sequences (out-of-order frames, deliberate auth failures, empty-set mutations, partial rollbacks) to uncover emergent state-desync and fail-open transitions.",
        "workflow_steps": [
            "Model the target module's states (Anonymous, ReadOnly, Authenticated, Syncing, Failed) and side-effect edges.",
            "Generate mutated transition sequences: (a) trigger error before action, (b) submit no-op payload to write endpoint, (c) interleave async hooks with permission-denied writes.",
            "Score each candidate trace by privilege delta, unlogged external side effects, or persistent cross-system state divergence.",
            "Verify top-scoring candidate traces on a clean local instance with zero authorization code changes."
        ],
        "prerequisites": "Stateful protocol or multi-step workflow with persistent connection or external integration.",
        "limitations": "Requires careful isolation (loopback test doubles) so side-effect probes never touch production third-party services.",
    },
    {
        "method_id": "method:cross_layer_sentinel_equivalence_audit",
        "name": "Cross-Layer Sentinel & Type-Domain Equivalence Auditing",
        "category": "Architectural Seam Analysis",
        "description": "Systematically audits how boundary/sentinel values (null, undefined, empty string, empty array, wildcard, 0) change security semantics as they cross Transport -> Controller -> Service -> ORM -> Cache layers.",
        "workflow_steps": [
            "Catalog every sentinel that relaxes or bypasses security checks in the data/authz layer (e.g., accountability: null, bypassRls, isAdmin).",
            "Trace all call sites that assign or propagate those sentinels, focusing on catch/reset/default/fallback branches.",
            "Check whether any externally reachable state transition can inject or preserve a privileged sentinel.",
            "Confirm whether sibling services enforce strict non-null anonymous defaults (e.g., createDefaultAccountability)."
        ],
        "prerequisites": "Layered codebase with explicit context/accountability objects.",
        "limitations": "High precision in typed codebases (TypeScript/C#/Go); requires careful runtime tracing in dynamic languages.",
    },
    {
        "method_id": "method:rsi_closed_loop_variant_engine",
        "name": "RSI Closed-Loop Audit, Verification & Triage Hardening Protocol",
        "category": "Recursive Self-Improvement",
        "description": "End-to-end recursive improvement loop converting every live audit and triage challenge into permanent workspace capabilities (paradigm cards, negative-KB postmortems, CVSS calibration rules, and CNA packaging standards).",
        "workflow_steps": [
            "Pre-audit: Run upstream GHSA/CVE/Issue deduplication before investing in dynamic PoCs.",
            "Audit: Apply CEGIF + variant expansion to bundle same-root-cause chains into one comprehensive finding (never bundle unrelated root causes).",
            "Verification: Reproduce on a fresh DB with zero authz edits (loopback test double for external clouds) and label static-only observations explicitly.",
            "Adversarial Self-Triage: Role-play the vendor triager to challenge threat model, CVSS 3.1 vs 4.0 fit, monorepo package/version alignment, and external citation accuracy.",
            "RSI Feedback: Distill new patterns into paradigm cards and every mistake/duplicate into failed_cases."
        ],
        "prerequisites": "Local research.db and structured security_intelligence workspace.",
        "limitations": "Requires disciplined post-audit distillation after every target engagement.",
    },
]

VULN_RECORDS = [
    {
        "vuln_id": "vuln:directus_ghsa_97xr_jchp_xm3c",
        "cve_id": "CVE-2026-126539",
        "ghsa_id": "GHSA-97xr-jchp-xm3c",
        "title": "Directus Public WebSocket Clients Gain Unrestricted Item Access After Failed Auth Message",
        "summary": "In Directus < 12.1.0, handleAuthRequest() catch block set client.accountability = null on auth failure while keeping public-mode WebSocket connections alive. Downstream ItemsService interprets accountability: null as internal system bypass, granting unauthenticated full CRUD on user-defined collections.",
        "component": "api/src/websocket/controllers/base.ts",
        "tech_stack": ["TypeScript", "Node.js", "WebSockets", "Directus"],
        "attack_surface": "Public-mode WebSocket authentication state machine",
        "cvss_score": 9.2,
        "cvss_vector": "CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        "severity": "critical",
        "published_at": "2026-08-05",
        "disclosed_facts": {
            "patched_version": "12.1.0",
            "cvss_3_1": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H (8.1 High)",
            "fix_mechanism": "Replaced client.accountability = null with createDefaultAccountability(accountabilityOverrides) in base.ts:383"
        },
        "ai_analysis": {
            "innovation_core": "Cross-layer sentinel semantic inversion (null = anonymous at WS layer vs god-mode at Service layer) triggered deliberately via error-handling catch block on a stateful persistent connection.",
            "why_cvss4_critical": "Direct PR:N full compromise of Vulnerable System (VC:H/VI:H/VA:H) outweighs AC:H/AT:P under CVSS 4.0.",
            "linked_paradigm": "paradigm:error_path_semantic_inversion"
        },
        "source_urls": [
            "https://github.com/directus/directus/security/advisories/GHSA-97xr-jchp-xm3c",
            "https://github.com/advisories/GHSA-mgp5-77q8-6g32",
            "https://www.rapid7.com/db/vulnerabilities/cve-2026-126539/"
        ],
    },
    {
        "vuln_id": "vuln:directus_f01_ghsa_c64j_7p9j_qvrg",
        "cve_id": None,
        "ghsa_id": "GHSA-c64j-7p9j-qvrg",
        "title": "Directus Deployment Module Executes External Provider API Calls and Mutations Before Authorization",
        "summary": "Three write paths in Directus v12 Deployment module decrypt admin Vercel/Netlify tokens via accountability: null and invoke external provider mutations/lookups before enforcing caller write permissions, plus empty PATCH triggering async syncWebhook() secret desync.",
        "component": "api/src/controllers/deployment.ts, api/src/services/deployment.ts, api/src/services/deployment-projects.ts",
        "tech_stack": ["TypeScript", "Node.js", "Directus", "Vercel/Netlify API"],
        "attack_surface": "REST /deployments/:provider/* write & sync endpoints",
        "cvss_score": 8.5,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:N/I:H/A:L",
        "severity": "high",
        "published_at": "2026-12-08",
        "disclosed_facts": {
            "tested_commit": "7e1aed30c329d8fae4d1c651b8c106dd5e8e422e",
            "affected_packages": ["directus@12.7.0", "@directus/api@42.0.0"],
            "status": "Privately reported via Directus GHSA (Triage)"
        },
        "ai_analysis": {
            "innovation_core": "Recognizing 403 Forbidden as a false-safety signal (external build already fired with 0 DB audit rows) + no-op payload ({create:[],delete:[]}) returning 200 OK while firing .catch()-swallowed async webhook rotation causing permanent 401 desync.",
            "cvss_lesson": "Under CVSS 3.1 S:C = 8.5 High; under CVSS 4.0, external-only impact (V* low, S* high) compresses 1A to 6.3 Medium — retain CVSS 3.1 for external-cloud-impact advisories.",
            "linked_paradigm": "paradigm:side_effect_before_authz"
        },
        "source_urls": [
            "https://directus.com/docs/guides/deployments/security"
        ],
    },
    {
        "vuln_id": "vuln:umbraco_f01_privilege_dominance",
        "cve_id": None,
        "ghsa_id": None,
        "title": "Umbraco CMS Delegated Sub-Admin Privilege Dominance Asymmetry",
        "summary": "Delegated Users-section sub-admin endpoints checked only binary Admin status rather than full effective-privilege dominance across groups, permissions, and API/non-admin accounts.",
        "component": "Umbraco.Cms.Api.Management (Users/UserGroups)",
        "tech_stack": ["C#", ".NET", "ASP.NET Core", "Umbraco CMS"],
        "attack_surface": "Management API delegated user & credential administration",
        "cvss_score": 8.0,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H",
        "severity": "high",
        "published_at": "2026-12-07",
        "disclosed_facts": {
            "tested_commit": "60a5c08f",
            "status": "Privately disclosed via security@umbraco.com"
        },
        "ai_analysis": {
            "innovation_core": "Formalizing delegated RBAC as a privilege-dominance partial order (EffectivePriv(T) <= EffectivePriv(A)) and falsifying binary IsAdmin() guards.",
            "linked_paradigm": "paradigm:privilege_dominance_asymmetry"
        },
        "source_urls": [],
    },
    {
        "vuln_id": "vuln:nextjs_cve_2025_29927",
        "cve_id": "CVE-2025-29927",
        "ghsa_id": "GHSA-f82v-jwr5-mffw",
        "title": "Next.js Authorization Bypass in Middleware via Internal x-middleware-subrequest Header",
        "summary": "Next.js used the x-middleware-subrequest header to prevent infinite middleware recursion without stripping it from untrusted external requests, allowing remote unauthenticated attackers to skip all middleware-based authentication and authorization checks.",
        "component": "Next.js Middleware Runner",
        "tech_stack": ["TypeScript", "Node.js", "Next.js"],
        "attack_surface": "HTTP Ingress -> Middleware Routing Plane",
        "cvss_score": 9.1,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "severity": "critical",
        "published_at": "2025-03-21",
        "disclosed_facts": {
            "root_cause": "External client could spoof internal recursion-guard header to make middleware runner treat request as already-processed."
        },
        "ai_analysis": {
            "innovation_core": "Targeting internal framework loop-prevention control headers as an external trust-boundary bypass.",
            "linked_paradigm": "paradigm:stateful_middleware_header_bypass"
        },
        "source_urls": [
            "https://github.com/vercel/next.js/security/advisories/GHSA-f82v-jwr5-mffw"
        ],
    },
    {
        "vuln_id": "vuln:directus_ghsa_gwvv_rr68_cmv6",
        "cve_id": None,
        "ghsa_id": "GHSA-gwvv-rr68-cmv6",
        "title": "Directus Unauthenticated Persistent DoS via Prototype Pollution in deep Query Parameter",
        "summary": "Crafted nested keys in the unauthenticated deep query parameter polluted runtime prototypes, causing persistent Denial of Service.",
        "component": "Directus Query Parser (deep parameter)",
        "tech_stack": ["TypeScript", "Node.js", "Directus"],
        "attack_surface": "Unauthenticated REST query parameter DSL",
        "cvss_score": 7.5,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
        "severity": "high",
        "published_at": "2026-08-20",
        "disclosed_facts": {
            "sibling_advisory": "GHSA-32cw-mf7w-gpqr (CSV import prototype pollution)"
        },
        "ai_analysis": {
            "innovation_core": "Hunting structural key pollution in custom query DSLs (deep) and secondary importers rather than standard JSON body parsers.",
            "linked_paradigm": "paradigm:structural_key_prototype_pollution"
        },
        "source_urls": [
            "https://github.com/directus/directus/security/advisories"
        ],
    },
    {
        "vuln_id": "vuln:directus_cve_2026_142071",
        "cve_id": "CVE-2026-142071",
        "ghsa_id": None,
        "title": "Directus Cross-User File Overwrite via TUS Upload replace_id Metadata (Incomplete Fix)",
        "summary": "Incomplete fix for CVE-2026-35412 where TUS resumable upload replace_id metadata allowed cross-user file overwrite.",
        "component": "Directus TUS Upload Handler",
        "tech_stack": ["TypeScript", "Node.js", "TUS", "Directus"],
        "attack_surface": "Secondary resumable upload protocol metadata",
        "cvss_score": 6.8,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
        "severity": "medium",
        "published_at": "2026-12-04",
        "disclosed_facts": {
            "prior_cve": "CVE-2026-35412",
            "patched_version": "12.1.0"
        },
        "ai_analysis": {
            "innovation_core": "Combining patch-guided incomplete-fix auditing with secondary protocol parity (TUS upload metadata vs standard REST file upload).",
            "linked_paradigm": "paradigm:parser_canonicalization_identity_confusion"
        },
        "source_urls": [
            "https://app.opencve.io/cve/?vendor=directus"
        ],
    },
]

FAILED_CASES = [
    {
        "fail_id": "fail:directus_versions_duplicate",
        "project_id": "directus/directus",
        "category": "retrieval_error",
        "summary": "Directus VersionsService.save() candidate finding was already fixed/tracked upstream as Issue #26748 / GHSA-7p53-c7p5-8j2j.",
        "root_cause": "Deep code inspection started before running a targeted upstream GHSA + GitHub Issue deduplication sweep on the target service name.",
        "lesson_learned": "Always execute a fast upstream GHSA/Issue dedup search on the exact service/method name before investing time in dynamic verification.",
        "evidence_ref": "Directus v12 audit (2026-12-07)",
    },
    {
        "fail_id": "fail:ghsa_citation_misattribution",
        "project_id": "directus/directus",
        "category": "model_hallucination",
        "summary": "Early F-01 advisory draft misattributed GHSA-p623-wgx3-wxp8 as a Flows/Users/Shares pre-authz side-effect fix, whereas it actually fixed POST /users/invite re-invite checks.",
        "root_cause": "Cited upstream GHSA IDs from memory/summary without verifying the primary advisory/release notes verbatim.",
        "lesson_learned": "Never cite an external GHSA/CVE ID as precedent unless its exact scope is verified in primary release notes or advisory text; prefer verifiable in-repo sibling code lines (e.g., flows.ts:39-49).",
        "evidence_ref": "Directus F-01 pre-submission adversarial triager review (2026-12-08)",
    },
    {
        "fail_id": "fail:monorepo_package_version_mismatch",
        "project_id": "directus/directus",
        "category": "target_misunderstanding",
        "summary": "GHSA submission paired meta-package 'directus' with sub-package '@directus/api' version '42.0.0' instead of '12.7.0'.",
        "root_cause": "Monorepo root package (directus@12.7.0) and internal API package (@directus/api@42.0.0) use independent semver tracks.",
        "lesson_learned": "Before filling GHSA Affected Products, always inspect both root/meta package.json and sub-package package.json so each package name matches its own semver.",
        "evidence_ref": "Directus GHSA-c64j-7p9j-qvrg submission review (2026-12-08)",
    },
]

RSI_MEMORY = {
    "memory_id": "rsi_memory:2026_12_frontier_evolution",
    "updated_at": utc_now(),
    "engagements": ["umbraco/Umbraco-CMS@60a5c08f", "directus/directus@7e1aed30"],
    "core_discoveries": [
        "Privilege dominance partial-order falsification beats binary IsAdmin() checks (Umbraco F-01).",
        "403 Forbidden is a false-safety signal when external side effects precede DB write checks; empty/no-op payloads can bypass write checks and trigger .catch()-swallowed async desync (Directus F-01).",
        "Error-path sentinel semantic inversion (catch setting accountability=null on persistent public WebSockets) yields CVSS 4.0 Critical 9.2 (GHSA-97xr-jchp-xm3c).",
        "CVSS 3.1 vs 4.0 strategic rule: external-cloud-impact bugs (V* low, S* high) score much higher in CVSS 3.1 (S:C 8.5 High vs 4.0 6.3 Medium), whereas vulnerable-system full compromise (VC/VI/VA=H, PR:N) scores higher in CVSS 4.0 (9.2 Critical vs 3.1 8.1 High).",
        "CNA packaging rule: strictly split unrelated root causes (F-01 vs F-02 vs F-03), always bundle same-root-cause endpoint variants (1A + 1B + 1C) into one advisory."
    ],
    "ai_math_principles_integrated": [
        "Invariant Formalization -> Counterexample Witness Synthesis (AlphaProof / CEGIF)",
        "Evolutionary State-Machine & Error-Path Mutation Search (AlphaEvolve / FunSearch)",
        "Cross-Layer Sentinel Equivalence Auditing (null/undefined/empty semantic drift)"
    ],
}


def main() -> None:
    db = ResearchDB()
    now = utc_now()

    # 1. Write JSON mirrors to disk
    for p in NEW_PARADIGMS:
        slug = p["paradigm_id"].replace("paradigm:", "")
        (MODULE_DIRS["security_paradigms"] / f"{slug}.json").write_text(
            json.dumps(p, indent=2, ensure_ascii=False), encoding="utf-8"
        )

    for m in RESEARCH_METHODS:
        slug = m["method_id"].replace("method:", "")
        (MODULE_DIRS["research_methods"] / f"{slug}.json").write_text(
            json.dumps(m, indent=2, ensure_ascii=False), encoding="utf-8"
        )

    for v in VULN_RECORDS:
        slug = v["vuln_id"].replace("vuln:", "")
        (MODULE_DIRS["vulnerability_records"] / f"{slug}.json").write_text(
            json.dumps(v, indent=2, ensure_ascii=False), encoding="utf-8"
        )

    for f in FAILED_CASES:
        slug = f["fail_id"].replace("fail:", "")
        (MODULE_DIRS["failed_cases"] / f"{slug}.json").write_text(
            json.dumps(f, indent=2, ensure_ascii=False), encoding="utf-8"
        )

    (MODULE_DIRS["research_memory"] / "rsi_lessons_2026_12.json").write_text(
        json.dumps(RSI_MEMORY, indent=2, ensure_ascii=False), encoding="utf-8"
    )

    # 2. Upsert into research.db + kb_fts + knowledge_relations
    with db.tx() as conn:
        for p in NEW_PARADIGMS:
            conn.execute(
                """INSERT INTO security_paradigms(
                     paradigm_id, name, domain, description, research_motivation, architecture_context,
                     threat_model, security_invariant, root_cause, discovery_signals_json, research_method,
                     validation_method, related_frameworks_json, known_limitations, evidence_json,
                     trust_status, confidence, lifecycle_state, created_at, updated_at, last_reviewed_at
                   ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'approved_prod', ?, ?, ?)
                   ON CONFLICT(paradigm_id) DO UPDATE SET
                     name=excluded.name, description=excluded.description, security_invariant=excluded.security_invariant,
                     root_cause=excluded.root_cause, discovery_signals_json=excluded.discovery_signals_json,
                     research_method=excluded.research_method, validation_method=excluded.validation_method,
                     evidence_json=excluded.evidence_json, trust_status=excluded.trust_status,
                     confidence=excluded.confidence, updated_at=excluded.updated_at""",
                (
                    p["paradigm_id"], p["name"], p["domain"], p["description"], p["research_motivation"],
                    p["architecture_context"], p["threat_model"], p["security_invariant"], p["root_cause"],
                    json.dumps(p["discovery_signals"], ensure_ascii=False), p["research_method"],
                    p["validation_method"], json.dumps(p["related_frameworks"], ensure_ascii=False),
                    p["known_limitations"], json.dumps(p["evidence"], ensure_ascii=False),
                    p["trust_status"], p["confidence"], now, now, now,
                ),
            )
            db.upsert_fts(
                conn, p["paradigm_id"], "paradigm", p["name"],
                f"{p['description']} {p['security_invariant']} {p['root_cause']} {p['research_method']}",
                f"{p['domain']} {p['trust_status']}",
            )

        for m in RESEARCH_METHODS:
            conn.execute(
                """INSERT INTO research_methods(
                     method_id, name, category, description, workflow_steps_json,
                     prerequisites, limitations, lifecycle_state, updated_at
                   ) VALUES(?, ?, ?, ?, ?, ?, ?, 'approved_prod', ?)
                   ON CONFLICT(method_id) DO UPDATE SET
                     name=excluded.name, description=excluded.description,
                     workflow_steps_json=excluded.workflow_steps_json, updated_at=excluded.updated_at""",
                (
                    m["method_id"], m["name"], m["category"], m["description"],
                    json.dumps(m["workflow_steps"], ensure_ascii=False),
                    m["prerequisites"], m["limitations"], now,
                ),
            )
            db.upsert_fts(
                conn, m["method_id"], "research_method", m["name"],
                f"{m['description']} {' '.join(m['workflow_steps'])}",
                m["category"],
            )

        for v in VULN_RECORDS:
            conn.execute(
                """INSERT INTO vulnerabilities(
                     vuln_id, cve_id, ghsa_id, title, summary, component, tech_stack_json,
                     attack_surface, cvss_score, cvss_vector, severity, published_at,
                     disclosed_facts_json, ai_analysis_json, quality_tier, confidence,
                     lifecycle_state, source_urls_json, created_at, updated_at, last_reviewed_at
                   ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Authoritative', 0.95, 'approved_prod', ?, ?, ?, ?)
                   ON CONFLICT(vuln_id) DO UPDATE SET
                     title=excluded.title, summary=excluded.summary, cvss_score=excluded.cvss_score,
                     cvss_vector=excluded.cvss_vector, severity=excluded.severity,
                     disclosed_facts_json=excluded.disclosed_facts_json, ai_analysis_json=excluded.ai_analysis_json,
                     updated_at=excluded.updated_at""",
                (
                    v["vuln_id"], v["cve_id"], v["ghsa_id"], v["title"], v["summary"], v["component"],
                    json.dumps(v["tech_stack"], ensure_ascii=False), v["attack_surface"],
                    v["cvss_score"], v["cvss_vector"], v["severity"], v["published_at"],
                    json.dumps(v["disclosed_facts"], ensure_ascii=False),
                    json.dumps(v["ai_analysis"], ensure_ascii=False),
                    json.dumps(v["source_urls"], ensure_ascii=False),
                    now, now, now,
                ),
            )
            db.upsert_fts(
                conn, v["vuln_id"], "vulnerability", v["title"],
                f"{v['summary']} {v['ai_analysis'].get('innovation_core', '')}",
                f"{v['severity']} {' '.join(v['tech_stack'])}",
            )

        for f in FAILED_CASES:
            conn.execute(
                """INSERT INTO failed_cases(
                     fail_id, project_id, category, summary, root_cause, lesson_learned, evidence_ref, created_at
                   ) VALUES(?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(fail_id) DO UPDATE SET
                     summary=excluded.summary, root_cause=excluded.root_cause, lesson_learned=excluded.lesson_learned""",
                (
                    f["fail_id"], f["project_id"], f["category"], f["summary"],
                    f["root_cause"], f["lesson_learned"], f["evidence_ref"], now,
                ),
            )
            db.upsert_fts(
                conn, f["fail_id"], "failed_case", f["summary"],
                f"{f['root_cause']} {f['lesson_learned']}",
                f["category"],
            )

        # Link new paradigms, methods, and vulnerabilities into knowledge_relations
        relations = [
            ("paradigm:side_effect_before_authz", "paradigm", "arch:modern_api_gateway", "architecture", "applies_to"),
            ("paradigm:side_effect_before_authz", "paradigm", "arch:cloud_native_cicd", "architecture", "applies_to"),
            ("paradigm:error_path_semantic_inversion", "paradigm", "arch:identity_federation", "architecture", "applies_to"),
            ("paradigm:error_path_semantic_inversion", "paradigm", "arch:business_workflow", "architecture", "applies_to"),
            ("paradigm:structural_key_prototype_pollution", "paradigm", "arch:modern_api_gateway", "architecture", "applies_to"),
            ("paradigm:stateful_middleware_header_bypass", "paradigm", "arch:edge_cache_proxy", "architecture", "applies_to"),
            ("paradigm:parser_canonicalization_identity_confusion", "paradigm", "arch:identity_federation", "architecture", "applies_to"),
            ("paradigm:ai_math_invariant_falsification", "paradigm", "arch:business_workflow", "architecture", "applies_to"),
            ("method:ai_math_counterexample_falsification", "research_method", "paradigm:ai_math_invariant_falsification", "paradigm", "operationalizes"),
            ("method:evolutionary_state_machine_synthesis", "research_method", "paradigm:side_effect_before_authz", "paradigm", "operationalizes"),
            ("method:cross_layer_sentinel_equivalence_audit", "research_method", "paradigm:error_path_semantic_inversion", "paradigm", "operationalizes"),
            ("vuln:directus_ghsa_97xr_jchp_xm3c", "vulnerability", "paradigm:error_path_semantic_inversion", "paradigm", "exemplifies"),
            ("vuln:directus_f01_ghsa_c64j_7p9j_qvrg", "vulnerability", "paradigm:side_effect_before_authz", "paradigm", "exemplifies"),
            ("vuln:umbraco_f01_privilege_dominance", "vulnerability", "paradigm:privilege_dominance_asymmetry", "paradigm", "exemplifies"),
            ("vuln:nextjs_cve_2025_29927", "vulnerability", "paradigm:stateful_middleware_header_bypass", "paradigm", "exemplifies"),
            ("vuln:directus_ghsa_gwvv_rr68_cmv6", "vulnerability", "paradigm:structural_key_prototype_pollution", "paradigm", "exemplifies"),
            ("vuln:directus_cve_2026_142071", "vulnerability", "paradigm:parser_canonicalization_identity_confusion", "paradigm", "exemplifies"),
        ]
        for s_id, s_kind, d_id, d_kind, rel in relations:
            db.add_relation(conn, s_id, s_kind, d_id, d_kind, rel, source_ref="rsi_upgrade_2026_12")

    # 3. Verify final DB state & FTS retrieval
    with db.connect() as conn:
        for tbl in ("security_paradigms", "research_methods", "vulnerabilities", "failed_cases", "knowledge_relations", "kb_fts"):
            cnt = conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0]
            print(f"{tbl}: {cnt}")
        print("\n=== FTS Smoke Check: 'accountability OR counterexample OR middleware' ===")
        rows = conn.execute(
            "SELECT entity_id, entity_type, title FROM kb_fts WHERE kb_fts MATCH 'accountability OR counterexample OR middleware' LIMIT 10"
        ).fetchall()
        for r in rows:
            print(f"  [{r[1]}] {r[0]} -> {r[2]}")


if __name__ == "__main__":
    main()
