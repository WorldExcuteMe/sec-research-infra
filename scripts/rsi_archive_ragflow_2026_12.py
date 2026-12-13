#!/usr/bin/env python3
"""Archive RAGFlow (v1.1.0 / ad6ef233..ecc94b31) engagement into RSI workspace:
1. 2 vulnerability records in 01_vulnerability_records/
2. 2 new paradigm cards in 04_security_paradigms/ (18 -> 20)
3. 2 pitfall/calibration postmortems in 10_failed_cases/ (3 -> 5)
4. Update 08_research_memory/rsi_lessons_2026_12.json
5. Upsert all records, knowledge_relations, and kb_fts into research.db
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
        "paradigm_id": "paradigm:share_token_identity_elevation",
        "name": "Share-Link Token Identity Elevation & Write-Only Scope Flag",
        "domain": "Identity & Access Control",
        "description": "Public share-link or iframe-embed tokens intended to grant access to a single published resource are resolved by authentication middleware into the token owner's full user_id/tenant_id identity. A middleware context flag (e.g., auth_via_beta_token) is set with zero downstream readers, allowing every downstream owner-level ACL to evaluate as authorized for the token owner across unrelated private resources.",
        "research_motivation": "Auditors often stop once they see owner ACLs (CheckResource, CheckDocumentAccess) in service layers; checking *whose* identity the middleware injected reveals that share-link visitors inherit the owner's full principal.",
        "architecture_context": "AI/RAG platforms, BI dashboards, and SaaS apps offering public share links or iframe embeds backed by API tokens or beta tokens alongside multi-endpoint owner ACLs.",
        "threat_model": "Unauthenticated visitor holding a public share/embed URL escapes the shared app boundary to read private documents, query private chatbots/datasets, run draft agents, or consume tenant LLM quota across resources accessible to the token owner.",
        "security_invariant": "A share-link token must bind strictly to an explicit (resource_type, resource_id) principal and never inject unrestricted owner user_id authority into downstream owner-ACL checks; tokens with nil/unbound resource IDs must be rejected on share routes.",
        "root_cause": "Middleware reuses setAuthIdentity() with the token owner's identity, API key creation leaves resource-binding fields (DialogID/Source) nil, and downstream handlers never read the beta/share context flag.",
        "discovery_signals": [
            "Public share/embed URLs embedding auth=<token> or api_key in frontend components",
            "Middleware calling setAuthIdentity / setting user_id from a share token alongside an unread boolean context flag",
            "API key generators creating tokens with nil ResourceID/DialogID accepted by share middleware",
            "Owner-scoped download buckets lacking per-canvas/session ACL on attachment download routes"
        ],
        "research_method": "Grep for context flags set in share/beta auth middleware, verify reader count across all handlers, map every route in the share router group against owner ACLs vs explicit share-resource binding, and run dual-user negative controls.",
        "validation_method": "Execution-level Go/unit test wiring real middleware + DB checker plus full-stack HTTP tests with User A (shared vs private resource) and User B (same-tenant negative control) to prove exact owner-scoped blast radius.",
        "related_frameworks": ["RAGFlow", "Dify", "FastGPT", "Superset", "Metabase", "Gin"],
        "known_limitations": "Owner-scoped rather than cross-user tenant-wide when downstream owner ACLs and per-user storage buckets remain active; cross-app lateral access may require knowing resource UUIDs when listing routes sit behind strict auth.",
        "evidence": [
            "RAGFlow Go backend F-01 (BetaAuthMiddleware 17-route matrix, v1.1.0 / ad6ef233..ecc94b31)"
        ],
        "trust_status": "Independently Validated",
        "confidence": 0.96,
    },
    {
        "paradigm_id": "paradigm:cli_client_meta_command_rce",
        "name": "LLM-to-SQL CLI Subprocess Client Meta-Command Injection (CWE-78)",
        "domain": "AI & Agentic Application Security",
        "description": "Backends that implement text-to-SQL or structured retrieval by spawning interactive database CLI binaries (such as psql -c, sqlite3, or mysql) with LLM-generated or user-influenced query strings expose client-side shell-escape meta-commands. Even if the database server enforces read-only permissions or table-level authorization, client meta-commands execute OS commands locally inside the application container once the DB connection handshake succeeds.",
        "research_motivation": "Prior disclosures often stop at cross-tenant SQL reads (CWE-285/CWE-639) and recommend read-only SQL transactions, missing the higher-severity local OS command execution (CWE-78) introduced by invoking a CLI client instead of a native wire-protocol driver.",
        "architecture_context": "RAG engines, BI/analytics copilots, and database agents executing LLM-generated SQL via subprocess wrappers around psql, sqlite3, mysql, or similar CLI tools.",
        "threat_model": "Authenticated user controlling a chat model endpoint (PR:L) or untrusted prompt-injection input (if reachable on a production LLM) causes the SQL retrieval pipeline to pass a CLI shell-escape meta-command to exec.Command(..., '-c', sql).",
        "security_invariant": "Never execute untrusted or LLM-generated queries through an interactive CLI binary; use a native wire-protocol database driver paired with strict single-statement read-only SELECT AST validation and tenant/table allowlisting.",
        "root_cause": "Spawning psql -c <raw_string> with only cosmetic string normalization (stripping markdown fences/thinking tags) and engine-specific scoping no-ops.",
        "discovery_signals": [
            "exec.Command / subprocess.run invoking psql, sqlite3, mysql, or clickhouse-client with -c / -e",
            "SQL normalization helpers that strip code fences or semicolons without AST parsing",
            "Engine-specific ScopeChatSQL / addKBFilter no-op branches for secondary backends",
            "LLM error-repair loops feeding unvalidated regenerated SQL back into the CLI sink"
        ],
        "research_method": "Search for CLI database subprocess invocations in retrieval/analytics pipelines, trace SQL normalization and engine scoping branches, verify runtime image binary presence vs Dockerfile, and confirm live DB handshake preconditions.",
        "validation_method": "Full-stack container test with reachable DB wire-protocol endpoint, deterministic mock OpenAI-compatible model, live vs unreachable host control, and explicit verification of published-image vs source-build binary presence.",
        "related_frameworks": ["RAGFlow", "Infinity", "PostgreSQL psql", "LangChain SQL Agents", "BI Copilots"],
        "known_limitations": "Reachability depends on engine selection, runtime CLI binary availability (source Dockerfile vs published image), and schema/config preconditions required to enter the SQL path.",
        "evidence": [
            "RAGFlow Go backend F-04 (GHSA-q34h-c878-6p42, internal/engine/infinity/sql.go:273, v1.1.0 / ad6ef233..ecc94b31)"
        ],
        "trust_status": "Independently Validated",
        "confidence": 0.97,
    },
]

VULN_RECORDS = [
    {
        "vuln_id": "vuln:ragflow_f01_beta_token_identity_elevation",
        "cve_id": None,
        "ghsa_id": None,
        "title": "Share-Link Beta Tokens Elevate to Full Token-Owner Identity Without Share-Resource Binding",
        "summary": "BetaAuthMiddleware resolves public share/embed beta tokens into the token owner's full user_id and tenant_id via setAuthIdentity while auth_via_beta_token has zero readers and CreateAPIKey leaves DialogID nil. Across 17 beta-token routes, unauthenticated visitors holding a public share link satisfy owner ACLs for owner-accessible private resources (verified on chatbots/info, documents/preview, agents/upload, and agents/attachments/download with dual-user negative controls).",
        "component": "internal/handler/auth.go, internal/service/user.go, internal/service/api_token.go, internal/router/router.go, internal/handler/agent_attachment.go",
        "tech_stack": ["Go", "Gin", "RAGFlow", "MySQL", "MinIO"],
        "attack_surface": "17 apiBetaAuth & searchbots/detail public share/embed endpoints",
        "cvss_score": 8.2,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
        "severity": "high",
        "published_at": "2026-12-09",
        "disclosed_facts": {
            "tested_commit": "ad6ef233ea9a466f7f04f07d085199c135dd3ef2",
            "reverified_commit": "ecc94b31c2ede11a1b65444bd50c2f46df10a450",
            "affected_versions": ">= 1.0.0, <= 1.1.0",
            "status": "Prepared / submitted via RAGFlow GHSA (Go backend)",
        },
        "ai_analysis": {
            "innovation_core": "Distinguishing owner identity elevation from missing ACLs via dual-user negative controls: proving downstream CheckResource/CheckDocumentAccess and {owner_user_id}-downloads isolation remain active while share-resource binding is absent across 17 routes.",
            "cvss_lesson": "8.2 High (PR:N/S:U/C:H/I:L) fits public share-link threat model without overclaiming S:C or cross-user tenant compromise; conservative PR:L = 7.1 High.",
            "linked_paradigm": "paradigm:share_token_identity_elevation",
        },
        "source_urls": [
            "https://github.com/infiniflow/ragflow/releases"
        ],
    },
    {
        "vuln_id": "vuln:ragflow_f04_ghsa_q34h_c878_6p42",
        "cve_id": None,
        "ghsa_id": "GHSA-q34h-c878-6p42",
        "title": "Conditional OS Command Injection via psql -c Meta-Commands in Infinity Engine RunSQL",
        "summary": "Under DOC_ENGINE=infinity, chat_pipeline.go passes unvalidated LLM SQL output (with addKBFilter explicitly no-op for infinity) to infinity.Engine.RunSQL -> runPsql, spawning psql -c <sql>. Once connected to Infinity's Postgres wire-protocol port, client-side psql shell-escape meta-commands execute OS commands as uid=0(root) inside the RAGFlow container. Distinct from CVE-2026-121585 (CWE-285/639 cross-tenant SELECT reads).",
        "component": "internal/engine/infinity/sql.go, internal/service/chat_pipeline.go, internal/dao/kb.go, Dockerfile_base",
        "tech_stack": ["Go", "RAGFlow", "Infinity", "PostgreSQL psql", "MySQL"],
        "attack_surface": "POST /api/v1/chatbots/:dialog_id/completions SQL retrieval path (DOC_ENGINE=infinity)",
        "cvss_score": 7.5,
        "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H",
        "severity": "high",
        "published_at": "2026-12-09",
        "disclosed_facts": {
            "tested_commit": "ad6ef233ea9a466f7f04f07d085199c135dd3ef2",
            "reverified_commit": "ecc94b31c2ede11a1b65444bd50c2f46df10a450",
            "affected_versions": ">= 1.0.0, <= 1.1.0",
            "preconditions": [
                "DOC_ENGINE=infinity with reachable Postgres wire port (-h infinity -p 5432)",
                "psql present in runtime container (Dockerfile_base:74 installs postgresql-client; stock v1.1.0 image omits psql)",
                "Legacy/migrated/manually configured parser_config.field_map (current REST API drops flat field_map)"
            ],
            "status": "Privately reported via RAGFlow GHSA-q34h-c878-6p42 (Triage)",
        },
        "ai_analysis": {
            "innovation_core": "Escalating beyond CVE-2026-121585 (CVSS 4.3 read-only cross-tenant SQL) to CWE-78 local container root RCE via psql -c client meta-commands, proving server-side read-only SQL remediation is insufficient.",
            "cvss_lesson": "Honest AC:H/PR:L (7.5 High) explicitly accounting for stock-image psql absence, legacy field_map, and mock LLM vs untested prompt injection maximizes GitHub CNA acceptance.",
            "linked_paradigm": "paradigm:cli_client_meta_command_rce",
        },
        "source_urls": [
            "https://avd.aliyun.com/detail?id=AVD-2026-121585",
            "https://github.com/infiniflow/ragflow/releases"
        ],
    },
]

FAILED_CASES = [
    {
        "fail_id": "fail:ragflow_initial_draft_overclaim",
        "project_id": "infiniflow/ragflow",
        "category": "insufficient_evidence",
        "summary": "Initial BetaAuthMiddleware draft overclaimed 'zero scope enforcement', 'arbitrary tenant user resources', and 'unauthenticated cross-user attachment download' before negative controls were executed.",
        "root_cause": "Relying on middleware-level static reading without executing same-tenant User B negative controls against downstream service ACLs and object-storage bucket isolation.",
        "lesson_learned": "Always run same-tenant cross-user negative controls before drafting impact: distinguish 'missing ACL' from 'owner ACL bypassed via identity elevation', and verify per-user storage bucket isolation.",
        "evidence_ref": "ragflow F-01 Go execution-level + v1.1.0 full-stack HTTP dual-user negative controls",
    },
    {
        "fail_id": "fail:ragflow_dockerfile_vs_published_image_drift",
        "project_id": "infiniflow/ragflow",
        "category": "target_misunderstanding",
        "summary": "Source Dockerfile_base:74 included postgresql-client while published infiniflow/ragflow:v1.1.0 omitted psql; current dataset API also stripped flat field_map; and initial version range '<= 1.1.0' accidentally covered legacy 0.xx.x Python releases.",
        "root_cause": "Assuming source Dockerfile packages match published Docker Hub images, assuming legacy DB fields remain creatable via current REST APIs, and omitting lower version bounds after a major language rewrite (Go v1.0.0 vs Python v0.27.x).",
        "lesson_learned": "Before filing GHSA: (1) check binary presence directly inside the published Docker image, (2) verify whether config/schema preconditions can be created via current REST APIs, and (3) check release history for major rewrites to set accurate lower bounds (>= 1.0.0, <= 1.1.0).",
        "evidence_ref": "ragflow F-04 GHSA-q34h-c878-6p42 v1.1.0 image check & GitHub releases audit",
    },
]


def main() -> None:
    db = ResearchDB()
    now = utc_now()

    # 1. Write JSON files to security_intelligence/
    for p in NEW_PARADIGMS:
        slug = p["paradigm_id"].split(":", 1)[1]
        out = MODULE_DIRS["security_paradigms"] / f"{slug}.json"
        out.write_text(json.dumps(p, ensure_ascii=False, indent=2), encoding="utf-8")

    for v in VULN_RECORDS:
        slug = v["vuln_id"].split(":", 1)[1]
        out = MODULE_DIRS["vulnerability_records"] / f"{slug}.json"
        out.write_text(json.dumps(v, ensure_ascii=False, indent=2), encoding="utf-8")

    for f in FAILED_CASES:
        slug = f["fail_id"].split(":", 1)[1]
        out = MODULE_DIRS["failed_cases"] / f"{slug}.json"
        out.write_text(json.dumps(f, ensure_ascii=False, indent=2), encoding="utf-8")

    # Update rsi_lessons_2026_12.json
    mem_path = MODULE_DIRS["research_memory"] / "rsi_lessons_2026_12.json"
    mem = json.loads(mem_path.read_text(encoding="utf-8"))
    mem["updated_at"] = now
    ragflow_eng = "infiniflow/ragflow@ad6ef233..ecc94b31 (v1.1.0 Go backend)"
    if ragflow_eng not in mem["engagements"]:
        mem["engagements"].append(ragflow_eng)
    new_lessons = [
        "Share-link token identity elevation: always inspect whether share middleware injects full owner user_id with unread context flags, and calibrate blast radius with same-tenant User B negative controls (RAGFlow F-01).",
        "CLI client meta-command RCE vs prior SQLi/IDOR CVEs: spawning psql -c creates CWE-78 container RCE that server-side read-only SQL fixes (CVE-2026-121585) cannot remediate (RAGFlow GHSA-q34h-c878-6p42).",
        "Pre-submission GHSA triple-check: verify published Docker image binaries vs Dockerfile, verify REST API input filtering on legacy DB fields, and set exact lower version bounds across major language rewrites (>= 1.0.0, <= 1.1.0).",
    ]
    for lesson in new_lessons:
        if lesson not in mem["core_discoveries"]:
            mem["core_discoveries"].append(lesson)
    mem_path.write_text(json.dumps(mem, ensure_ascii=False, indent=2), encoding="utf-8")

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

        for v in VULN_RECORDS:
            conn.execute(
                """INSERT INTO vulnerabilities(
                     vuln_id, cve_id, ghsa_id, title, summary, component, tech_stack_json,
                     attack_surface, cvss_score, cvss_vector, severity, published_at,
                     disclosed_facts_json, ai_analysis_json, quality_tier, confidence,
                     lifecycle_state, source_urls_json, created_at, updated_at, last_reviewed_at
                   ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Authoritative', 0.96, 'approved_prod', ?, ?, ?, ?)
                   ON CONFLICT(vuln_id) DO UPDATE SET
                     ghsa_id=excluded.ghsa_id, title=excluded.title, summary=excluded.summary,
                     cvss_score=excluded.cvss_score, cvss_vector=excluded.cvss_vector, severity=excluded.severity,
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

        relations = [
            ("paradigm:share_token_identity_elevation", "paradigm", "arch:identity_federation", "architecture", "applies_to"),
            ("paradigm:share_token_identity_elevation", "paradigm", "arch:modern_api_gateway", "architecture", "applies_to"),
            ("paradigm:cli_client_meta_command_rce", "paradigm", "arch:business_workflow", "architecture", "applies_to"),
            ("vuln:ragflow_f01_beta_token_identity_elevation", "vulnerability", "paradigm:share_token_identity_elevation", "paradigm", "exemplifies"),
            ("vuln:ragflow_f04_ghsa_q34h_c878_6p42", "vulnerability", "paradigm:cli_client_meta_command_rce", "paradigm", "exemplifies"),
        ]
        for s_id, s_kind, d_id, d_kind, rel in relations:
            db.add_relation(conn, s_id, s_kind, d_id, d_kind, rel, source_ref="rsi_archive_ragflow_2026_12")

    # 3. Verify final DB state & FTS retrieval
    with db.connect() as conn:
        for tbl in ("security_paradigms", "research_methods", "vulnerabilities", "failed_cases", "knowledge_relations", "kb_fts"):
            cnt = conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0]
            print(f"{tbl}: {cnt}")
        print("\n=== FTS Smoke Check: 'RAGFlow OR psql OR BetaAuthMiddleware' ===")
        rows = conn.execute(
            "SELECT entity_id, entity_type, title FROM kb_fts WHERE kb_fts MATCH 'RAGFlow OR psql OR BetaAuthMiddleware' LIMIT 10"
        ).fetchall()
        for r in rows:
            print(f"  [{r[1]}] {r[0]} -> {r[2]}")


if __name__ == "__main__":
    main()
