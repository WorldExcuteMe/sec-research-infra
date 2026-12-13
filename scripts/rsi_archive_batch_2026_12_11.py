#!/usr/bin/env python3
"""Batch RSI archive & sync (2026-12-11) for sec-research-infra-main:
1. Sync existing DB records (CubeSandbox, OpenSandbox /pools & /internal/init) to 01_vulnerability_records/ JSON
   with submitted status preserved (no duplicate vuln_ids).
2. Add 5 new vulnerability records to 01_vulnerability_records/ + research.db:
   - labring/sealos (license-frontend pre-auth kubeconfig exec RCE, Critical 9.8/10.0)
   - Dokploy/dokploy (#3 Incomplete Fix of GHSA-jrg5-2gj5-h827 via compose.update/deploy, Critical 9.9)
   - Infisical/infisical (F-01 SecretSync worker RBAC & approval bypass, High 8.1)
   - pythonWsr/ParkerEasiNote (.pnbx SVG innerHTML attribute injection + subjects-math + pr-ops, Medium)
   - shaobeichen/dsh-pocket (Origin/Sec-Fetch-Site rewrite + loopback launchToken injection, High 8.3/7.8)
3. Add 2 new security paradigms to 04_security_paradigms/ + research.db (21 -> 23):
   - paradigm:sibling_path_asymmetry (4-for-4 Sibling-Path Asymmetry meta-pattern)
   - paradigm:reverse_proxy_origin_laundering_loopback_oracle
4. Add 4 new failed/pitfall cases to 10_failed_cases/ + research.db (9 -> 13):
   - fail:dokploy_open_pr_6025_collision
   - fail:host_root_overclaim_without_daemon_proof
   - fail:non_pvr_preview_repo_roi_trap
   - fail:clean_closed_hardened_target_triage
5. Update 08_research_memory/rsi_lessons_2026_12.json, knowledge_relations, and kb_fts.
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
        "paradigm_id": "paradigm:sibling_path_asymmetry",
        "name": "Sibling-Path Asymmetry Across Confinement, Validation, Patches & Opt-In Flags",
        "domain": "Container, Sandbox & Multi-Tenant Infrastructure",
        "description": "High-impact Criticals in container/sandbox/PaaS platforms repeatedly cluster where a security guard is correctly implemented on one path, while an adjacent sibling path sharing the same privilege sink omits it. Four recurring variants: (1) sibling function confinement gap (os.OpenRoot vs raw filepath.Join in the same build pipeline); (2) sibling endpoint validation gap (guarded /sandboxes vs raw schemaless /pools PodTemplateSpec); (3) incomplete-fix sibling route gap (GHSA patch on mounts.create while sibling compose.update/deploy still accepts raw Compose YAML); and (4) cross-component opt-in flag propagation gap (EXECD_ACCESS_TOKEN injected without EXECD_INIT_AUTH=true, or API ReadValue RBAC enforced while background SecretSync worker hardcodes canExpandValue: () => true).",
        "research_motivation": "Security patches and hardening PRs focus on the reported route, primary API, or UI path, leaving sibling functions, alternative orchestration routes, and background workers unguarded against the exact same host/cluster sink.",
        "architecture_context": "Cloud-native sandboxes, container image/rootfs builders, Kubernetes control planes, PaaS orchestrators (Dokploy, Sealos, OpenSandbox, CubeSandbox), and multi-tenant secret managers (Infisical).",
        "threat_model": "An unauthenticated, adjacent, or low-privileged tenant caller invokes the unguarded sibling path to reach a privileged host/daemon/cluster sink (host rootfs build host, Kubernetes node hostPath/privileged Pod, Docker daemon socket, or cross-tenant secrets).",
        "security_invariant": "Every sibling entry point, helper, and background worker capable of reaching a privileged execution, filesystem, or secret sink must enforce the identical confinement, schema validation, RBAC, and fail-closed defaults as the primary guarded path.",
        "root_cause": "Security controls are implemented at specific call sites (individual handlers, helper functions, or API controllers) rather than at the shared sink boundary or policy enforcement layer.",
        "discovery_signals": [
            "Recent GHSA or hardening PR blocking dangerous mounts, symlinks, or privileges on one endpoint/helper",
            "Sibling helpers in the same package mixing confined APIs (os.OpenRoot, O_NOFOLLOW) with raw filepath.Join + os.WriteFile",
            "Parallel API endpoints accepting raw Kubernetes PodTemplateSpec, Docker Compose YAML, or client kubeconfig structs",
            "Background queue workers passing bypass lambdas (e.g., canExpandValue: () => true) or omitting opt-in auth env vars across components"
        ],
        "research_method": "Locate one strongly guarded path (or recent GHSA patch), identify the underlying privileged sink (Docker daemon, K8s Pod creator, rootfs writer, secret decryptor), and enumerate every sibling caller, route, or worker reaching that same sink.",
        "validation_method": "Run paired same-session controls: prove the primary path rejects the restricted input (e.g., 403 on mounts.create or os.OpenRoot refusal) while the sibling path succeeds end-to-end against the real sink (e.g., live read-only daemon query or post-fix regression test).",
        "related_frameworks": ["Go", "Kubernetes", "Docker Compose", "FastAPI", "tRPC", "Node.js", "Next.js"],
        "known_limitations": "Requires confirming the sibling path is reachable under default/documented deployment and not already patched by an open security PR or upstream admission policy.",
        "evidence": [
            "CubeSandbox <= v0.9.0-rc1 (CVSS 3.1 9.6 Critical, Submitted): readTemplatePasswd uses os.OpenRoot while sibling InjectEnvdPayloadIntoRootfs uses raw filepath.Join",
            "OpenSandbox <= release-1.3.1-rc.3 (CVSS 3.1 9.9 Critical, Submitted): POST /sandboxes guards securityContext while sibling POST /pools accepts raw PodTemplateSpec",
            "Dokploy <= v0.31.9 (CVSS 3.1 9.9 Critical, Submitted): GHSA-jrg5-2gj5-h827 patched mounts.create while sibling compose.update/deploy accepts raw Compose YAML",
            "Sealos license-frontend fe2f81d (CVSS 3.1 9.8 / 4.0 10.0 Critical, Submitted): pre-auth kubeconfig handler executes raw client exec provider",
            "OpenSandbox /internal/init (CVSS 3.1 8.8 High, Submitted) & Infisical F-01 (CVSS 3.1 8.1 High, Submitted): cross-component opt-in flag and background worker RBAC asymmetry"
        ],
        "trust_status": "Independently Validated",
        "confidence": 0.99,
    },
    {
        "paradigm_id": "paradigm:reverse_proxy_origin_laundering_loopback_oracle",
        "name": "Local Reverse-Proxy Origin Laundering & Loopback Auto-Auth Token Oracle",
        "domain": "Local Web Proxies & Desktop Companion Services",
        "description": "Local/LAN companion proxies bridging a browser UI to an authenticated loopback backend often rewrite Origin/Host/Sec-Fetch-Site headers to same-origin without validating the incoming browser Origin, allowing cross-origin web pages (or DNS rebinding) to bypass upstream CSRF/origin checks. When LAN auth is disabled, the same proxy may also auto-inject a backend launchToken on 127.0.0.1 requests and forward upstream Set-Cookie session headers back to the caller.",
        "research_motivation": "Local companion proxies prioritize seamless browser/mobile UX over strict Origin allowlisting and assume 127.0.0.1 callers are implicitly trusted even when reachable from any local process or browser context.",
        "architecture_context": "Localhost/LAN reverse proxies, Electron/Tauri companion servers, mobile web bridges, and tunneled local dashboards.",
        "threat_model": "A malicious webpage or unprivileged local process reaches the companion proxy, which launders Origin/Sec-Fetch-Site headers to upstream same-origin or mints an authenticated upstream session via auto-injected launchToken.",
        "security_invariant": "Reverse proxies must validate incoming Origin/Host against an explicit allowlist before rewriting headers, never synthesize Sec-Fetch-Site: same-origin for unverified origins, and avoid unauthenticated loopback credential auto-injection.",
        "root_cause": "Proxy header-rewriting helper unconditionally overwrites Origin and Sec-Fetch-Site to loopback authority; disabling LAN auth drops proxy-layer authentication while retaining upstream launchToken injection.",
        "discovery_signals": [
            "Proxy middleware rewriting Origin, Referer, or Sec-Fetch-Site to 127.0.0.1/localhost without checking incoming Origin",
            "Conditional auth middleware bypassed when a config flag (e.g., lanAuthEnabled=false) is unset while upstream token injection remains active",
            "Set-Cookie headers forwarded over HTTPS tunnels without the Secure attribute"
        ],
        "research_method": "Inspect proxy request/response header mutators, auth-bypass config flags, and cookie rewrite paths; verify with an in-process mock upstream server asserting received headers and returned Set-Cookie values.",
        "validation_method": "Instantiate the real proxy handler against a local mock upstream and verify (1) untrusted Origin is rewritten to loopback + same-origin, and (2) unauthenticated loopback request receives upstream Set-Cookie via injected launchToken.",
        "related_frameworks": ["Node.js", "http-proxy", "WebSocket", "Localhost Companion Tools"],
        "known_limitations": "Remote exploitation via browser typically requires knowing or guessing the local port/tunnel URL (AC:H); calibrate CVSS AC accordingly.",
        "evidence": [
            "shaobeichen/dsh-pocket v2.13.3 (8c194da): Origin/Sec-Fetch-Site rewrite (8.3 High, AC:H) + loopback launchToken injection (7.8 High, AC:H)"
        ],
        "trust_status": "Independently Validated",
        "confidence": 0.94,
    },
]

VULN_RECORDS = [
    {
        "vuln_id": "vuln:sealos_license_frontend_preauth_kubeconfig_rce",
        "cve_id": None,
        "ghsa_id": None,
        "title": "Sealos license-frontend Pre-Auth Arbitrary Kubeconfig exec Provider RCE",
        "summary": "In labring/sealos (verified at commit fe2f81d), license-frontend exposes unauthenticated endpoints that parse user-supplied kubeconfig YAML and construct a Kubernetes client without stripping or rejecting client-go exec credential plugins, enabling pre-authentication remote code execution on the license-frontend server.",
        "component": "frontend/providers/license (license-frontend)",
        "tech_stack": ["TypeScript", "Next.js", "Kubernetes", "kubeconfig", "Sealos"],
        "attack_surface": "Unauthenticated license-frontend API accepting client-supplied kubeconfig",
        "cvss_score": 9.8,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "severity": "critical",
        "published_at": "2026-12-10",
        "disclosed_facts": {
            "repo": "labring/sealos",
            "verified_commit": "fe2f81d",
            "cvss_4_0": "10.0 Critical",
            "local_l3_verified": True,
            "verification_summary": "5 local verification gates passed confirming pre-auth kubeconfig exec invocation path.",
            "status": "Submitted (Final PVR)",
        },
        "ai_analysis": {
            "innovation_core": "Identified unauthenticated kubeconfig ingestion reaching exec credential plugin execution in a peripheral provider service (license-frontend) outside the hardened core auth flow.",
            "linked_paradigm": "paradigm:sibling_path_asymmetry",
        },
        "source_urls": [
            "https://github.com/labring/sealos/security"
        ],
    },
    {
        "vuln_id": "vuln:dokploy_f03_compose_unvalidated_yaml_host_root",
        "cve_id": None,
        "ghsa_id": None,
        "title": "Dokploy Incomplete Fix of GHSA-jrg5-2gj5-h827: Low-Privileged Member Host Docker Socket Compromise via Raw Compose YAML",
        "summary": "Dokploy patched GHSA-jrg5-2gj5-h827 by blocking /var/run/docker.sock and sensitive host paths in mounts.create, but left sibling tRPC procedures compose.update and compose.deploy accepting arbitrary raw Docker Compose YAML without validating volumes, privileged, pid, network_mode, or cap_add. Any low-privileged organization member with compose update/deploy permission (accesedProjects/accesedServices) can deploy a compose service mounting /var/run/docker.sock:rw and gain full host Docker daemon control.",
        "component": "apps/dokploy/server/api/routers/compose.ts, packages/server/src/services/compose.ts",
        "tech_stack": ["TypeScript", "Next.js", "tRPC", "Docker Compose", "Dokploy"],
        "attack_surface": "Authenticated low-privileged member compose.update + compose.deploy tRPC endpoints",
        "cvss_score": 9.9,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H",
        "severity": "critical",
        "published_at": "2026-12-10",
        "disclosed_facts": {
            "repo": "Dokploy/dokploy",
            "affected_versions": "<= v0.31.9",
            "verified_commit": "3393476",
            "related_ghsa": "GHSA-jrg5-2gj5-h827 (Incomplete Fix)",
            "local_l3_verified": True,
            "verification_summary": "Verified on Dokploy v0.31.9 Docker stack: same-session mounts.create returned 403 control while compose.update (200) + compose.deploy launched live container with /var/run/docker.sock:rw (Privileged=false) and authorized read-only docker ps listed lab-dokploy-1 and lab-postgres-1.",
            "status": "Submitted (Final GitHub CNA PVR)",
        },
        "ai_analysis": {
            "innovation_core": "Classic incomplete-fix sibling-route bypass: proved mounts.create 403 vs compose.update 200 in the exact same low-privileged session and answered adversarial verifier pushback with live read-only daemon proof.",
            "linked_paradigm": "paradigm:sibling_path_asymmetry",
        },
        "source_urls": [
            "https://github.com/Dokploy/dokploy/security"
        ],
    },
    {
        "vuln_id": "vuln:infisical_f01_secretsync_rbac_bypass",
        "cve_id": None,
        "ghsa_id": None,
        "title": "Infisical SecretSync Background Worker Bypasses Secret ReadValue RBAC, Per-Secret Deny Rules, and Change-Approval Policies",
        "summary": "In Infisical (verified at v0.167.23 / 9e9493b0 and main 075ed204), the SecretSync background worker bypasses secret ReadValue RBAC by passing canExpandValue: () => true (secret-sync-queue.ts:330-331), $assertCanReadSyncedFolders performs only folder-level DescribeSecret checks bypassing per-secret deny rules (secret-sync-service.ts:163-205), and ImportSecrets raw writes bypass secrets:create/edit RBAC and approval policies (secret-sync-queue.ts:556-575).",
        "component": "backend/src/services/secret-sync/secret-sync-queue.ts, secret-sync-service.ts",
        "tech_stack": ["TypeScript", "Node.js", "PostgreSQL", "BullMQ", "Infisical"],
        "attack_surface": "Authenticated user with SecretSync configuration permission triggering background sync/import jobs",
        "cvss_score": 8.1,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
        "severity": "high",
        "published_at": "2026-12-09",
        "disclosed_facts": {
            "repo": "Infisical/infisical",
            "affected_versions": "v0.167.23 (9e9493b0) & main (075ed204)",
            "local_l3_verified": True,
            "verification_summary": "Dynamically verified on local Docker stack; combined chain rated 8.1 High (6.5 Medium isolated).",
            "status": "Submitted (Bugcrowd VDP - infisical-vdp-ess)",
        },
        "ai_analysis": {
            "innovation_core": "Background job worker asymmetry: synchronous API/UI enforces fine-grained per-secret ReadValue and approval policies, while the async BullMQ SecretSync worker executes with hardcoded bypass closures.",
            "linked_paradigm": "paradigm:sibling_path_asymmetry",
        },
        "source_urls": [
            "https://bugcrowd.com/engagements/infisical-vdp-ess"
        ],
    },
    {
        "vuln_id": "vuln:parkereasinote_pnbx_svg_attr_injection",
        "cve_id": None,
        "ghsa_id": None,
        "title": "ParkerEasiNote .pnbx SVG Attribute Injection via Unescaped innerHTML, Math Evaluator Regex Bypass, and Workflow Actor/Nonce Spoofing",
        "summary": "In pythonWsr/ParkerEasiNote (10.2.7, commit c8aa0528), (1) .pnbx SVG fill/stroke attributes are interpolated unescaped into innerHTML (js/app.js), enabling attribute injection (inertly verified locally on 127.0.0.1 Edge/Playwright headless with data-qa-injected='1' rendered on <rect>); (2) subjects-math.js:346 uses new Function with a regex allowlist containing a-zA-Z_; and (3) .github/workflows/pr-ops.yml trusts workflow_dispatch inputs.actor and allows inputs.nonce path traversal.",
        "component": "js/app.js, js/features/subjects-math.js, .github/workflows/pr-ops.yml",
        "tech_stack": ["JavaScript", "HTML/SVG", "GitHub Actions"],
        "attack_surface": "Untrusted .pnbx whiteboard files, math expression evaluator, and GitHub Actions workflow inputs",
        "cvss_score": 6.1,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "severity": "medium",
        "published_at": "2026-12-10",
        "disclosed_facts": {
            "repo": "pythonWsr/ParkerEasiNote",
            "affected_versions": "10.2.7",
            "verified_commit": "c8aa0528c1bb3579110f40a693475a90f3755f55",
            "local_l3_verified": True,
            "verification_summary": "Inertly verified SVG attribute injection on 127.0.0.1 via Edge/Playwright headless; static verification for subjects-math.js and pr-ops.yml.",
            "status": "Submitted (Public GitHub Issue - Non-PVR Indie Repo)",
        },
        "ai_analysis": {
            "innovation_core": "Clean defensive verification using an inert DOM attribute probe (data-qa-injected='1') rather than active script execution, bundled into a constructive hardening issue.",
            "linked_paradigm": None,
        },
        "source_urls": [
            "https://github.com/pythonWsr/ParkerEasiNote"
        ],
    },
    {
        "vuln_id": "vuln:dsh_pocket_proxy_origin_and_loopback_launch_token",
        "cve_id": None,
        "ghsa_id": None,
        "title": "dsh-pocket Proxy Origin/Sec-Fetch-Site Laundering and Unauthenticated Loopback launchToken Session Minting",
        "summary": "In shaobeichen/dsh-pocket (v2.13.3, commit 8c194da6), (1) lib/proxy.mjs rewrites incoming requests via loopbackAuthority() to Origin=127.0.0.1 and Sec-Fetch-Site=same-origin without validating the caller's Origin (8.3 High, AC:H); (2) when lanAuthEnabled=false, 127.0.0.1 requests bypass proxy authentication while still auto-injecting launchToken and returning upstream Set-Cookie: dsh-auth-* (7.8 High, AC:H); and (3) HTTPS tunnel cookies omit the Secure attribute (3.1 Low).",
        "component": "lib/proxy.mjs, lib/index.js, lib/web-rpc.js",
        "tech_stack": ["Node.js", "ESM", "HTTP Proxy", "WebSocket"],
        "attack_surface": "Localhost/LAN companion reverse proxy and HTTPS tunnel",
        "cvss_score": 8.3,
        "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:N",
        "severity": "high",
        "published_at": "2026-12-10",
        "disclosed_facts": {
            "repo": "shaobeichen/dsh-pocket",
            "affected_versions": "v2.13.3",
            "verified_commit": "8c194da666b1e2497cc6d1b69f7bb5f06fcf4098",
            "local_l3_verified": True,
            "verification_summary": "Verified in-sandbox via live createPocketProxy against a mock upstream asserting rewritten Origin/Sec-Fetch-Site and returned Set-Cookie with injected launchToken.",
            "status": "Submitted (Public GitHub Issue - Non-PVR Indie Repo)",
        },
        "ai_analysis": {
            "innovation_core": "Mock-upstream live proxy harness cleanly separated Origin laundering from loopback launchToken auto-injection while keeping AC:H calibration transparent.",
            "linked_paradigm": "paradigm:reverse_proxy_origin_laundering_loopback_oracle",
        },
        "source_urls": [
            "https://github.com/shaobeichen/dsh-pocket"
        ],
    },
]

FAILED_CASES = [
    {
        "fail_id": "fail:dokploy_open_pr_6025_collision",
        "project_id": "Dokploy/dokploy",
        "category": "retrieval_error",
        "summary": "Dokploy SSO candidate (#1) collided with an already-open upstream pull request (PR #6025) addressing the same code path.",
        "root_cause": "Audited HEAD commit and closed issues/advisories without first checking open PRs touching the target authentication/SSO files.",
        "lesson_learned": "Before investing in local L3 verification or PVR drafting on any active repository, always check open PRs (not just merged commits and published GHSAs) to avoid silent collision.",
        "evidence_ref": "Dokploy/dokploy PR #6025 triage check (2026-12-10)",
    },
    {
        "fail_id": "fail:host_root_overclaim_without_daemon_proof",
        "project_id": "Dokploy/dokploy",
        "category": "insufficient_evidence",
        "summary": "Relying solely on docker inspect mount metadata for a host-root / Docker-socket finding invites adversarial triage pushback ('container has mount config, prove daemon reachability and negative control').",
        "root_cause": "Stopping verification at configuration inspection instead of collecting (a) same-session negative control on the patched sibling route (mounts.create -> 403) and (b) authorized read-only daemon proof (docker info / docker ps inside the deployed container).",
        "lesson_learned": "For container/Docker-socket Criticals, always pair a same-session patched-route 403 control with a non-destructive read-only daemon receipt (docker info/ps) and never overclaim unverified host writes.",
        "evidence_ref": "Dokploy #3 local verifier 4-point adversarial review & L3_EVIDENCE.md (2026-12-10)",
    },
    {
        "fail_id": "fail:non_pvr_preview_repo_roi_trap",
        "project_id": "deepseek-ai/deepseek-harness",
        "category": "target_misunderstanding",
        "summary": "Early alpha/preview repos or repos without CNA/active PVR triage (e.g., deepseek-harness, where CVE-2026-82533 was already patched in 0.1.2-alpha.1) yield poor CVD ROI compared to established medium-sized CNA targets.",
        "root_cause": "Conflating GitHub Private Vulnerability Reporting (PVR) availability with CNA status or chasing trending alpha repos with rapidly moving commits.",
        "lesson_learned": "Any public GitHub repo can enable PVR without being a CNA. Prioritize medium-sized (5k-35k stars) active-CNA / established-PVR repositories with clear container, sandbox, or multi-tenant trust boundaries.",
        "evidence_ref": "Ecosystem triage of deepseek-ai/deepseek-harness and dsh-plugin repos (2026-12-10)",
    },
    {
        "fail_id": "fail:clean_closed_hardened_target_triage",
        "project_id": "k0sproject/k0s",
        "category": "wrong_hypothesis",
        "summary": "Mature, heavily audited cluster distributions (k0s, vcluster) have tight admission/RBAC boundaries and low sibling-path drift, leading to clean-closed time sinks.",
        "root_cause": "Selecting ultra-hardened core Kubernetes distributions instead of application-layer orchestrators, sandbox managers, or PaaS control planes with frequent feature PRs and sibling routes.",
        "lesson_learned": "Time-box initial reconnaissance on ultra-hardened infra; pivot early when sibling paths consistently share a centralized validator or admission controller.",
        "evidence_ref": "k0s / vcluster target triage (2026-12-10)",
    },
]

# Existing DB records that lacked disk JSON mirrors in 01_vulnerability_records/
SYNC_EXISTING_VULN_IDS = [
    "vuln:cubesandbox_cs03_envd_symlink_overwrite",
    "vuln:opensandbox_os01_pool_arbitrary_podtemplate",
    "vuln:opensandbox_os02_execd_internal_init_auth_bypass",
]


def main() -> None:
    db = ResearchDB()
    now = utc_now()

    # 1. Write new paradigm JSONs
    for p in NEW_PARADIGMS:
        slug = p["paradigm_id"].split(":", 1)[1]
        out = MODULE_DIRS["security_paradigms"] / f"{slug}.json"
        out.write_text(json.dumps(p, ensure_ascii=False, indent=2), encoding="utf-8")

    # 2. Write new vuln JSONs
    for v in VULN_RECORDS:
        slug = v["vuln_id"].split(":", 1)[1]
        out = MODULE_DIRS["vulnerability_records"] / f"{slug}.json"
        out.write_text(json.dumps(v, ensure_ascii=False, indent=2), encoding="utf-8")

    # 3. Write new failed_case JSONs
    for f in FAILED_CASES:
        slug = f["fail_id"].split(":", 1)[1]
        out = MODULE_DIRS["failed_cases"] / f"{slug}.json"
        out.write_text(json.dumps(f, ensure_ascii=False, indent=2), encoding="utf-8")

    # 4. Update 08_research_memory/rsi_lessons_2026_12.json
    mem_path = MODULE_DIRS["research_memory"] / "rsi_lessons_2026_12.json"
    mem = json.loads(mem_path.read_text(encoding="utf-8"))
    mem["updated_at"] = now
    new_engagements = [
        "TencentCloud/CubeSandbox@0e5106c5 (<= v0.9.0-rc1, Critical 9.6, Submitted)",
        "opensandbox-group/OpenSandbox@f33fc3a (<= release-1.3.1-rc.3, Critical 9.9 & High 8.8, Submitted)",
        "labring/sealos@fe2f81d (license-frontend, Critical 9.8/10.0, Submitted)",
        "Dokploy/dokploy@3393476 (<= v0.31.9, Critical 9.9 GHSA-jrg5-2gj5-h827 bypass, Submitted)",
        "Infisical/infisical@9e9493b0..075ed204 (v0.167.23, High 8.1 SecretSync RBAC bypass, Submitted)",
        "pythonWsr/ParkerEasiNote@c8aa0528 (10.2.7, Public Issue)",
        "shaobeichen/dsh-pocket@8c194da6 (v2.13.3, High 8.3/7.8, Public Issue)",
    ]
    for eng in new_engagements:
        if eng not in mem["engagements"]:
            mem["engagements"].append(eng)

    new_lessons = [
        "4-for-4 Sibling-Path Asymmetry meta-pattern: every verified Critical (CubeSandbox, OpenSandbox /pools, Sealos license-frontend, Dokploy #3) exploited an unguarded sibling function, endpoint, or incomplete-fix route sharing the same privileged sink.",
        "Always check open PRs before local L3 verification or drafting to avoid silent collisions (Dokploy PR #6025 lesson).",
        "Pair same-session patched-route 403 controls with non-destructive read-only daemon receipts (docker info/ps) instead of relying solely on docker inspect metadata (Dokploy #3 verifier lesson).",
        "Use sec-research-infra-main flexibly: run pre-audit kb_fts pattern matching as a fast accelerator, never as a rigid checklist, and always write back verified cases + pitfalls after each engagement.",
    ]
    for lesson in new_lessons:
        if lesson not in mem["core_discoveries"]:
            mem["core_discoveries"].append(lesson)
    mem_path.write_text(json.dumps(mem, ensure_ascii=False, indent=2), encoding="utf-8")

    # 5. Upsert into research.db + sync missing JSON mirrors for CubeSandbox/OpenSandbox
    with db.tx() as conn:
        # Sync existing CubeSandbox/OpenSandbox DB rows to disk JSON & mark Submitted
        for vid in SYNC_EXISTING_VULN_IDS:
            row = conn.execute(
                """SELECT vuln_id, cve_id, ghsa_id, title, summary, component, tech_stack_json,
                          attack_surface, cvss_score, cvss_vector, severity, published_at,
                          disclosed_facts_json, ai_analysis_json, source_urls_json
                   FROM vulnerabilities WHERE vuln_id = ?""",
                (vid,),
            ).fetchone()
            if row:
                facts = json.loads(row[12] or "{}")
                facts["status"] = "Submitted (Final PVR/GHSA)"
                ai_an = json.loads(row[13] or "{}")
                ai_an["linked_paradigm"] = "paradigm:sibling_path_asymmetry"
                conn.execute(
                    "UPDATE vulnerabilities SET disclosed_facts_json=?, ai_analysis_json=?, updated_at=? WHERE vuln_id=?",
                    (json.dumps(facts, ensure_ascii=False), json.dumps(ai_an, ensure_ascii=False), now, vid),
                )
                doc = {
                    "vuln_id": row[0],
                    "cve_id": row[1],
                    "ghsa_id": row[2],
                    "title": row[3],
                    "summary": row[4],
                    "component": row[5],
                    "tech_stack": json.loads(row[6] or "[]"),
                    "attack_surface": row[7],
                    "cvss_score": row[8],
                    "cvss_vector": row[9],
                    "severity": row[10],
                    "published_at": row[11],
                    "disclosed_facts": facts,
                    "ai_analysis": ai_an,
                    "source_urls": json.loads(row[14] or "[]"),
                }
                slug = vid.split(":", 1)[1]
                (MODULE_DIRS["vulnerability_records"] / f"{slug}.json").write_text(
                    json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8"
                )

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
                   ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Authoritative', 0.97, 'approved_prod', ?, ?, ?, ?)
                   ON CONFLICT(vuln_id) DO UPDATE SET
                     title=excluded.title, summary=excluded.summary,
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
            ("vuln:cubesandbox_cs03_envd_symlink_overwrite", "vulnerability", "paradigm:sibling_path_asymmetry", "paradigm", "exemplifies"),
            ("vuln:opensandbox_os01_pool_arbitrary_podtemplate", "vulnerability", "paradigm:sibling_path_asymmetry", "paradigm", "exemplifies"),
            ("vuln:opensandbox_os02_execd_internal_init_auth_bypass", "vulnerability", "paradigm:sibling_path_asymmetry", "paradigm", "exemplifies"),
            ("vuln:sealos_license_frontend_preauth_kubeconfig_rce", "vulnerability", "paradigm:sibling_path_asymmetry", "paradigm", "exemplifies"),
            ("vuln:dokploy_f03_compose_unvalidated_yaml_host_root", "vulnerability", "paradigm:sibling_path_asymmetry", "paradigm", "exemplifies"),
            ("vuln:dokploy_f03_compose_unvalidated_yaml_host_root", "vulnerability", "paradigm:patch_guided_incomplete_fix", "paradigm", "exemplifies"),
            ("vuln:infisical_f01_secretsync_rbac_bypass", "vulnerability", "paradigm:sibling_path_asymmetry", "paradigm", "exemplifies"),
            ("vuln:dsh_pocket_proxy_origin_and_loopback_launch_token", "vulnerability", "paradigm:reverse_proxy_origin_laundering_loopback_oracle", "paradigm", "exemplifies"),
        ]
        for s_id, s_kind, d_id, d_kind, rel in relations:
            db.add_relation(conn, s_id, s_kind, d_id, d_kind, rel, source_ref="rsi_archive_batch_2026_12_11")

    with db.connect() as conn:
        for tbl in ("security_paradigms", "research_methods", "vulnerabilities", "failed_cases", "knowledge_relations", "kb_fts"):
            cnt = conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0]
            print(f"AFTER {tbl}: {cnt}")


if __name__ == "__main__":
    main()
