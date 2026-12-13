#!/usr/bin/env python3
"""Archive Unsloth Studio (<= 2026.12.5 / 466e43eb) engagement into RSI workspace:
1. 2 vulnerability records in 01_vulnerability_records/ (1 submitted High + 1 verified Medium)
2. 1 new paradigm card in 04_security_paradigms/ (20 -> 21)
3. 2 pitfall/calibration postmortems in 10_failed_cases/ (5 -> 7)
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
        "paradigm_id": "paradigm:approval_branch_sandbox_unjail",
        "name": "Opt-In Sandbox Flag Bypassed by Earlier Approval Short-Circuit",
        "domain": "Sandbox & Execution Isolation",
        "description": "When an application adds a new opt-in OS sandbox toggle (e.g., sandboxWorkingFolder=True) to harden an existing host-execution feature, an earlier approval or fast-path short-circuit branch written for the legacy host-execution assumption can return an unjailed software-safeguards launch before the new flag is evaluated.",
        "research_motivation": "Feature PRs adding hardening toggles typically add tests for the default unapproved path, while leaving pre-existing approval/override branches untested in combination with the new flag.",
        "architecture_context": "AI agent IDEs, local tool-loop runtimes, and desktop coding studios combining interactive user approvals, project-folder linking, and OS sandboxes (bwrap, Seatbelt, MXC).",
        "threat_model": "In a project where the owner explicitly opted into OS sandboxing to isolate untrusted repos/prompts, approving a single benign host-path call unjails the entire invocation to host execution (os_isolation=False), exposing arbitrary host files outside the approved path.",
        "security_invariant": "Every early-return branch that disables or bypasses OS isolation must check all opt-in sandboxing flags, and approval-card preview helpers must mirror the exact same flag checks.",
        "root_cause": "Legacy early-return guard `if host_access_approved and requested_mode == 'auto' and user_folder:` omitted `and not folder_sandboxed`, and `approval_sandbox_paths()` omitted the matching `sandboxWorkingFolder` check.",
        "discovery_signals": [
            "Fresh PRs adding an opt-in sandbox/isolation boolean on an existing workspace or project entity",
            "Multiple early returns in launch-planner functions ordered before the newly added flag check",
            "Approval-prompt preview helpers branching only on legacy folder/session predicates",
            "Asymmetric test matrices covering (flag=True, approved=False) and (flag=False, approved=True) separately"
        ],
        "research_method": "Diff recent sandbox-hardening PRs, enumerate every early return in launch planners above the new guard, trace upstream prompted-call mode overrides (e.g., requires_os_isolation), and test the 4-way quadrant (flag x approval).",
        "validation_method": "Run the repo's own pytest fixture with (flag=True, approved=False) vs (flag=True, approved=True), plus a 4-way control matrix including post-patch restoration of OS sandbox planner calls and narrowed grants.",
        "related_frameworks": ["Unsloth Studio", "bwrap", "macOS Seatbelt", "Windows MXC", "FastAPI"],
        "known_limitations": "Requires user interaction (UI:A / UI:R) to approve a host-path prompt and an opt-in project sandbox configuration; retained static credential checks or platform-specific forced-required paths must be explicitly documented as negative controls.",
        "evidence": [
            "Unsloth Studio PR #20531 (225453c8) regression verified at 466e43eb (<= 2026.12.5, CVSS 4.0 8.5 High)"
        ],
        "trust_status": "Independently Validated",
        "confidence": 0.98,
    },
]

VULN_RECORDS = [
    {
        "vuln_id": "vuln:unsloth_sandbox_working_folder_unjail",
        "cve_id": None,
        "ghsa_id": None,
        "title": "Host-Path Approval Unjails sandboxWorkingFolder=True Projects to software-safeguards Execution",
        "summary": "PR #20531 (225453c8) added sandboxWorkingFolder=True to keep OS sandboxing enabled on linked project folders in auto mode (tools.py:11077-11081). However, prompted tool calls stay in auto mode (state/tool_policy.py:200 -> tool loops), and an earlier short-circuit in _prepare_tool_launch() (tools.py:11066-11068) omits 'and not folder_sandboxed', returning _software_safeguards_launch (os_isolation=False) and bypassing both OS isolation and fail-closed OS_ISOLATION_UNAVAILABLE enforcement. approval_sandbox_paths() (tools.py:11004) also returns None without checking sandboxWorkingFolder.",
        "component": "studio/backend/core/inference/tools.py, studio/backend/state/tool_policy.py",
        "tech_stack": ["Python", "FastAPI", "Unsloth Studio", "bwrap", "Seatbelt", "MXC"],
        "attack_surface": "Project-folder Python and terminal tool execution with sandboxWorkingFolder=True and host-path approval",
        "cvss_score": 8.5,
        "cvss_vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:A/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        "severity": "high",
        "published_at": "2026-12-09",
        "disclosed_facts": {
            "introducing_pr": "#20531 (225453c8, 2026-12-02)",
            "verified_commit": "466e43ebd4f0e57bb1507639263d6a4b892c7386",
            "affected_versions": "<= 2026.12.5",
            "negative_controls": [
                "Windows cmd_isolated terminal exempt (tools.py:25373-25376)",
                "API-key callers exempt via _api_host_access_refused() (tools.py:11057-11063)",
                "Static Studio credential path screening and contained command blocklist remain active"
            ],
            "status": "Submitted via Unsloth GitHub Private Vulnerability Reporting + heads-up to daniel@unsloth.ai",
        },
        "ai_analysis": {
            "innovation_core": "Catching a 7-day-old hardening PR (#20531) regression via 4-way quadrant testing (folder_sandboxed x host_access_approved) and proving via the repo's own pytest fixture that approved calls bypass even fail-closed OS_ISOLATION_UNAVAILABLE.",
            "cvss_lesson": "8.5 High in CVSS 4.0 (SC/SI/SA:N, UI:A) and 8.0 High in CVSS 3.1; explicitly noting AT:P sensitivity (7.3 High) keeps CNA alignment tight.",
            "linked_paradigm": "paradigm:approval_branch_sandbox_unjail",
        },
        "source_urls": [
            "https://github.com/unslothai/unsloth/security"
        ],
    },
    {
        "vuln_id": "vuln:unsloth_linux_confinement_cmdline_sysvipc",
        "cve_id": None,
        "ghsa_id": None,
        "title": "Linux Managed-Account Confinement Leaks Owner /proc/<pid>/cmdline and Leaves Host SysV IPC Unisolated",
        "summary": "On Linux >= 6.12 (Landlock ABI >= 6), managed-account tool processes bypass bwrap (tools.py:25047, 25384) and run in host PID/IPC namespaces under the shared UID with Landlock read access to /proc (tool_confinement.py:70). While Linux Landlock's implicit ptrace domain restriction blocks cross-domain ptrace/process_vm/pidfd_getfd under both Yama=0 and Yama=1, dynamic verification confirmed two real isolation gaps: (1) Owner terminal commands remain on argv (_shell_argv at tools.py:11495-11505 skips script staging when confinement is None), leaking Owner bwrap/inner command argv via /proc/<pid>/cmdline; and (2) unix_socket_program() (sandbox_seccomp.py:100-135) does not filter SysV IPC (shmget/shmat/msgget/semget), exposing host-namespace SysV shared memory of peer same-UID processes (other managed accounts, llama-server, host MCP servers).",
        "component": "studio/backend/core/inference/tools.py, studio/backend/core/inference/tool_confinement.py, studio/backend/core/inference/sandbox_seccomp.py",
        "tech_stack": ["Python", "Linux", "Landlock", "seccomp", "Unsloth Studio"],
        "attack_surface": "Multi-user Linux managed-account Python and terminal tool execution",
        "cvss_score": 5.4,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N",
        "severity": "medium",
        "published_at": "2026-12-09",
        "disclosed_facts": {
            "verified_commit": "466e43ebd4f0e57bb1507639263d6a4b892c7386",
            "affected_versions": "<= 2026.12.5",
            "dynamic_controls": "3-layer verification (Full confinement, Landlock-only, Baseline) confirmed ptrace/process_vm_readv/pidfd_getfd are blocked by Landlock implicit ptrace domain rules; /proc/<pid>/cmdline and host-namespace sysv_shmat confirmed reachable; AF_VSOCK parity gap returned ENOSYS in lab.",
            "status": "Verified Medium (held / deprioritized in favor of High/Critical targets)",
        },
        "ai_analysis": {
            "innovation_core": "Calibrating static seccomp/Landlock gap findings against live kernel LSM behavior, cleanly separating real /proc cmdline + host SysV IPC exposure from Landlock-blocked ptrace claims.",
            "cvss_lesson": "Accurate ceiling is 5.4 Medium (CVSS 3.1) / 5.3 Medium (CVSS 4.0) once Landlock implicit ptrace protection is verified dynamically.",
            "linked_paradigm": None,
        },
        "source_urls": [
            "https://github.com/unslothai/unsloth/security"
        ],
    },
]

FAILED_CASES = [
    {
        "fail_id": "fail:unsloth_landlock_implicit_ptrace_oversight",
        "project_id": "unslothai/unsloth",
        "category": "target_misunderstanding",
        "summary": "Initial static audit of Linux managed-account confinement rated missing ptrace/process_vm_readv/pidfd_getfd seccomp rules as 9.0 Critical sandbox escape under Yama=0, overlooking Linux Landlock's implicit ptrace domain hierarchy restriction.",
        "root_cause": "Checked only LANDLOCK_SCOPE_SIGNAL (task_kill) and seccomp BPF syscall lists without accounting for security/landlock/ptrace.c, which implicitly denies ptrace, process_vm_readv/writev, pidfd_getfd, and /proc/<pid>/environ against processes outside a tracer's Landlock sub-domain regardless of Yama=0.",
        "lesson_learned": "Never claim Linux sandbox escape from missing seccomp syscall blocks alone when Landlock or another LSM is active; always check implicit LSM hooks (landlock/ptrace.c) and run a 3-layer dynamic control (Full confinement, LSM-only, Baseline) before rating severity.",
        "evidence_ref": "Unsloth Studio Linux confinement 3-layer dynamic verification (Yama=0/1 EPERM/EACCES on ptrace/process_vm_readv/pidfd_getfd)",
    },
    {
        "fail_id": "fail:unsloth_per_account_db_negative_control",
        "project_id": "unslothai/unsloth",
        "category": "wrong_hypothesis",
        "summary": "FastAPI dependency-ordering bypass on routes/computer_use.py (OwnerOnly evaluated before get_current_subject) was initially flagged as High global owner-policy tampering before tracing storage/studio_db.py:1576.",
        "root_cause": "Assuming upsert_app_settings() wrote to a single installation-wide SQLite DB without verifying studio_db_path() resolves per-account DB directories once get_current_subject binds AccountContext before handler execution.",
        "lesson_learned": "When finding a middleware or route-dependency auth bypass, always trace the downstream storage layer (DB path, tenant/account key, secondary handler checks) before estimating blast radius.",
        "evidence_ref": "studio/backend/routes/computer_use.py + studio/backend/storage/studio_db.py:1570-1580 negative-control audit",
    },
]


def main() -> None:
    db = ResearchDB()
    now = utc_now()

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

    mem_path = MODULE_DIRS["research_memory"] / "rsi_lessons_2026_12.json"
    mem = json.loads(mem_path.read_text(encoding="utf-8"))
    mem["updated_at"] = now
    unsloth_eng = "unslothai/unsloth@466e43eb (<= 2026.12.5 Studio backend & Tauri)"
    if unsloth_eng not in mem["engagements"]:
        mem["engagements"].append(unsloth_eng)
    new_lessons = [
        "Fresh hardening-PR quadrant testing: newly added opt-in sandbox flags (e.g., sandboxWorkingFolder in PR #20531) frequently leave legacy early-return approval branches unguarded (Unsloth tools.py:11066).",
        "Linux Landlock implicit ptrace domain restriction (security/landlock/ptrace.c) blocks cross-domain ptrace/process_vm/pidfd_getfd even when Yama=0 and seccomp omits them; always verify kernel LSM implicit hooks with 3-layer dynamic controls.",
        "Always trace storage-layer scoping (per-account SQLite path vs global DB) before rating FastAPI dependency-ordering auth bypasses (Unsloth routes/computer_use.py).",
    ]
    for lesson in new_lessons:
        if lesson not in mem["core_discoveries"]:
            mem["core_discoveries"].append(lesson)
    mem_path.write_text(json.dumps(mem, ensure_ascii=False, indent=2), encoding="utf-8")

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
            ("paradigm:approval_branch_sandbox_unjail", "paradigm", "arch:business_workflow", "architecture", "applies_to"),
            ("vuln:unsloth_sandbox_working_folder_unjail", "vulnerability", "paradigm:approval_branch_sandbox_unjail", "paradigm", "exemplifies"),
        ]
        for s_id, s_kind, d_id, d_kind, rel in relations:
            db.add_relation(conn, s_id, s_kind, d_id, d_kind, rel, source_ref="rsi_archive_unsloth_2026_12")

    with db.connect() as conn:
        for tbl in ("security_paradigms", "research_methods", "vulnerabilities", "failed_cases", "knowledge_relations", "kb_fts"):
            cnt = conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0]
            print(f"{tbl}: {cnt}")
        print("\n=== FTS Smoke Check: 'Unsloth OR Landlock OR sandboxWorkingFolder' ===")
        rows = conn.execute(
            "SELECT entity_id, entity_type, title FROM kb_fts WHERE kb_fts MATCH 'Unsloth OR Landlock OR sandboxWorkingFolder' LIMIT 10"
        ).fetchall()
        for r in rows:
            print(f"  [{r[1]}] {r[0]} -> {r[2]}")


if __name__ == "__main__":
    main()
