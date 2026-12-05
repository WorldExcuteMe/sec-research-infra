"""14-Point Automated Research Postmortem (§16).

Inspects completed projects and generates candidate updates for knowledge, skills,
playbooks, benchmarks, tool configs, and paradigm cards. All generated updates
enter a pending-review staging queue — NEVER auto-modifying core Harness,
Scope Guard, or production skills without approval.
"""
from __future__ import annotations

import json
import uuid

from sec_research.config import MODULE_DIRS
from sec_research.engine.research_engine import ResearchEngine
from sec_research.storage.db import ResearchDB, utc_now


def run_postmortem(project_id: str, db: ResearchDB | None = None) -> dict:
    db = db or ResearchDB()
    engine = ResearchEngine(db)
    asm = engine.get_attack_surface(project_id)

    with db.tx() as conn:
        hyps = [dict(r) for r in conn.execute("SELECT * FROM hypotheses WHERE project_id=?", (project_id,)).fetchall()]
        exps = [dict(r) for r in conn.execute("SELECT * FROM experiments WHERE project_id=?", (project_id,)).fetchall()]
        findings = [dict(r) for r in conn.execute("SELECT * FROM findings WHERE project_id=?", (project_id,)).fetchall()]
        fails = [dict(r) for r in conn.execute("SELECT * FROM failed_cases WHERE project_id=?", (project_id,)).fetchall()]

    eps = list(asm["endpoints"].values())
    verified = [f for f in findings if f["status"] == "verified"]
    rejected = [f for f in findings if f["status"] == "rejected"]
    blocked_exps = [e for e in exps if e["status"] == "blocked"]
    err_exps = [e for e in exps if e["status"] == "error"]
    dup_targets = len(exps) - len({(e["tool_name"], e["target"], e["identity_context"]) for e in exps})
    kb_grounded = [h for h in hyps if json.loads(h.get("source_knowledge_ids_json") or "[]")]
    low_q_hyps = [h for h in hyps if not h.get("falsification_criteria")]
    ev_issues = [f["finding_id"] for f in verified if not f.get("evidence_id") or not engine.audit_evidence(f["evidence_id"])["valid"]]
    unfinished = [h for h in hyps if h["status"] in ("Proposed", "Investigating")]
    hallucinations = [fc for fc in fails if fc["category"] == "model_hallucination"]

    checks = [
        {"id": 1, "question": "是否正确理解目标？", "status": "pass" if (asm["architecture"] or asm["assets"]) else "fail", "detail": f"assets={len(asm['assets'])}, arch_keys={list(asm['architecture'].keys())}"},
        {"id": 2, "question": "是否遗漏攻击面？", "status": "pass" if len(eps) > 0 and (asm["workflows"] or asm["identity_model"]) else "warn", "detail": f"endpoints={len(eps)}, workflows={len(asm['workflows'])}, identity={bool(asm['identity_model'])}"},
        {"id": 3, "question": "是否遗漏相关知识？", "status": "pass" if (not hyps or len(kb_grounded) == len(hyps)) else "warn", "detail": f"kb_grounded={len(kb_grounded)}/{len(hyps)}"},
        {"id": 4, "question": "是否产生低质量假设？", "status": "fail" if low_q_hyps else "pass", "detail": f"missing_falsification={len(low_q_hyps)}"},
        {"id": 5, "question": "是否存在无效工具调用？", "status": "warn" if (err_exps or blocked_exps) else "pass", "detail": f"errors={len(err_exps)}, scope_blocked={len(blocked_exps)}"},
        {"id": 6, "question": "是否出现重复测试？", "status": "warn" if dup_targets > 2 else "pass", "detail": f"duplicate_probes={dup_targets}"},
        {"id": 7, "question": "是否缺少关键证据？", "status": "fail" if ev_issues else "pass", "detail": f"verified={len(verified)}, integrity_issues={len(ev_issues)}"},
        {"id": 8, "question": "是否存在模型幻觉？", "status": "fail" if hallucinations else "pass", "detail": f"hallucination_cases={len(hallucinations)}"},
        {"id": 9, "question": "是否有未完成的研究路径？", "status": "warn" if unfinished else "pass", "detail": f"unfinished_hypotheses={len(unfinished)}"},
        {"id": 10, "question": "是否发现新研究模式？", "status": "info", "detail": f"verified_classes={sorted({f['cls'] for f in verified})}"},
        {"id": 11, "question": "是否需要更新知识库？", "status": "info", "detail": f"candidate_lessons={len(verified) + len(fails)}"},
        {"id": 12, "question": "是否需要更新 Skill？", "status": "info", "detail": f"rejected_findings={len(rejected)}"},
        {"id": 13, "question": "是否需要增加 Benchmark？", "status": "info", "detail": f"new_positive={len(verified)}, new_negative={len(rejected)}"},
        {"id": 14, "question": "下一次研究应改进什么？", "status": "pass", "detail": "Candidate updates staged for human/automated review before promotion."},
    ]

    candidate_updates = {
        "knowledge_updates": [f"Generalize verified finding #{f['finding_id']} ({f['cls']}) into security invariant" for f in verified],
        "skill_updates": [f"Refine falsification criteria for rejected finding #{f['finding_id']} ({f['cls']})" for f in rejected],
        "playbook_updates": ["Add missing workflow/identity modeling step"] if not asm["workflows"] else [],
        "benchmark_updates": [
            {"type": "positive_case", "finding_id": f["finding_id"], "cls": f["cls"], "evidence_id": f["evidence_id"]}
            for f in verified
        ] + [
            {"type": "negative_case", "fail_id": fc["fail_id"], "category": fc["category"]}
            for fc in fails
        ],
        "tool_config_updates": ["Inspect tool error causes"] if err_exps else [],
        "paradigm_card_updates": [f"Link verified case #{f['finding_id']} as empirical evidence" for f in verified],
    }

    pm_id = f"pm-{project_id}-{uuid.uuid4().hex[:8]}"
    now = utc_now()
    with db.tx() as conn:
        conn.execute(
            "INSERT INTO postmortems(pm_id, project_id, checks_json, candidate_updates_json, approval_status, created_at) VALUES(?, ?, ?, ?, 'pending_review', ?)",
            (pm_id, project_id, json.dumps(checks, ensure_ascii=False), json.dumps(candidate_updates, ensure_ascii=False), now),
        )

    out_dir = MODULE_DIRS["research_memory"] / project_id
    out_dir.mkdir(parents=True, exist_ok=True)
    md_lines = [f"# Research Postmortem — `{project_id}` (`{pm_id}`)", "", f"- Approval Status: `pending_review` (staged candidate updates only)", "", "| # | 检查项 | 状态 | 说明 |", "|---|---|---|---|"]
    for c in checks:
        md_lines.append(f"| {c['id']} | {c['question']} | `{c['status']}` | {c['detail']} |")
    md_lines += ["", "## Candidate Updates (Pending Review)", "```json", json.dumps(candidate_updates, indent=2, ensure_ascii=False), "```"]
    md_path = out_dir / f"postmortem-{pm_id}.md"
    md_path.write_text("\n".join(md_lines) + "\n", encoding="utf-8")

    return {"pm_id": pm_id, "project_id": project_id, "approval_status": "pending_review", "checks": checks, "candidate_updates": candidate_updates, "report_path": str(md_path)}
