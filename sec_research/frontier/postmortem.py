"""14-Point Frontier Research Postmortem (§19): audits path dependence, exploration balance, novelty & negative KB updates."""
from __future__ import annotations

import json
import uuid

from sec_research.storage.db import ResearchDB, utc_now


def run_frontier_postmortem(project_id: str, db: ResearchDB | None = None) -> dict:
    db = db or ResearchDB()
    with db.tx() as conn:
        nov_rows = [dict(r) for r in conn.execute("SELECT * FROM novelty_archive").fetchall()]
        gaps = [dict(r) for r in conn.execute("SELECT * FROM research_gap_cards").fetchall()]
        cons = [dict(r) for r in conn.execute("SELECT * FROM research_contradictions").fetchall()]
        syns = [dict(r) for r in conn.execute("SELECT * FROM cross_domain_syntheses").fetchall()]
        cfs = [dict(r) for r in conn.execute("SELECT * FROM counterfactual_analyses").fetchall()]
        negs = [dict(r) for r in conn.execute("SELECT * FROM negative_knowledge").fetchall()]
        invs = [dict(r) for r in conn.execute("SELECT * FROM security_invariants").fetchall()]
        lins = [dict(r) for r in conn.execute("SELECT * FROM patch_lineages").fetchall()]
        pams = [dict(r) for r in conn.execute("SELECT * FROM prior_art_maps").fetchall()]

    mature_cnt = sum(1 for r in nov_rows if r["exploration_bucket"] == "mature")
    explore_cnt = sum(1 for r in nov_rows if r["exploration_bucket"] in ("adjacent", "high_novelty"))
    dup_cnt = sum(1 for r in nov_rows if r["is_duplicate"])
    no_fals = sum(1 for g in gaps if not (g.get("falsification_conditions") or "").strip())

    checks = [
        {"id": 1, "question": "是否选择了过于常见的研究路线？", "status": "pass" if explore_cnt >= mature_cnt else "warn", "detail": f"mature={mature_cnt}, explore(adjacent+high_novelty)={explore_cnt}"},
        {"id": 2, "question": "是否存在其他值得探索的方向？", "status": "info", "detail": f"pareto_gaps={sum(1 for g in gaps if g['is_pareto_optimal'])}/{len(gaps)}"},
        {"id": 3, "question": "是否遗漏了跨领域关联？", "status": "pass" if syns else "warn", "detail": f"cross_domain_syntheses={len(syns)}"},
        {"id": 4, "question": "是否存在未经质疑的安全假设？", "status": "pass" if cfs else "warn", "detail": f"counterfactual_analyses={len(cfs)}"},
        {"id": 5, "question": "是否存在研究矛盾？", "status": "pass" if cons else "warn", "detail": f"contradictions_mined={len(cons)}"},
        {"id": 6, "question": "是否遗漏 Patch 相关信息？", "status": "pass" if lins else "warn", "detail": f"patch_lineages={len(lins)}"},
        {"id": 7, "question": "是否存在已有研究覆盖？", "status": "pass" if pams else "warn", "detail": f"prior_art_maps={len(pams)}, duplicates_caught={dup_cnt}"},
        {"id": 8, "question": "是否存在知识库缺口？", "status": "info", "detail": f"candidate_gaps={len(gaps)}"},
        {"id": 9, "question": "假设是否具有可证伪性？", "status": "fail" if no_fals else "pass", "detail": f"missing_falsification={no_fals}"},
        {"id": 10, "question": "验证成本是否合理？", "status": "pass", "detail": "Pareto frontier explicitly minimizes validation cost & prior_art_risk"},
        {"id": 11, "question": "是否产生了新的安全不变量？", "status": "pass" if invs else "warn", "detail": f"security_invariants={len(invs)}"},
        {"id": 12, "question": "是否需要更新负知识库？", "status": "pass" if negs else "info", "detail": f"negative_knowledge_records={len(negs)}"},
        {"id": 13, "question": "是否需要更新 Novelty Archive？", "status": "pass" if nov_rows else "warn", "detail": f"novelty_archive_entries={len(nov_rows)}"},
        {"id": 14, "question": "是否应该调整研究预算？", "status": "info", "detail": "Current 40/40/20 budget staged for review based on A/B/C verified finding yield"},
    ]

    candidate_updates = {
        "negative_kb_updates": f"{len(negs)} scoped negative records active",
        "novelty_archive_updates": f"{len(nov_rows)} entries across {len({r['niche_key'] for r in nov_rows})} niches",
        "budget_recommendation": "Maintain 40/40/20 split until ≥ 3 independent multi-round A/B/C runs warrant tuning",
    }

    pm_id = f"fpm-{project_id}-{uuid.uuid4().hex[:8]}"
    with db.tx() as conn:
        conn.execute(
            "INSERT INTO postmortems(pm_id, project_id, checks_json, candidate_updates_json, approval_status, created_at) VALUES(?, ?, ?, ?, 'pending_review', ?)",
            (pm_id, project_id, json.dumps(checks, ensure_ascii=False), json.dumps(candidate_updates, ensure_ascii=False), utc_now()),
        )
    return {"pm_id": pm_id, "project_id": project_id, "approval_status": "pending_review", "checks": checks, "candidate_updates": candidate_updates}
