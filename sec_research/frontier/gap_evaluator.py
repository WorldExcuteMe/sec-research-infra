"""Research Gap Evaluator & Pareto Frontier Selector (§12).

Evaluates candidate directions across all 10 metrics without collapsing into naive
single-weight ranking; computes true multi-objective Pareto Frontier.
"""
from __future__ import annotations

import hashlib
import json

from sec_research.storage.db import ResearchDB, utc_now

MAX_METRICS = (
    "novelty", "evidence", "research_gap", "falsifiability",
    "security_impact", "testability", "generalization_potential", "practical_relevance",
)
MIN_METRICS = ("cost", "prior_art_risk")

GAP_STATES = (
    "Proposed", "Prior-Art Review", "Candidate Gap", "Hypothesis Ready",
    "Experiment Planned", "Validating", "Supported", "Rejected", "Inconclusive", "Research Completed",
)


def dominates(m_a: dict, m_b: dict) -> bool:
    """Return True iff metrics vector A Pareto-dominates B."""
    ge_all = True
    gt_any = False
    for k in MAX_METRICS:
        va, vb = float(m_a.get(k, 0.0)), float(m_b.get(k, 0.0))
        if va < vb:
            ge_all = False
            break
        if va > vb:
            gt_any = True
    if not ge_all:
        return False
    for k in MIN_METRICS:
        va, vb = float(m_a.get(k, 1.0)), float(m_b.get(k, 1.0))
        if va > vb:
            ge_all = False
            break
        if va < vb:
            gt_any = True
    return ge_all and gt_any


class ResearchGapEvaluator:
    def __init__(self, db: ResearchDB | None = None):
        self.db = db or ResearchDB()

    def create_or_evaluate_gap(
        self,
        *,
        title: str,
        research_area: str,
        origin: str,
        research_gap: str,
        core_assumptions: str,
        hypothesis: str,
        falsification_conditions: str,
        supporting_evidence: list[str],
        counter_evidence: list[str],
        metrics: dict,
        related_papers: list[str] | None = None,
        related_cves: list[str] | None = None,
        related_patches: list[str] | None = None,
        prior_art_summary: str = "",
        novelty_dimensions: dict | None = None,
        experiment_plan: str = "",
        expected_impact: str = "",
        validation_status: str = "Candidate Gap",
    ) -> dict:
        if validation_status not in GAP_STATES:
            raise ValueError(f"Invalid validation_status: {validation_status}")
        if not falsification_conditions.strip():
            raise ValueError("Research Gap Card requires explicit falsification_conditions")

        norm_m = {k: round(float(metrics.get(k, 0.5)), 3) for k in (*MAX_METRICS, *MIN_METRICS)}
        rid = "gap:" + hashlib.sha1(f"{research_area}|{title}|{hypothesis[:60]}".encode()).hexdigest()[:12]
        confidence = round(min(0.95, 0.35 * norm_m["evidence"] + 0.35 * norm_m["falsifiability"] + 0.30 * (1.0 - norm_m["prior_art_risk"])), 3)
        now = utc_now()

        with self.db.tx() as conn:
            conn.execute(
                """INSERT INTO research_gap_cards(
                     research_id, title, research_area, origin, related_papers_json, related_cves_json,
                     related_patches_json, prior_art_summary, research_gap, core_assumptions, hypothesis,
                     novelty_dimensions_json, supporting_evidence_json, counter_evidence_json,
                     falsification_conditions, experiment_plan, expected_impact, metrics_json,
                     validation_status, confidence, review_status, created_at, updated_at
                   ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'candidate_staged', ?, ?)
                   ON CONFLICT(research_id) DO UPDATE SET
                     metrics_json=excluded.metrics_json, validation_status=excluded.validation_status,
                     confidence=excluded.confidence, updated_at=excluded.updated_at""",
                (
                    rid, title, research_area, origin,
                    json.dumps(related_papers or [], ensure_ascii=False),
                    json.dumps(related_cves or [], ensure_ascii=False),
                    json.dumps(related_patches or [], ensure_ascii=False),
                    prior_art_summary, research_gap, core_assumptions, hypothesis,
                    json.dumps(novelty_dimensions or {}, ensure_ascii=False),
                    json.dumps(supporting_evidence, ensure_ascii=False),
                    json.dumps(counter_evidence, ensure_ascii=False),
                    falsification_conditions, experiment_plan, expected_impact,
                    json.dumps(norm_m, ensure_ascii=False), validation_status, confidence, now, now,
                ),
            )
            self.db.upsert_fts(conn, rid, "research_gap", title, f"{research_gap} {hypothesis} {falsification_conditions}", f"gap {research_area} {origin}")

        self.recompute_pareto_frontier()
        with self.db.tx() as conn:
            row = dict(conn.execute("SELECT * FROM research_gap_cards WHERE research_id=?", (rid,)).fetchone())
        return {
            "research_id": rid,
            "title": title,
            "is_pareto_optimal": bool(row["is_pareto_optimal"]),
            "confidence": confidence,
            "metrics": norm_m,
            "validation_status": validation_status,
        }

    def recompute_pareto_frontier(self) -> dict:
        with self.db.tx() as conn:
            rows = [dict(r) for r in conn.execute("SELECT research_id, metrics_json FROM research_gap_cards WHERE validation_status != 'Rejected'").fetchall()]
            parsed = [(r["research_id"], json.loads(r["metrics_json"] or "{}")) for r in rows]
            pareto_ids = []
            for rid_i, m_i in parsed:
                dominated = any(dominates(m_j, m_i) for rid_j, m_j in parsed if rid_j != rid_i)
                flag = 0 if dominated else 1
                if flag:
                    pareto_ids.append(rid_i)
                conn.execute("UPDATE research_gap_cards SET is_pareto_optimal=? WHERE research_id=?", (flag, rid_i))
        return {"total_evaluated": len(parsed), "pareto_optimal_count": len(pareto_ids), "pareto_ids": pareto_ids}
