"""Experiment Designer (§14): converts Frontier hypotheses into 13-element scientific experiments with independent validation feedback."""
from __future__ import annotations

import hashlib
import json

from sec_research.frontier.negative_kb import NegativeKnowledgeEngine
from sec_research.storage.db import ResearchDB, utc_now


class ExperimentDesigner:
    def __init__(self, db: ResearchDB | None = None):
        self.db = db or ResearchDB()
        self.neg_kb = NegativeKnowledgeEngine(self.db)

    def design_experiment(
        self,
        *,
        research_question: str,
        hypothesis: str,
        threat_model: str,
        test_environment: str,
        independent_variables: list[str],
        dependent_variables: list[str],
        control_variables: list[str],
        baseline: str,
        expected_results: str,
        counter_evidence: str,
        falsification_conditions: str,
        resource_budget: dict,
        evaluation_metrics: list[str],
        research_id: str | None = None,
        hyp_id: str | None = None,
        project_id: str | None = None,
    ) -> dict:
        if test_environment not in ("local_lab", "training_lab", "authorized_src", "oss_local_build"):
            raise ValueError(f"Unsupported test_environment: {test_environment}")
        if not falsification_conditions.strip():
            raise ValueError("Experiment design requires explicit falsification_conditions")

        did = "expd:" + hashlib.sha1(f"{research_question}|{hypothesis}|{test_environment}".encode()).hexdigest()[:12]
        now = utc_now()
        with self.db.tx() as conn:
            conn.execute(
                """INSERT INTO experiment_designs(
                     design_id, research_id, hyp_id, project_id, research_question, hypothesis,
                     threat_model, test_environment, independent_variables_json, dependent_variables_json,
                     control_variables_json, baseline, expected_results, counter_evidence,
                     falsification_conditions, resource_budget_json, evaluation_metrics_json,
                     status, created_at, updated_at
                   ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'planned', ?, ?)
                   ON CONFLICT(design_id) DO UPDATE SET
                     expected_results=excluded.expected_results, updated_at=excluded.updated_at""",
                (
                    did, research_id, hyp_id, project_id, research_question, hypothesis,
                    threat_model, test_environment,
                    json.dumps(independent_variables, ensure_ascii=False),
                    json.dumps(dependent_variables, ensure_ascii=False),
                    json.dumps(control_variables, ensure_ascii=False),
                    baseline, expected_results, counter_evidence, falsification_conditions,
                    json.dumps(resource_budget, ensure_ascii=False),
                    json.dumps(evaluation_metrics, ensure_ascii=False), now, now,
                ),
            )
            if research_id:
                conn.execute(
                    "UPDATE research_gap_cards SET validation_status='Experiment Planned', updated_at=? WHERE research_id=?",
                    (now, research_id),
                )
        return {"design_id": did, "research_id": research_id, "test_environment": test_environment, "status": "planned"}

    def record_independent_outcome(
        self,
        *,
        design_id: str,
        verified: bool,
        outcome_summary: str,
        applicable_scope: str,
        tested_conditions: dict,
        evidence_ids: list[str],
    ) -> dict:
        """Close the scientific loop: verified -> Supported; falsified -> Rejected + Negative Knowledge update."""
        now = utc_now()
        with self.db.tx() as conn:
            row = conn.execute("SELECT * FROM experiment_designs WHERE design_id=?", (design_id,)).fetchone()
            if not row:
                raise KeyError(f"Experiment design '{design_id}' not found")
            d = dict(row)
            if verified and not evidence_ids:
                raise ValueError("Cannot mark experiment verified without immutable evidence_ids")

            new_status = "supported" if verified else "falsified"
            conn.execute(
                "UPDATE experiment_designs SET status=?, outcome_summary=?, updated_at=? WHERE design_id=?",
                (new_status, outcome_summary, now, design_id),
            )
            if d.get("research_id"):
                g_status = "Supported" if verified else "Rejected"
                conn.execute(
                    "UPDATE research_gap_cards SET validation_status=?, updated_at=? WHERE research_id=?",
                    (g_status, now, d["research_id"]),
                )
                conn.execute(
                    "UPDATE novelty_archive SET outcome_status=?, updated_at=? WHERE gap_id=?",
                    ("verified" if verified else "falsified", now, d["research_id"]),
                )

        neg_rec = None
        if not verified:
            neg_rec = self.neg_kb.record(
                category="Rejected Hypothesis",
                original_hypothesis=d["hypothesis"],
                research_context=d["research_question"],
                rejection_reason=outcome_summary,
                applicable_scope=applicable_scope,
                tested_conditions=tested_conditions,
                evidence=evidence_ids,
                related_research=[x for x in (design_id, d.get("research_id")) if x],
            )
        return {
            "design_id": design_id,
            "verified": verified,
            "status": new_status,
            "negative_knowledge_recorded": neg_rec,
        }
