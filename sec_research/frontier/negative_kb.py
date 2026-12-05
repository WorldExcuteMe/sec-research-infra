"""Negative Knowledge Engine (§11): records falsified/covered/ineffective directions with scoped reactivation."""
from __future__ import annotations

import hashlib
import json
import re

from sec_research.storage.db import ResearchDB, utc_now

NEG_CATEGORIES = (
    "Previously Studied",
    "Duplicate Research",
    "Rejected Hypothesis",
    "False Positive Pattern",
    "Ineffective Method",
    "Known Limitation",
    "Covered Research Area",
    "Failed Experiment",
    "Insufficient Evidence",
    "Out-of-scope Research",
)


def _token_set(text: str) -> set[str]:
    return {t for t in re.findall(r"[a-z0-9_]+|[\u4e00-\u9fff]{2,}", (text or "").lower()) if len(t) >= 3}


class NegativeKnowledgeEngine:
    def __init__(self, db: ResearchDB | None = None):
        self.db = db or ResearchDB()

    def record(
        self,
        *,
        category: str,
        original_hypothesis: str,
        research_context: str,
        rejection_reason: str,
        applicable_scope: str,
        tested_conditions: dict | None = None,
        evidence: list[str] | None = None,
        limitations: str = "",
        reactivation_conditions: str = "Re-evaluate if target architecture, version, or identity boundary changes.",
        related_research: list[str] | None = None,
        confidence: float = 0.75,
    ) -> dict:
        if category not in NEG_CATEGORIES:
            raise ValueError(f"Invalid negative knowledge category: {category}")
        neg_id = "neg:" + hashlib.sha1(f"{category}|{applicable_scope}|{original_hypothesis[:80]}".lower().encode()).hexdigest()[:12]
        now = utc_now()
        with self.db.tx() as conn:
            prev = conn.execute("SELECT repeat_count FROM negative_knowledge WHERE neg_id=?", (neg_id,)).fetchone()
            rep = int(prev["repeat_count"]) + 1 if prev else 1
            conn.execute(
                """INSERT INTO negative_knowledge(
                     neg_id, category, original_hypothesis, research_context, evidence_json,
                     rejection_reason, tested_conditions_json, limitations, applicable_scope,
                     reactivation_conditions, related_research_json, confidence, repeat_count,
                     created_at, updated_at
                   ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(neg_id) DO UPDATE SET
                     repeat_count=excluded.repeat_count, rejection_reason=excluded.rejection_reason,
                     updated_at=excluded.updated_at""",
                (
                    neg_id, category, original_hypothesis, research_context,
                    json.dumps(evidence or [], ensure_ascii=False), rejection_reason,
                    json.dumps(tested_conditions or {}, ensure_ascii=False), limitations,
                    applicable_scope, reactivation_conditions,
                    json.dumps(related_research or [], ensure_ascii=False),
                    confidence, rep, now, now,
                ),
            )
            self.db.upsert_fts(conn, neg_id, "negative_knowledge", f"{category}: {original_hypothesis[:90]}", f"{rejection_reason} {applicable_scope} {research_context}", f"negative {category}")
        return {"neg_id": neg_id, "category": category, "repeat_count": rep, "applicable_scope": applicable_scope}

    def evaluate_suppression(self, candidate_hypothesis: str, current_architecture: str) -> dict:
        """Check if a candidate repeats falsified/covered work under the SAME applicable scope.

        Never permanently excludes a direction if architecture conditions changed (allows reactivation).
        """
        cand_toks = _token_set(candidate_hypothesis)
        arch_toks = _token_set(current_architecture)
        matches = []
        reactivated = []

        with self.db.tx() as conn:
            rows = [dict(r) for r in conn.execute("SELECT * FROM negative_knowledge ORDER BY updated_at DESC LIMIT 100").fetchall()]

        for r in rows:
            h_toks = _token_set(r["original_hypothesis"])
            if not cand_toks or not h_toks:
                continue
            overlap = len(cand_toks & h_toks) / max(1, len(cand_toks | h_toks))
            if overlap < 0.32:
                continue
            scope_toks = _token_set(r["applicable_scope"])
            scope_same = (not scope_toks) or (not arch_toks) or bool(scope_toks & arch_toks)
            if scope_same:
                matches.append({
                    "neg_id": r["neg_id"], "category": r["category"], "overlap": round(overlap, 3),
                    "repeat_count": r["repeat_count"], "reason": r["rejection_reason"],
                })
            else:
                reactivated.append({
                    "neg_id": r["neg_id"],
                    "note": f"Previously rejected under '{r['applicable_scope']}', reactivated for new context '{current_architecture}'",
                    "reactivation_conditions": r["reactivation_conditions"],
                })

        should_stop = any(m["repeat_count"] >= 2 or m["overlap"] >= 0.55 for m in matches)
        penalty = round(min(0.6, sum(0.2 * m["repeat_count"] for m in matches)), 3)
        return {
            "suppressed": should_stop,
            "priority_penalty": penalty,
            "matched_negative_records": matches,
            "reactivated_under_new_architecture": reactivated,
        }
