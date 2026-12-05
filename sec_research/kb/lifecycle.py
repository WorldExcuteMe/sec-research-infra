"""Research Knowledge Lifecycle Manager (§9).

Prevents unverified model inferences from polluting production knowledge:
raw_ingested -> analyzed -> candidate_staged -> reviewed -> approved_prod -> validated -> deprecated
"""
from __future__ import annotations

import json

from sec_research.storage.db import ResearchDB, utc_now

ALLOWED_LIFECYCLE = {
    "raw_ingested": {"analyzed", "candidate_staged", "deprecated"},
    "analyzed": {"candidate_staged", "deprecated"},
    "candidate_staged": {"reviewed", "deprecated"},
    "reviewed": {"approved_prod", "candidate_staged", "deprecated"},
    "approved_prod": {"validated", "deprecated", "candidate_staged"},
    "validated": {"deprecated", "candidate_staged"},
    "deprecated": set(),
}

TABLE_MAP = {
    "vulnerability": ("vulnerabilities", "vuln_id"),
    "paper": ("papers", "paper_id"),
    "patch": ("patches", "patch_id"),
    "paradigm": ("security_paradigms", "paradigm_id"),
    "invariant": ("security_invariants", "invariant_id"),
    "pattern": ("vulnerability_patterns", "pattern_id"),
    "method": ("research_methods", "method_id"),
}


class KnowledgeLifecycleManager:
    def __init__(self, db: ResearchDB | None = None):
        self.db = db or ResearchDB()

    def quality_gate_check(self, entity_type: str, record: dict) -> list[str]:
        """Automated quality audit checks before approving into production KB."""
        issues: list[str] = []
        if entity_type == "paper":
            if not record.get("source_url") and not record.get("arxiv_id") and not record.get("doi"):
                issues.append("Paper missing traceable source_url / arxiv_id / doi")
            if record.get("fulltext_status") == "abstract_only" and record.get("experimental_design"):
                # Ensure abstract-only papers do not falsely claim fulltext experimental verification
                p2r = json.loads(record.get("paper_to_research_json") or "{}")
                if not p2r.get("abstract_only_caveat"):
                    issues.append("Abstract-only paper must include explicit abstract_only_caveat")
        elif entity_type == "paradigm":
            ev = json.loads(record.get("evidence_json") or "[]")
            if not ev:
                issues.append("Paradigm Card missing evidence citations")
            if not record.get("security_invariant"):
                issues.append("Paradigm Card missing security_invariant")
            if record.get("trust_status") in ("Established", "Independently Validated") and len(ev) < 1:
                issues.append("High trust_status requires verifiable evidence")
        elif entity_type == "vulnerability":
            urls = json.loads(record.get("source_urls_json") or "[]")
            if not urls and not record.get("cve_id"):
                issues.append("Vulnerability missing traceable source_urls or cve_id")
        elif entity_type == "invariant":
            if not record.get("statement") or not record.get("source_entity_id"):
                issues.append("Security invariant missing statement or source_entity_id")
        return issues

    def transition(
        self,
        entity_type: str,
        entity_id: str,
        to_state: str,
        actor: str = "reviewer",
        reason: str = "",
        force_quality_check: bool = True,
    ) -> dict:
        if entity_type not in TABLE_MAP:
            raise ValueError(f"Unsupported entity_type: {entity_type}")
        table, pk = TABLE_MAP[entity_type]
        now = utc_now()
        with self.db.tx() as conn:
            row = conn.execute(f"SELECT * FROM {table} WHERE {pk}=?", (entity_id,)).fetchone()
            if not row:
                raise KeyError(f"{entity_type}:{entity_id} not found")
            rec = dict(row)
            cur = rec.get("lifecycle_state", "raw_ingested")
            if to_state not in ALLOWED_LIFECYCLE.get(cur, set()):
                raise ValueError(f"Illegal lifecycle transition: {cur} -> {to_state}")

            if force_quality_check and to_state in ("reviewed", "approved_prod", "validated"):
                issues = self.quality_gate_check(entity_type, rec)
                if issues:
                    raise ValueError(f"Quality gate rejected {entity_type}:{entity_id}: {'; '.join(issues)}")

            new_ver = int(rec.get("version", 1)) + 1
            if "version" in rec:
                if "last_reviewed_at" in rec:
                    conn.execute(
                        f"UPDATE {table} SET lifecycle_state=?, version=?, updated_at=?, last_reviewed_at=? WHERE {pk}=?",
                        (to_state, new_ver, now, now, entity_id),
                    )
                else:
                    conn.execute(
                        f"UPDATE {table} SET lifecycle_state=?, version=?, updated_at=? WHERE {pk}=?",
                        (to_state, new_ver, now, entity_id),
                    )
            else:
                conn.execute(
                    f"UPDATE {table} SET lifecycle_state=?, updated_at=? WHERE {pk}=?",
                    (to_state, now, entity_id),
                )
            self.db.record_revision(conn, entity_type, entity_id, new_ver, "transition", actor, cur, to_state, reason, {"from": cur, "to": to_state})
        return {"entity_type": entity_type, "entity_id": entity_id, "from": cur, "to": to_state, "version": new_ver}

    def list_candidates(self) -> dict:
        out: dict[str, list[dict]] = {}
        with self.db.tx() as conn:
            for etype, (table, pk) in TABLE_MAP.items():
                rows = conn.execute(
                    f"SELECT {pk} AS id, lifecycle_state, updated_at FROM {table} WHERE lifecycle_state IN ('analyzed','candidate_staged','reviewed') ORDER BY updated_at DESC LIMIT 50"
                ).fetchall()
                if rows:
                    out[etype] = [dict(r) for r in rows]
        return out

    def list_conflicts(self, status: str = "open") -> list[dict]:
        with self.db.tx() as conn:
            rows = conn.execute(
                "SELECT * FROM data_conflicts WHERE resolution_status=? ORDER BY detected_at DESC LIMIT 100",
                (status,),
            ).fetchall()
        return [dict(r) for r in rows]
