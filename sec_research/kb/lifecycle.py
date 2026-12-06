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


class CrossVerifier:
    """Automated multi-source corroboration & promotion gate (candidate_staged -> reviewed -> approved_prod)."""

    def __init__(self, db: ResearchDB | None = None):
        self.db = db or ResearchDB()
        self.lifecycle = KnowledgeLifecycleManager(self.db)

    def run_cross_verification(self) -> dict:
        promoted = {"vulnerability": 0, "paper": 0, "invariant": 0, "pattern": 0, "method": 0}
        held = {"vulnerability": 0, "paper": 0, "invariant": 0, "pattern": 0, "method": 0}

        with self.db.tx() as conn:
            vulns = conn.execute(
                """SELECT v.vuln_id, v.is_kev, v.epss_score, v.cvss_score, v.lifecycle_state,
                          (SELECT COUNT(*) FROM patches p WHERE p.vuln_id=v.vuln_id) AS patch_cnt,
                          (SELECT COUNT(*) FROM vuln_cwes c WHERE c.vuln_id=v.vuln_id) AS cwe_cnt
                   FROM vulnerabilities v WHERE v.lifecycle_state='candidate_staged'"""
            ).fetchall()
            papers = conn.execute(
                "SELECT paper_id, ccf_rank, fulltext_status, relevance_score, abstract FROM papers WHERE lifecycle_state='candidate_staged'"
            ).fetchall()
            invs = conn.execute(
                "SELECT invariant_id, confidence, source_entity_id FROM security_invariants WHERE lifecycle_state='candidate_staged'"
            ).fetchall()
            pats = conn.execute(
                "SELECT pattern_id, related_cves_json FROM vulnerability_patterns WHERE lifecycle_state='candidate_staged'"
            ).fetchall()
            methods = conn.execute(
                """SELECT m.method_id, p.ccf_rank, p.fulltext_status, p.relevance_score
                   FROM research_methods m LEFT JOIN papers p ON m.source_paper_id=p.paper_id
                   WHERE m.lifecycle_state='candidate_staged'"""
            ).fetchall()

        def _promote(etype: str, eid: str, reason: str) -> bool:
            try:
                self.lifecycle.transition(etype, eid, "reviewed", actor="cross_verifier", reason=reason)
                self.lifecycle.transition(etype, eid, "approved_prod", actor="cross_verifier", reason=reason)
                promoted[etype] += 1
                return True
            except Exception:
                held[etype] += 1
                return False

        for v in vulns:
            corroborated = (v["patch_cnt"] > 0) or (v["is_kev"] == 1 and (v["cwe_cnt"] > 0 or (v["epss_score"] or 0) >= 0.05))
            if corroborated:
                _promote("vulnerability", v["vuln_id"], f"Corroborated (patch_cnt={v['patch_cnt']}, kev={v['is_kev']}, cwe_cnt={v['cwe_cnt']})")
            else:
                held["vulnerability"] += 1

        for p in papers:
            has_abs = bool((p["abstract"] or "").strip())
            corroborated = (p["ccf_rank"] in ("A", "B") and has_abs) or (p["fulltext_status"] == "fulltext_analyzed" and (p["relevance_score"] or 0) >= 35.0)
            if corroborated:
                _promote("paper", p["paper_id"], f"Corroborated (ccf={p['ccf_rank']}, fulltext={p['fulltext_status']}, rel={p['relevance_score']})")
            else:
                held["paper"] += 1

        for inv in invs:
            if (inv["confidence"] or 0) >= 0.75:
                _promote("invariant", inv["invariant_id"], f"High-confidence corroborated invariant ({inv['confidence']})")
            else:
                held["invariant"] += 1

        for pat in pats:
            cves = json.loads(pat["related_cves_json"] or "[]")
            if len(cves) >= 1:
                _promote("pattern", pat["pattern_id"], f"Case-backed pattern ({len(cves)} CVE references)")
            else:
                held["pattern"] += 1

        for m in methods:
            if (m["ccf_rank"] in ("A", "B")) or (m["fulltext_status"] == "fulltext_analyzed"):
                _promote("method", m["method_id"], f"Backed by {m['ccf_rank']} / {m['fulltext_status']} paper")
            else:
                held["method"] += 1

        return {"promoted_to_approved_prod": promoted, "held_in_candidate_staged": held}
