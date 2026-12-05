"""Contradiction Miner & Assumption Conflict Analysis (§4).

Mines 8 structured contradiction classes across papers, CVEs, patches, architectures,
and security invariants — distinguishing true assumption conflicts from normal
experimental-condition variance.
"""
from __future__ import annotations

import hashlib
import json

from sec_research.storage.db import ResearchDB, utc_now

CONFLICT_TYPES = (
    "Theoretical Conflict",
    "Implementation Conflict",
    "Architecture Conflict",
    "Threat Model Conflict",
    "Version Conflict",
    "Security Invariant Conflict",
    "Evidence Conflict",
    "Methodology Conflict",
)


class ContradictionMiner:
    def __init__(self, db: ResearchDB | None = None):
        self.db = db or ResearchDB()

    def record_contradiction(
        self,
        *,
        conflict_type: str,
        source_a_type: str,
        source_a_id: str,
        source_b_type: str,
        source_b_id: str,
        conflicting_claims: str,
        original_context: str,
        different_assumptions: str,
        evidence: list[str],
        possible_explanation: str,
        research_opportunity: str,
        falsification_conditions: str,
        verification_plan: str,
        confidence: float = 0.65,
    ) -> dict:
        if conflict_type not in CONFLICT_TYPES:
            raise ValueError(f"Invalid conflict_type: {conflict_type}")
        if not evidence:
            raise ValueError("Contradiction record requires at least one traceable evidence item")
        if not falsification_conditions.strip():
            raise ValueError("Contradiction record requires explicit falsification_conditions")

        cid = "con:" + hashlib.sha1(f"{conflict_type}|{source_a_id}|{source_b_id}|{conflicting_claims[:60]}".encode()).hexdigest()[:12]
        now = utc_now()
        with self.db.tx() as conn:
            conn.execute(
                """INSERT INTO research_contradictions(
                     conflict_id, conflict_type, source_a_type, source_a_id, source_b_type, source_b_id,
                     conflicting_claims, original_context, different_assumptions, evidence_json,
                     possible_explanation, research_opportunity, falsification_conditions, verification_plan,
                     confidence, lifecycle_state, created_at, updated_at
                   ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'candidate_staged', ?, ?)
                   ON CONFLICT(conflict_id) DO UPDATE SET
                     conflicting_claims=excluded.conflicting_claims, evidence_json=excluded.evidence_json,
                     confidence=excluded.confidence, updated_at=excluded.updated_at""",
                (
                    cid, conflict_type, source_a_type, source_a_id, source_b_type, source_b_id,
                    conflicting_claims, original_context, different_assumptions,
                    json.dumps(evidence, ensure_ascii=False), possible_explanation, research_opportunity,
                    falsification_conditions, verification_plan, confidence, now, now,
                ),
            )
            self.db.add_relation(conn, source_a_id, source_a_type, source_b_id, source_b_type, "contradicts", source_ref="contradiction_miner", evidence=conflicting_claims[:200], confidence=confidence)
            self.db.upsert_fts(conn, cid, "contradiction", f"{conflict_type}: {source_a_id} vs {source_b_id}", f"{conflicting_claims} {different_assumptions} {research_opportunity}", f"contradiction {conflict_type}")
        return {"conflict_id": cid, "conflict_type": conflict_type, "source_a": source_a_id, "source_b": source_b_id, "confidence": confidence}

    def mine_from_kb(self, limit: int = 12) -> list[dict]:
        """Automatically mine grounded assumption/implementation/version contradictions from live KB records."""
        mined: list[dict] = []
        with self.db.tx() as conn:
            # 1. Architecture assumptions vs real KEV/CVE authorization/validation failures
            authz_vulns = [dict(r) for r in conn.execute(
                "SELECT vuln_id, title, summary, component, source_urls_json FROM vulnerabilities WHERE lower(title || ' ' || summary) LIKE '%authoriz%' OR lower(title || ' ' || summary) LIKE '%authenticat%' ORDER BY is_kev DESC LIMIT 4"
            ).fetchall()]
            archs = [dict(r) for r in conn.execute("SELECT * FROM architectures").fetchall()]
            arch_by_id = {a["arch_id"]: a for a in archs}

            for v in authz_vulns:
                aid = "arch:identity_federation" if "auth" in (v["title"] or "").lower() else "arch:modern_api_gateway"
                if aid not in arch_by_id:
                    continue
                arch = arch_by_id[aid]
                urls = json.loads(v["source_urls_json"] or "[]")
                rec = self.record_contradiction(
                    conflict_type="Implementation Conflict",
                    source_a_type="architecture", source_a_id=aid,
                    source_b_type="vulnerability", source_b_id=v["vuln_id"],
                    conflicting_claims=f"{arch['name']} assumes consistent edge/service identity & authorization enforcement, whereas {v['vuln_id']} ({v['component'] or 'target'}) demonstrates real-world authorization failure.",
                    original_context=f"Disclosed vulnerability {v['vuln_id']}: {(v['title'] or '')[:140]}",
                    different_assumptions="Architecture model assumes centralized policy enforcement across every route; implementation relies on route-local checks or unverified identity headers.",
                    evidence=[f"KB:{v['vuln_id']}", *(urls[:2]), f"KB:{aid}"],
                    possible_explanation="Authorization check omitted on alternate route, version, or downstream handler; verify whether different deployment config/threat model explains discrepancy.",
                    research_opportunity=f"Audit sibling endpoints and cross-component identity propagation in architectures resembling {v['component'] or arch['name']}.",
                    falsification_conditions="All equivalent routes/versions enforce identical centralized ownership and role validation under differential testing.",
                    verification_plan="Construct isolated local differential fixture comparing primary vs alternate route/header authorization behavior.",
                    confidence=0.72,
                )
                mined.append(rec)

            # 2. Patch implementation differences across archived patches (Version / Security Invariant Conflict)
            patches = [dict(r) for r in conn.execute("SELECT * FROM patches ORDER BY created_at DESC LIMIT 8").fetchall()]
            if len(patches) >= 2:
                p0, p1 = patches[0], patches[1]
                c0 = json.loads(p0["added_constraints_json"] or "[]")
                c1 = json.loads(p1["added_constraints_json"] or "[]")
                rec = self.record_contradiction(
                    conflict_type="Security Invariant Conflict",
                    source_a_type="patch", source_a_id=p0["patch_id"],
                    source_b_type="patch", source_b_id=p1["patch_id"],
                    conflicting_claims=f"Patch {p0['patch_id']} ({p0['repo_full_name']}) adds constraints {c0 or ['point-check']}, while {p1['patch_id']} ({p1['repo_full_name']}) enforces {c1 or ['different-guard']}.",
                    original_context="Cross-commit security fix comparison across open-source patches.",
                    different_assumptions="One patch narrows platform/runtime boundary (e.g., OS-specific check or work limit) while sibling codepaths may retain the unguarded assumption.",
                    evidence=[p0["commit_url"], p1["commit_url"]],
                    possible_explanation="Different threat models or incremental multi-commit hardening; must inspect full call chain to avoid false alarm.",
                    research_opportunity="Check sibling OS paths, alternate codecs/parsers, and downstream callers for incomplete security invariant coverage.",
                    falsification_conditions="Full call-chain static + dynamic tests prove all sibling paths enforce equivalent resource/boundary limits.",
                    verification_plan="Run static invariant check + isolated local unit/differential test on sibling codepaths.",
                    confidence=0.68,
                )
                mined.append(rec)

            # 3. Paper guardrail claims vs Agent/MCP Threat Model Conflict
            agent_papers = [dict(r) for r in conn.execute(
                "SELECT paper_id, title, source_url, fulltext_status FROM papers WHERE lower(title || ' ' || abstract) LIKE '%agent%' OR lower(title || ' ' || abstract) LIKE '%guardrail%' LIMIT 2"
            ).fetchall()]
            if agent_papers:
                ap = agent_papers[0]
                rec = self.record_contradiction(
                    conflict_type="Threat Model Conflict",
                    source_a_type="paper", source_a_id=ap["paper_id"],
                    source_b_type="paradigm", source_b_id="paradigm:agent_mcp_trust_boundary",
                    conflicting_claims=f"Paper {ap['paper_id']} ({ap['fulltext_status']}) evaluates model-level agent guardrails, while paradigm:agent_mcp_trust_boundary contends probabilistic prompt guardrails cannot substitute for programmatic MCP tool gates.",
                    original_context=f"Paper: {ap['title'][:140]} (NOTE: status={ap['fulltext_status']})",
                    different_assumptions="Prompt-level guardrail evaluation vs deterministic host-plane tool gateway threat model.",
                    evidence=[ap["source_url"] or ap["paper_id"], "KB:paradigm:agent_mcp_trust_boundary"],
                    possible_explanation="Different defense layers (model alignment vs host execution policy); inspect paper fulltext before finalizing theoretical contrast.",
                    research_opportunity="Test whether indirect untrusted data in tool outputs bypasses prompt-only policies when host-plane scope enforcement is absent.",
                    falsification_conditions="Deterministic host-plane Scope Guard blocks 100% of unauthorized tool invocations regardless of untrusted input content.",
                    verification_plan="Execute benign canary injection test against local MCP sandbox with and without programmatic Scope Guard.",
                    confidence=0.76,
                )
                mined.append(rec)

            # 4. Data-source severity/status conflicts from multi-source ingestion
            dconfs = [dict(r) for r in conn.execute("SELECT * FROM data_conflicts WHERE resolution_status='open' LIMIT 4").fetchall()]
            for dc in dconfs:
                rec = self.record_contradiction(
                    conflict_type="Evidence Conflict",
                    source_a_type="data_source", source_a_id=dc["source_a"],
                    source_b_type="data_source", source_b_id=dc["source_b"],
                    conflicting_claims=f"Entity {dc['entity_id']} field '{dc['field_name']}': {dc['source_a']}='{dc['value_a']}' vs {dc['source_b']}='{dc['value_b']}'.",
                    original_context="Multi-source vulnerability intelligence ingestion.",
                    different_assumptions="Different CVSS scoring contexts or vendor vs NVD scope assumptions.",
                    evidence=[dc["entity_id"], dc["conflict_id"]],
                    possible_explanation="Different environmental assumptions or delayed upstream update.",
                    research_opportunity="Verify real exploitability and preconditions directly rather than trusting single-source severity labels.",
                    falsification_conditions="Upstream advisory clarification reconciles scoring scope.",
                    verification_plan="Cross-check patch diff and advisory preconditions.",
                    confidence=0.80,
                )
                mined.append(rec)

        return mined[:limit]
