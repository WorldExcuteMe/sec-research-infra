"""Counterfactual Research Engine (§6): systematically challenges implicit software security assumptions."""
from __future__ import annotations

import hashlib
import json

from sec_research.storage.db import ResearchDB, utc_now

COUNTERFACTUAL_TEMPLATES: list[dict] = [
    {
        "template_type": "identity_context_shift",
        "baseline_condition": "Identity context (user_id, role, tenant_id) stays immutable and cryptographically verified across every internal hop.",
        "modified_assumption": "What if a downstream handler reads identity or tenant scope from a request header, query parameter, or cached session instead of the verified token claim?",
        "expected_difference": "Caller with Principal A credentials accesses or mutates Principal B / Tenant B state.",
        "security_property": "Identity & Tenant Isolation Invariant",
        "counter_evidence": "All downstream handlers bind every query strictly to the cryptographically verified principal & tenant claim and reject mismatched hints with 403.",
        "validation_method": "Controlled cross-principal/cross-tenant differential probe with negative control.",
    },
    {
        "template_type": "component_trust_broken",
        "baseline_condition": "Upstream proxy/gateway strips untrusted internal headers and normalizes URLs identically to the origin backend.",
        "modified_assumption": "What if proxy and backend disagree on path normalization (..;/, %2f, trailing slash) or header trust (X-Original-URL, X-Forwarded-User)?",
        "expected_difference": "Requests denied at the edge pass policy checks while reaching restricted backend handlers.",
        "security_property": "Edge-to-Origin Policy Equivalence Invariant",
        "counter_evidence": "Backend independently enforces authorization after canonical routing and ignores untrusted override headers.",
        "validation_method": "Isolated proxy-vs-origin path and header differential test.",
    },
    {
        "template_type": "alternate_interface_same_resource",
        "baseline_condition": "All APIs (REST v1/v2, GraphQL, batch, export, webhook) accessing resource R enforce identical ownership and role rules.",
        "modified_assumption": "What if a secondary write, batch, export, or legacy v1 endpoint reaches resource R while omitting the ownership check enforced on the primary GET route?",
        "expected_difference": "Primary route returns 403 for non-owner, while alternate route returns 200 or mutates resource R.",
        "security_property": "Intra-API Authorization Consistency Invariant",
        "counter_evidence": "Authorization is enforced at the shared repository/ORM layer so every entry point produces identical 403/404 denials.",
        "validation_method": "Cross-route/cross-verb authorization matrix differential replay.",
    },
    {
        "template_type": "temporal_state_mutation",
        "baseline_condition": "Business workflow state preconditions remain valid and atomic between validation and commit.",
        "modified_assumption": "What if state is mutated concurrently (TOCTOU) or terminal state is invoked directly without traversing intermediate approval states?",
        "expected_difference": "Single-use operation executes multiple times or unapproved entity enters terminal APPROVED state.",
        "security_property": "Atomic State-Machine Transition Invariant",
        "counter_evidence": "Database transaction/optimistic lock enforces valid prior state and serializes concurrent transitions.",
        "validation_method": "Step-skipping probe and bounded concurrent test in isolated local account.",
    },
    {
        "template_type": "cross_version_policy_divergence",
        "baseline_condition": "Security hardening introduced in newer versions applies consistently across active API versions and OS/platform branches.",
        "modified_assumption": "What if a CVE patch hardened v2 or Linux codepaths while legacy v1 routes or Windows path-handling codepaths kept the old behavior?",
        "expected_difference": "Security check triggers on patched path while failing on legacy version or alternate OS branch.",
        "security_property": "Cross-Version & Cross-Platform Invariant Completeness",
        "counter_evidence": "Regression test suite verifies identical enforcement across all supported API versions and OS targets.",
        "validation_method": "Cross-version / cross-branch differential execution in local lab.",
    },
    {
        "template_type": "async_vs_sync_authz_gap",
        "baseline_condition": "Asynchronous jobs and webhooks re-verify permissions and state validity at execution time.",
        "modified_assumption": "What if permissions are revoked or object ownership changes after job submission but before async worker execution?",
        "expected_difference": "Async worker executes privileged mutation on behalf of a revoked principal.",
        "security_property": "Time-of-Use Authorization Invariant",
        "counter_evidence": "Worker re-evaluates current subject authorization and resource state inside the execution transaction.",
        "validation_method": "Submit -> revoke -> observe async worker state delta in isolated local test.",
    },
    {
        "template_type": "dual_mechanism_assumption_clash",
        "baseline_condition": "Two stacked security controls (e.g., sanitizer + template engine, or CDN cache + auth middleware) operate on identical parsed representations.",
        "modified_assumption": "What if Control 1 normalizes/decodes input differently from Control 2 (mutation XSS, double-decoding, cache-key mismatch)?",
        "expected_difference": "Input accepted as benign by Control 1 transforms into privileged/executable semantics in Control 2.",
        "security_property": "Stacked Defense Representation Consistency",
        "counter_evidence": "Canonicalization precedes validation and final sink applies context-strict encoding/isolation.",
        "validation_method": "Controlled parser/encoding differential probe with headless verification.",
    },
    {
        "template_type": "partial_check_uncompensated",
        "baseline_condition": "When Component A performs only syntactic/partial validation, Component B enforces the remaining semantic security check.",
        "modified_assumption": "What if Component A assumes Component B checks ownership/destination IP, while Component B assumes Component A already validated it?",
        "expected_difference": "Neither component enforces the complete invariant, creating a blind spot across the boundary.",
        "security_property": "Defense-in-Depth Non-Delegated Invariant",
        "counter_evidence": "Explicit contract tests prove Component B independently rejects invalid ownership/destination inputs when invoked directly.",
        "validation_method": "Direct component/endpoint invocation bypassing upstream wrapper in local lab.",
    },
]


class CounterfactualResearchEngine:
    def __init__(self, db: ResearchDB | None = None):
        self.db = db or ResearchDB()

    def run_counterfactuals(
        self,
        target_context: str,
        template_types: list[str] | None = None,
        test_environment: str = "local_lab",
        source_knowledge_ids: list[str] | None = None,
    ) -> list[dict]:
        """Apply counterfactual templates to challenge implicit security assumptions of a target context."""
        selected = [
            t for t in COUNTERFACTUAL_TEMPLATES
            if not template_types or t["template_type"] in template_types
        ]
        now = utc_now()
        out = []
        with self.db.tx() as conn:
            for tpl in selected:
                cf_id = "cf:" + hashlib.sha1(f"{target_context}|{tpl['template_type']}".encode()).hexdigest()[:12]
                conn.execute(
                    """INSERT INTO counterfactual_analyses(
                         cf_id, template_type, target_context, baseline_condition, modified_assumption,
                         expected_difference, security_property, counter_evidence, validation_method,
                         test_environment, source_knowledge_ids_json, lifecycle_state, created_at
                       ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'candidate_staged', ?)
                       ON CONFLICT(cf_id) DO UPDATE SET target_context=excluded.target_context""",
                    (
                        cf_id, tpl["template_type"], target_context,
                        tpl["baseline_condition"], tpl["modified_assumption"], tpl["expected_difference"],
                        tpl["security_property"], tpl["counter_evidence"], tpl["validation_method"],
                        test_environment, json.dumps(source_knowledge_ids or [], ensure_ascii=False), now,
                    ),
                )
                self.db.upsert_fts(
                    conn, cf_id, "counterfactual",
                    f"Counterfactual ({tpl['template_type']}): {target_context}",
                    f"{tpl['modified_assumption']} {tpl['expected_difference']} {tpl['counter_evidence']}",
                    f"counterfactual {tpl['template_type']}",
                )
                out.append({"cf_id": cf_id, "target_context": target_context, **tpl, "test_environment": test_environment})
        return out
