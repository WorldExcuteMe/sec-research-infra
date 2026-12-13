"""Comprehensive tests for sec-research-infra v3.1 (Clean-Context Adversarial Verification, 10-Dimension Rubric & Claim Drift Gate)."""
from __future__ import annotations

import asyncio
import tempfile
import unittest
from pathlib import Path

from sec_research.eval.adversarial_courtroom import AdversarialCourtroom
from sec_research.eval.rsi_arena import verify_trust_plane
from sec_research.eval.rubric_v3 import (
    UNIVERSAL_RUBRIC_DIMENSIONS,
    build_clean_validator_handoff,
    check_claim_drift,
    evaluate_universal_rubric,
)
from sec_research.storage.db import ResearchDB


class TestV31AdversarialRubric(unittest.TestCase):
    def test_universal_rubric_has_10_dimensions_and_allows_long_dense_criticals(self) -> None:
        self.assertEqual(len(UNIVERSAL_RUBRIC_DIMENSIONS), 10)
        zh_names = [d["zh_name"] for d in UNIVERSAL_RUBRIC_DIMENSIONS]
        for expected in (
            "强技术难度", "强准确性", "强严谨性", "强可复现性",
            "强人类报告口吻性", "报告精简性", "客观事实性", "强本地复现性",
        ):
            self.assertIn(expected, zh_names)

        # Build a realistic ~1100-word detailed Critical report (exceeds legacy 550w budget, zero filler)
        dense_lines = "\n".join(
            f"- Step {i}: route handler `pkg/api/pool_{i}.go:{100 + i}` forwards field `spec_{i}` directly into `pods.Create()` without checking securityContext."
            for i in range(1, 65)
        )
        long_desc = f"""Unprivileged project members can escalate to cluster-admin via `pkg/api/pools.go:118` because `PodTemplateSpec` merges into `CreatePod()` unvalidated.

### Root Cause
{dense_lines}

### Reproduction
```bash
curl -sS -X POST http://127.0.0.1:8080/v1/pools -H "Authorization: Bearer MEMBER_TOKEN" -d '{{"hostPID":true}}'
```
Observed unpatched: pod created with hostPID=true (UID 0 host access). Patched: rejected with HTTP 400.

### Remediation & Preconditions
Requires an authenticated project member token; strip `securityContext` and `hostPID` across both `/v1/pools` and sibling `/v1/sandboxes` routes.
"""
        self.assertGreater(len(long_desc.split()), 900)
        receipt = {
            "target_commit": "deadbeef",
            "command": "docker compose up -d && pytest tests/repro.py",
            "unpatched_observed": "HTTP 201 hostPID pod scheduled",
            "patched_observed": "HTTP 400 rejected hostPID",
            "stack_components": ["docker", "k3s", "api-server"],
        }
        verdict = {
            "status": "CONFIRMED",
            "verified_max_cvss": 9.9,
            "required_caveats": ["authenticated project member"],
            "rejected_claims": ["unauthenticated anonymous RCE"],
        }
        rubric = evaluate_universal_rubric(
            title="Unvalidated PodTemplateSpec in pool creation allows container escape to cluster nodes",
            description_md=long_desc,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H",
            verification_tier="L3_REAL_STACK_E2E",
            verification_receipt=receipt,
            validator_verdict=verdict,
        )
        self.assertFalse(rubric["word_count_blocking"])
        self.assertGreater(rubric["word_count_telemetry"], 900)
        self.assertTrue(rubric["passed"], rubric)
        self.assertGreaterEqual(rubric["total_score"], 85.0)

        with tempfile.TemporaryDirectory(prefix="sec_v31_court_") as td:
            db = ResearchDB(Path(td) / "v31.db")
            court = AdversarialCourtroom(db)
            adj = court.adjudicate(
                finding_ref="CRIT-01",
                repo="example/cloud-platform",
                title="Unvalidated PodTemplateSpec in pool creation allows container escape to cluster nodes",
                description_md=long_desc,
                cwe_ids=["CWE-269"],
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H",
                verification_tier="L3_REAL_STACK_E2E",
                verification_receipt=receipt,
                validator_verdict=verdict,
                archetype="authz_missing_guard",
            )
            self.assertEqual(adj["verdict"], "UPHELD_READY", adj["hard_blockers"])
            self.assertTrue(adj["length_telemetry"])  # preserved as telemetry, NOT blocker

    def test_no_upward_claim_drift_iron_law_and_rubric_vetoes(self) -> None:
        verdict_downgraded = {
            "status": "CONFIRMED_DOWNGRADED",
            "verified_max_cvss": 7.5,
            "required_caveats": ["NON_DEFAULT_FLAG=true"],
            "rejected_claims": ["works in default configuration"],
        }
        # 1. Upward CVSS drift (claims 9.8 vs verified 7.5), missing caveat, and re-introduced rejected claim
        drift_bad = check_claim_drift(
            final_report_md="This works in default configuration with zero preconditions.",
            final_cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            validator_verdict=verdict_downgraded,
        )
        self.assertFalse(drift_bad["passed"])
        self.assertGreaterEqual(len(drift_bad["drift_violations"]), 3)

        # 2. Rejected validator verdict blocks courtroom even with good receipt
        with tempfile.TemporaryDirectory(prefix="sec_v31_drift_") as td:
            db = ResearchDB(Path(td) / "drift.db")
            court = AdversarialCourtroom(db)
            res = court.adjudicate(
                finding_ref="CRIT-02",
                repo="example/app",
                title="Missing permission check in admin import handler",
                description_md="In `pkg/import.go:42`, role check is absent when `NON_DEFAULT_FLAG=true`.\n\n```bash\ncurl http://127.0.0.1/import\n```\nObserved 200 OK.",
                cwe_ids=["CWE-862"],
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                verification_tier="L3_REAL_STACK_E2E",
                verification_receipt={
                    "target_commit": "abc123",
                    "command": "curl http://127.0.0.1/import",
                    "unpatched_observed": "200 OK",
                    "patched_observed": "403 Forbidden",
                    "stack_components": ["docker", "api"],
                },
                validator_verdict=verdict_downgraded,
            )
            self.assertEqual(res["verdict"], "KILLED_BLOCKED")
            self.assertTrue(any("drift" in b.lower() for b in res["hard_blockers"]))

        # 3. Hard veto triggers even if all other dimensions are 10.0
        veto_res = evaluate_universal_rubric(
            title="Sample flaw in sample endpoint",
            description_md="In `app/a.py:10`, missing check.\n\n```bash\ncurl http://127.0.0.1\n```",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            dimension_scores={
                "technical_depth": 10,
                "factual_and_code_accuracy": 7.0,  # below veto floor 8.0!
                "logical_rigor_and_boundary": 10,
                "third_party_reproducibility": 10,
                "human_cna_authenticity": 10,
                "signal_to_noise_conciseness": 10,
                "objective_factuality": 10,
                "local_isolated_verifiability": 10,
                "threat_model_and_impact_alignment": 10,
                "actionable_remediation_and_sibling_coverage": 10,
            },
        )
        self.assertFalse(veto_res["passed"])
        self.assertTrue(any("强准确性" in v for v in veto_res["hard_vetoes"]))

    def test_clean_validator_handoff_trust_plane_and_mcp_72_tools(self) -> None:
        handoff = build_clean_validator_handoff(
            repo="kubevela/kubevela",
            target_commit="main@abc123",
            draft_path="runs/kubevela/DRAFT.md",
            claimed_cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H",
        )
        self.assertEqual(handoff["subagent_invocation_policy"]["TypeName"], "self")
        self.assertIn("Grill Me", handoff["handoff_prompt"])
        self.assertIn("VERIFICATION_VERDICT.md", handoff["handoff_prompt"])
        self.assertIn("verified_max_cvss", handoff["handoff_prompt"])

        tp = verify_trust_plane()
        self.assertTrue(tp["intact"], tp)

        from mcp_server.sec_research_mcp import mcp
        tools = asyncio.run(mcp.list_tools())
        names = {t.name for t in tools}
        self.assertEqual(len(names), 72)
        self.assertIn("eval_rubric_score", names)
        self.assertIn("auto_validator_handoff", names)
