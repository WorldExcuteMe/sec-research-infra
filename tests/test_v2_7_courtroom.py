"""Unit tests for Adversarial Research Courtroom & Triage Feedback Compiler (v2.7)."""
from __future__ import annotations

import ast
import tempfile
import unittest
from pathlib import Path

from sec_research.eval.adversarial_courtroom import AdversarialCourtroom, TriageFeedbackCompiler
from sec_research.storage.db import ResearchDB


class TestAdversarialCourtroomV27(unittest.TestCase):
    def test_courtroom_kills_missing_receipt_and_challenges_weak_host_bug(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = ResearchDB(Path(td) / "court.db")
            court = AdversarialCourtroom(db)

            # 1. Missing receipt -> KILLED_BLOCKED
            r_killed = court.adjudicate(
                finding_ref="DF-03",
                repo="langgenius/dify",
                title="Unvalidated Host header in end-user OAuth redirects authorization codes externally",
                description_md=(
                    "In `api/controllers/web/connection_oauth.py:87`, `callback_url` uses `request.url_root`.\n\n"
                    "### Reproduction\n\nSend a POST request with `Host: evil.example` and complete OAuth callback to observe 302 redirect."
                ),
                cwe_ids=["CWE-601", "CWE-640"],
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:L/A:N",
                verification_tier="L2_5_MINIMAL_HERMETIC_STACK",
                require_receipt=True,
                verification_receipt=None,
                archetype="protocol_proxy_chain",
            )
            self.assertEqual(r_killed["verdict"], "KILLED_BLOCKED")
            self.assertTrue(any("receipt" in b.lower() for b in r_killed["hard_blockers"]))

            # 2. Valid receipt, but missing default nginx config anchor -> CHALLENGED_NEEDS_HARDENING
            valid_receipt = {
                "target_commit": "bc56e758",
                "command": "python3 scripts/repro_oauth.py",
                "unpatched_observed": "HTTP 302 Location: http://evil.example/callback?code=TEST",
                "patched_observed": "HTTP 302 Location: https://app.local/callback?code=TEST",
                "stack_components": ["nginx", "gunicorn", "redis"],
                "evidence_sha256": "b" * 64,
            }
            r_chal = court.adjudicate(
                finding_ref="DF-03",
                repo="langgenius/dify",
                title="Unvalidated Host header in end-user OAuth redirects authorization codes externally",
                description_md=(
                    "In `api/controllers/web/connection_oauth.py:87`, `callback_url` uses `request.url_root`.\n\n"
                    "### Reproduction\n\n```http\nPOST /api/connections/oauth/authorization-url HTTP/1.1\nHost: evil.example\n```\n"
                    "Observed HTTP 302 redirect to `evil.example` instead of canonical app origin."
                ),
                cwe_ids=["CWE-601", "CWE-640"],
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:L/A:N",
                verification_tier="L2_5_MINIMAL_HERMETIC_STACK",
                require_receipt=True,
                verification_receipt=valid_receipt,
                archetype="protocol_proxy_chain",
            )
            self.assertEqual(r_chal["verdict"], "CHALLENGED_NEEDS_HARDENING")
            self.assertTrue(any(c["rule_id"] == "FALS-HOST-PROXY-ANCHOR" for c in r_chal["skeptic_challenges"]))

            # 3. Adding exact default Nginx anchor (`docker/nginx/proxy.conf.template:3`) -> UPHELD_READY
            r_upheld = court.adjudicate(
                finding_ref="DF-03",
                repo="langgenius/dify",
                title="Unvalidated Host header in end-user OAuth redirects authorization codes externally",
                description_md=(
                    "In `api/controllers/web/connection_oauth.py:87`, `callback_url` uses `request.url_root`, "
                    "and default `docker/nginx/proxy.conf.template:3` forwards raw `$http_host`.\n\n"
                    "### Reproduction\n\n```http\nPOST /api/connections/oauth/authorization-url HTTP/1.1\nHost: evil.example\n```\n"
                    "Observed HTTP 302 redirect to `evil.example` instead of canonical app origin."
                ),
                cwe_ids=["CWE-601", "CWE-640"],
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:L/A:N",
                verification_tier="L2_5_MINIMAL_HERMETIC_STACK",
                require_receipt=True,
                verification_receipt=valid_receipt,
                archetype="protocol_proxy_chain",
            )
            self.assertEqual(r_upheld["verdict"], "UPHELD_READY", f"Unexpected challenges: {r_upheld['skeptic_challenges']}")

    def test_triage_feedback_compiles_learned_falsifier_rule(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = ResearchDB(Path(td) / "fb.db")
            compiler = TriageFeedbackCompiler(db)
            fb = compiler.record_outcome(
                repo="langgenius/dify",
                disclosure_id="DF-05",
                cwe_ids=["CWE-362"],
                submitted_severity="Moderate (5.9)",
                final_severity="Low (3.7)",
                outcome="downgraded",
                maintainer_reason="UUIDv4 workflow_run_id is not guessable without a leak path.",
                trigger_keywords=["workflow_run_id"],
                required_evidence_regex=r"id\s+(?:leak|acquisition|enumerat)",
            )
            self.assertTrue(fb["compiled_rule_id"].startswith("FALS-LEARNED-"))
            rules = compiler.list_rules()
            self.assertTrue(any(r["rule_id"] == fb["compiled_rule_id"] for r in rules))

            # Future courtroom run mentioning workflow_run_id without ID acquisition path gets challenged!
            court = AdversarialCourtroom(db)
            res = court.adjudicate(
                finding_ref="DF-NEXT",
                repo="langgenius/dify",
                title="Concurrent race exposes cross-app workflow outputs via workflow_run_id",
                description_md=(
                    "In `api/services/run_job/service.py:520`, Worker 1 writes `workflow_run_id` before authz.\n\n"
                    "### Reproduction\n\n```python\n# ThreadPoolExecutor concurrent test\n```\nObserved 200 OK."
                ),
                cwe_ids=["CWE-362"],
                cvss_vector="CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:L/A:N",
                verification_tier="L2_5_MINIMAL_HERMETIC_STACK",
                require_receipt=True,
                verification_receipt={
                    "target_commit": "bc56e758",
                    "command": "python3 repro.py",
                    "unpatched_observed": "200 OK",
                    "patched_observed": "404 Not Found",
                    "stack_components": ["nginx", "gunicorn", "redis"],
                },
                archetype="race_state_machine",
            )
            self.assertEqual(res["verdict"], "CHALLENGED_NEEDS_HARDENING")
            self.assertTrue(any(c["rule_id"] == fb["compiled_rule_id"] for c in res["skeptic_challenges"]))

    def test_v27_mcp_tools_defined(self) -> None:
        src = Path("mcp_server/sec_research_mcp.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        funcs = {n.name for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}
        for name in ("eval_courtroom_adjudicate", "eval_record_triage_feedback", "eval_list_falsifier_rules"):
            self.assertIn(name, funcs)


if __name__ == "__main__":
    unittest.main()
