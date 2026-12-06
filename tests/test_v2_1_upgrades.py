"""Unit test suite for Infrastructure 2.1 upgrades & Universal Multi-Agent readiness."""
from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

from fastapi import HTTPException

from sec_research.env.health_check import run_health_check
from sec_research.intel.venues import classify_venue, is_security_relevant_paper
from sec_research.kb.analyzers import ResearchKnowledgeAnalyzer, _llm_extract_json
from sec_research.kb.hybrid_search import HybridKnowledgeSearch, expand_security_query
from sec_research.kb.lifecycle import CrossVerifier
from sec_research.storage.db import ResearchDB


class TestV21Upgrades(unittest.TestCase):
    def test_venue_aliases_and_noise_filter(self) -> None:
        ccs = classify_venue("Proceedings of the 2025 ACM SIGSAC Conference on Computer and Communications Security")
        self.assertEqual(ccs["venue"], "ACM CCS")
        self.assertEqual(ccs["ccf_rank"], "A")

        usenix = classify_venue("34th USENIX Security Symposium")
        self.assertEqual(usenix["venue"], "USENIX Security Symposium")
        self.assertEqual(usenix["ccf_rank"], "A")

        # Noise rejection
        arxiv_meta = classify_venue("arXiv")
        self.assertFalse(is_security_relevant_paper("CADAgentBench: Evaluating LLMs on 3D CAD Modeling", "We benchmark CAD generation.", arxiv_meta, area="cs.AI"))
        other_meta = classify_venue("SCIENCE AND STUDENTS - 2026")
        self.assertFalse(is_security_relevant_paper("THREATS TO THE ECONOMIC SECURITY OF THE FAMILY", "Household income analysis.", other_meta))

        # True security papers accepted
        self.assertTrue(is_security_relevant_paper("Automated Prompt Injection Discovery in MCP Tool Chains", "We study indirect prompt injection.", arxiv_meta, area="cs.CR"))
        self.assertTrue(is_security_relevant_paper("Measuring OAuth Token Confusion at Scale", "", ccs))

    def test_bilingual_query_expansion(self) -> None:
        exp = expand_security_query("越权 多租户")
        self.assertIn("bola", exp.lower())
        self.assertIn("multi-tenant", exp.lower())
        self.assertIn("authorization", exp.lower())

    def test_llm_extract_fallback_without_key(self) -> None:
        import os
        old = os.environ.pop("SEC_RESEARCH_LLM_API_KEY", None)
        try:
            self.assertIsNone(_llm_extract_json("sys", "usr"))
        finally:
            if old is not None:
                os.environ["SEC_RESEARCH_LLM_API_KEY"] = old

    def test_universal_agent_health_ready(self) -> None:
        hc = run_health_check(write_report=False)
        svcs = hc.get("services", {})
        self.assertTrue(svcs.get("universal_agent_ready"))
        cfgs = svcs.get("agent_configs", {})
        for req in ("AGENTS.md", "GEMINI.md", "CLAUDE.md", ".mcp.json", ".agents/mcp_config.json", ".gemini/settings.json", ".cursor/mcp.json", "scripts/run_mcp.py"):
            self.assertTrue(cfgs.get(req), f"Missing required agent config: {req}")

    def test_dashboard_review_queue_validation(self) -> None:
        from dashboard.app import api_review_action
        with self.assertRaises(HTTPException) as ctx:
            api_review_action("invalid_type", "x", action="approve")
        self.assertEqual(ctx.exception.status_code, 400)
        with self.assertRaises(HTTPException) as ctx2:
            api_review_action("vulnerability", "CVE-0000-NONEXISTENT", action="approve")
        self.assertEqual(ctx2.exception.status_code, 404)

    def test_fts_bilingual_search_executes(self) -> None:
        hks = HybridKnowledgeSearch(ResearchDB())
        res = hks.fts_search("越权 多租户", limit=5)
        self.assertIsInstance(res, list)
        self.assertGreater(len(res), 0)

    def test_cross_verifier_runs_cleanly(self) -> None:
        res = CrossVerifier(ResearchDB()).run_cross_verification()
        self.assertIn("promoted_to_approved_prod", res)
        self.assertIn("held_in_candidate_staged", res)


if __name__ == "__main__":
    unittest.main()
