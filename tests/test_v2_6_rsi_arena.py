"""Unit tests for Tool-Making RSI Arena (v2.6)."""
from __future__ import annotations

import ast
import tempfile
import unittest
from pathlib import Path

from sec_research.eval.rsi_arena import (
    BASELINE_RULE_PACK_V1,
    ENHANCED_RULE_PACK_V2,
    RSIArena,
    compute_trust_plane_manifest,
    verify_trust_plane,
)
from sec_research.storage.db import ResearchDB


class TestRSIArenaV26(unittest.TestCase):
    def test_trust_plane_verification_and_tamper_detection(self) -> None:
        manifest = compute_trust_plane_manifest()
        ok = verify_trust_plane(manifest)
        self.assertTrue(ok["intact"])
        self.assertGreaterEqual(ok["holdout_file_count"], 12)

        # Simulate tampered holdout digest
        tampered = dict(manifest)
        first_key = next(k for k in tampered if "holdout" in k)
        tampered[first_key] = "0" * 64
        bad = verify_trust_plane(tampered)
        self.assertFalse(bad["intact"])
        self.assertIn(first_key, bad["tampered_files"])

    def test_champion_challenger_promotion_and_fp_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = ResearchDB(Path(td) / "rsi.db")
            arena = RSIArena(db)

            # 1. V1 baseline becomes initial champion (catches 3/6 train, 0/6 holdout? Wait: let's check!)
            t1 = arena.run_challenger_trial(
                detector_name="critical_static",
                version_tag="v1.0-baseline",
                rule_pack=BASELINE_RULE_PACK_V1,
            )
            self.assertTrue(t1["trust_plane_intact"])
            self.assertTrue(t1["promoted"])
            self.assertEqual(t1["train_metrics"]["tp"], 3)
            self.assertEqual(t1["train_metrics"]["fp"], 0)

            # 2. Noisy high-FP challenger (matches everything!) must be REJECTED
            noisy_pack = {
                "pack_name": "noisy",
                "version": "1.1-noisy",
                "rules": [
                    {
                        "rule_id": "NOISY-ALL",
                        "cwe": "CWE-94",
                        "languages": ["python", "typescript", "go"],
                        "sink_pattern": r"def |router\.|func ",
                        "safe_pattern": "",
                        "require_unauthenticated": False,
                    }
                ],
            }
            t_noisy = arena.run_challenger_trial(
                detector_name="critical_static",
                version_tag="v1.1-noisy",
                rule_pack=noisy_pack,
            )
            self.assertFalse(t_noisy["promoted"])
            self.assertGreater(t_noisy["holdout_metrics"]["fp"], 0)
            self.assertIn("false-positive regression", t_noisy["decision_reason"].lower())

            # 3. Clean polyglot V2 challenger achieves 100% recall, 0 FP on both train & holdout -> PROMOTED!
            t2 = arena.run_challenger_trial(
                detector_name="critical_static",
                version_tag="v2.0-polyglot",
                rule_pack=ENHANCED_RULE_PACK_V2,
            )
            self.assertTrue(t2["promoted"], f"Expected V2 promotion: {t2['decision_reason']}")
            self.assertEqual(t2["train_metrics"]["f1"], 1.0)
            self.assertEqual(t2["holdout_metrics"]["f1"], 1.0)
            self.assertEqual(t2["holdout_metrics"]["fp"], 0)

            # 4. Leaderboard reflects V2 as sole champion and 3 recorded trials
            lb = arena.leaderboard("critical_static")
            self.assertEqual(len(lb["champions"]), 1)
            self.assertEqual(lb["champions"][0]["version_tag"], "v2.0-polyglot")
            self.assertEqual(len(lb["recent_trials"]), 3)

    def test_v26_mcp_tools_defined(self) -> None:
        src = Path("mcp_server/sec_research_mcp.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        funcs = {n.name for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}
        for name in ("eval_rsi_benchmark", "eval_rsi_run_trial", "eval_rsi_leaderboard"):
            self.assertIn(name, funcs)


if __name__ == "__main__":
    unittest.main()
