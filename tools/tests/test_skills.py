"""Skill 覆盖与图谱同步的完整性测试。"""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(TOOLS))

import graph  # noqa: E402
import graph_skills  # noqa: E402
import kb  # noqa: E402


class TestSkillCoverage(unittest.TestCase):
    def test_all_seeded_checks_covered(self):
        cov = kb.coverage(kb.skill_wstg())
        self.assertEqual(cov["gaps"], [], f"仍有未覆盖检查项: {cov['gaps']}")
        self.assertEqual(cov["with_skill"], cov["seeded"])

    def test_every_skill_has_verdict_section(self):
        for path in (TOOLS.parent / "skills").glob("*/SKILL.md"):
            text = path.read_text(encoding="utf-8")
            self.assertIn("判据", text, f"{path.name} 缺判据")
            self.assertIn("误报", text, f"{path.name} 缺误报陷阱")


class TestGraphSkills(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self._orig = graph.DB
        graph.DB = Path(self.tmp.name) / "g.db"
        graph.Graph().seed()

    def tearDown(self):
        graph.DB = self._orig
        self.tmp.cleanup()

    def test_sync_creates_skill_nodes_and_edges(self):
        out = graph_skills.sync()
        self.assertGreaterEqual(out["skills"], 15)
        g = graph.Graph()
        node = g.node("skill:sqli")
        self.assertEqual(node["kind"], "skill")
        rels = {e["rel"] for e in g.in_edges("skill:sqli")}
        self.assertIn("covered_by", rels)

    def test_no_class_without_skill(self):
        graph_skills.sync()
        self.assertEqual(graph.Graph().gaps(), [])


if __name__ == "__main__":
    unittest.main()
