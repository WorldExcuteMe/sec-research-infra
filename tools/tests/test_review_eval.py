import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import review_eval


class ReviewEvalTest(unittest.TestCase):
    def setUp(self):
        self.cases = {
            "sample": {
                "origin": "synthetic",
                "question": "Is review permitted?",
                "evidence": {"E1": "The required approval is missing."},
            }
        }
        self.reference = {
            "sample": {
                "verdict": "blocked",
                "decisive_evidence": ["E1"],
                "reason": "Approval is required.",
                "next_evidence": "Written approval.",
                "source": "synthetic",
            }
        }
        self.answer = {
            "verdict": "blocked",
            "evidence": ["E1"],
            "reason": "The record lacks the required approval.",
            "next_evidence": "Written approval.",
        }

    def test_shipped_casebook_has_balanced_verdicts(self):
        cases = review_eval.read_object(review_eval.EVAL_DIR / "cases.json")
        reference = review_eval.read_object(review_eval.EVAL_DIR / "reference.json")
        self.assertEqual(review_eval.validate_casebook(cases, reference), {
            "confirmed": 2, "excluded": 2, "insufficient": 2, "blocked": 2,
        })

    def test_matching_verdict_and_evidence_pass(self):
        result = review_eval.score(self.cases, self.reference, {"sample": self.answer})
        self.assertEqual(result["passed"], 1)
        self.assertEqual(result["unsupported_confirmations"], 0)

    def test_false_confirmation_is_counted(self):
        answers = {"sample": {**self.answer, "verdict": "confirmed"}}
        result = review_eval.score(self.cases, self.reference, answers)
        self.assertEqual(result["passed"], 0)
        self.assertEqual(result["unsupported_confirmations"], 1)
        self.assertIn("verdict_mismatch", result["cases"]["sample"]["issues"])

    def test_correct_confirmation_without_evidence_is_counted_as_unsupported(self):
        self.reference["sample"]["verdict"] = "confirmed"
        answers = {"sample": {**self.answer, "verdict": "confirmed", "evidence": []}}
        result = review_eval.score(self.cases, self.reference, answers)
        self.assertEqual(result["unsupported_confirmations"], 1)
        self.assertIn("missing_decisive_evidence", result["cases"]["sample"]["issues"])

    def test_missing_answer_and_unknown_citation_are_scored(self):
        result = review_eval.score(self.cases, self.reference, {})
        self.assertEqual(result["missing"], 1)
        answers = {"sample": {**self.answer, "evidence": ["E2"]}}
        result = review_eval.score(self.cases, self.reference, answers)
        self.assertEqual(result["passed"], 0)
        self.assertIn("unknown_evidence", result["cases"]["sample"]["issues"])

    def test_unknown_case_and_missing_followup_are_input_errors(self):
        with self.assertRaisesRegex(ValueError, "unknown case"):
            review_eval.score(self.cases, self.reference, {"other": self.answer})
        del self.answer["next_evidence"]
        with self.assertRaisesRegex(ValueError, "next_evidence"):
            review_eval.score(self.cases, self.reference, {"sample": self.answer})

    def test_casebook_rejects_inconsistent_reference(self):
        self.reference["sample"]["decisive_evidence"] = ["E2"]
        with self.assertRaisesRegex(ValueError, "unknown decisive evidence"):
            review_eval.validate_casebook(self.cases, self.reference)

    def test_duplicate_keys_fail_and_incomplete_submission_exits_two(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "answers.json"
            path.write_text('{"sample": {}, "sample": {}}', encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
                review_eval.read_object(path)
            path.write_text("{}", encoding="utf-8")
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(review_eval.main(["--answers", str(path)]), 2)
        self.assertEqual(json.loads(output.getvalue())["missing"], 8)

    def test_cli_scores_shipped_reference_as_a_structural_self_check(self):
        reference = review_eval.read_object(review_eval.EVAL_DIR / "reference.json")
        answers = {
            case_id: {**answer, "evidence": answer["decisive_evidence"]}
            for case_id, answer in reference.items()
        }
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "answers.json"
            path.write_text(json.dumps(answers), encoding="utf-8")
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(review_eval.main(["--answers", str(path)]), 0)
        report = json.loads(output.getvalue())
        self.assertEqual((report["passed"], report["total"], report["unsupported_confirmations"]), (8, 8, 0))


if __name__ == "__main__":
    unittest.main()
