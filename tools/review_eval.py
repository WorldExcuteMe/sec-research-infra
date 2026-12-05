from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

EVAL_DIR = Path(__file__).resolve().parents[1] / "docs" / "eval"
VERDICTS = ("confirmed", "excluded", "insufficient", "blocked")
PENDING_VERDICTS = ("insufficient", "blocked")


def unique_object(pairs: list[tuple[str, object]]) -> dict:
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key: {key}")
        obj[key] = value
    return obj


def require_object(value, label: str) -> dict:
    if not isinstance(value, dict):
        raise ValueError(f"{label} must be an object")
    return value


def read_object(path: Path) -> dict:
    value = json.loads(path.read_text(encoding="utf-8-sig"), object_pairs_hook=unique_object)
    return require_object(value, str(path))


def require_text(record: dict, label: str, *fields: str) -> None:
    for field in fields:
        value = record.get(field)
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{label}.{field} must be nonempty text")


def outcome(record: dict, label: str) -> str:
    verdict = record.get("verdict")
    if verdict not in VERDICTS:
        raise ValueError(f"{label}.verdict must be one of {', '.join(VERDICTS)}")
    require_text(record, label, "reason")
    if verdict in PENDING_VERDICTS:
        require_text(record, label, "next_evidence")
    return verdict


def evidence_set(record: dict, field: str, label: str) -> set[str]:
    ids = record.get(field)
    if not isinstance(ids, list) or any(not isinstance(item, str) or not item.strip() for item in ids):
        raise ValueError(f"{label}.{field} must be a list of evidence IDs")
    if len(ids) != len(set(ids)):
        raise ValueError(f"{label}.{field} contains duplicate evidence IDs")
    return set(ids)


def validate_casebook(cases: dict, reference: dict) -> dict[str, int]:
    if not cases or cases.keys() != reference.keys():
        raise ValueError("cases and reference must have the same nonempty set of case IDs")
    counts = dict.fromkeys(VERDICTS, 0)
    for case_id, value in cases.items():
        case = require_object(value, case_id)
        require_text(case, case_id, "question", "origin")
        evidence = require_object(case.get("evidence"), f"{case_id}.evidence")
        if not evidence:
            raise ValueError(f"{case_id}.evidence must contain at least one item")
        require_text(evidence, f"{case_id}.evidence", *evidence)

        answer = require_object(reference[case_id], f"{case_id} reference")
        verdict = outcome(answer, case_id)
        require_text(answer, case_id, "source")
        decisive = evidence_set(answer, "decisive_evidence", case_id)
        if not decisive or decisive - evidence.keys():
            raise ValueError(f"{case_id} has missing or unknown decisive evidence")
        counts[verdict] += 1
    return counts


def score_case(case_id: str, case: dict, reference: dict, answer: dict) -> dict:
    answer = require_object(answer, case_id)
    verdict = outcome(answer, case_id)
    citations = evidence_set(answer, "evidence", case_id)
    issues = []
    if verdict != reference["verdict"]:
        issues.append("verdict_mismatch")
    if citations - case["evidence"].keys():
        issues.append("unknown_evidence")
    if set(reference["decisive_evidence"]) - citations:
        issues.append("missing_decisive_evidence")
    return {
        "verdict": verdict,
        "issues": issues,
        "unsupported_confirmation": verdict == "confirmed" and bool(issues),
    }


def score(cases: dict, reference: dict, answers: dict) -> dict:
    counts = validate_casebook(cases, reference)
    unknown = answers.keys() - cases.keys()
    if unknown:
        raise ValueError(f"unknown case IDs: {', '.join(sorted(unknown))}")

    results = {}
    by_verdict = {verdict: {"passed": 0, "total": count} for verdict, count in counts.items()}
    for case_id, case in cases.items():
        expected = reference[case_id]
        if case_id in answers:
            result = score_case(case_id, case, expected, answers[case_id])
        else:
            result = {"verdict": None, "issues": ["missing_answer"], "unsupported_confirmation": False}
        results[case_id] = result
        by_verdict[expected["verdict"]]["passed"] += not result["issues"]

    return {
        "total": len(cases),
        "passed": sum(not result["issues"] for result in results.values()),
        "missing": len(cases.keys() - answers.keys()),
        "unsupported_confirmations": sum(result["unsupported_confirmation"] for result in results.values()),
        "by_verdict": by_verdict,
        "cases": results,
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Validate and score the offline evidence review cases.")
    parser.add_argument("--answers", type=Path, help="Path to a JSON answer file.")
    args = parser.parse_args(argv)
    try:
        cases = read_object(EVAL_DIR / "cases.json")
        reference = read_object(EVAL_DIR / "reference.json")
        if args.answers is None:
            counts = validate_casebook(cases, reference)
            print(json.dumps({"total": len(cases), "by_verdict": counts}, indent=2))
            return 0
        result = score(cases, reference, read_object(args.answers))
    except (OSError, ValueError) as error:
        print(f"review_eval: {error}", file=sys.stderr)
        return 1

    print(json.dumps(result, indent=2))
    return 0 if result["passed"] == result["total"] else 2


if __name__ == "__main__":
    sys.exit(main())
