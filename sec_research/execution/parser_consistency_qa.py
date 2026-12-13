"""Defensive Parser & Path Normalization Consistency QA Suite (v2.8).

Purely defensive developer QA utility that compares how standard URL/path parsers
(`urllib.parse.urlsplit`, `posixpath.normpath`, `PurePosixPath`) canonicalize benign
edge-case paths and hosts, highlighting normalization discrepancies so developers can
enforce single-canonicalization-before-authorization invariants.
"""
from __future__ import annotations

import posixpath
from pathlib import PurePosixPath
from typing import Any
from urllib.parse import unquote, urlsplit

DEFAULT_NORMALIZATION_CASES: tuple[dict[str, str], ...] = (
    {"id": "NORM-01", "category": "double_slash", "input": "/api//admin/settings", "protected_prefix": "/api/admin"},
    {"id": "NORM-02", "category": "dot_segment", "input": "/api/public/../admin/settings", "protected_prefix": "/api/admin"},
    {"id": "NORM-03", "category": "percent_encoded_slash", "input": "/api/admin%2fsettings", "protected_prefix": "/api/admin"},
    {"id": "NORM-04", "category": "trailing_slash", "input": "/api/admin/", "protected_prefix": "/api/admin"},
    {"id": "NORM-05", "category": "case_sensitivity", "input": "/API/Admin/settings", "protected_prefix": "/api/admin"},
    {"id": "NORM-06", "category": "backslash_separator", "input": "/api\\admin/settings", "protected_prefix": "/api/admin"},
)


class ParserConsistencyQA:
    """Checks canonicalization consistency across standard URL/path parsers for defensive QA."""

    def run_consistency_audit(
        self,
        cases: list[dict[str, str]] | None = None,
    ) -> dict[str, Any]:
        suite = list(cases or DEFAULT_NORMALIZATION_CASES)
        results: list[dict[str, Any]] = []
        discrepancy_count = 0

        for item in suite:
            raw_path = item["input"]
            prefix = item.get("protected_prefix", "/api/admin")

            raw_matches = raw_path.startswith(prefix)
            split_path = urlsplit(raw_path).path
            norm_path = posixpath.normpath(unquote(split_path).replace("\\", "/"))
            pure_path = str(PurePosixPath(unquote(split_path).replace("\\", "/")))

            canonical_matches = norm_path.lower().startswith(prefix.lower())
            discrepancy = raw_matches != canonical_matches
            if discrepancy:
                discrepancy_count += 1

            results.append({
                "id": item.get("id", "NORM"),
                "category": item.get("category", "custom"),
                "raw_input": raw_path,
                "protected_prefix": prefix,
                "raw_prefix_match": raw_matches,
                "urlsplit_path": split_path,
                "canonical_normpath": norm_path,
                "pure_posix_path": pure_path,
                "canonical_prefix_match": canonical_matches,
                "discrepancy_detected": discrepancy,
                "hardening_advice": (
                    "Canonicalize with unquote + backslash normalization + posixpath.normpath + lowercase check "
                    "once before route authorization matching."
                    if discrepancy
                    else "Consistent across raw and canonical prefix checks."
                ),
            })

        return {
            "cases_tested": len(results),
            "discrepancy_count": discrepancy_count,
            "results": results,
        }
