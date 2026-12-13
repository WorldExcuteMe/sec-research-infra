#!/usr/bin/env python3
"""Lightweight Pre-Audit KB Pattern Matcher for sec-research-infra-main.
Usage:
    python3 scripts/pre_audit_match.py "kubernetes sandbox podtemplate docker compose"
Queries kb_fts and groups top matching paradigms, historical vulnerabilities, and failed-case pitfalls.
"""
from __future__ import annotations

import re
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from sec_research.config import DB_PATH


def build_fts_query(raw: str) -> str:
    tokens = [t for t in re.findall(r"[A-Za-z0-9_]+", raw) if len(t) >= 2]
    if not tokens:
        return "sibling OR sandbox OR docker"
    return " OR ".join(dict.fromkeys(tokens))


def main() -> None:
    query = " ".join(sys.argv[1:]).strip() if len(sys.argv) > 1 else "sibling sandbox docker kubernetes"
    fts_expr = build_fts_query(query)
    conn = sqlite3.connect(DB_PATH)
    print(f"=== Pre-Audit KB Match: {fts_expr} ===")
    for dtype, label, limit in (
        ("paradigm", "Matching Security Paradigms", 5),
        ("vulnerability", "Relevant Past Vulnerabilities", 5),
        ("failed_case", "Pitfalls & Failed Cases to Watch", 4),
    ):
        rows = conn.execute(
            """SELECT doc_id, title, bm25(kb_fts) AS score
               FROM kb_fts
               WHERE doc_type = ? AND kb_fts MATCH ?
               ORDER BY score ASC
               LIMIT ?""",
            (dtype, fts_expr, limit),
        ).fetchall()
        print(f"\n[{label}] ({len(rows)} hits)")
        for did, title, score in rows:
            print(f"  - {did}: {title}")


if __name__ == "__main__":
    main()
