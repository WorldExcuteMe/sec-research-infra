#!/usr/bin/env python3
"""Lean workspace/hygiene checks: prompt budgets and sanitized heuristic assets.

Usage: python3 tools/heuristics_lint.py
Exit 0 when everything passes. No third-party dependencies.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

BUDGETS = {
    "AGENTS.md": 5000,
    ".agents/skills/hunt/SKILL.md": 5632,
    ".agents/skills/web-audit/SKILL.md": 5632,
    "heuristics/attention_priors.yaml": 8192,
}

# Patterns that must never appear in the distilled heuristic asset. They identify
# a specific target, source, report, person, or network location rather than a
# reusable question.
FORBIDDEN = [
    (re.compile(r"CVE-\d{4}-\d+"), "CVE identifier"),
    (re.compile(r"GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}"), "GHSA identifier"),
    (re.compile(r"OSV-\d{4}-\d+"), "OSV identifier"),
    (re.compile(r"https?://"), "URL"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "email address"),
    (re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b"), "IPv4 address"),
    (re.compile(r"\b[0-9a-fA-F]{40}\b"), "commit hash"),
    (re.compile(r"\bR\d{3}\b"), "anonymous report id"),
]

HEURISTIC_FILES = ["heuristics/attention_priors.yaml", "heuristics/README.md"]
SKILL_FILES = [
    ".agents/skills/hunt/SKILL.md",
    ".agents/skills/web-audit/SKILL.md",
]


def size_checks() -> list[str]:
    failures: list[str] = []
    for rel, limit in BUDGETS.items():
        path = ROOT / rel
        if not path.is_file():
            failures.append(f"missing {rel}")
            continue
        size = path.stat().st_size
        mark = "ok" if size <= limit else "OVER"
        print(f"size {mark:4} {size:5}/{limit:5}  {rel}")
        if size > limit:
            failures.append(f"{rel} is {size} bytes (budget {limit})")
    return failures


def forbidden_checks() -> list[str]:
    failures: list[str] = []
    for rel in HEURISTIC_FILES:
        path = ROOT / rel
        if not path.is_file():
            failures.append(f"missing {rel}")
            continue
        text = path.read_text(encoding="utf-8")
        found = False
        for pattern, label in FORBIDDEN:
            for match in pattern.finditer(text):
                found = True
                failures.append(f"{rel}: {label} leaked: {match.group(0)[:80]}")
        print(("leak check ok  " if not found else "leak check FAIL") + f"  {rel}")
    return failures


def skill_frontmatter_checks() -> list[str]:
    """Skill frontmatter must parse as YAML; a plain scalar with ': ' breaks it."""
    failures: list[str] = []
    for rel in SKILL_FILES:
        path = ROOT / rel
        if not path.is_file():
            failures.append(f"missing {rel}")
            continue
        lines = path.read_text(encoding="utf-8").splitlines()
        if not lines or lines[0].strip() != "---":
            failures.append(f"{rel}: missing opening frontmatter delimiter")
            continue
        try:
            end = lines.index("---", 1)
        except ValueError:
            failures.append(f"{rel}: missing closing frontmatter delimiter")
            continue
        fields: dict[str, str] = {}
        for offset, line in enumerate(lines[1:end], start=2):
            m = re.match(r"^([A-Za-z0-9_-]+):\s*(.*)$", line)
            if not m:
                continue
            key, value = m.group(1), m.group(2).strip()
            fields[key] = value
            if value and not value.startswith(("'", '"', "|", ">")) and ": " in value:
                failures.append(
                    f"{rel}:{offset}: plain YAML scalar contains ': '; quote it or rephrase"
                )
        expected_name = Path(rel).parent.name
        for key in ("name", "description"):
            if not fields.get(key):
                failures.append(f"{rel}: frontmatter missing {key}")
        if fields.get("name", "").strip("'\"") != expected_name:
            failures.append(f"{rel}: frontmatter name must equal {expected_name}")
        print(f"frontmatter ok  {rel}")
    return failures


def parse_priors() -> tuple[list[dict], list[str]]:
    path = ROOT / "heuristics/attention_priors.yaml"
    if not path.is_file():
        return [], ["missing heuristics/attention_priors.yaml"]
    priors: list[dict] = []
    current: dict | None = None
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.rstrip()
        m = re.match(r"^  - id:\s*(\S.*)$", line)
        if m:
            if current is not None:
                priors.append(current)
            current = {"id": m.group(1).strip()}
            continue
        if current is None:
            continue
        m = re.match(r"^    (group|question):\s*(.*)$", line)
        if m:
            current[m.group(1)] = m.group(2).strip().strip('"').strip("'")
    if current is not None:
        priors.append(current)

    failures: list[str] = []
    if not (8 <= len(priors) <= 20):
        failures.append(f"expected 8..20 priors, found {len(priors)}")
    seen: set[str] = set()
    for i, prior in enumerate(priors):
        pid = prior.get("id", "")
        if not pid:
            failures.append(f"prior[{i}] missing id")
        elif pid in seen:
            failures.append(f"duplicate prior id: {pid}")
        seen.add(pid)
        for key in ("group", "question"):
            if not prior.get(key):
                failures.append(f"prior {pid or i} missing {key}")
        q = prior.get("question", "")
        if len(q) < 30:
            failures.append(f"prior {pid or i} question is too short")
    print(f"priors parsed: {len(priors)} (8..20 allowed)")
    return priors, failures


def main() -> int:
    failures: list[str] = []
    failures += size_checks()
    failures += forbidden_checks()
    failures += skill_frontmatter_checks()
    _, pf = parse_priors()
    failures += pf
    if failures:
        print("FAIL")
        for failure in failures:
            print("  - " + failure)
        return 1
    print("PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
