#!/usr/bin/env python3
"""Deterministic pre-submission sanitization & jargon linter (stdlib only).

Scans files, directories, and .zip archives (read-only) for:
  - LOCAL_PATH: local user/workspace absolute paths (incl. JSON-escaped & Linux /home/)
  - SECRET: tokens, API keys, private keys, JWTs, non-placeholder auth/cookie headers
  - PIPELINE_JARGON: internal pipeline/automation terms that do not belong in reports

Exit code 0 if clean, 1 if any finding is detected.
"""

from __future__ import annotations

import argparse
import pathlib
import re
import sys
import zipfile
from typing import Iterable

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv"}
ARCHIVE_WARN_EXTS = {".tar", ".gz", ".tgz", ".7z", ".bz2", ".xz"}
BINARY_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".svgz",
    ".pdf", ".exe", ".dll", ".so", ".dylib", ".bin", ".pyc", ".pyo",
    ".woff", ".woff2", ".ttf", ".otf", ".mp4", ".mp3", ".wav",
    ".sqlite", ".db", ".jar", ".whl",
}

PLACEHOLDER_WORDS = (
    "example", "placeholder", "redacted", "your_token", "your-token",
    "changeme", "dummy", "fake", "sample", "xxxx", "<token>", "<cookie>",
    "<jwt>", "<redacted>", "***",
)

# Check rules: (category, label, compiled regex)
RULES: list[tuple[str, str, re.Pattern[str]]] = [
    # LOCAL_PATH
    ("LOCAL_PATH", "windows-user-path", re.compile(r"[A-Za-z]:\\{1,2}Users\\{1,2}[^\s\"'`<>|]+", re.IGNORECASE)),
    ("LOCAL_PATH", "windows-user-path-posix", re.compile(r"[A-Za-z]:/Users/[^\s\"'`<>|]+", re.IGNORECASE)),
    ("LOCAL_PATH", "wsl-user-path", re.compile(r"/mnt/[a-z]/Users/[^\s\"'`<>|]+", re.IGNORECASE)),
    ("LOCAL_PATH", "macos-user-path", re.compile(r"/Users/[A-Za-z0-9._-]+/[^\s\"'`<>|]+")),
    ("LOCAL_PATH", "linux-home-path", re.compile(r"/home/[A-Za-z0-9._-]+/[^\s\"'`<>|]+")),
    ("LOCAL_PATH", "workspace-name", re.compile(r"(?:网站漏洞研究|CodeBuddy|WorkPlace)")),
    # SECRET
    ("SECRET", "github-token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("SECRET", "aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("SECRET", "api-key-sk", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b")),
    ("SECRET", "slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("SECRET", "private-key-pem", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("SECRET", "jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("SECRET", "auth-bearer-header", re.compile(r"(?im)\bAuthorization\s*:\s*Bearer\s+([^\s\"'`<>]{12,})")),
    ("SECRET", "cookie-header", re.compile(r"(?im)\bCookie\s*:\s*([^\r\n]{8,})")),
    # PIPELINE_JARGON
    ("PIPELINE_JARGON", "tier-label", re.compile(r"\bL[123](?:\.5)?\b(?=\s*(?:验证|复现|隔离|sandbox|verification|repro|gate|oracle))", re.IGNORECASE)),
    ("PIPELINE_JARGON", "tier-label-hyphen", re.compile(r"\bL[123](?:\.5)?[-_](?:local|sandbox|canary|test|poc|repro|verify|verification|evidence|bundle|probe|run|gate|oracle)\b", re.IGNORECASE)),
    ("PIPELINE_JARGON", "tier-label-const", re.compile(r"\bL[123](?:\.5)?-[A-Z0-9_-]{3,}\b")),
    ("PIPELINE_JARGON", "internal-artifact", re.compile(r"\b(?:verification_receipt|VERIFICATION_VERDICT|adversarial_validation|auto_validator_handoff|eval_rubric_score|eval_courtroom_adjudicate|No-Upward-Claim-Drift|GOLD_100|sec_research|Proof-Carrying)\b", re.IGNORECASE)),
    ("PIPELINE_JARGON", "clean-context-validator", re.compile(r"clean-context\s+validator", re.IGNORECASE)),
    ("PIPELINE_JARGON", "wave-label", re.compile(r"\bWave\s*[0-3](?:\.5)?\b", re.IGNORECASE)),
    ("PIPELINE_JARGON", "internal-workflow-term", re.compile(r"\b(?:Shadowing\s+(?:Probe|Follow-?Up)|Anti-Satisficing|Lean\s+V[4567]|Swarm-Native|cold_falsification|dropped_low_ev|out_of_policy|EV\s+(?:Gate|Kill\s+Gate|assessment)|dual[- ]lens|Track\s+[AB]|Stop[- ]Hook|Cynical\s+Triager|Boundary\s+Card|Coverage\s+Receipt)\b", re.IGNORECASE)),
    ("PIPELINE_JARGON", "slice-id", re.compile(r"\b(?:slice|chunk)-\d{2}(?:-[a-z0-9-]+)?\b", re.IGNORECASE)),
    ("PIPELINE_JARGON", "internal-cand-id", re.compile(r"\b(?:WS|WC|SB|IF)-\d{2}\b|\bC-\d{2}\b")),
]


def is_placeholder(value: str) -> bool:
    low = value.strip().lower()
    if not low:
        return True
    if any(w in low for w in PLACEHOLDER_WORDS):
        return True
    if low.startswith("$") or (low.startswith("{") and low.endswith("}")):
        return True
    return False


def is_probably_binary(path: pathlib.Path) -> bool:
    if path.suffix.lower() in BINARY_EXTS:
        return True
    try:
        chunk = path.read_bytes()[:2048]
    except OSError:
        return True
    return b"\x00" in chunk


def iter_files(inputs: list[pathlib.Path]) -> Iterable[pathlib.Path]:
    for target in inputs:
        if target.is_file():
            yield target
        elif target.is_dir():
            for child in sorted(target.rglob("*")):
                if any(part in SKIP_DIRS for part in child.parts):
                    continue
                if child.is_file():
                    yield child
        else:
            print(f"WARN: Path not found: {target}", file=sys.stderr)


def scan_lines(lines: Iterable[str]) -> list[tuple[int, str, str, str]]:
    findings: list[tuple[int, str, str, str]] = []
    for lineno, line in enumerate(lines, start=1):
        for category, label, regex in RULES:
            match = regex.search(line)
            if not match:
                continue
            if label in ("auth-bearer-header", "cookie-header"):
                captured = match.group(1)
                if is_placeholder(captured):
                    continue
            snippet = line.strip()
            if len(snippet) > 120:
                snippet = snippet[:117] + "..."
            findings.append((lineno, category, label, snippet))
    return findings


def scan_zip(path: pathlib.Path) -> tuple[int, list[tuple[str, int, str, str, str]], int]:
    """Read-only scan of text members inside a .zip archive."""
    scanned = 0
    skipped = 0
    results: list[tuple[str, int, str, str, str]] = []
    try:
        with zipfile.ZipFile(path, "r") as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                member = info.filename
                member_suffix = pathlib.PurePosixPath(member).suffix.lower()
                if member_suffix in BINARY_EXTS:
                    continue
                if member_suffix in ARCHIVE_WARN_EXTS or member_suffix == ".zip":
                    print(
                        f"WARN: Skipped nested archive (extract and scan separately): {path}!{member}",
                        file=sys.stderr,
                    )
                    skipped += 1
                    continue
                try:
                    raw = zf.read(info)
                except (OSError, RuntimeError, zipfile.BadZipFile) as exc:
                    print(f"WARN: Cannot read {path}!{member}: {exc}", file=sys.stderr)
                    continue
                if b"\x00" in raw[:2048]:
                    continue
                scanned += 1
                text = raw.decode("utf-8", errors="replace")
                for lineno, category, label, snippet in scan_lines(text.splitlines()):
                    results.append((f"{path}!{member}", lineno, category, label, snippet))
    except (zipfile.BadZipFile, OSError) as exc:
        print(f"WARN: Cannot inspect zip {path}: {exc}", file=sys.stderr)
    return scanned, results, skipped


def scan_file(path: pathlib.Path) -> list[tuple[int, str, str, str]]:
    if is_probably_binary(path):
        return []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        print(f"WARN: Cannot read {path}: {exc}", file=sys.stderr)
        return []
    return scan_lines(text.splitlines())


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Check reports/directories/.zip archives for local paths, secrets, and internal pipeline jargon."
    )
    parser.add_argument("paths", nargs="+", type=pathlib.Path, help="Files or directories to scan.")
    args = parser.parse_args()

    counts: dict[str, int] = {"LOCAL_PATH": 0, "SECRET": 0, "PIPELINE_JARGON": 0}
    total_files = 0
    skipped_archives = 0
    for fpath in iter_files(args.paths):
        suffix = fpath.suffix.lower()
        if suffix == ".zip":
            z_scanned, z_findings, z_skipped = scan_zip(fpath)
            total_files += z_scanned
            skipped_archives += z_skipped
            for display_path, lineno, category, label, snippet in z_findings:
                counts[category] = counts.get(category, 0) + 1
                print(f"{display_path}:{lineno} [{category}:{label}] {snippet}")
            continue
        if suffix in ARCHIVE_WARN_EXTS:
            print(
                f"WARN: Skipped archive (inspect extracted files before submission): {fpath}",
                file=sys.stderr,
            )
            skipped_archives += 1
            continue
        total_files += 1
        for lineno, category, label, snippet in scan_file(fpath):
            counts[category] = counts.get(category, 0) + 1
            print(f"{fpath}:{lineno} [{category}:{label}] {snippet}")

    total_findings = sum(counts.values())
    extra = f", skipped_archives={skipped_archives}" if skipped_archives else ""
    print(
        f"\nScanned {total_files} file(s): {total_findings} finding(s) "
        f"(LOCAL_PATH={counts['LOCAL_PATH']}, SECRET={counts['SECRET']}, PIPELINE_JARGON={counts['PIPELINE_JARGON']}{extra})"
    )
    return 1 if total_findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
