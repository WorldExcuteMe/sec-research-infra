#!/usr/bin/env python3
"""Small verification-case helper for the Lean v4 workspace.

Subcommands:
  new   create verify/cases/<slug>/ with the minimal layout
  pin   fetch an exact git commit (optionally sparse) into src/
  run   run a command, keep stdout/stderr/exit code and a JSON record
  seal  sanitize and package report/ only
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import time
import zipfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
CASES = ROOT / "verify" / "cases"
SANITIZER = ROOT / "tools" / "sanitize_check.py"
SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fail(message: str, code: int = 2) -> int:
    print(f"case.py: {message}", file=sys.stderr)
    return code


def checked_slug(slug: str) -> str:
    if not SLUG_RE.fullmatch(slug) or ".." in slug:
        raise ValueError("slug may contain letters, digits, dot, underscore and dash only")
    return slug


def case_path(slug: str, must_exist: bool = True) -> Path:
    checked_slug(slug)
    path = CASES / slug
    if must_exist and not path.is_dir():
        raise ValueError(f"case does not exist: {path.relative_to(ROOT)}")
    return path


def write_text(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8", newline="\n")


def read_json(path: Path, default: dict) -> dict:
    if not path.exists():
        return default
    return json.loads(path.read_text(encoding="utf-8"))


def run_git(args: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env.setdefault("GIT_TERMINAL_PROMPT", "0")
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
    )


def cmd_new(args: argparse.Namespace) -> int:
    slug = checked_slug(args.slug)
    case = CASES / slug
    if case.exists():
        return fail(f"{case.relative_to(ROOT)} already exists")
    source: Path | None = None
    if args.source:
        source = Path(args.source).expanduser().resolve()
        if not source.is_file():
            return fail(f"source report not found: {source}")
    for sub in ("src", "work", "poc", "runs", "report"):
        (case / sub).mkdir(parents=True, exist_ok=True)

    if source:
        (case / "claim.md").write_bytes(source.read_bytes())
    else:
        write_text(
            case / "claim.md",
            "# Claim\n\n"
            "Put the original claim here, verbatim. If it arrives as a file, use "
            "`case.py new <slug> --source <file>` instead.\n",
        )

    title = args.title or slug
    write_text(
        case / "notes.md",
        f"# Notes — {title}\n\n"
        "## Claim\n\n## Falsifier / questions\n\n## Work log\n\n## Outcome\n",
    )
    write_text(
        case / "target.lock.json",
        json.dumps(
            {
                "case": slug,
                "created_utc": utc_now(),
                "sources": [],
                "runtime": {},
                "scope": "",
            },
            indent=2,
        )
        + "\n",
    )
    print(f"created {case.relative_to(ROOT)}")
    print("next: fill notes.md, pin a source, write a falsifier in poc/, then run it")
    return 0


def cmd_pin(args: argparse.Namespace) -> int:
    case = case_path(args.slug)
    repo = args.repo
    commit = args.commit
    name = args.name or repo.rstrip("/").split("/")[-1]
    if name.endswith(".git"):
        name = name[:-4]
    name = re.sub(r"[^A-Za-z0-9._-]+", "-", name).strip(".-") or "source"
    dest = case / "src" / name
    if dest.exists() and any(dest.iterdir()):
        return fail(f"source directory already exists and is not empty: {dest.relative_to(ROOT)}")
    dest.mkdir(parents=True, exist_ok=True)

    if args.full and args.path:
        shutil.rmtree(dest, ignore_errors=True)
        return fail("--full cannot be combined with sparse --path")

    if args.full:
        steps: list[tuple[list[str], Path | None]] = [
            (["init", "-q", str(dest)], None),
            (["-C", str(dest), "config", "core.autocrlf", "false"], None),
            (["-C", str(dest), "remote", "add", "origin", repo], None),
            (["-C", str(dest), "fetch", "--tags", "origin"], None),
            (["-C", str(dest), "checkout", "-q", "--detach", commit], None),
        ]
    else:
        steps = [
            (["init", "-q", str(dest)], None),
            (["-C", str(dest), "config", "core.autocrlf", "false"], None),
            (["-C", str(dest), "remote", "add", "origin", repo], None),
            (
                ["-C", str(dest), "fetch", "--depth", "1", "--filter=blob:none", "origin", commit],
                None,
            ),
        ]
        if args.path:
            steps += [
                (["-C", str(dest), "sparse-checkout", "init", "--cone"], None),
                (["-C", str(dest), "sparse-checkout", "set", *args.path], None),
            ]
        steps += [(["-C", str(dest), "checkout", "-q", "--detach", "FETCH_HEAD"], None)]

    for argv, cwd in steps:
        p = run_git(argv, cwd)
        if p.returncode != 0:
            sys.stderr.write(p.stdout)
            sys.stderr.write(p.stderr)
            shutil.rmtree(dest, ignore_errors=True)
            return fail(f"git step failed ({p.returncode}): git {' '.join(argv)}", p.returncode)

    head = run_git(["-C", str(dest), "rev-parse", "HEAD"])
    if head.returncode != 0 or head.stdout.strip() != commit:
        sys.stderr.write(head.stdout + head.stderr)
        shutil.rmtree(dest, ignore_errors=True)
        return fail("checked-out HEAD does not equal the requested commit")

    lock_path = case / "target.lock.json"
    lock = read_json(lock_path, {"case": args.slug, "created_utc": utc_now(), "sources": []})
    lock.setdefault("sources", []).append(
        {
            "name": name,
            "repo": repo,
            "commit": commit,
            "path": dest.relative_to(case).as_posix(),
            "sparse_paths": args.path,
            "full_clone": bool(args.full),
            "head": head.stdout.strip(),
        }
    )
    write_text(lock_path, json.dumps(lock, indent=2) + "\n")
    print(f"pinned {head.stdout.strip()} -> {dest.relative_to(ROOT)}")
    return 0


def source_snapshot(case: Path) -> list[dict]:
    """Record the pinned worktrees' HEAD and dirty-diff fingerprint."""
    lock = read_json(case / "target.lock.json", {})
    snapshot = []
    for source in lock.get("sources", []):
        row = {
            "name": source.get("name"),
            "path": source.get("path"),
            "pinned_commit": source.get("commit"),
        }
        path = case / source.get("path", "")
        if not path.is_dir():
            row["error"] = "source directory missing"
            snapshot.append(row)
            continue
        head = run_git(["-C", str(path), "rev-parse", "HEAD"])
        status = run_git(["-C", str(path), "status", "--porcelain=v1"])
        diff = run_git(["-C", str(path), "diff", "--binary", "HEAD", "--"])
        if head.returncode != 0 or status.returncode != 0 or diff.returncode != 0:
            row["error"] = "git state could not be read"
            snapshot.append(row)
            continue
        row.update(
            {
                "head": head.stdout.strip(),
                "head_matches_pin": head.stdout.strip() == source.get("commit"),
                "dirty": bool(status.stdout.strip()),
                "status_sha256": digest(status.stdout.encode("utf-8")),
                "diff_sha256": digest(diff.stdout.encode("utf-8")),
            }
        )
        snapshot.append(row)
    return snapshot


def cmd_run(args: argparse.Namespace) -> int:
    case = case_path(args.slug)
    label = args.label
    if not LABEL_RE.fullmatch(label) or ".." in label:
        return fail("label may contain letters, digits, dot, underscore and dash only")
    cwd = (case / args.cwd).resolve()
    if cwd != case.resolve() and case.resolve() not in cwd.parents:
        return fail("--cwd must stay inside the case directory")
    if not cwd.is_dir():
        return fail(f"--cwd is not a directory: {cwd}")

    command = list(args.command)
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        return fail("no command supplied (use `-- <command> [args...]`)")

    run_dir = case / "runs"
    run_dir.mkdir(parents=True, exist_ok=True)
    out_path = run_dir / f"{label}.stdout"
    err_path = run_dir / f"{label}.stderr"
    meta_path = run_dir / f"{label}.json"
    if not args.force and any(p.exists() for p in (out_path, err_path, meta_path)):
        return fail(f"run label already exists: {label} (use --force to overwrite)")

    source_state_before = source_snapshot(case)
    started = utc_now()
    t0 = time.monotonic()
    timed_out = False
    try:
        p = subprocess.run(
            command,
            cwd=str(cwd),
            capture_output=True,
            timeout=args.timeout,
            check=False,
        )
        out, err, code = p.stdout, p.stderr, p.returncode
    except subprocess.TimeoutExpired as e:
        out, err = e.stdout or b"", e.stderr or b""
        timed_out, code = True, 124
    except FileNotFoundError as e:
        out, err, code = b"", str(e).encode("utf-8", "replace"), 127
    elapsed = time.monotonic() - t0
    source_state_after = source_snapshot(case)

    out_path.write_bytes(out)
    err_path.write_bytes(err)
    meta = {
        "label": label,
        "argv": command,
        "cwd": cwd.relative_to(case).as_posix(),
        "started_utc": started,
        "duration_s": round(elapsed, 3),
        "exit_code": code,
        "timed_out": timed_out,
        "timeout_s": args.timeout,
        "stdout": out_path.relative_to(case).as_posix(),
        "stderr": err_path.relative_to(case).as_posix(),
        "stdout_sha256": digest(out),
        "stderr_sha256": digest(err),
        "stdout_bytes": len(out),
        "stderr_bytes": len(err),
        "runner": {
            "python": platform.python_version(),
            "platform": sys.platform,
        },
        "target_lock_sha256": digest((case / "target.lock.json").read_bytes())
        if (case / "target.lock.json").exists()
        else None,
        "source_state_before": source_state_before,
        "source_state_after": source_state_after,
        "source_state_changed_during_run": source_state_before != source_state_after,
    }
    write_text(meta_path, json.dumps(meta, indent=2) + "\n")
    print(f"[{label}] exit={code} elapsed={elapsed:.2f}s")
    if out:
        sys.stdout.write(out.decode("utf-8", "replace"))
    if err:
        sys.stderr.write(err.decode("utf-8", "replace"))
    return code


def load_sanitizer():
    """Load the shared sanitizer's constants without executing its CLI."""
    import importlib.util

    spec = importlib.util.spec_from_file_location("_verify_sanitize_check", SANITIZER)
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load sanitizer")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def check_report_tree(report: Path, ack_attachments: bool):
    """Reject everything the text sanitizer would skip or follow."""
    sc = load_sanitizer()
    if report.is_symlink():
        return None, "report/ must not be a symlink"
    entries = list(report.rglob("*"))
    archive_exts = set(sc.ARCHIVE_WARN_EXTS) | {".zip"}
    for p in entries:
        rel = p.relative_to(report).as_posix()
        if p.is_symlink():
            return None, f"symlink is not allowed in report/: {rel}"
        if any(part in sc.SKIP_DIRS for part in p.relative_to(report).parts):
            return None, f"skipped directory is not allowed in report/: {rel}"
        try:
            p.resolve().relative_to(report.resolve())
        except ValueError:
            return None, f"path escapes report/: {rel}"
        if p.is_file() and p.suffix.lower() in archive_exts:
            return None, f"archive is not scanned; unpack it or attach plain text: {rel}"
    files = sorted(p for p in entries if p.is_file())
    binaries = [p.relative_to(report).as_posix() for p in files if sc.is_probably_binary(p)]
    if binaries and not ack_attachments:
        return None, (
            "text sanitizer does not inspect these binary attachments; review and crop them "
            "yourself, then rerun with --ack-attachments: " + ", ".join(binaries)
        )
    return files, None


def cmd_seal(args: argparse.Namespace) -> int:
    case = case_path(args.slug)
    report = case / "report"
    report_file = report / "report.md"
    zip_path = case / f"{args.slug}.zip"
    sha_path = case / f"{args.slug}.zip.sha256"
    # Never leave a previous package looking like the result of this attempt.
    for old in (zip_path, sha_path):
        if old.exists():
            old.unlink()
    if not report_file.is_file():
        return fail("report/report.md is missing")
    if not SANITIZER.is_file():
        return fail(f"sanitizer not found: {SANITIZER}")

    files, tree_error = check_report_tree(report, args.ack_attachments)
    if tree_error:
        return fail(tree_error)
    before = subprocess.run(
        [sys.executable, str(SANITIZER), str(report)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    sys.stdout.write(before.stdout)
    sys.stderr.write(before.stderr)
    if before.returncode != 0 or "WARN:" in (before.stdout + before.stderr):
        return fail("sanitize_check found issues; report/ was not sealed", 1)

    manifest = report / "SHA256SUMS.txt"
    lines = []
    for p in files:
        if p == manifest:
            continue
        lines.append(f"{digest(p.read_bytes())}  {p.relative_to(report).as_posix()}")
    write_text(manifest, "\n".join(lines) + "\n")

    # Run again so the final directory, including the new manifest, is clean.
    after = subprocess.run(
        [sys.executable, str(SANITIZER), str(report)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    sys.stdout.write(after.stdout)
    sys.stderr.write(after.stderr)
    if after.returncode != 0 or "WARN:" in (after.stdout + after.stderr):
        return fail("sanitize_check found issues after manifest creation", 1)

    tmp = zip_path.with_name(zip_path.name + ".tmp")
    all_files = sorted(p for p in report.rglob("*") if p.is_file())
    with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for p in all_files:
            zf.write(p, arcname=p.relative_to(report).as_posix())
    os.replace(tmp, zip_path)
    zip_digest = digest(zip_path.read_bytes())
    write_text(sha_path, f"{zip_digest}  {zip_path.name}\n")
    print(f"sealed {zip_path.relative_to(ROOT)} ({len(all_files)} files, sha256={zip_digest})")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Create, run and seal a local verification case."
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("new", help="create verify/cases/<slug>/")
    p.add_argument("slug")
    p.add_argument("--source", help="report file copied byte-for-byte to claim.md")
    p.add_argument("--title", help="title used in notes.md")
    p.set_defaults(func=cmd_new)

    p = sub.add_parser("pin", help="fetch an exact commit into src/")
    p.add_argument("slug")
    p.add_argument("repo")
    p.add_argument("commit")
    p.add_argument("--name", help="directory name under src/ (default: repository name)")
    p.add_argument("--path", action="append", default=[], help="sparse-checkout path; repeatable")
    p.add_argument(
        "--full",
        action="store_true",
        help="fetch full history, blobs, and tags (recommended on 100GB remote Linux for git log -S and release checks)",
    )
    p.set_defaults(func=cmd_pin)

    p = sub.add_parser("run", help="run a command and record its raw result")
    p.add_argument("slug")
    p.add_argument("label")
    p.add_argument("--cwd", default=".", help="relative to the case directory")
    p.add_argument("--timeout", type=float, default=None, help="seconds")
    p.add_argument("--force", action="store_true", help="overwrite an existing label")
    p.add_argument("command", nargs=argparse.REMAINDER, help="use `-- <command> [args...]`")
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("seal", help="sanitize report/ and build zip + checksum")
    p.add_argument("slug")
    p.add_argument(
        "--ack-attachments",
        action="store_true",
        help="confirm you manually inspected binary files such as screenshots/PDFs",
    )
    p.set_defaults(func=cmd_seal)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except ValueError as e:
        return fail(str(e))


if __name__ == "__main__":
    raise SystemExit(main())
