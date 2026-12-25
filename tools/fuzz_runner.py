#!/usr/bin/env python3
"""Budgeted fuzzing and property-test runner for verification cases (stdlib only).

Applies resource budgets (`nice -n 10`, `GOMAXPROCS=<cpus>`, `OMP_NUM_THREADS=1`,
timeout `<seconds> + 30` with graceful SIGTERM before SIGKILL), supports detached
`--background` execution, auto-appends `-parallel=<cpus>` / `-fuzztime=<seconds>s`
for `go test -fuzz=...`, and writes structured JSON + log summaries.
"""
from __future__ import annotations

import argparse
import collections
import datetime as dt
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
CASES = ROOT / "verify" / "cases"
SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
KINDS = ("go-fuzz", "pytest", "cmd")
GRACE_PERIOD_S = 10.0
MAX_CRASH_HITS = 25
TAIL_LINES = 40
TAIL_MAX_BYTES = 4096

CRASH_RE = re.compile(
    r"(?:--- FAIL:|Failing input written to|panic:|fatal error:|DATA RACE|"
    r"AddressSanitizer|UndefinedBehaviorSanitizer|AssertionError|"
    r"Falsifying example:|SIGSEGV|SIGABRT|Segmentation fault)"
)


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def fail(message: str, code: int = 2) -> int:
    print(f"fuzz_runner.py: {message}", file=sys.stderr)
    return code


def validate_token(value: str, field: str, pattern: re.Pattern[str]) -> str:
    if not pattern.fullmatch(value) or ".." in value:
        raise ValueError(f"{field} may contain letters, digits, dot, underscore and dash only")
    return value


def resolve_case_subdir(case: Path, raw_rel: str, field: str, must_exist: bool = False) -> Path:
    if Path(raw_rel).is_absolute():
        raise ValueError(f"{field} must be relative to the case directory")
    resolved_case = case.resolve()
    target = (resolved_case / raw_rel).resolve()
    if target != resolved_case and resolved_case not in target.parents:
        raise ValueError(f"{field} must stay inside the case directory")
    if must_exist and not target.is_dir():
        raise ValueError(f"{field} is not a directory: {raw_rel}")
    return target


def adjust_go_fuzz_command(command: list[str], cpus: int, seconds: int) -> list[str]:
    """Append -parallel=<cpus> and -fuzztime=<seconds>s when missing on `go test -fuzz`."""
    if len(command) < 2:
        return list(command)
    exe = Path(command[0]).name
    if exe != "go" or command[1] != "test":
        return list(command)

    args_sep_idx = command.index("-args") if "-args" in command else len(command)
    pre_args = command[:args_sep_idx]
    post_args = command[args_sep_idx:]

    has_fuzz = any(
        a == "-fuzz" or a.startswith("-fuzz=") or a == "--fuzz" or a.startswith("--fuzz=")
        for a in pre_args[2:]
    )
    if not has_fuzz:
        return list(command)

    has_parallel = any(
        a == "-parallel" or a.startswith("-parallel=") or a == "--parallel" or a.startswith("--parallel=")
        for a in pre_args[2:]
    )
    has_fuzztime = any(
        a == "-fuzztime" or a.startswith("-fuzztime=") or a == "--fuzztime" or a.startswith("--fuzztime=")
        for a in pre_args[2:]
    )

    additions: list[str] = []
    if not has_parallel:
        additions.append(f"-parallel={cpus}")
    if not has_fuzztime:
        additions.append(f"-fuzztime={seconds}s")
    return pre_args + additions + post_args


def apply_nice(command: list[str]) -> list[str]:
    if command and Path(command[0]).name == "nice":
        return list(command)
    nice_bin = shutil.which("nice")
    if nice_bin:
        return ["nice", "-n", "10", *command]
    return list(command)


def is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    stat_path = Path(f"/proc/{pid}/stat")
    if stat_path.is_file():
        try:
            text = stat_path.read_text(encoding="utf-8", errors="replace")
            rparen = text.rfind(")")
            if rparen != -1:
                state = text[rparen + 2 : rparen + 3]
                if state == "Z":
                    return False
        except OSError:
            pass
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def read_pid(pid_path: Path) -> int | None:
    if not pid_path.is_file():
        return None
    try:
        return int(pid_path.read_text(encoding="utf-8").strip())
    except (ValueError, OSError):
        return None


def scan_log(log_path: Path) -> tuple[list[dict], str]:
    hits: list[dict] = []
    seen: set[str] = set()
    tail_buf: collections.deque[str] = collections.deque(maxlen=TAIL_LINES)
    if not log_path.is_file():
        return hits, ""
    with log_path.open("r", encoding="utf-8", errors="replace") as fh:
        for lineno, raw_line in enumerate(fh, start=1):
            line = raw_line.rstrip("\r\n")
            tail_buf.append(line)
            if len(hits) < MAX_CRASH_HITS and CRASH_RE.search(line):
                key = line.strip()[:160]
                if key not in seen:
                    seen.add(key)
                    hits.append({"line": lineno, "text": key[:240]})
    tail = "\n".join(tail_buf)
    if len(tail.encode("utf-8", errors="replace")) > TAIL_MAX_BYTES:
        tail = tail[-TAIL_MAX_BYTES:]
    return hits, tail


def terminate_group(proc: subprocess.Popen[bytes]) -> None:
    try:
        pgid = os.getpgid(proc.pid)
    except OSError:
        return
    try:
        os.killpg(pgid, signal.SIGTERM)
    except ProcessLookupError:
        return
    deadline = time.monotonic() + GRACE_PERIOD_S
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return
        time.sleep(0.2)
    try:
        os.killpg(pgid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        pass


def execute_run(
    *,
    case: Path,
    label: str,
    kind: str,
    cwd: Path,
    out_dir: Path,
    seconds: int,
    cpus: int,
    user_command: list[str],
    pid_path: Path,
) -> int:
    effective_base = (
        adjust_go_fuzz_command(user_command, cpus, seconds)
        if kind == "go-fuzz"
        else list(user_command)
    )
    effective_command = apply_nice(effective_base)
    timeout_s = seconds + 30
    log_path = out_dir / f"fuzz_{label}.log"
    json_path = out_dir / f"fuzz_{label}.json"

    env = os.environ.copy()
    env["GOMAXPROCS"] = str(cpus)
    env["OMP_NUM_THREADS"] = "1"

    started = utc_now()
    t0 = time.monotonic()
    timed_out = False
    exit_code = 1

    try:
        with log_path.open("wb") as log_fh:
            try:
                proc = subprocess.Popen(
                    effective_command,
                    cwd=str(cwd),
                    env=env,
                    stdin=subprocess.DEVNULL,
                    stdout=log_fh,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                )
            except FileNotFoundError as exc:
                log_fh.write(f"{exc}\n".encode("utf-8", "replace"))
                exit_code = 127
            else:
                try:
                    exit_code = proc.wait(timeout=timeout_s)
                except subprocess.TimeoutExpired:
                    timed_out = True
                    log_fh.write(
                        f"\n[fuzz_runner] timeout after {timeout_s}s; sending SIGTERM/SIGKILL\n".encode(
                            "utf-8"
                        )
                    )
                    log_fh.flush()
                    terminate_group(proc)
                    exit_code = 124
        elapsed = time.monotonic() - t0
        crash_hits, tail = scan_log(log_path)
        summary = {
            "label": label,
            "kind": kind,
            "command": user_command,
            "effective_command": effective_command,
            "cwd": cwd.relative_to(case.resolve()).as_posix(),
            "started_utc": started,
            "finished_utc": utc_now(),
            "exit_code": exit_code,
            "timed_out": timed_out,
            "elapsed_s": round(elapsed, 3),
            "cpus": cpus,
            "seconds_budget": seconds,
            "timeout_s": timeout_s,
            "crash_indicators": crash_hits,
            "log_path": log_path.relative_to(case.resolve()).as_posix(),
            "tail": tail,
        }
        tmp_json = json_path.with_name(json_path.name + ".tmp")
        tmp_json.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8", newline="\n")
        os.replace(tmp_json, json_path)
        return exit_code
    finally:
        pid_path.unlink(missing_ok=True)


def prepare_paths(args: argparse.Namespace) -> tuple[Path, Path, Path, Path, Path, Path]:
    slug = validate_token(args.case, "case", SLUG_RE)
    label = validate_token(args.label, "label", LABEL_RE)
    case = CASES / slug
    if not case.is_dir():
        raise ValueError(f"case does not exist: {case.relative_to(ROOT).as_posix()}")
    cwd = resolve_case_subdir(case, args.cwd, "--cwd", must_exist=True)
    out_dir = resolve_case_subdir(case, args.out_dir, "--out-dir", must_exist=False)
    out_dir.mkdir(parents=True, exist_ok=True)
    pid_path = out_dir / f"fuzz_{label}.pid"
    json_path = out_dir / f"fuzz_{label}.json"
    log_path = out_dir / f"fuzz_{label}.log"
    return case, cwd, out_dir, pid_path, json_path, log_path


def cmd_run(args: argparse.Namespace) -> int:
    if args.seconds < 1:
        return fail("--seconds must be >= 1")
    if args.cpus < 1:
        return fail("--cpus must be >= 1")
    user_command = list(args.command)
    if user_command and user_command[0] == "--":
        user_command = user_command[1:]
    if not user_command:
        return fail("no command supplied (use `-- <cmd...>`)")

    case, cwd, out_dir, pid_path, json_path, log_path = prepare_paths(args)
    old_pid = read_pid(pid_path)
    if old_pid is not None and is_pid_alive(old_pid):
        return fail(f"fuzz run {args.label!r} is still running (pid={old_pid})")
    if not args.force and any(p.exists() for p in (json_path, log_path, pid_path)):
        return fail(f"fuzz label already exists: {args.label} (use --force to overwrite)")
    for p in (json_path, log_path, pid_path):
        p.unlink(missing_ok=True)

    if args.background:
        worker_cmd = [
            sys.executable,
            str(Path(__file__).resolve()),
            "_worker",
            "--case",
            args.case,
            "--label",
            args.label,
            "--kind",
            args.kind,
            "--cwd",
            args.cwd,
            "--seconds",
            str(args.seconds),
            "--cpus",
            str(args.cpus),
            "--out-dir",
            args.out_dir,
            "--",
            *user_command,
        ]
        proc = subprocess.Popen(
            worker_cmd,
            cwd=str(ROOT),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        pid_path.write_text(f"{proc.pid}\n", encoding="utf-8", newline="\n")
        time.sleep(0.1)
        info = {
            "status": "started" if proc.poll() is None else "finished",
            "label": args.label,
            "pid": proc.pid,
            "pid_path": pid_path.relative_to(ROOT).as_posix(),
            "log_path": log_path.relative_to(ROOT).as_posix(),
            "json_path": json_path.relative_to(ROOT).as_posix(),
        }
        print(json.dumps(info, indent=2))
        return 0

    pid_path.write_text(f"{os.getpid()}\n", encoding="utf-8", newline="\n")
    rc = execute_run(
        case=case,
        label=args.label,
        kind=args.kind,
        cwd=cwd,
        out_dir=out_dir,
        seconds=args.seconds,
        cpus=args.cpus,
        user_command=user_command,
        pid_path=pid_path,
    )
    summary = json.loads(json_path.read_text(encoding="utf-8"))
    print(
        f"[{args.label}] exit={rc} timed_out={summary['timed_out']} "
        f"elapsed={summary['elapsed_s']:.2f}s crashes={len(summary['crash_indicators'])} "
        f"summary={json_path.relative_to(ROOT).as_posix()}"
    )
    return rc


def cmd_worker(args: argparse.Namespace) -> int:
    user_command = list(args.command)
    if user_command and user_command[0] == "--":
        user_command = user_command[1:]
    if not user_command:
        return 2
    case, cwd, out_dir, pid_path, _json_path, _log_path = prepare_paths(args)
    return execute_run(
        case=case,
        label=args.label,
        kind=args.kind,
        cwd=cwd,
        out_dir=out_dir,
        seconds=args.seconds,
        cpus=args.cpus,
        user_command=user_command,
        pid_path=pid_path,
    )


def cmd_status(args: argparse.Namespace) -> int:
    slug = validate_token(args.case, "case", SLUG_RE)
    label = validate_token(args.label, "label", LABEL_RE)
    case = CASES / slug
    if not case.is_dir():
        return fail(f"case does not exist: {case.relative_to(ROOT).as_posix()}")
    out_dir = resolve_case_subdir(case, args.out_dir, "--out-dir", must_exist=False)
    pid_path = out_dir / f"fuzz_{label}.pid"
    json_path = out_dir / f"fuzz_{label}.json"
    log_path = out_dir / f"fuzz_{label}.log"

    pid = read_pid(pid_path)
    if pid is not None and is_pid_alive(pid):
        _hits, tail = scan_log(log_path)
        print(
            json.dumps(
                {
                    "status": "running",
                    "label": label,
                    "pid": pid,
                    "log_path": log_path.relative_to(case.resolve()).as_posix(),
                    "tail": tail,
                },
                indent=2,
            )
        )
        return 0

    if json_path.is_file():
        data = json.loads(json_path.read_text(encoding="utf-8"))
        data["status"] = "done"
        print(json.dumps(data, indent=2))
        return 0

    if pid is not None:
        _hits, tail = scan_log(log_path)
        print(
            json.dumps(
                {
                    "status": "exited_without_summary",
                    "label": label,
                    "pid": pid,
                    "log_path": log_path.relative_to(case.resolve()).as_posix(),
                    "tail": tail,
                },
                indent=2,
            )
        )
        return 1

    print(json.dumps({"status": "not_found", "label": label}, indent=2))
    return 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run budgeted fuzz/property tests with nice/GOMAXPROCS limits and structured summaries."
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    for name, hidden_help in (("run", "execute a budgeted fuzz/property test"), ("_worker", argparse.SUPPRESS)):
        p = sub.add_parser(name, help=hidden_help)
        p.add_argument("--case", required=True, help="verification case slug")
        p.add_argument("--label", required=True, help="unique run label")
        p.add_argument("--kind", required=True, choices=KINDS)
        p.add_argument("--cwd", default=".", help="working directory relative to case dir")
        p.add_argument("--seconds", type=int, default=600, help="time budget in seconds (default: 600)")
        p.add_argument("--cpus", type=int, default=2, help="CPU/GOMAXPROCS budget (default: 2)")
        if name == "run":
            p.add_argument("--background", action="store_true", help="detach worker and record PID")
            p.add_argument("--force", action="store_true", help="overwrite existing finished label files")
        p.add_argument("--out-dir", default="audit", help="output directory relative to case dir (default: audit)")
        p.add_argument("command", nargs=argparse.REMAINDER, help="use `-- <cmd...>`")
        p.set_defaults(func=cmd_run if name == "run" else cmd_worker)

    p = sub.add_parser("status", help="check running/done status of a fuzz run")
    p.add_argument("--case", required=True, help="verification case slug")
    p.add_argument("--label", required=True, help="run label")
    p.add_argument("--out-dir", default="audit", help="output directory relative to case dir (default: audit)")
    p.set_defaults(func=cmd_status)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except ValueError as exc:
        return fail(str(exc))


if __name__ == "__main__":
    raise SystemExit(main())
