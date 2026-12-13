#!/usr/bin/env python
"""Portable unittest runner for Windows sandboxed environments.

Why this exists
---------------
On this host the workspace runs under a Windows sandbox that layers an
explicit DACL onto the workspace tree.  ``os.mkdir(path, 0o700)`` produces a
directory whose resulting DACL *denies* the current user (WinError 5), while
``os.mkdir(path)`` / ``os.mkdir(path, 0o755)`` inherit a working DACL.

CPython's ``tempfile.mkdtemp`` hardcodes ``_os.mkdir(file, 0o700)``
(Lib/tempfile.py:384), so every ``tempfile.TemporaryDirectory()`` becomes
inaccessible and any test that builds an isolated SQLite DB in a temp dir
fails with ``unable to open database file`` -- an environment artifact, not a
product defect.

This runner rewrites *only* the ``0o700`` mkdir mode to ``0o755`` for the
duration of the test process.  It changes no assertions, no production code,
and nothing under the immutable trust plane (scope_guard.py /
verification_gate.py / advisory_exporter.py / benchmarks/critical_suite/holdout).
Windows has no POSIX mode bits; 0o755 and 0o700 are equivalent for the owner.

Usage
-----
    python scripts/win_sandbox_test_runner.py tests/test_v2_7_courtroom.py -v
    python scripts/win_sandbox_test_runner.py discover -s tests -p "test_v2_*.py" -v
"""
from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path

_REAL_MKDIR = os.mkdir


def _mkdir_owner_safe(path, mode=0o777, *args, **kwargs):
    # Windows ignores POSIX mode bits; remap the restrictive 0o700 to 0o755 so
    # the created directory inherits a DACL that the current user can use.
    if mode == 0o700:
        mode = 0o755
    return _REAL_MKDIR(path, mode, *args, **kwargs)


def _to_module_name(arg: str) -> str:
    """Accept `tests/test_x.py`, `tests\\test_x.py`, or already-dotted names.

    `tests/` has no `__init__.py`, so it is not an importable package here.
    Mirror what `python -m unittest tests/test_x.py` does: put the file's
    parent directory on sys.path and import the stem as a top-level module.
    """
    if not arg.endswith(".py"):
        return arg
    p = Path(arg).resolve()
    parent, stem = p.parent, p.stem
    if not (parent / "__init__.py").exists():
        if str(parent) not in sys.path:
            sys.path.insert(0, str(parent))
        return stem
    try:
        rel = p.relative_to(Path.cwd().resolve())
    except ValueError:
        return stem
    return rel.with_suffix("").as_posix().replace("/", ".")


def main(argv: list[str]) -> int:
    os.mkdir = _mkdir_owner_safe  # type: ignore[assignment]

    # Keep all temp artefacts inside the workspace so they are inspectable.
    ws = Path(__file__).resolve().parent.parent
    # `python -m unittest` puts CWD on sys.path; running a script does not.
    if str(ws) not in sys.path:
        sys.path.insert(0, str(ws))
    tmp = ws / ".tmp_testenv"
    tmp.mkdir(parents=True, exist_ok=True)
    os.environ["TEMP"] = str(tmp)
    os.environ["TMP"] = str(tmp)
    import tempfile

    tempfile.tempdir = str(tmp)

    # Windows will not unlink a SQLite file whose handle the test left open at
    # `with` exit.  That surfaces as WinError 32 during TemporaryDirectory
    # cleanup *after* every assertion already passed.  Python's own
    # `ignore_cleanup_errors` exists exactly for this; default it to True so a
    # cleanup race is not misreported as a product failure.
    _RealTD = tempfile.TemporaryDirectory

    class _SafeTD(_RealTD):
        def __init__(self, suffix=None, prefix=None, dir=None, ignore_cleanup_errors=True, *, delete=True):
            super().__init__(suffix, prefix, dir, ignore_cleanup_errors, delete=delete)

    tempfile.TemporaryDirectory = _SafeTD  # type: ignore[misc]

    # Child Python processes (e.g. `python -m pytest` spawned by
    # polyglot_oracle.IsolatedTestOracle) do not inherit this process's
    # monkeypatches.  Publish the same shim via sitecustomize so every child
    # interpreter picks it up through PYTHONPATH.
    shim_dir = tmp / "shim"
    shim_dir.mkdir(parents=True, exist_ok=True)
    (shim_dir / "sitecustomize.py").write_text(
        "import os\n"
        "_m = os.mkdir\n"
        "def _mkdir(p, mode=0o777, *a, **k):\n"
        "    if mode == 0o700:\n"
        "        mode = 0o755\n"
        "    return _m(p, mode, *a, **k)\n"
        "os.mkdir = _mkdir\n",
        encoding="utf-8",
    )
    _pp = os.environ.get("PYTHONPATH", "")
    os.environ["PYTHONPATH"] = str(shim_dir) + (os.pathsep + _pp if _pp else "")

    print(f"[runner] temp dir   : {tmp}")
    print(f"[runner] mkdir shim : 0o700 -> 0o755 (Windows sandbox DACL workaround)")

    if argv and argv[0] == "discover":
        rest = argv[1:]
        start = "tests"
        pattern = "test_*.py"
        top = None
        verbose = 2
        i = 0
        while i < len(rest):
            a = rest[i]
            if a == "-s":
                start = rest[i + 1]; i += 2
            elif a == "-p":
                pattern = rest[i + 1]; i += 2
            elif a == "-t":
                top = rest[i + 1]; i += 2
            elif a in ("-v", "--verbose"):
                verbose = 2; i += 1
            else:
                i += 1
        suite = unittest.defaultTestLoader.discover(start, pattern=pattern, top_level_dir=top or start)
        prog = f"discover -s {start} -p {pattern}"
    else:
        raw = [a for a in argv if not a.startswith("-")]
        verbose = 2 if any(a in ("-v", "--verbose") for a in argv) else 1
        names = [_to_module_name(n) for n in raw]
        suite = unittest.defaultTestLoader.loadTestsFromNames(names)
        prog = os.path.basename(sys.argv[0])

    result = unittest.TextTestRunner(verbosity=verbose, buffer=False).run(suite)
    print(
        f"\n[runner] ran={result.testsRun} failures={len(result.failures)} "
        f"errors={len(result.errors)} skipped={len(result.skipped)}"
    )
    if result.failures:
        print("[runner] FAILURES:")
        for t, _ in result.failures:
            print("   -", t)
    if result.errors:
        print("[runner] ERRORS:")
        for t, _ in result.errors:
            print("   -", t)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
