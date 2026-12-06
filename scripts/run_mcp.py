#!/usr/bin/env python3
"""Cross-platform zero-config MCP launcher for sec-research-infra (Windows / macOS / Linux)."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _find_python() -> str:
    for cand in (
        ROOT / ".venv" / "Scripts" / "python.exe",
        ROOT / ".venv" / "bin" / "python",
        ROOT / ".venv" / "bin" / "python3",
    ):
        if cand.exists():
            return str(cand)
    return sys.executable


def main() -> int:
    py = _find_python()
    env = os.environ.copy()
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{ROOT}{os.pathsep}{existing_pp}" if existing_pp else str(ROOT)
    proc = subprocess.run([py, "-m", "mcp_server.sec_research_mcp"], cwd=str(ROOT), env=env)
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
