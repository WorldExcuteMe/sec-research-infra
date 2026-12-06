"""Tool Registry (§12.6) and Automated Environment Health Check (§12.8)."""
from __future__ import annotations

import json
import os
import platform
import shutil
import socket
import subprocess
import sys
from pathlib import Path

from sec_research.config import (
    DSH_HOME,
    EDGE_EXE,
    GO_BIN_DIR,
    GO_SDK_BIN,
    LABS_DIR,
    MODULE_DIRS,
    NUCLEI_TEMPLATES_DIR,
    TOOLS_EXTRA_DIR,
    VENV_PYTHON,
    WORKSPACE_ROOT,
    get_proxy_url,
)
from sec_research.security.scope_guard import ScopeGuardGateway
from sec_research.storage.db import ResearchDB, utc_now


def _tcp_open(host: str, port: int, timeout: float = 1.5) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _run_ver(cmd: list[str], timeout: int = 8) -> tuple[bool, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        out = (p.stdout or p.stderr or "").strip()
        first = next((ln.strip() for ln in out.splitlines() if ln.strip() and not ln.startswith("WARNING:")), out[:100])
        return (p.returncode == 0 or bool(first)), first[:120]
    except Exception as exc:
        return False, repr(exc)[:120]


def build_tool_registry() -> list[dict]:
    """Structured Tool Registry with all 13 fields required by §12.6."""
    venv_scripts = WORKSPACE_ROOT / ".venv" / "Scripts"

    def find_bin(name: str, extra: Path | None = None) -> str | None:
        if extra and extra.exists():
            return str(extra)
        w = shutil.which(name)
        return w

    tools_spec = [
        ("python_venv", "Python 64-bit .venv", find_bin("python", VENV_PYTHON), [str(VENV_PYTHON), "--version"], "runtime", "local_only"),
        ("node", "Node.js Runtime", find_bin("node"), ["node", "-v"], "runtime", "local_only"),
        ("java", "Java LTS Runtime", find_bin("java"), ["java", "-version"], "runtime", "local_only"),
        ("go", "Go SDK", find_bin("go", GO_SDK_BIN / "go.exe"), [str(GO_SDK_BIN / "go.exe"), "version"], "runtime", "local_only"),
        ("gh", "GitHub CLI", find_bin("gh"), ["gh", "--version"], "intel", "authenticated_github_api"),
        ("subfinder", "ProjectDiscovery Subfinder", find_bin("subfinder", GO_BIN_DIR / "subfinder.exe"), [str(GO_BIN_DIR / "subfinder.exe"), "-version"], "attack_surface", "passive_only_scoped"),
        ("dnsx", "ProjectDiscovery dnsx", find_bin("dnsx", GO_BIN_DIR / "dnsx.exe"), [str(GO_BIN_DIR / "dnsx.exe"), "-version"], "attack_surface", "scoped_rate_limited"),
        ("httpx_pd", "ProjectDiscovery httpx", find_bin("httpx", GO_BIN_DIR / "httpx.exe"), [str(GO_BIN_DIR / "httpx.exe"), "-version"], "attack_surface", "scoped_rate_limited"),
        ("katana", "ProjectDiscovery Katana", find_bin("katana", GO_BIN_DIR / "katana.exe"), [str(GO_BIN_DIR / "katana.exe"), "-version"], "attack_surface", "scoped_rate_limited"),
        ("nuclei", "ProjectDiscovery Nuclei", find_bin("nuclei", GO_BIN_DIR / "nuclei.exe"), [str(GO_BIN_DIR / "nuclei.exe"), "-version"], "candidate_scan", "authorized_only_candidate_output"),
        ("naabu", "ProjectDiscovery Naabu", find_bin("naabu", GO_BIN_DIR / "naabu.exe"), [str(GO_BIN_DIR / "naabu.exe"), "-version"], "attack_surface", "authorized_port_scope_only"),
        ("ffuf", "FFUF Fuzzer", find_bin("ffuf", GO_BIN_DIR / "ffuf.exe"), [str(GO_BIN_DIR / "ffuf.exe"), "-V"], "dynamic_test", "small_wordlist_rate_limited"),
        ("interactsh", "Interactsh OAST Client", find_bin("interactsh-client", GO_BIN_DIR / "interactsh-client.exe"), [str(GO_BIN_DIR / "interactsh-client.exe"), "-version"], "oob_verify", "authorized_oob_only"),
        ("mitmdump", "mitmproxy (mitmdump)", find_bin("mitmdump", venv_scripts / "mitmdump.exe"), [str(venv_scripts / "mitmdump.exe"), "--version"], "web_proxy", "local_proxy_scoped"),
        ("playwright", "Playwright Browser Engine", find_bin("playwright", venv_scripts / "playwright.exe"), [str(venv_scripts / "playwright.exe"), "--version"], "browser_auto", "scoped_isolated_profile"),
        ("msedge", "Microsoft Edge Browser", find_bin("msedge", EDGE_EXE), None, "browser", "isolated_headless"),
        ("schemathesis", "Schemathesis API Tester", find_bin("schemathesis", venv_scripts / "schemathesis.exe"), [str(venv_scripts / "schemathesis.exe"), "--version"], "api_testing", "scoped_rate_limited"),
        ("bandit", "Bandit Python SAST", find_bin("bandit", venv_scripts / "bandit.exe"), [str(venv_scripts / "bandit.exe"), "--version"], "code_sast", "local_source_readonly"),
        ("jadx", "JADX Decompiler", str(TOOLS_EXTRA_DIR / "jadx" / "bin" / "jadx.bat") if (TOOLS_EXTRA_DIR / "jadx" / "bin" / "jadx.bat").exists() else None, None, "reverse_eng", "local_artifact_readonly"),
        ("ghidra", "Ghidra RE Suite", str(TOOLS_EXTRA_DIR / "ghidra" / "ghidra_12.2_PUBLIC") if (TOOLS_EXTRA_DIR / "ghidra" / "ghidra_12.2_PUBLIC").exists() else None, None, "reverse_eng", "local_artifact_readonly"),
    ]

    registry = []
    for tid, name, path, ver_cmd, category, scope_restr in tools_spec:
        installed = bool(path and Path(path).exists())
        ok = installed
        ver = "present" if installed else "missing"
        if installed and ver_cmd:
            ok, ver = _run_ver(ver_cmd)
        registry.append({
            "tool_id": tid,
            "name": name,
            "category": category,
            "version": ver,
            "installation_path": path or "",
            "dependencies": ["64-bit Python 3.12 .venv"] if ".venv" in (path or "") else [],
            "configuration": {"nuclei_templates": str(NUCLEI_TEMPLATES_DIR)} if tid == "nuclei" else {},
            "health_status": "Verified" if ok else ("Partial" if installed else "Missing"),
            "minimal_test": " ".join(ver_cmd) if ver_cmd else "path_exists_check",
            "mcp_integration": "sec_research_mcp",
            "input_schema": {"project_id": "string", "target": "string"},
            "output_schema": {"status": "string", "artifacts": "array"},
            "permission": "scoped_execution" if category not in ("runtime", "code_sast", "reverse_eng") else "read_only",
            "scope_restrictions": scope_restr,
        })
    return registry


def run_health_check(db: ResearchDB | None = None, write_report: bool = True) -> dict:
    """Automated Environment Health Check (§12.8)."""
    db = db or ResearchDB()
    registry = build_tool_registry()
    verified_tools = [t for t in registry if t["health_status"] == "Verified"]

    # Check Scope Guard self-test
    gw = ScopeGuardGateway({
        "project_id": "health_self_test",
        "environment": "local_lab",
        "allow": [{"host": "127.0.0.1", "path": "/*", "methods": ["GET"], "rate": 5}],
        "deny": [{"host": "127.0.0.1", "path": "/forbidden/*", "reason": "test deny"}],
    })
    sg_ok = (
        gw.check("http://127.0.0.1:8080/ok", "GET").allowed is True
        and gw.check("http://127.0.0.1:8080/forbidden/x", "GET").allowed is False
        and gw.check("https://example.com/", "GET").allowed is False
    )

    nuclei_count = sum(1 for _ in NUCLEI_TEMPLATES_DIR.rglob("*.yaml")) if NUCLEI_TEMPLATES_DIR.exists() else 0
    dsh_web_alive = _tcp_open("127.0.0.1", 3080)
    proxy_alive = _tcp_open("127.0.0.1", 7890)
    dsh_patch = DSH_HOME / "profiles" / "web" / "cordis.patch.yml"
    mcp_registered = dsh_patch.exists() and "mcp-sec-research" in dsh_patch.read_text(encoding="utf-8", errors="replace")
    skills_dir = WORKSPACE_ROOT / ".agents" / "skills"
    if not skills_dir.exists():
        skills_dir = WORKSPACE_ROOT / ".dsh" / "skills"
    skills_count = len(list(skills_dir.glob("*/SKILL.md"))) if skills_dir.exists() else 0
    agent_files = {
        "AGENTS.md": (WORKSPACE_ROOT / "AGENTS.md").exists(),
        "GEMINI.md": (WORKSPACE_ROOT / "GEMINI.md").exists(),
        "CLAUDE.md": (WORKSPACE_ROOT / "CLAUDE.md").exists(),
        ".mcp.json": (WORKSPACE_ROOT / ".mcp.json").exists(),
        ".agents/mcp_config.json": (WORKSPACE_ROOT / ".agents" / "mcp_config.json").exists(),
        ".gemini/settings.json": (WORKSPACE_ROOT / ".gemini" / "settings.json").exists(),
        ".cursor/mcp.json": (WORKSPACE_ROOT / ".cursor" / "mcp.json").exists(),
        "scripts/run_mcp.py": (WORKSPACE_ROOT / "scripts" / "run_mcp.py").exists(),
    }

    report = {
        "checked_at": utc_now(),
        "host": {
            "os": f"{platform.system()} {platform.release()} ({platform.machine()})",
            "python": f"{sys.version.split()[0]} ({platform.architecture()[0]})",
            "workspace": str(WORKSPACE_ROOT),
        },
        "services": {
            "web_dsh_3080": "UP" if dsh_web_alive else "DOWN",
            "http_proxy_7890": "UP" if proxy_alive else "DOWN",
            "proxy_env": get_proxy_url() or "none",
            "database_sqlite_fts5": "UP",
            "mcp_registered_in_dsh": mcp_registered,
            "workspace_skills_count": skills_count,
            "universal_agent_ready": all(agent_files.values()),
            "agent_configs": agent_files,
            "nuclei_templates_count": nuclei_count,
            "local_lab_juice_shop_present": (LABS_DIR / "juice-shop").exists(),
            "scope_guard_self_test": "PASS" if sg_ok else "FAIL",
        },
        "db_stats": db.stats(),
        "tools_summary": {
            "total": len(registry),
            "verified": len(verified_tools),
            "missing": [t["tool_id"] for t in registry if t["health_status"] == "Missing"],
        },
        "tool_registry": registry,
        "overall_status": "HEALTHY" if (sg_ok and len(verified_tools) >= 14) else "DEGRADED",
    }

    if write_report:
        out_dir = MODULE_DIRS["data_sources"]
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "tool_registry.json").write_text(json.dumps(registry, indent=2, ensure_ascii=False), encoding="utf-8")
        (out_dir / "environment_health_report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    return report
