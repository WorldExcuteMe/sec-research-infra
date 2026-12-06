"""Central configuration, directory layout, proxy detection, and budget settings."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

WORKSPACE_ROOT = Path(__file__).resolve().parent.parent
INTEL_ROOT = WORKSPACE_ROOT / "security_intelligence"
DB_DIR = INTEL_ROOT / "db"
DB_PATH = DB_DIR / "research.db"
MIGRATIONS_DIR = DB_DIR / "migrations"
BACKUPS_DIR = DB_DIR / "backups"

MODULE_DIRS = {
    "vulnerability_records": INTEL_ROOT / "01_vulnerability_records",
    "academic_research": INTEL_ROOT / "02_academic_research",
    "patch_intelligence": INTEL_ROOT / "03_patch_intelligence",
    "security_paradigms": INTEL_ROOT / "04_security_paradigms",
    "architecture_knowledge": INTEL_ROOT / "05_architecture_knowledge",
    "vulnerability_patterns": INTEL_ROOT / "06_vulnerability_patterns",
    "research_methods": INTEL_ROOT / "07_research_methods",
    "research_memory": INTEL_ROOT / "08_research_memory",
    "experiment_records": INTEL_ROOT / "09_experiment_records",
    "failed_cases": INTEL_ROOT / "10_failed_cases",
    "evidence_records": INTEL_ROOT / "11_evidence_records",
    "knowledge_relations": INTEL_ROOT / "12_knowledge_relations",
    "data_sources": INTEL_ROOT / "13_data_sources",
    "sync_logs": INTEL_ROOT / "14_sync_logs",
    "benchmark_records": INTEL_ROOT / "15_benchmark_records",
}

import sys as _sys

DSH_HOME = Path(os.environ.get("DSH_HOME", Path.home() / ".dsh"))
GO_BIN_DIR = Path(os.environ.get("GOBIN", Path.home() / "go" / "bin"))
GO_SDK_BIN = Path.home() / "go-sdk" / "go" / "bin"
NUCLEI_TEMPLATES_DIR = Path.home() / "nuclei-templates"
TOOLS_EXTRA_DIR = Path.home() / "Tools"
LABS_DIR = Path.home() / "labs"
EDGE_EXE = Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe")

def resolve_venv_python() -> Path:
    for cand in (
        WORKSPACE_ROOT / ".venv" / "Scripts" / "python.exe",
        WORKSPACE_ROOT / ".venv" / "bin" / "python",
        WORKSPACE_ROOT / ".venv" / "bin" / "python3",
    ):
        if cand.exists():
            return cand
    return Path(_sys.executable)

VENV_PYTHON = resolve_venv_python()

UNIVERSAL_SKILLS_DIRS = (
    WORKSPACE_ROOT / ".agents" / "skills",
    WORKSPACE_ROOT / ".gemini" / "skills",
    WORKSPACE_ROOT / ".claude" / "skills",
    WORKSPACE_ROOT / ".dsh" / "skills",
)


@dataclass(frozen=True)
class BudgetConfig:
    max_requests_per_hypothesis: int = 15
    max_time_seconds_per_hypothesis: int = 1200
    max_llm_tokens_per_task: int = 200_000
    max_concurrency: int = 3
    default_rps: float = 3.0


def ensure_layout() -> dict[str, Path]:
    """Create the 15 security_intelligence module directories and DB folders."""
    for d in (INTEL_ROOT, DB_DIR, MIGRATIONS_DIR, BACKUPS_DIR, *MODULE_DIRS.values()):
        d.mkdir(parents=True, exist_ok=True)
    return MODULE_DIRS


def get_proxy_url() -> str | None:
    return os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY") or None


def get_nvd_api_key() -> str | None:
    return os.environ.get("NVD_API_KEY") or None
