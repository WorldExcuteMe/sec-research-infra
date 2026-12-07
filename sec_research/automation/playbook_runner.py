"""Declarative YAML Audit Playbook & Differential Pipeline Runner (v2.3).

Inspired by Nuclei (declarative YAML playbooks), Shannon/PentAGI (composable DAG stages),
GitHub differential changed-only scanning, and DefectDojo (automatic Reimport & SARIF export).
"""
from __future__ import annotations

import json
import subprocess
import uuid
from pathlib import Path
from typing import Any

import yaml

from sec_research.automation.advisory_exporter import export_sarif
from sec_research.automation.gha_auditor import GitHubActionsAuditor
from sec_research.automation.lifecycle import SymbolFingerprintRegistry, compute_symbol_fingerprint
from sec_research.config import WORKSPACE_ROOT
from sec_research.execution.ast_guard_matrix import ASTGuardMatrixAnalyzer
from sec_research.execution.seam_miner import PatchSiblingExpander, SpecInvariantAuditor
from sec_research.frontier.fresh_pr_scanner import FreshPRZeroDayDeltaScanner
from sec_research.storage.db import ResearchDB, utc_now

DEFAULT_PLAYBOOK_PATH = WORKSPACE_ROOT / "playbooks" / "execution_first_v23.yaml"

BUILTIN_DEFAULT_PLAYBOOK: dict[str, Any] = {
    "name": "execution-first-v23",
    "version": "2.3.0",
    "description": "Differential Execution-First OSS audit: Fresh PRs -> Patch Siblings -> AST Guard Matrix -> Spec Invariants -> GitHub Actions -> Reimport & SARIF 2.1.0",
    "stages": [
        {"id": "fresh_prs", "enabled": True, "since_days": 14, "limit": 25, "min_score": 2.0},
        {"id": "patch_siblings", "enabled": True, "since_days": 14, "max_commits": 5},
        {"id": "ast_guard_matrix", "enabled": True, "top_outliers": 35, "min_peer_group_size": 3},
        {"id": "spec_invariants", "enabled": True, "top_leads": 30},
        {"id": "github_actions", "enabled": True},
    ],
    "reimport": {"enabled": True, "close_missing": False},
    "sarif": {"enabled": True},
}


def _git_head_sha(repo: Path) -> str:
    if not (repo / ".git").exists():
        return ""
    try:
        return subprocess.check_output(
            ["git", "-C", str(repo), "rev-parse", "--short", "HEAD"],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
    except Exception:
        return ""


def _git_changed_files(repo: Path, *, base_ref: str | None = None, since_days: int = 14) -> list[str]:
    if not (repo / ".git").exists():
        return []
    try:
        if base_ref:
            out = subprocess.check_output(
                ["git", "-C", str(repo), "diff", "--name-only", f"{base_ref}...HEAD"],
                text=True,
                stderr=subprocess.DEVNULL,
            )
            return sorted({ln.strip().replace("\\", "/") for ln in out.splitlines() if ln.strip()})
        out = subprocess.check_output(
            ["git", "-C", str(repo), "log", f"--since={since_days}.days", "--name-only", "--pretty=format:"],
            text=True,
            stderr=subprocess.DEVNULL,
        )
        return sorted({ln.strip().replace("\\", "/") for ln in out.splitlines() if ln.strip()})
    except Exception:
        return []


def load_playbook(playbook_path: str | Path | None = None) -> dict[str, Any]:
    if playbook_path is None:
        if DEFAULT_PLAYBOOK_PATH.exists():
            return yaml.safe_load(DEFAULT_PLAYBOOK_PATH.read_text(encoding="utf-8")) or dict(BUILTIN_DEFAULT_PLAYBOOK)
        return dict(BUILTIN_DEFAULT_PLAYBOOK)
    p = Path(playbook_path)
    if not p.exists():
        raise FileNotFoundError(f"Playbook file not found: {p}")
    doc = yaml.safe_load(p.read_text(encoding="utf-8"))
    if not isinstance(doc, dict) or not isinstance(doc.get("stages"), list):
        raise ValueError(f"Invalid playbook YAML structure in {p}: expected mapping with 'stages' list.")
    return doc


class AuditPlaybookRunner:
    """Executes declarative YAML audit playbooks with differential file scoping, Reimport dedupe, and SARIF output."""

    def __init__(self, db: ResearchDB):
        self.db = db
        self.fp_registry = SymbolFingerprintRegistry(db)

    def run(
        self,
        repo_path: str | Path,
        *,
        playbook_path: str | Path | None = None,
        repo_name: str | None = None,
        subpath: str | None = None,
        changed_only: bool = False,
        base_ref: str | None = None,
        since_days: int = 14,
        sarif_output_path: str | Path | None = None,
        close_missing: bool | None = None,
    ) -> dict[str, Any]:
        repo = Path(repo_path).resolve()
        if not repo.exists():
            raise FileNotFoundError(f"Repository path not found: {repo}")

        pb = load_playbook(playbook_path)
        pb_name = str(pb.get("name") or "custom-playbook")
        eff_repo = (repo_name or repo.name).strip().lower()
        head_sha = _git_head_sha(repo)

        changed_files: list[str] | None = None
        if changed_only:
            changed_files = _git_changed_files(repo, base_ref=base_ref, since_days=since_days)

        stage_results: dict[str, Any] = {}
        normalized_findings: list[dict[str, Any]] = []

        for st in pb.get("stages", []):
            if not isinstance(st, dict) or not st.get("enabled", True):
                continue
            sid = str(st.get("id") or "")

            if sid == "fresh_prs":
                if (repo / ".git").exists():
                    res = FreshPRZeroDayDeltaScanner(self.db).scan(
                        str(repo),
                        since_days=int(st.get("since_days", since_days)),
                        limit=int(st.get("limit", 25)),
                        min_score=float(st.get("min_score", 2.0)),
                    )
                else:
                    res = {"candidates": [], "note": "Non-git directory; skipped fresh_prs."}
                stage_results["fresh_prs"] = {
                    "candidate_count": len(res.get("candidates", [])),
                    "top_candidates": res.get("candidates", [])[:10],
                }

            elif sid == "patch_siblings":
                if (repo / ".git").exists():
                    res = PatchSiblingExpander().expand_fresh_security_commits(
                        repo,
                        since_days=int(st.get("since_days", since_days)),
                        max_commits=int(st.get("max_commits", 5)),
                    )
                else:
                    res = {"expansions": [], "note": "Non-git directory; skipped patch_siblings."}
                expansions = res.get("expansions", [])
                stage_results["patch_siblings"] = {
                    "commits_expanded": len(expansions),
                    "expansions": expansions[:5],
                }
                for exp in expansions:
                    csha = exp.get("commit_sha", "commit")
                    for lead in exp.get("sibling_leads", []):
                        rel = str(lead.get("sibling_file") or "")
                        if changed_files is not None and rel not in changed_files:
                            continue
                        line = (lead.get("anchor_lines") or [1])[0]
                        missing = ", ".join(lead.get("missing_patch_guards", [])[:4])
                        rule_id = f"SIBLING-{csha[:8]}"
                        sym = rel
                        normalized_findings.append(
                            {
                                "source_tool": "patch_sibling_expander",
                                "rule_id": rule_id,
                                "severity": "high" if lead.get("gap_score", 0) >= 7.0 else "medium",
                                "rel_path": rel,
                                "line": line,
                                "symbol": sym,
                                "title": f"Untouched sibling missing patch guards from {csha[:8]}",
                                "message": f"{rel} shares surface anchors with security commit {csha[:8]} but lacks [{missing}].",
                                "cwe_ids": ["CWE-863"],
                                "fingerprint": compute_symbol_fingerprint(eff_repo, rel, sym, rule_id),
                            }
                        )

            elif sid == "ast_guard_matrix":
                res = ASTGuardMatrixAnalyzer().analyze(
                    repo,
                    subpath=subpath or st.get("subpath"),
                    languages=st.get("languages"),
                    min_peer_group_size=int(st.get("min_peer_group_size", 3)),
                    top_outliers=int(st.get("top_outliers", 35)),
                )
                stage_results["ast_guard_matrix"] = {
                    "handlers_analyzed": res.get("handlers_analyzed", 0),
                    "peer_groups_analyzed": res.get("peer_groups_analyzed", 0),
                    "outlier_count": res.get("outlier_count", 0),
                    "anti_guard_count": res.get("anti_guard_count", 0),
                }
                for o in res.get("top_outliers", []):
                    rel = str(o.get("file") or "").replace("\\", "/")
                    if changed_files is not None and rel not in changed_files:
                        continue
                    handler = str(o.get("handler") or "handler")
                    missing_g = [m.get("guard", "") for m in o.get("missing_guards", [])[:3]]
                    rule_id = f"AST-GUARD-OUTLIER:{missing_g[0] if missing_g else 'PARITY'}"
                    normalized_findings.append(
                        {
                            "source_tool": "ast_guard_matrix",
                            "rule_id": rule_id,
                            "severity": "high" if float(o.get("outlier_score", 0)) >= 1.5 else "medium",
                            "rel_path": rel,
                            "line": int(o.get("line") or 1),
                            "symbol": handler,
                            "title": f"AST guard outlier in `{handler}` missing {', '.join(missing_g)}",
                            "message": f"Handler `{handler}` ({rel}:{o.get('line')}) lacks peer-group guards {missing_g} enforced by {o.get('enforcing_peers', [])[:3]}.",
                            "cwe_ids": ["CWE-862"],
                            "fingerprint": compute_symbol_fingerprint(eff_repo, rel, handler, rule_id),
                        }
                    )
                for ag in res.get("anti_guard_findings", []):
                    rel = str(ag.get("file") or "").replace("\\", "/")
                    if changed_files is not None and rel not in changed_files:
                        continue
                    handler = str(ag.get("handler") or "handler")
                    rule_id = f"AST-ANTIGUARD:{ag.get('anti_guard', 'UNKNOWN')}"
                    normalized_findings.append(
                        {
                            "source_tool": "ast_guard_matrix",
                            "rule_id": rule_id,
                            "severity": "high" if ag.get("anti_guard") == "fail_open_except" else "medium",
                            "rel_path": rel,
                            "line": int(ag.get("line") or 1),
                            "symbol": handler,
                            "title": f"Anti-guard `{ag.get('anti_guard')}` in `{handler}`",
                            "message": str(ag.get("reason") or ""),
                            "cwe_ids": ["CWE-863"],
                            "fingerprint": compute_symbol_fingerprint(eff_repo, rel, handler, rule_id),
                        }
                    )

            elif sid == "spec_invariants":
                res = SpecInvariantAuditor().audit(
                    repo,
                    suites=st.get("suites"),
                    subpath=subpath or st.get("subpath"),
                    target_files=changed_files,
                    top_leads=int(st.get("top_leads", 30)),
                )
                stage_results["spec_invariants"] = {
                    "files_scanned": res.get("files_scanned", 0),
                    "seam_lead_count": res.get("seam_lead_count", 0),
                }
                for lead in res.get("top_leads", []):
                    rel = str(lead.get("file") or "").replace("\\", "/")
                    rule_id = str(lead.get("invariant_id") or "SPEC-INV")
                    line = (lead.get("anchor_lines") or [1])[0]
                    normalized_findings.append(
                        {
                            "source_tool": "spec_invariant_auditor",
                            "rule_id": rule_id,
                            "severity": "high" if float(lead.get("risk_score", 0)) >= 2.5 else "medium",
                            "rel_path": rel,
                            "line": line,
                            "symbol": f"{rel}::{rule_id}",
                            "title": f"{lead.get('spec', 'Spec')} invariant gap ({rule_id})",
                            "message": str(lead.get("audit_question") or ""),
                            "cwe_ids": ["CWE-345"],
                            "fingerprint": compute_symbol_fingerprint(eff_repo, rel, f"{rel}::{rule_id}", rule_id),
                        }
                    )

            elif sid == "github_actions":
                res = GitHubActionsAuditor().audit(repo, target_files=changed_files, repo_name=eff_repo)
                stage_results["github_actions"] = {
                    "workflows_scanned": res.get("workflows_scanned", 0),
                    "finding_count": res.get("finding_count", 0),
                }
                normalized_findings.extend(res.get("findings", []))

        # Reimport into SymbolFingerprintRegistry (grouped by source_tool)
        reimport_cfg = pb.get("reimport") if isinstance(pb.get("reimport"), dict) else {}
        do_reimport = bool(reimport_cfg.get("enabled", True))
        eff_close_missing = (
            close_missing
            if close_missing is not None
            else bool(reimport_cfg.get("close_missing", False)) and not changed_only
        )

        reimport_summary: dict[str, Any] = {}
        actionable_findings: list[dict[str, Any]] = []
        suppressed_count = 0

        if do_reimport:
            by_tool: dict[str, list[dict[str, Any]]] = {}
            for item in normalized_findings:
                by_tool.setdefault(str(item.get("source_tool") or "playbook"), []).append(item)
            for tool, items in by_tool.items():
                rep = self.fp_registry.reimport_findings(
                    repo=eff_repo,
                    findings=items,
                    source_tool=tool,
                    commit=head_sha,
                    close_missing=eff_close_missing,
                )
                reimport_summary[tool] = rep["counts"]
                actionable_findings.extend(rep["actionable"])
                suppressed_count += rep["counts"]["suppressed_falsified"]
        else:
            actionable_findings = normalized_findings

        sarif_cfg = pb.get("sarif") if isinstance(pb.get("sarif"), dict) else {}
        sarif_info: dict[str, Any] = {"exported": False}
        if sarif_cfg.get("enabled", True) or sarif_output_path is not None:
            sarif_res = export_sarif(
                actionable_findings,
                tool_name=f"sec-research-infra/{pb_name}",
                output_path=sarif_output_path,
            )
            sarif_info = {
                "exported": True,
                "rule_count": sarif_res["rule_count"],
                "result_count": sarif_res["result_count"],
                "output_path": sarif_res["output_path"],
            }

        run_id = f"run-{uuid.uuid4().hex[:12]}"
        summary = {
            "run_id": run_id,
            "playbook": pb_name,
            "repo": eff_repo,
            "commit_sha": head_sha,
            "changed_only": changed_only,
            "changed_files_count": len(changed_files) if changed_files is not None else None,
            "total_raw_findings": len(normalized_findings),
            "actionable_findings_count": len(actionable_findings),
            "suppressed_falsified_count": suppressed_count,
            "stages": stage_results,
            "reimport": reimport_summary,
            "sarif": sarif_info,
        }

        with self.db.tx() as conn:
            conn.execute(
                """INSERT INTO pipeline_runs(
                     run_id, playbook_name, repo_path, repo_name, commit_sha, base_ref,
                     changed_only, summary_json, sarif_path, created_at
                   ) VALUES(?,?,?,?,?,?,?,?,?,?)""",
                (
                    run_id,
                    pb_name,
                    str(repo),
                    eff_repo,
                    head_sha,
                    base_ref or "",
                    1 if changed_only else 0,
                    json.dumps(summary, ensure_ascii=False),
                    str(sarif_info.get("output_path") or ""),
                    utc_now(),
                ),
            )

        return {
            **summary,
            "top_actionable": actionable_findings[:30],
        }
