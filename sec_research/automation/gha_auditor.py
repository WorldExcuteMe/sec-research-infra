"""GitHub Actions CI/CD Security Auditor (v2.3, inspired by woodruffw/zizmor).

Performs real YAML-parsed static auditing of `.github/workflows/*.yml|*.yaml`
to uncover high-signal supply-chain and CI/CD trust-boundary vulnerabilities:
  - GHA-001: pull_request_target + untrusted PR head checkout (RCE with repo secrets)
  - GHA-002: Untrusted github.event.* expression injection inside `run:` shell scripts (CWE-78/94)
  - GHA-003: Privileged workflow_run downloading artifacts and executing untrusted scripts
  - GHA-004: Overly broad `permissions: write-all` or implicit write permissions on privileged triggers
  - GHA-005: Unpinned third-party actions (`@main` / `@vN`) on privileged triggers
  - GHA-006: `actions/checkout` without `persist-credentials: false` paired with artifact upload (artipacked)
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

from sec_research.automation.lifecycle import compute_symbol_fingerprint

# Expressions controllable by an untrusted external PR/issue author
UNTRUSTED_EXPR_RE = re.compile(
    r"\$\{\{\s*github\.event\.(?:"
    r"issue\.(?:title|body)|"
    r"pull_request\.(?:title|body|head\.ref|head\.label|head\.repo\.default_branch)|"
    r"comment\.body|"
    r"review\.body|"
    r"review_comment\.body|"
    r"discussion\.(?:title|body)|"
    r"pages\[\d+\]\.page_name|"
    r"commits\[[^\]]+\]\.(?:message|author\.name|author\.email)|"
    r"head_commit\.(?:message|author\.name|author\.email)|"
    r"workflow_run\.(?:head_branch|head_commit\.message)"
    r")\s*\}\}",
    re.IGNORECASE,
)

UNTRUSTED_CHECKOUT_REF_RE = re.compile(
    r"github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref|refs/pull/",
    re.IGNORECASE,
)

COMMIT_SHA_PIN_RE = re.compile(r"@[0-9a-fA-F]{40}$")
FIRST_PARTY_PREFIXES = ("actions/", "github/", "./")


def _extract_triggers(doc: dict[str, Any]) -> set[str]:
    # PyYAML 1.1 treats bare `on:` as boolean True
    raw_on = doc.get("on")
    if raw_on is None and True in doc:
        raw_on = doc[True]
    if isinstance(raw_on, str):
        return {raw_on}
    if isinstance(raw_on, list):
        return {str(x) for x in raw_on}
    if isinstance(raw_on, dict):
        return {str(k) for k in raw_on.keys()}
    return set()


def _find_line(lines: list[str], needle: str, fallback: int = 1) -> int:
    for idx, ln in enumerate(lines, start=1):
        if needle in ln:
            return idx
    return fallback


class GitHubActionsAuditor:
    """YAML-backed static auditor for `.github/workflows/` supply-chain security seams."""

    def audit(
        self,
        repo_path: str | Path,
        *,
        target_files: list[str] | None = None,
        repo_name: str | None = None,
    ) -> dict[str, Any]:
        root = Path(repo_path).resolve()
        wf_dir = root / ".github" / "workflows"
        effective_repo = (repo_name or root.name).lower()

        if not wf_dir.exists():
            return {
                "repo": effective_repo,
                "workflows_scanned": 0,
                "finding_count": 0,
                "findings": [],
            }

        target_set = (
            {str(Path(f)).replace("\\", "/").lstrip("./") for f in target_files}
            if target_files
            else None
        )

        wf_files = sorted([*wf_dir.glob("*.yml"), *wf_dir.glob("*.yaml")])
        findings: list[dict[str, Any]] = []
        scanned = 0
        parse_errors: list[dict[str, str]] = []

        for wf in wf_files:
            rel_path = wf.relative_to(root).as_posix()
            if target_set is not None and rel_path not in target_set:
                continue
            scanned += 1
            raw_text = wf.read_text(encoding="utf-8", errors="replace")
            lines = raw_text.splitlines()
            try:
                doc = yaml.safe_load(raw_text)
            except Exception as exc:
                parse_errors.append({"file": rel_path, "error": str(exc)[:200]})
                continue
            if not isinstance(doc, dict):
                continue

            triggers = _extract_triggers(doc)
            is_prt = "pull_request_target" in triggers
            is_wfr = "workflow_run" in triggers
            is_privileged_trigger = bool(triggers & {"pull_request_target", "workflow_run", "release"})
            top_perms = doc.get("permissions")

            # GHA-004: Top-level write-all or missing least-privilege permissions on privileged triggers
            if top_perms == "write-all":
                findings.append(
                    self._make_finding(
                        repo=effective_repo,
                        rel_path=rel_path,
                        symbol="workflow:permissions",
                        rule_id="GHA-004",
                        severity="high" if is_privileged_trigger else "medium",
                        line=_find_line(lines, "write-all"),
                        title="Workflow grants `permissions: write-all`",
                        message=f"{rel_path} sets top-level `permissions: write-all` (triggers: {sorted(triggers)}).",
                        cwe_ids=["CWE-269", "CWE-250"],
                        recommendation="Restrict top-level `permissions` to `{ contents: read }` and grant minimal per-job permissions.",
                    )
                )
            elif is_privileged_trigger and top_perms is None:
                jobs_dict = doc.get("jobs") if isinstance(doc.get("jobs"), dict) else {}
                any_job_unscoped = any(
                    isinstance(j, dict) and j.get("permissions") is None for j in jobs_dict.values()
                )
                if any_job_unscoped:
                    findings.append(
                        self._make_finding(
                            repo=effective_repo,
                            rel_path=rel_path,
                            symbol="workflow:implicit_permissions",
                            rule_id="GHA-004",
                            severity="medium",
                            line=_find_line(lines, "pull_request_target" if is_prt else "workflow_run"),
                            title="Privileged workflow omits explicit `permissions:` block",
                            message=f"{rel_path} uses privileged trigger {sorted(triggers & {'pull_request_target','workflow_run','release'})} without pinning least-privilege `permissions`.",
                            cwe_ids=["CWE-250"],
                            recommendation="Declare explicit top-level `permissions: {}` or `{ contents: read }`.",
                        )
                    )

            jobs = doc.get("jobs")
            if not isinstance(jobs, dict):
                continue

            for job_id, job in jobs.items():
                if not isinstance(job, dict):
                    continue
                steps = job.get("steps")
                if not isinstance(steps, list):
                    continue

                job_has_checkout_with_creds = False
                job_uploads_artifact = False
                job_downloads_artifact = False
                job_has_run_after_download = False

                for step_idx, step in enumerate(steps):
                    if not isinstance(step, dict):
                        continue
                    uses = str(step.get("uses") or "")
                    with_cfg = step.get("with") if isinstance(step.get("with"), dict) else {}
                    run_cmd = step.get("run")
                    step_name = str(step.get("name") or f"step_{step_idx}")

                    # GHA-001: pull_request_target + untrusted PR head checkout
                    if is_prt and uses.startswith("actions/checkout"):
                        ref_val = str(with_cfg.get("ref") or "")
                        if UNTRUSTED_CHECKOUT_REF_RE.search(ref_val):
                            findings.append(
                                self._make_finding(
                                    repo=effective_repo,
                                    rel_path=rel_path,
                                    symbol=f"job:{job_id}::{step_name}",
                                    rule_id="GHA-001",
                                    severity="critical",
                                    line=_find_line(lines, ref_val.strip()[:40]),
                                    title="pull_request_target checks out untrusted PR head ref",
                                    message=(
                                        f"Job `{job_id}` in {rel_path} runs under `pull_request_target` and checks out "
                                        f"untrusted ref `{ref_val}`, allowing untrusted fork code execution in privileged context."
                                    ),
                                    cwe_ids=["CWE-829", "CWE-94"],
                                    recommendation="Avoid checking out untrusted PR code under `pull_request_target`, or split untrusted build into `pull_request` + safe artifact processing.",
                                )
                            )

                    # Track checkout persist-credentials vs upload-artifact (GHA-006 / artipacked)
                    if uses.startswith("actions/checkout"):
                        persist = with_cfg.get("persist-credentials")
                        if persist is not False and str(persist).lower() != "false":
                            job_has_checkout_with_creds = True
                    if uses.startswith("actions/upload-artifact"):
                        job_uploads_artifact = True
                    if uses.startswith("actions/download-artifact") or (
                        isinstance(run_cmd, str) and "gh run download" in run_cmd
                    ):
                        job_downloads_artifact = True

                    # GHA-002: Untrusted github.event.* interpolation directly in `run:`
                    if isinstance(run_cmd, str):
                        if job_downloads_artifact:
                            job_has_run_after_download = True
                        matches = UNTRUSTED_EXPR_RE.findall(run_cmd)
                        if matches:
                            first_match = matches[0]
                            findings.append(
                                self._make_finding(
                                    repo=effective_repo,
                                    rel_path=rel_path,
                                    symbol=f"job:{job_id}::{step_name}",
                                    rule_id="GHA-002",
                                    severity="high",
                                    line=_find_line(lines, first_match),
                                    title="Untrusted GitHub event expression interpolated in `run:` shell script",
                                    message=(
                                        f"Job `{job_id}` step `{step_name}` in {rel_path} interpolates `{first_match}` "
                                        f"directly into a shell script, creating a command injection risk."
                                    ),
                                    cwe_ids=["CWE-78", "CWE-94"],
                                    recommendation="Pass untrusted expressions through an intermediate `env:` variable and double-quote it in shell.",
                                )
                            )

                    # GHA-005: Unpinned third-party action on privileged trigger
                    if is_privileged_trigger and uses and not uses.startswith(FIRST_PARTY_PREFIXES):
                        if "@" in uses and not COMMIT_SHA_PIN_RE.search(uses):
                            findings.append(
                                self._make_finding(
                                    repo=effective_repo,
                                    rel_path=rel_path,
                                    symbol=f"job:{job_id}::{uses.split('@')[0]}",
                                    rule_id="GHA-005",
                                    severity="medium",
                                    line=_find_line(lines, uses),
                                    title="Unpinned third-party GitHub Action on privileged workflow trigger",
                                    message=f"Job `{job_id}` in {rel_path} uses mutable ref `{uses}` under privileged trigger.",
                                    cwe_ids=["CWE-829"],
                                    recommendation="Pin third-party actions to an immutable 40-character commit SHA.",
                                )
                            )

                # GHA-003: workflow_run downloading artifacts + running shell commands
                if is_wfr and job_downloads_artifact and job_has_run_after_download:
                    findings.append(
                        self._make_finding(
                            repo=effective_repo,
                            rel_path=rel_path,
                            symbol=f"job:{job_id}::workflow_run_artifact",
                            rule_id="GHA-003",
                            severity="high",
                            line=_find_line(lines, "download-artifact"),
                            title="Privileged `workflow_run` downloads artifacts and executes shell steps",
                            message=(
                                f"Job `{job_id}` in {rel_path} runs under `workflow_run`, downloads untrusted artifacts, "
                                f"and executes subsequent shell steps; verify artifacts are never executed or evaluated unsafely."
                            ),
                            cwe_ids=["CWE-829", "CWE-494"],
                            recommendation="Treat downloaded artifacts as untrusted data, extract into an isolated temp dir, and validate strictly before parsing.",
                        )
                    )

                # GHA-006: artipacked risk
                if job_has_checkout_with_creds and job_uploads_artifact:
                    findings.append(
                        self._make_finding(
                            repo=effective_repo,
                            rel_path=rel_path,
                            symbol=f"job:{job_id}::artipacked",
                            rule_id="GHA-006",
                            severity="medium",
                            line=_find_line(lines, "actions/checkout"),
                            title="Checkout persists git credentials in job that uploads artifacts (`artipacked`)",
                            message=(
                                f"Job `{job_id}` in {rel_path} runs `actions/checkout` with default `persist-credentials: true` "
                                f"and uploads artifacts; if `.git/` is included in the artifact path, GITHUB_TOKEN may leak."
                            ),
                            cwe_ids=["CWE-522", "CWE-200"],
                            recommendation="Set `persist-credentials: false` on `actions/checkout` unless pushing commits.",
                        )
                    )

        sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        findings.sort(key=lambda x: (sev_order.get(x["severity"], 9), x["rel_path"], x["line"]))
        return {
            "repo": effective_repo,
            "workflows_scanned": scanned,
            "finding_count": len(findings),
            "parse_errors": parse_errors,
            "findings": findings,
        }

    @staticmethod
    def _make_finding(
        *,
        repo: str,
        rel_path: str,
        symbol: str,
        rule_id: str,
        severity: str,
        line: int,
        title: str,
        message: str,
        cwe_ids: list[str],
        recommendation: str,
    ) -> dict[str, Any]:
        return {
            "source_tool": "github_actions_auditor",
            "rule_id": rule_id,
            "severity": severity,
            "rel_path": rel_path,
            "line": line,
            "symbol": symbol,
            "title": title,
            "message": message,
            "cwe_ids": cwe_ids,
            "recommendation": recommendation,
            "fingerprint": compute_symbol_fingerprint(repo, rel_path, symbol, rule_id),
        }
