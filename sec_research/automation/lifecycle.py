"""Location-Drift-Resistant Symbol Fingerprinting, Reimport State Machine, and Disclosure SLA Tracker (v2.3).

Inspired by DefectDojo's hash_code deduplication, reimport lifecycle state machine
(New / Active / Mitigated / Reopened / Suppressed), and enterprise SLA tracking,
adapted for active 0-day research and coordinated responsible disclosure.
"""
from __future__ import annotations

import hashlib
import json
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from sec_research.automation.advisory_exporter import calculate_cvss31
from sec_research.storage.db import ResearchDB, utc_now


def compute_symbol_fingerprint(
    repo: str,
    rel_path: str,
    symbol: str,
    rule_id: str,
) -> str:
    """Compute a deterministic SHA-256 fingerprint anchored on AST symbol rather than volatile line numbers."""
    norm_repo = repo.strip().lower()
    norm_path = rel_path.strip().replace("\\", "/").lstrip("./")
    norm_sym = symbol.strip()
    norm_rule = rule_id.strip().upper()
    canonical = f"v1|{norm_repo}|{norm_path}|{norm_sym}|{norm_rule}"
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:24]


class SymbolFingerprintRegistry:
    """Tracks AST/seam fingerprints across scans, suppresses falsified_safe items, and detects regressions."""

    VALID_STATUSES = frozenset(
        {"active", "falsified_safe", "duplicate", "mitigated", "reopened", "risk_accepted"}
    )

    def __init__(self, db: ResearchDB):
        self.db = db

    def mark_status(
        self,
        *,
        repo: str,
        rel_path: str,
        symbol: str,
        rule_id: str,
        status: str,
        source_tool: str = "ast_guard_matrix",
        severity: str = "medium",
        title: str = "",
        reason: str = "",
        commit: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if status not in self.VALID_STATUSES:
            raise ValueError(f"Invalid fingerprint status: {status!r}")
        fp = compute_symbol_fingerprint(repo, rel_path, symbol, rule_id)
        now = utc_now()
        with self.db.tx() as conn:
            existing = conn.execute(
                "SELECT status, first_seen_at FROM seam_fingerprints WHERE fingerprint=?", (fp,)
            ).fetchone()
            prev_status = existing["status"] if existing else None
            first_seen = existing["first_seen_at"] if existing else now
            conn.execute(
                """INSERT INTO seam_fingerprints(
                     fingerprint, repo, rel_path, symbol, rule_id, source_tool,
                     status, severity, title, reason, first_seen_at, last_seen_at, last_commit, metadata_json
                   ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(fingerprint) DO UPDATE SET
                     status=excluded.status,
                     severity=excluded.severity,
                     title=CASE WHEN excluded.title != '' THEN excluded.title ELSE seam_fingerprints.title END,
                     reason=excluded.reason,
                     last_seen_at=excluded.last_seen_at,
                     last_commit=CASE WHEN excluded.last_commit != '' THEN excluded.last_commit ELSE seam_fingerprints.last_commit END,
                     metadata_json=excluded.metadata_json""",
                (
                    fp,
                    repo.strip().lower(),
                    rel_path.strip().replace("\\", "/"),
                    symbol.strip(),
                    rule_id.strip().upper(),
                    source_tool,
                    status,
                    severity,
                    title,
                    reason,
                    first_seen,
                    now,
                    commit,
                    json.dumps(metadata or {}, ensure_ascii=False),
                ),
            )
        return {
            "fingerprint": fp,
            "previous_status": prev_status,
            "status": status,
            "repo": repo.strip().lower(),
            "rel_path": rel_path.strip().replace("\\", "/"),
            "symbol": symbol.strip(),
            "rule_id": rule_id.strip().upper(),
        }

    def reimport_findings(
        self,
        *,
        repo: str,
        findings: list[dict[str, Any]],
        source_tool: str,
        commit: str = "",
        close_missing: bool = False,
    ) -> dict[str, Any]:
        """DefectDojo-style differential reimport using drift-resistant symbol fingerprints.

        Classifies incoming items into:
          - new: never seen before
          - still_active: previously active/reopened and still present
          - reopened: previously mitigated, now reappeared (potential regression / incomplete fix)
          - suppressed_falsified: previously marked falsified_safe / duplicate / risk_accepted
          - mitigated: previously active/reopened for (repo, source_tool) but absent now (when close_missing=True)
        """
        norm_repo = repo.strip().lower()
        now = utc_now()
        seen_fps: set[str] = set()

        new_items: list[dict[str, Any]] = []
        still_active: list[dict[str, Any]] = []
        reopened: list[dict[str, Any]] = []
        suppressed: list[dict[str, Any]] = []
        mitigated: list[dict[str, Any]] = []

        with self.db.tx() as conn:
            existing_rows = {
                r["fingerprint"]: dict(r)
                for r in conn.execute(
                    "SELECT * FROM seam_fingerprints WHERE repo=? AND source_tool=?",
                    (norm_repo, source_tool),
                ).fetchall()
            }

            for item in findings:
                rel_path = str(item.get("rel_path") or item.get("file") or "unknown").replace("\\", "/")
                symbol = str(item.get("symbol") or item.get("handler") or "module")
                rule_id = str(item.get("rule_id") or item.get("cls") or "GENERIC")
                fp = item.get("fingerprint") or compute_symbol_fingerprint(norm_repo, rel_path, symbol, rule_id)
                enriched = dict(item)
                enriched["fingerprint"] = fp
                enriched["rel_path"] = rel_path
                enriched["symbol"] = symbol
                enriched["rule_id"] = rule_id.upper()

                if fp in seen_fps:
                    continue
                seen_fps.add(fp)

                prev = existing_rows.get(fp)
                if prev is None:
                    conn.execute(
                        """INSERT INTO seam_fingerprints(
                             fingerprint, repo, rel_path, symbol, rule_id, source_tool,
                             status, severity, title, reason, first_seen_at, last_seen_at, last_commit, metadata_json
                           ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                        (
                            fp,
                            norm_repo,
                            rel_path,
                            symbol,
                            rule_id.upper(),
                            source_tool,
                            "active",
                            str(item.get("severity") or "medium"),
                            str(item.get("title") or item.get("message") or ""),
                            "",
                            now,
                            now,
                            commit,
                            json.dumps({"line": item.get("line")}, ensure_ascii=False),
                        ),
                    )
                    enriched["lifecycle_delta"] = "new"
                    new_items.append(enriched)
                elif prev["status"] in ("falsified_safe", "duplicate", "risk_accepted"):
                    conn.execute(
                        "UPDATE seam_fingerprints SET last_seen_at=?, last_commit=? WHERE fingerprint=?",
                        (now, commit or prev["last_commit"], fp),
                    )
                    enriched["lifecycle_delta"] = f"suppressed:{prev['status']}"
                    enriched["suppression_reason"] = prev["reason"]
                    suppressed.append(enriched)
                elif prev["status"] == "mitigated":
                    conn.execute(
                        "UPDATE seam_fingerprints SET status='reopened', last_seen_at=?, last_commit=? WHERE fingerprint=?",
                        (now, commit or prev["last_commit"], fp),
                    )
                    enriched["lifecycle_delta"] = "reopened"
                    reopened.append(enriched)
                else:
                    conn.execute(
                        "UPDATE seam_fingerprints SET last_seen_at=?, last_commit=? WHERE fingerprint=?",
                        (now, commit or prev["last_commit"], fp),
                    )
                    enriched["lifecycle_delta"] = "still_active"
                    still_active.append(enriched)

            if close_missing:
                for fp, prev in existing_rows.items():
                    if fp not in seen_fps and prev["status"] in ("active", "reopened"):
                        conn.execute(
                            "UPDATE seam_fingerprints SET status='mitigated', last_seen_at=?, last_commit=? WHERE fingerprint=?",
                            (now, commit or prev["last_commit"], fp),
                        )
                        mitigated.append(
                            {
                                "fingerprint": fp,
                                "rel_path": prev["rel_path"],
                                "symbol": prev["symbol"],
                                "rule_id": prev["rule_id"],
                                "title": prev["title"],
                                "lifecycle_delta": "mitigated",
                            }
                        )

        return {
            "repo": norm_repo,
            "source_tool": source_tool,
            "commit": commit,
            "counts": {
                "input_total": len(findings),
                "unique_seen": len(seen_fps),
                "new": len(new_items),
                "still_active": len(still_active),
                "reopened": len(reopened),
                "suppressed_falsified": len(suppressed),
                "mitigated": len(mitigated),
            },
            "actionable": new_items + reopened + still_active,
            "new": new_items,
            "reopened": reopened,
            "still_active": still_active,
            "suppressed": suppressed,
            "mitigated": mitigated,
        }

    def list_fingerprints(self, *, repo: str | None = None, status: str | None = None) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if repo:
            clauses.append("repo=?")
            params.append(repo.strip().lower())
        if status:
            clauses.append("status=?")
            params.append(status)
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        with self.db.tx() as conn:
            rows = conn.execute(
                f"SELECT * FROM seam_fingerprints {where} ORDER BY last_seen_at DESC", params
            ).fetchall()
        return [dict(r) for r in rows]


class DisclosureTracker:
    """Multi-repo coordinated disclosure ledger with 90-day SLA tracking and automated upstream recheck."""

    VALID_STATUSES = frozenset(
        {"draft", "submitted", "triaged", "cve_assigned", "fixed", "incomplete_fix", "disclosed", "wontfix"}
    )

    def __init__(self, db: ResearchDB):
        self.db = db

    def upsert_disclosure(
        self,
        *,
        disclosure_id: str,
        repo_full_name: str,
        title: str,
        local_ref: str = "",
        project_id: str | None = None,
        finding_id: int | None = None,
        severity: str = "",
        cvss_vector: str = "",
        cwe_ids: list[str] | None = None,
        status: str = "draft",
        advisory_id: str = "",
        cve_id: str = "",
        portal_url: str = "",
        target_commit: str = "",
        fix_commit: str = "",
        patch_path: str = "",
        oracle_test_path: str = "",
        evidence_id: str = "",
        submitted_at: str = "",
        sla_days: int = 90,
        notes: str = "",
    ) -> dict[str, Any]:
        if status not in self.VALID_STATUSES:
            raise ValueError(f"Invalid disclosure status: {status!r}")

        cvss_score = 0.0
        resolved_sev = (severity or "moderate").lower()
        if cvss_vector:
            cvss = calculate_cvss31(cvss_vector)
            cvss_score = cvss["score"]
            resolved_sev = cvss["severity"].lower()

        now = utc_now()
        eff_submitted = submitted_at
        if status in ("submitted", "triaged", "cve_assigned") and not eff_submitted:
            eff_submitted = now

        sla_deadline = ""
        if eff_submitted:
            dt = datetime.strptime(eff_submitted, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
            sla_deadline = (dt + timedelta(days=sla_days)).strftime("%Y-%m-%dT%H:%M:%SZ")

        eff_portal = portal_url or f"https://github.com/{repo_full_name}/security/advisories/new"

        with self.db.tx() as conn:
            conn.execute(
                """INSERT INTO disclosures(
                     disclosure_id, project_id, finding_id, repo_full_name, local_ref, title,
                     severity, cvss_vector, cvss_score, cwe_ids_json, status, advisory_id, cve_id,
                     portal_url, target_commit, fix_commit, patch_path, oracle_test_path, evidence_id,
                     submitted_at, sla_deadline_at, notes, created_at, updated_at
                   ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(disclosure_id) DO UPDATE SET
                     status=excluded.status,
                     severity=excluded.severity,
                     cvss_vector=CASE WHEN excluded.cvss_vector != '' THEN excluded.cvss_vector ELSE disclosures.cvss_vector END,
                     cvss_score=CASE WHEN excluded.cvss_score > 0 THEN excluded.cvss_score ELSE disclosures.cvss_score END,
                     cwe_ids_json=CASE WHEN excluded.cwe_ids_json != '[]' THEN excluded.cwe_ids_json ELSE disclosures.cwe_ids_json END,
                     advisory_id=CASE WHEN excluded.advisory_id != '' THEN excluded.advisory_id ELSE disclosures.advisory_id END,
                     cve_id=CASE WHEN excluded.cve_id != '' THEN excluded.cve_id ELSE disclosures.cve_id END,
                     fix_commit=CASE WHEN excluded.fix_commit != '' THEN excluded.fix_commit ELSE disclosures.fix_commit END,
                     patch_path=CASE WHEN excluded.patch_path != '' THEN excluded.patch_path ELSE disclosures.patch_path END,
                     oracle_test_path=CASE WHEN excluded.oracle_test_path != '' THEN excluded.oracle_test_path ELSE disclosures.oracle_test_path END,
                     submitted_at=CASE WHEN excluded.submitted_at != '' THEN excluded.submitted_at ELSE disclosures.submitted_at END,
                     sla_deadline_at=CASE WHEN excluded.sla_deadline_at != '' THEN excluded.sla_deadline_at ELSE disclosures.sla_deadline_at END,
                     notes=CASE WHEN excluded.notes != '' THEN excluded.notes ELSE disclosures.notes END,
                     updated_at=excluded.updated_at""",
                (
                    disclosure_id,
                    project_id,
                    finding_id,
                    repo_full_name,
                    local_ref,
                    title,
                    resolved_sev,
                    cvss_vector,
                    cvss_score,
                    json.dumps(cwe_ids or [], ensure_ascii=False),
                    status,
                    advisory_id,
                    cve_id,
                    eff_portal,
                    target_commit,
                    fix_commit,
                    patch_path,
                    oracle_test_path,
                    evidence_id,
                    eff_submitted,
                    sla_deadline,
                    notes,
                    now,
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM disclosures WHERE disclosure_id=?", (disclosure_id,)).fetchone()
        return dict(row)

    def board(
        self,
        *,
        repo_full_name: str | None = None,
        status: str | None = None,
        now_utc: datetime | None = None,
    ) -> dict[str, Any]:
        clauses: list[str] = []
        params: list[Any] = []
        if repo_full_name:
            clauses.append("repo_full_name=?")
            params.append(repo_full_name)
        if status:
            clauses.append("status=?")
            params.append(status)
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        with self.db.tx() as conn:
            rows = [dict(r) for r in conn.execute(f"SELECT * FROM disclosures {where} ORDER BY cvss_score DESC, updated_at DESC", params).fetchall()]

        ref_now = now_utc or datetime.now(timezone.utc)
        summary: dict[str, int] = {
            "total": len(rows),
            "draft": 0,
            "open_submitted": 0,
            "cve_assigned": 0,
            "fixed_or_disclosed": 0,
            "due_soon_14d": 0,
            "overdue": 0,
        }
        for r in rows:
            st = r["status"]
            if st == "draft":
                summary["draft"] += 1
                r["sla_state"] = "draft"
                r["days_remaining"] = None
            elif st in ("fixed", "disclosed", "wontfix"):
                summary["fixed_or_disclosed"] += 1
                r["sla_state"] = "closed"
                r["days_remaining"] = None
            else:
                summary["open_submitted"] += 1
                if st == "cve_assigned":
                    summary["cve_assigned"] += 1
                if r.get("sla_deadline_at"):
                    dl = datetime.strptime(r["sla_deadline_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
                    days_rem = (dl - ref_now).days
                    r["days_remaining"] = days_rem
                    if days_rem < 0:
                        r["sla_state"] = "overdue"
                        summary["overdue"] += 1
                    elif days_rem <= 14:
                        r["sla_state"] = "due_soon"
                        summary["due_soon_14d"] += 1
                    else:
                        r["sla_state"] = "ok"
                else:
                    r["sla_state"] = "no_deadline"
                    r["days_remaining"] = None
        return {"summary": summary, "disclosures": rows}

    def recheck_disclosure(
        self,
        disclosure_id: str,
        repo_path: str | Path,
        *,
        run_oracle: bool = False,
    ) -> dict[str, Any]:
        """Re-check a tracked disclosure against a local repo HEAD using git apply --check and optional pytest oracle."""
        with self.db.tx() as conn:
            row = conn.execute("SELECT * FROM disclosures WHERE disclosure_id=?", (disclosure_id,)).fetchone()
        if row is None:
            raise KeyError(f"Unknown disclosure_id: {disclosure_id}")
        rec = dict(row)

        repo = Path(repo_path).resolve()
        if not (repo / ".git").exists():
            raise ValueError(f"Not a git repository: {repo}")

        head_sha = subprocess.check_output(
            ["git", "-C", str(repo), "rev-parse", "--short", "HEAD"], text=True
        ).strip()

        patch_applies: bool | None = None
        patch_stderr = ""
        patch_path = rec.get("patch_path") or ""
        if patch_path and Path(patch_path).exists():
            proc = subprocess.run(
                ["git", "-C", str(repo), "apply", "--check", str(Path(patch_path).resolve())],
                capture_output=True,
                text=True,
            )
            patch_applies = proc.returncode == 0
            patch_stderr = proc.stderr.strip()[:400]

        oracle_passed: bool | None = None
        oracle_out = ""
        oracle_path = rec.get("oracle_test_path") or ""
        if run_oracle and oracle_path and Path(oracle_path).exists():
            from sec_research.execution.polyglot_oracle import IsolatedTestOracle

            res = IsolatedTestOracle(self.db).run_test(
                repo_path=str(Path(oracle_path).resolve().parent),
                runner="pytest",
                test_args=[str(Path(oracle_path).resolve()), "-q"],
                persist_evidence=False,
            )
            oracle_passed = bool(res.get("passed"))
            oracle_out = str(res.get("stdout") or "")[:400]

        if patch_applies is True:
            recheck_status = "still_unpatched"
        elif patch_applies is False and oracle_passed is True:
            recheck_status = "incomplete_fix_or_diverged_patch"
        elif patch_applies is False:
            recheck_status = "patch_no_longer_applies_check_upstream_fix"
        elif oracle_passed is True:
            recheck_status = "oracle_reproduced"
        else:
            recheck_status = "no_patch_or_oracle_configured"

        now = utc_now()
        with self.db.tx() as conn:
            conn.execute(
                "UPDATE disclosures SET last_recheck_at=?, last_recheck_status=?, updated_at=? WHERE disclosure_id=?",
                (now, recheck_status, now, disclosure_id),
            )

        return {
            "disclosure_id": disclosure_id,
            "head_sha": head_sha,
            "patch_applies": patch_applies,
            "patch_stderr": patch_stderr,
            "oracle_passed": oracle_passed,
            "oracle_excerpt": oracle_out,
            "recheck_status": recheck_status,
            "checked_at": now,
        }
