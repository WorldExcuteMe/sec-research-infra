"""Adversarial Research Courtroom (Red Prover vs. Blue Falsifier) & Triage Feedback Compiler (v2.7).

Enforces adversarial self-challenge before any security advisory leaves the workspace:
- Prover: submits a finding + CVSS + Proof-Carrying Verification Receipt.
- Blue Skeptic (Falsifier): applies deterministic built-in rules AND learned rules compiled from
  real maintainer GHSA triage outcomes (downgrades / rejections / informatives).
- Deterministic Judge: renders `UPHELD_READY`, `CHALLENGED_NEEDS_HARDENING`, or `KILLED_BLOCKED`
  and logs the full docket into SQLite (`courtroom_dockets`).
"""
from __future__ import annotations

import json
import re
import uuid
from pathlib import Path
from typing import Any

from sec_research.automation.advisory_exporter import (
    audit_pii_and_secrets,
    calculate_cvss31,
    lint_advisory_style,
)
from sec_research.automation.verification_gate import check_verification_gate
from sec_research.eval.rubric_v3 import (
    LENGTH_TELEMETRY_CODES,
    evaluate_universal_rubric,
)
from sec_research.storage.db import ResearchDB, utc_now

# Built-in Blue Skeptic rules distilled from common real-world GHSA maintainer pushback
DEFAULT_FALSIFIER_RULES: tuple[dict[str, Any], ...] = (
    {
        "rule_id": "FALS-HOST-PROXY-ANCHOR",
        "trigger_cwes": ["CWE-601", "CWE-640"],
        "trigger_keywords": ["host header", "request.url_root", "$http_host", "callback_url"],
        "required_evidence_regex": r"(?:nginx|traefik|caddy|envoy|proxy\.conf|ingress)[^\n]*:\d+",
        "challenge_message": (
            "Host-header / redirect bugs are frequently dismissed as reverse-proxy misconfiguration. "
            "Cite an exact file:line anchor in the project's default proxy config (e.g., docker/nginx/proxy.conf.template:3)."
        ),
        "action_level": "challenge",
    },
    {
        "rule_id": "FALS-RACE-CONCURRENT-TRIGGER",
        "trigger_cwes": ["CWE-362", "CWE-367"],
        "trigger_keywords": ["race", "concurrent", "toctou", "hsetnx"],
        "required_evidence_regex": r"(?:asyncio|ThreadPoolExecutor|threading|parallel|xargs\s+-P|for\s+.*in\s+range|Worker\s+1)",
        "challenge_message": (
            "Race-condition advisories without a runnable concurrent trigger or interleaving timeline risk 'Cannot reproduce'. "
            "Include a minimal concurrent reproducer snippet."
        ),
        "action_level": "challenge",
    },
    {
        "rule_id": "FALS-NONDEFAULT-FLAG-AC",
        "trigger_cwes": ["CWE-862", "CWE-863"],
        "trigger_keywords": ["rbac_enabled=true", "enterprise", "non-default", "feature flag"],
        "required_evidence_regex": r"(?:AC:H|RBAC_ENABLED|feature flag|enterprise)",
        "challenge_message": (
            "Finding relies on a non-default feature flag; explicitly note the configuration requirement and anticipate AC:H triage calibration."
        ),
        "action_level": "advisory",
    },
    {
        "rule_id": "FALS-PREAUTH-L25-PROOF",
        "trigger_cwes": ["CWE-94", "CWE-78", "CWE-502", "CWE-287"],
        "trigger_keywords": ["unauthenticated", "pre-auth", "rce", "remote code execution"],
        "required_evidence_regex": r"(?:HTTP/1\.|curl|httpx|requests\.|200 OK|403|404)",
        "challenge_message": (
            "Pre-auth / RCE claims require concrete HTTP or real-stack differential evidence showing reachability past middleware."
        ),
        "action_level": "challenge",
    },
)

VALID_TRIAGE_OUTCOMES = frozenset({"accepted", "downgraded", "rejected_informative", "duplicate"})


class TriageFeedbackCompiler:
    """Records real maintainer GHSA triage outcomes and compiles rejections/downgrades into active Falsifier rules."""

    def __init__(self, db: ResearchDB | None = None):
        self.db = db or ResearchDB()

    def record_outcome(
        self,
        *,
        repo: str,
        outcome: str,
        maintainer_reason: str,
        cwe_ids: list[str] | None = None,
        disclosure_id: str = "",
        submitted_severity: str = "",
        final_severity: str = "",
        trigger_keywords: list[str] | None = None,
        required_evidence_regex: str = "",
    ) -> dict[str, Any]:
        norm_outcome = (outcome or "").strip().lower()
        if norm_outcome not in VALID_TRIAGE_OUTCOMES:
            raise ValueError(f"Invalid outcome {outcome!r}; expected one of {sorted(VALID_TRIAGE_OUTCOMES)}")

        fb_id = f"fb-{uuid.uuid4().hex[:10]}"
        cwes = [c.strip().upper() for c in (cwe_ids or []) if c and c.strip()]
        now = utc_now()
        compiled_rule_id = ""

        # Automatically compile a Blue Falsifier rule whenever a finding is downgraded or rejected
        if norm_outcome in ("downgraded", "rejected_informative"):
            compiled_rule_id = f"FALS-LEARNED-{uuid.uuid4().hex[:6].upper()}"
            kws = list(trigger_keywords or [])
            if not kws:
                # Extract high-signal technical tokens from maintainer reason
                kws = [
                    tok.lower()
                    for tok in re.findall(r"[A-Za-z_][A-Za-z0-9_.-]{3,}", maintainer_reason)
                    if tok.lower() not in {"this", "that", "with", "from", "have", "does", "only", "when", "into", "requires"}
                ][:5]
            with self.db.tx() as conn:
                conn.execute(
                    """
                    INSERT INTO falsifier_rules (
                        rule_id, source_feedback_id, trigger_cwes_json, trigger_keywords_json,
                        required_evidence_regex, challenge_message, action_level, active, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)
                    """,
                    (
                        compiled_rule_id,
                        fb_id,
                        json.dumps(cwes, ensure_ascii=False),
                        json.dumps(kws, ensure_ascii=False),
                        required_evidence_regex,
                        f"Learned from {repo} triage ({norm_outcome}): {maintainer_reason.strip()}",
                        "challenge",
                        now,
                    ),
                )

        with self.db.tx() as conn:
            conn.execute(
                """
                INSERT INTO triage_feedback (
                    feedback_id, disclosure_id, repo, cwe_ids_json,
                    submitted_severity, final_severity, outcome,
                    maintainer_reason, compiled_rule_id, recorded_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    fb_id,
                    disclosure_id,
                    repo,
                    json.dumps(cwes, ensure_ascii=False),
                    submitted_severity,
                    final_severity,
                    norm_outcome,
                    maintainer_reason.strip(),
                    compiled_rule_id,
                    now,
                ),
            )

        return {
            "feedback_id": fb_id,
            "repo": repo,
            "outcome": norm_outcome,
            "compiled_rule_id": compiled_rule_id,
            "recorded_at": now,
        }

    def list_rules(self, *, active_only: bool = True) -> list[dict[str, Any]]:
        rules: list[dict[str, Any]] = [
            {**r, "source": "builtin"} for r in DEFAULT_FALSIFIER_RULES
        ]
        with self.db.tx() as conn:
            sql = "SELECT * FROM falsifier_rules" + (" WHERE active = 1" if active_only else "") + " ORDER BY created_at DESC"
            for row in conn.execute(sql).fetchall():
                rules.append({
                    "rule_id": row["rule_id"],
                    "source": f"learned:{row['source_feedback_id']}",
                    "trigger_cwes": json.loads(row["trigger_cwes_json"] or "[]"),
                    "trigger_keywords": json.loads(row["trigger_keywords_json"] or "[]"),
                    "required_evidence_regex": row["required_evidence_regex"] or "",
                    "challenge_message": row["challenge_message"],
                    "action_level": row["action_level"],
                })
        return rules


class AdversarialCourtroom:
    """Runs Prover gates vs. Blue Skeptic falsifier rules and logs deterministic verdicts."""

    def __init__(self, db: ResearchDB | None = None):
        self.db = db or ResearchDB()
        self.compiler = TriageFeedbackCompiler(self.db)

    def adjudicate(
        self,
        *,
        finding_ref: str,
        repo: str,
        title: str,
        description_md: str,
        cwe_ids: list[str],
        cvss_vector: str,
        verification_tier: str,
        verification_receipt: dict[str, Any] | None = None,
        require_receipt: bool = True,
        is_preauth: bool = False,
        repo_path: str | Path | None = None,
        claimed_routes: list[str] | None = None,
        archetype: str | None = None,
        validator_verdict: dict[str, Any] | None = None,
        dimension_scores: dict[str, float] | None = None,
        enforce_length_limits: bool = False,
    ) -> dict[str, Any]:
        cvss = calculate_cvss31(cvss_vector)
        norm_cwes = {c.strip().upper() for c in cwe_ids if c and c.strip()}

        # 1. Prover Verification Gate + Style + 0-PII + 10-Dimension Rubric & Claim-Drift
        gate = check_verification_gate(
            verification_tier=verification_tier,
            cwe_ids=sorted(norm_cwes),
            summary=f"{title}\n{description_md[:400]}",
            cvss_score=cvss["score"],
            is_preauth=is_preauth,
            verification_receipt=verification_receipt,
            require_receipt=require_receipt,
            repo_path=repo_path,
            claimed_routes=claimed_routes,
        )
        style = lint_advisory_style(title=title, description_md=description_md, archetype=archetype)
        pii = audit_pii_and_secrets(f"{title}\n{description_md}")
        rubric = evaluate_universal_rubric(
            title=title,
            description_md=description_md,
            cvss_vector=cvss_vector,
            verification_tier=verification_tier,
            verification_receipt=verification_receipt,
            validator_verdict=validator_verdict,
            dimension_scores=dimension_scores,
        )
        length_telemetry = [w for w in style["warnings"] if w["code"] in LENGTH_TELEMETRY_CODES]
        blocking_style_warnings = (
            list(style["warnings"])
            if enforce_length_limits
            else [w for w in style["warnings"] if w["code"] not in LENGTH_TELEMETRY_CODES]
        )

        # 2. Blue Skeptic Falsifier Challenges
        blob = f"{title}\n{description_md}"
        blob_low = blob.lower()
        challenges: list[dict[str, Any]] = []

        for rule in self.compiler.list_rules(active_only=True):
            r_cwes = {c.upper() for c in rule.get("trigger_cwes", [])}
            r_kws = [k.lower() for k in rule.get("trigger_keywords", [])]
            cwe_hit = bool(r_cwes and (norm_cwes & r_cwes))
            kw_hit = bool(r_kws and any(k in blob_low for k in r_kws))
            if not (cwe_hit or kw_hit):
                continue
            req_rx = rule.get("required_evidence_regex") or ""
            if req_rx and re.search(req_rx, blob, flags=re.IGNORECASE):
                continue
            challenges.append({
                "rule_id": rule["rule_id"],
                "source": rule["source"],
                "action_level": rule["action_level"],
                "message": rule["challenge_message"],
            })

        # Surface malformed diff craft suggestions as skeptic challenges
        for sug in style.get("craft_suggestions", []):
            if sug["code"] == "malformed_inline_diff_hunk":
                challenges.append({
                    "rule_id": "FALS-MALFORMED-DIFF",
                    "source": "builtin",
                    "action_level": "challenge",
                    "message": sug["message"],
                })

        # 3. Deterministic Judge Verdict
        hard_blockers: list[str] = list(gate["blockers"])
        if not pii["clean"]:
            hard_blockers.append(f"0-PII / Secret Gate failed ({pii['hit_count']} hits).")
        for w in blocking_style_warnings:
            hard_blockers.append(w["message"])
        if validator_verdict is not None and not rubric["claim_drift"]["passed"]:
            hard_blockers.extend(rubric["claim_drift"]["drift_violations"])
        if dimension_scores is not None and not rubric["passed"]:
            hard_blockers.extend(rubric["hard_vetoes"])
            if rubric["total_score"] < rubric["min_required_score"]:
                hard_blockers.append(
                    f"10-Dimension Maintainer Rubric score {rubric['total_score']:.1f} < minimum {rubric['min_required_score']:.1f}."
                )

        blocking_challenges = [c for c in challenges if c["action_level"] == "challenge"]
        if hard_blockers:
            verdict = "KILLED_BLOCKED"
            judge_summary = f"Blocked by {len(hard_blockers)} hard gate failure(s); fix before disclosure."
        elif blocking_challenges:
            verdict = "CHALLENGED_NEEDS_HARDENING"
            judge_summary = (
                f"Prover gates passed, but Blue Skeptic raised {len(blocking_challenges)} substantive challenge(s) "
                "that could cause maintainer downgrade or rejection."
            )
        else:
            verdict = "UPHELD_READY"
            judge_summary = (
                f"Upheld: passed {verification_tier} gate, 0-PII, 10-dimension rubric ({rubric['total_score']:.1f}/100), and survived all active Blue Skeptic rules."
            )

        docket_id = f"docket-{uuid.uuid4().hex[:10]}"
        now = utc_now()
        with self.db.tx() as conn:
            conn.execute(
                """
                INSERT INTO courtroom_dockets (
                    docket_id, finding_ref, repo, claimed_severity, verdict,
                    prover_gate_passed, challenge_count, skeptic_challenges_json,
                    judge_summary, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    docket_id,
                    finding_ref,
                    repo,
                    f"{cvss['severity']} ({cvss['score']:.1f})",
                    verdict,
                    int(gate["passed"] and pii["clean"] and len(blocking_style_warnings) == 0),
                    len(challenges),
                    json.dumps(challenges, ensure_ascii=False),
                    judge_summary,
                    now,
                ),
            )

        return {
            "docket_id": docket_id,
            "finding_ref": finding_ref,
            "repo": repo,
            "cvss": cvss,
            "verdict": verdict,
            "judge_summary": judge_summary,
            "hard_blockers": hard_blockers,
            "skeptic_challenges": challenges,
            "verification_gate": gate,
            "style_lint": style,
            "length_telemetry": length_telemetry,
            "universal_rubric": rubric,
            "claim_drift": rubric["claim_drift"],
            "pii_audit": pii,
        }
