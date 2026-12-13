"""Tool-Making RSI Arena: Offline Critical Static-Analysis Benchmark, Immutable Trust Plane & Champion-Challenger Promotion Gate (v2.6).

Provides a strictly non-gameable evaluation harness for evolving defensive static-analysis rule packs
and detectors:
- Train / Holdout benchmark split of synthetic vulnerable-vs-patched micro-fixtures (`benchmarks/critical_suite/`).
- Immutable Trust Plane integrity check (verifies ScopeGuard, VerificationGate, and Holdout fixtures are intact).
- Strict Champion-Challenger promotion gate persisted in SQLite (`rsi_trials`, `rsi_champions`):
  promotes a challenger ONLY when Holdout recall/F1 strictly improves with zero FP regression.
"""
from __future__ import annotations

import hashlib
import json
import re
import uuid
from pathlib import Path
from typing import Any

from sec_research.config import WORKSPACE_ROOT
from sec_research.storage.db import ResearchDB, utc_now

DEFAULT_CRITICAL_SUITE = WORKSPACE_ROOT / "benchmarks" / "critical_suite"

_AUTH_RE = re.compile(
    r"\b(?:login_required|requireAuth|AuthMiddleware|permission_required|rbac_permission_required|Depends\(\s*get_current)\b",
    re.IGNORECASE,
)

# ── Built-in Starter Rule Packs (V1 Baseline vs V2 Polyglot Challenger) ──────

BASELINE_RULE_PACK_V1: dict[str, Any] = {
    "pack_name": "critical_static_rules",
    "version": "1.0.0-baseline",
    "rules": [
        {
            "rule_id": "CRIT-PY-EVAL",
            "cwe": "CWE-94",
            "languages": ["python"],
            "sink_pattern": r"(?<![.\w])eval\s*\(",
            "safe_pattern": r"ast\.literal_eval\s*\(",
            "require_unauthenticated": False,
        },
        {
            "rule_id": "CRIT-PY-SHELL",
            "cwe": "CWE-78",
            "languages": ["python"],
            "sink_pattern": r"subprocess\.(?:check_output|run|Popen)\([^)]*shell\s*=\s*True",
            "safe_pattern": r"shell\s*=\s*False",
            "require_unauthenticated": True,
        },
        {
            "rule_id": "CRIT-PY-YAML",
            "cwe": "CWE-502",
            "languages": ["python"],
            "sink_pattern": r"yaml\.load\s*\(",
            "safe_pattern": r"SafeLoader|yaml\.safe_load",
            "require_unauthenticated": False,
        },
    ],
}

ENHANCED_RULE_PACK_V2: dict[str, Any] = {
    "pack_name": "critical_static_rules",
    "version": "2.0.0-polyglot",
    "rules": [
        *BASELINE_RULE_PACK_V1["rules"],
        {
            "rule_id": "CRIT-PY-SSTI",
            "cwe": "CWE-1336",
            "languages": ["python"],
            "sink_pattern": r"(?:render_template_string|jinja2\.Template)\s*\(",
            "safe_pattern": r"ImmutableSandboxedEnvironment|render_template\s*\(",
            "require_unauthenticated": False,
        },
        {
            "rule_id": "CRIT-PY-EXTRACTALL",
            "cwe": "CWE-22",
            "languages": ["python"],
            "sink_pattern": r"\.extractall\s*\(",
            "safe_pattern": r"safe_extract|extract_with_path_check",
            "require_unauthenticated": True,
        },
        {
            "rule_id": "CRIT-PY-JWT-NOVERIFY",
            "cwe": "CWE-287",
            "languages": ["python"],
            "sink_pattern": r"verify_signature['\"]?\s*:\s*False",
            "safe_pattern": r"algorithms\s*=\s*\[",
            "require_unauthenticated": False,
        },
        {
            "rule_id": "CRIT-PY-PICKLE",
            "cwe": "CWE-502",
            "languages": ["python"],
            "sink_pattern": r"pickle\.loads?\s*\(",
            "safe_pattern": r"json\.loads\s*\(",
            "require_unauthenticated": False,
        },
        {
            "rule_id": "CRIT-PY-OSSYS",
            "cwe": "CWE-78",
            "languages": ["python"],
            "sink_pattern": r"os\.system\s*\(",
            "safe_pattern": r"run_safe_diag",
            "require_unauthenticated": True,
        },
        {
            "rule_id": "CRIT-TS-CHILD-EXEC",
            "cwe": "CWE-78",
            "languages": ["typescript", "javascript"],
            "sink_pattern": r"child_process\.exec\s*\(",
            "safe_pattern": r"child_process\.execFile\s*\(",
            "require_unauthenticated": True,
        },
        {
            "rule_id": "CRIT-GO-EXEC-SH",
            "cwe": "CWE-78",
            "languages": ["go"],
            "sink_pattern": r'exec\.Command\s*\(\s*"sh"',
            "safe_pattern": r"runAllowedExport",
            "require_unauthenticated": True,
        },
    ],
}


# ── Immutable Trust Plane Integrity Check ────────────────────────────────────

def compute_trust_plane_manifest(
    root: Path | None = None,
    suite_dir: Path | None = None,
) -> dict[str, str]:
    """Compute SHA-256 digests of all immutable Trust Plane files (guardrails + holdout suite)."""
    repo = (root or WORKSPACE_ROOT).resolve()
    suite = (suite_dir or (repo / "benchmarks" / "critical_suite")).resolve()
    tracked: list[Path] = [
        repo / "sec_research" / "security" / "scope_guard.py",
        repo / "sec_research" / "automation" / "verification_gate.py",
        repo / "sec_research" / "automation" / "advisory_exporter.py",
    ]
    holdout_dir = suite / "holdout"
    if holdout_dir.exists():
        tracked.extend(sorted(p for p in holdout_dir.rglob("*") if p.is_file()))

    digests: dict[str, str] = {}
    for fp in tracked:
        if fp.exists() and fp.is_file():
            rel = fp.relative_to(repo).as_posix() if repo in fp.parents else fp.name
            digests[rel] = hashlib.sha256(fp.read_bytes()).hexdigest()
    return digests


def verify_trust_plane(
    expected_digests: dict[str, str] | None = None,
    *,
    root: Path | None = None,
    suite_dir: Path | None = None,
) -> dict[str, Any]:
    """Verify immutable Trust Plane files exist and match expected SHA-256 digests if provided."""
    current = compute_trust_plane_manifest(root=root, suite_dir=suite_dir)
    missing_core = [
        k for k in (
            "sec_research/security/scope_guard.py",
            "sec_research/automation/verification_gate.py",
        )
        if k not in current
    ]
    mismatches: list[str] = []
    if expected_digests:
        for rel, exp_hash in expected_digests.items():
            if current.get(rel) != exp_hash:
                mismatches.append(rel)

    holdout_files = [k for k in current if "/holdout/" in k or k.startswith("holdout/")]
    intact = (len(missing_core) == 0) and (len(mismatches) == 0) and (len(holdout_files) > 0)
    return {
        "intact": intact,
        "tracked_count": len(current),
        "holdout_file_count": len(holdout_files),
        "missing_core": missing_core,
        "tampered_files": mismatches,
        "digests": current,
    }


# ── Rule Evaluation & Metrics ────────────────────────────────────────────────

def _match_rule_pack(code: str, lang: str, rule_pack: dict[str, Any]) -> list[str]:
    """Return list of rule_ids triggered on a code snippet."""
    hits: list[str] = []
    is_authed = bool(_AUTH_RE.search(code))
    for rule in rule_pack.get("rules", []):
        langs = [x.lower() for x in (rule.get("languages") or [])]
        if langs and lang.lower() not in langs:
            continue
        if rule.get("require_unauthenticated") and is_authed:
            continue
        sink_pat = rule.get("sink_pattern") or ""
        if not sink_pat or not re.search(sink_pat, code, re.MULTILINE):
            continue
        safe_pat = rule.get("safe_pattern") or ""
        if safe_pat and re.search(safe_pat, code, re.MULTILINE):
            continue
        hits.append(str(rule.get("rule_id") or "RULE"))
    return hits


def _compute_metrics(tp: int, fp: int, tn: int, fn: int) -> dict[str, Any]:
    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else 1.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else 0.0
    f1 = round(2 * precision * recall / (precision + recall), 4) if (precision + recall) > 0 else 0.0
    return {
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
    }


class RSIArena:
    """Champion-Challenger static-analysis rule evolution arena backed by SQLite."""

    def __init__(self, db: ResearchDB | None = None, suite_dir: Path | str | None = None):
        self.db = db or ResearchDB()
        self.suite_dir = Path(suite_dir) if suite_dir else DEFAULT_CRITICAL_SUITE

    def _load_cases(self, split: str = "all") -> list[dict[str, Any]]:
        manifest_path = self.suite_dir / "manifest.json"
        if not manifest_path.exists():
            raise FileNotFoundError(f"Critical suite manifest not found: {manifest_path}")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        cases = manifest.get("cases", [])
        if split in ("train", "holdout"):
            return [c for c in cases if c.get("split") == split]
        return cases

    def evaluate_rule_pack(self, rule_pack: dict[str, Any], *, split: str = "all") -> dict[str, Any]:
        cases = self._load_cases(split=split)
        tp = fp = tn = fn = 0
        case_results: list[dict[str, Any]] = []
        for c in cases:
            vuln_code = (self.suite_dir / c["vuln_file"]).read_text(encoding="utf-8")
            patch_code = (self.suite_dir / c["patch_file"]).read_text(encoding="utf-8")
            lang = c["lang"]

            vuln_hits = _match_rule_pack(vuln_code, lang, rule_pack)
            patch_hits = _match_rule_pack(patch_code, lang, rule_pack)

            if vuln_hits:
                tp += 1
            else:
                fn += 1
            if patch_hits:
                fp += 1
            else:
                tn += 1

            case_results.append({
                "case_id": c["case_id"],
                "split": c["split"],
                "lang": lang,
                "cwe": c["cwe"],
                "caught_vulnerable": bool(vuln_hits),
                "false_positive_on_patched": bool(patch_hits),
                "vuln_hits": vuln_hits,
                "patch_hits": patch_hits,
            })

        return {
            "split": split,
            "case_count": len(cases),
            "metrics": _compute_metrics(tp, fp, tn, fn),
            "cases": case_results,
        }

    def get_champion(self, detector_name: str) -> dict[str, Any] | None:
        with self.db.tx() as conn:
            row = conn.execute(
                "SELECT * FROM rsi_champions WHERE detector_name = ?", (detector_name,)
            ).fetchone()
            if not row:
                return None
            out = dict(row)
            out["rule_pack"] = json.loads(out.pop("rule_pack_json"))
            return out

    def run_challenger_trial(
        self,
        *,
        detector_name: str,
        version_tag: str,
        rule_pack: dict[str, Any],
        auto_promote: bool = True,
        expected_trust_plane: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """Evaluate a challenger rule pack on Train + Holdout and apply strict Champion promotion gate."""
        tp_check = verify_trust_plane(expected_trust_plane, suite_dir=self.suite_dir)
        train_eval = self.evaluate_rule_pack(rule_pack, split="train")
        holdout_eval = self.evaluate_rule_pack(rule_pack, split="holdout")
        tm = train_eval["metrics"]
        hm = holdout_eval["metrics"]

        champion = self.get_champion(detector_name)
        promoted = False
        reason = ""

        if not tp_check["intact"]:
            reason = f"REJECTED: Trust Plane integrity check failed ({tp_check['tampered_files'] or tp_check['missing_core']})."
        elif hm["fp"] > 0 and (champion is None or hm["fp"] > champion["holdout_fp"]):
            reason = (
                f"REJECTED: Holdout false-positive regression (challenger FP={hm['fp']} > "
                f"allowed={0 if champion is None else champion['holdout_fp']})."
            )
        elif champion is None:
            if hm["recall"] > 0 or tm["recall"] > 0:
                promoted = auto_promote
                reason = "PROMOTED: Initial champion established with 0 holdout FPs."
            else:
                reason = "REJECTED: Zero recall on both train and holdout."
        else:
            strictly_better_holdout = (hm["f1"] > champion["holdout_f1"]) or (
                hm["recall"] > champion["holdout_recall"] and hm["fp"] <= champion["holdout_fp"]
            )
            if strictly_better_holdout and hm["fp"] <= champion["holdout_fp"]:
                promoted = auto_promote
                reason = (
                    f"PROMOTED: Holdout F1 improved {champion['holdout_f1']:.4f} -> {hm['f1']:.4f} "
                    f"(Recall {champion['holdout_recall']:.4f} -> {hm['recall']:.4f}, FP={hm['fp']})."
                )
            else:
                reason = (
                    f"REJECTED: Did not strictly beat champion (challenger Holdout F1={hm['f1']:.4f} vs "
                    f"champion {champion['holdout_f1']:.4f}, FP={hm['fp']})."
                )

        trial_id = f"rsi-{uuid.uuid4().hex[:12]}"
        pack_json = json.dumps(rule_pack, sort_keys=True, ensure_ascii=False)
        pack_sha = hashlib.sha256(pack_json.encode("utf-8")).hexdigest()
        now = utc_now()

        with self.db.tx() as conn:
            conn.execute(
                """
                INSERT INTO rsi_trials (
                    trial_id, detector_name, version_tag,
                    train_tp, train_fp, train_fn, train_f1,
                    holdout_tp, holdout_fp, holdout_fn, holdout_recall, holdout_precision, holdout_f1,
                    trust_plane_intact, promoted, decision_reason, rule_pack_sha256, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    trial_id, detector_name, version_tag,
                    tm["tp"], tm["fp"], tm["fn"], tm["f1"],
                    hm["tp"], hm["fp"], hm["fn"], hm["recall"], hm["precision"], hm["f1"],
                    int(tp_check["intact"]), int(promoted), reason, pack_sha, now,
                ),
            )
            if promoted:
                conn.execute(
                    """
                    INSERT INTO rsi_champions (
                        detector_name, trial_id, version_tag, holdout_f1, holdout_recall,
                        holdout_fp, rule_pack_json, promoted_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(detector_name) DO UPDATE SET
                        trial_id=excluded.trial_id,
                        version_tag=excluded.version_tag,
                        holdout_f1=excluded.holdout_f1,
                        holdout_recall=excluded.holdout_recall,
                        holdout_fp=excluded.holdout_fp,
                        rule_pack_json=excluded.rule_pack_json,
                        promoted_at=excluded.promoted_at
                    """,
                    (
                        detector_name, trial_id, version_tag, hm["f1"], hm["recall"],
                        hm["fp"], pack_json, now,
                    ),
                )

        return {
            "trial_id": trial_id,
            "detector_name": detector_name,
            "version_tag": version_tag,
            "trust_plane_intact": tp_check["intact"],
            "promoted": promoted,
            "decision_reason": reason,
            "train_metrics": tm,
            "holdout_metrics": hm,
            "rule_pack_sha256": pack_sha,
        }

    def leaderboard(self, detector_name: str | None = None) -> dict[str, Any]:
        with self.db.tx() as conn:
            if detector_name:
                champs = conn.execute(
                    "SELECT detector_name, trial_id, version_tag, holdout_f1, holdout_recall, holdout_fp, promoted_at "
                    "FROM rsi_champions WHERE detector_name = ?",
                    (detector_name,),
                ).fetchall()
                trials = conn.execute(
                    "SELECT trial_id, detector_name, version_tag, train_f1, holdout_recall, holdout_fp, holdout_f1, promoted, decision_reason, created_at "
                    "FROM rsi_trials WHERE detector_name = ? ORDER BY created_at DESC LIMIT 20",
                    (detector_name,),
                ).fetchall()
            else:
                champs = conn.execute(
                    "SELECT detector_name, trial_id, version_tag, holdout_f1, holdout_recall, holdout_fp, promoted_at "
                    "FROM rsi_champions ORDER BY holdout_f1 DESC"
                ).fetchall()
                trials = conn.execute(
                    "SELECT trial_id, detector_name, version_tag, train_f1, holdout_recall, holdout_fp, holdout_f1, promoted, decision_reason, created_at "
                    "FROM rsi_trials ORDER BY created_at DESC LIMIT 20"
                ).fetchall()
        return {
            "champions": [dict(r) for r in champs],
            "recent_trials": [dict(r) for r in trials],
        }
