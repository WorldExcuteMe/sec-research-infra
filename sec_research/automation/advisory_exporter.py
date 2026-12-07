"""Advisory Normalization, CVSS v3.1 Calculator, 0-PII/Secret Gate, and SARIF 2.1.0 Exporter (v2.3).

Synthesizes best practices from DefectDojo (normalized finding schema), OASIS SARIF 2.1.0
(interoperable code-scanning exchange), and TruffleHog (fail-closed secret & PII gate).
"""
from __future__ import annotations

import json
import math
import re
from pathlib import Path
from typing import Any

# ── Exact FIRST CVSS v3.1 Base Score Calculator ──────────────────────────────

_CVSS_WEIGHTS: dict[str, dict[str, float]] = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"N": 0.00, "L": 0.22, "H": 0.56},
    "I": {"N": 0.00, "L": 0.22, "H": 0.56},
    "A": {"N": 0.00, "L": 0.22, "H": 0.56},
}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.50}
_REQUIRED_METRICS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")


def _roundup_cvss31(value: float) -> float:
    """Official FIRST CVSS v3.1 Appendix A Roundup implementation."""
    int_input = round(value * 100000)
    if (int_input % 10000) == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000.0) + 1) / 10.0


def calculate_cvss31(vector: str) -> dict[str, Any]:
    """Compute exact CVSS v3.1 Base Score and GitHub Advisory severity label."""
    raw = (vector or "").strip()
    if not raw.startswith("CVSS:3.1/"):
        raise ValueError(f"CVSS v3.1 vector must start with 'CVSS:3.1/': {vector!r}")
    parts = raw[len("CVSS:3.1/") :].split("/")
    metrics: dict[str, str] = {}
    for p in parts:
        if ":" not in p:
            raise ValueError(f"Invalid CVSS v3.1 metric segment: {p!r}")
        k, v = p.split(":", 1)
        metrics[k] = v

    missing = [m for m in _REQUIRED_METRICS if m not in metrics]
    if missing:
        raise ValueError(f"Missing required CVSS v3.1 metrics: {', '.join(missing)}")

    scope = metrics["S"]
    if scope not in ("U", "C"):
        raise ValueError(f"Invalid Scope metric S:{scope}")

    try:
        av = _CVSS_WEIGHTS["AV"][metrics["AV"]]
        ac = _CVSS_WEIGHTS["AC"][metrics["AC"]]
        pr = (_PR_UNCHANGED if scope == "U" else _PR_CHANGED)[metrics["PR"]]
        ui = _CVSS_WEIGHTS["UI"][metrics["UI"]]
        c = _CVSS_WEIGHTS["C"][metrics["C"]]
        i = _CVSS_WEIGHTS["I"][metrics["I"]]
        a = _CVSS_WEIGHTS["A"][metrics["A"]]
    except KeyError as exc:
        raise ValueError(f"Invalid CVSS v3.1 metric value: {exc}") from None

    iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)

    exploitability = 8.22 * av * ac * pr * ui
    if impact <= 0:
        score = 0.0
    elif scope == "U":
        score = _roundup_cvss31(min(impact + exploitability, 10.0))
    else:
        score = _roundup_cvss31(min(1.08 * (impact + exploitability), 10.0))

    if score == 0.0:
        severity = "None"
    elif score < 4.0:
        severity = "Low"
    elif score < 7.0:
        severity = "Moderate"
    elif score < 9.0:
        severity = "High"
    else:
        severity = "Critical"

    return {
        "vector": raw,
        "score": round(score, 1),
        "severity": severity,
        "impact_subscore": round(max(impact, 0.0), 3),
        "exploitability_subscore": round(exploitability, 3),
    }


# ── Fail-Closed 0-PII & Secret Gate ──────────────────────────────────────────

DEFAULT_PII_SECRET_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("windows_user_path", re.compile(r"[A-Za-z]:\\Users\\[^\s\"'<>|]+", re.IGNORECASE)),
    ("windows_user_path_fwd", re.compile(r"[A-Za-z]:/Users/[^\s\"'<>|]+", re.IGNORECASE)),
    ("posix_home_path", re.compile(r"/(?:Users|home)/[A-Za-z0-9._-]+/")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("github_fine_grained_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("openai_like_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("private_key_block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("personal_email", re.compile(r"\b[A-Za-z0-9._%+-]+@(?:qq\.com|163\.com|126\.com|gmail\.com|outlook\.com|icloud\.com)\b", re.IGNORECASE)),
)


def audit_pii_and_secrets(
    text: str,
    *,
    extra_forbidden_terms: list[str] | None = None,
) -> dict[str, Any]:
    """Scan outgoing advisory/log content for local paths, PII, and live credential tokens."""
    findings: list[dict[str, Any]] = []
    for rule_name, rx in DEFAULT_PII_SECRET_RULES:
        for m in rx.finditer(text or ""):
            line_no = text.count("\n", 0, m.start()) + 1
            sample = m.group(0)
            redacted = sample[:4] + "..." + sample[-3:] if len(sample) > 10 else "<REDACTED>"
            findings.append({"rule": rule_name, "line": line_no, "redacted_sample": redacted})

    for term in extra_forbidden_terms or []:
        if not term:
            continue
        for m in re.finditer(re.escape(term), text or "", re.IGNORECASE):
            line_no = text.count("\n", 0, m.start()) + 1
            findings.append({"rule": "custom_forbidden_term", "line": line_no, "redacted_sample": "<REDACTED>"})

    return {
        "clean": len(findings) == 0,
        "hit_count": len(findings),
        "hits": findings,
    }


# ── OASIS SARIF 2.1.0 Exporter ───────────────────────────────────────────────

_SARIF_LEVEL_MAP = {
    "critical": "error",
    "high": "error",
    "error": "error",
    "moderate": "warning",
    "medium": "warning",
    "warning": "warning",
    "low": "note",
    "info": "note",
    "note": "note",
}


def export_sarif(
    findings: list[dict[str, Any]],
    *,
    tool_name: str = "sec-research-infra",
    tool_version: str = "2.3.0",
    information_uri: str = "https://github.com/WorldExcuteMe/sec-research-infra",
    output_path: str | Path | None = None,
) -> dict[str, Any]:
    """Convert normalized findings/outliers into OASIS SARIF 2.1.0 JSON."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for idx, f in enumerate(findings):
        rule_id = str(f.get("rule_id") or f.get("cls") or f"SEC-{idx + 1:03d}")
        title = str(f.get("title") or f.get("message") or rule_id)
        sev = str(f.get("severity") or "medium").lower()
        level = _SARIF_LEVEL_MAP.get(sev, "warning")
        rel_path = str(f.get("rel_path") or f.get("file") or "unknown").replace("\\", "/")
        line = int(f.get("line") or 1)
        if line < 1:
            line = 1
        fingerprint = str(f.get("fingerprint") or "")
        symbol = str(f.get("symbol") or f.get("handler") or "")
        cwes = f.get("cwe_ids") or []
        if isinstance(cwes, str):
            cwes = [cwes]

        if rule_id not in rules_by_id:
            rule_obj: dict[str, Any] = {
                "id": rule_id,
                "name": re.sub(r"[^A-Za-z0-9_]", "_", rule_id),
                "shortDescription": {"text": title[:160]},
                "defaultConfiguration": {"level": level},
                "properties": {"tags": ["security", *cwes]},
            }
            if f.get("recommendation"):
                rule_obj["help"] = {"text": str(f["recommendation"])}
            rules_by_id[rule_id] = rule_obj

        res: dict[str, Any] = {
            "ruleId": rule_id,
            "level": level,
            "message": {"text": str(f.get("message") or title)},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": rel_path},
                        "region": {"startLine": line},
                    }
                }
            ],
            "properties": {
                "severity": sev,
                "symbol": symbol,
                "source_tool": str(f.get("source_tool") or tool_name),
            },
        }
        if fingerprint:
            res["partialFingerprints"] = {"secResearchSymbol/v1": fingerprint}
        results.append(res)

    sarif_doc: dict[str, Any] = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": tool_name,
                        "version": tool_version,
                        "informationUri": information_uri,
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }

    written_path = None
    if output_path is not None:
        out_p = Path(output_path)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(sarif_doc, indent=2, ensure_ascii=False), encoding="utf-8")
        written_path = str(out_p)

    return {
        "sarif": sarif_doc,
        "rule_count": len(rules_by_id),
        "result_count": len(results),
        "output_path": written_path,
    }


# ── 1-to-1 GitHub Draft Security Advisory Renderer ───────────────────────────

_CWE_RE = re.compile(r"^CWE-\d{1,5}$")


def render_github_advisory(
    *,
    local_ref: str,
    repo_full_name: str,
    target_version: str,
    target_commit: str,
    title: str,
    summary: str,
    details_md: str,
    poc_md: str,
    impact: str,
    cvss_vector: str,
    cwe_ids: list[str],
    ecosystem: str = "Other",
    package_name: str = "",
    patch_diff: str = "",
    evidence_id: str = "",
    evidence_sha256: str = "",
    ai_assisted: bool = True,
    verification_tier: str = "L1_UNIT_ORACLE",
    enforce_verification_gate: bool = False,
    repo_path: str | Path | None = None,
    claimed_routes: list[str] | None = None,
    extra_forbidden_terms: list[str] | None = None,
    output_path: str | Path | None = None,
) -> dict[str, Any]:
    """Render a 0-PII GitHub Draft Security Advisory form sheet with auto CVSS, 4-backtick fences, and optional L1/L2/L3 gate."""
    cvss = calculate_cvss31(cvss_vector)
    normalized_cwes: list[str] = []
    for cwe in cwe_ids:
        c = cwe.strip().upper()
        if not _CWE_RE.match(c):
            raise ValueError(f"Invalid CWE identifier: {cwe!r} (expected format 'CWE-123')")
        normalized_cwes.append(c)
    if not normalized_cwes:
        raise ValueError("At least one CWE identifier is required.")

    gate_report: dict[str, Any] | None = None
    if enforce_verification_gate:
        from sec_research.automation.verification_gate import check_verification_gate

        gate_report = check_verification_gate(
            verification_tier=verification_tier,
            cwe_ids=normalized_cwes,
            summary=summary,
            repo_path=repo_path,
            claimed_routes=claimed_routes,
        )
        if not gate_report["passed"]:
            raise ValueError(f"Verification Gate blocked advisory export: {gate_report['blockers']}")

    pkg = package_name or repo_full_name.split("/")[-1]
    portal_url = f"https://github.com/{repo_full_name}/security/advisories/new"

    full_details = details_md.strip()
    if patch_diff.strip():
        full_details += "\n\n### Recommended Fix (Verified Minimal Patch)\n\n```diff\n" + patch_diff.strip() + "\n```"

    cwe_lines = "\n".join(f"- `{c}`" for c in normalized_cwes)
    ev_line = (
        f"- **Local Verification Evidence**: `{evidence_id}` (SHA-256 `{evidence_sha256}`)\n"
        if evidence_id
        else ""
    )
    ai_box = "☑" if ai_assisted else "☐"

    rendered = (
        f"# GitHub Draft Security Advisory Submission Sheet — {local_ref}\n\n"
        f"- **Submission Portal**: `{portal_url}`\n"
        f"- **Target**: `{repo_full_name}` (`HEAD {target_commit}`, `{target_version}`)\n"
        f"- **Verification Tier**: `{verification_tier}`\n"
        f"{ev_line}"
        f"- **Copy Tip**: Open in Markdown Preview (`Ctrl+Shift+V`) and click the code-block **Copy** button on `Details` and `Proof of concept` so inner fenced blocks render cleanly on GitHub.\n\n"
        f"---\n\n"
        f"## 1. Title *\n\n"
        f"```text\n{title.strip()}\n```\n\n"
        f"## 2. Summary *\n\n"
        f"```text\n{summary.strip()}\n```\n\n"
        f"## 3. Details *\n\n"
        f"````markdown\n{full_details}\n````\n\n"
        f"## 4. Proof of concept *\n\n"
        f"````markdown\n{poc_md.strip()}\n````\n\n"
        f"## 5. Impact *\n\n"
        f"```text\n{impact.strip()}\n```\n\n"
        f"## 6. Affected products\n\n"
        f"- **Ecosystem**: `{ecosystem}`\n"
        f"- **Package name**: `{pkg}`\n"
        f"- **Affected versions**: `{target_version} (HEAD {target_commit})`\n"
        f"- **Patched versions**: *(leave blank)*\n\n"
        f"## 7. Severity\n\n"
        f"- **Severity dropdown**: `{cvss['severity']}` (**{cvss['score']:.1f}**)\n"
        f"- **CVSS v3.1 Vector string**: `{cvss['vector']}`\n\n"
        f"## 8. Weaknesses (CWE)\n\n"
        f"{cwe_lines}\n\n"
        f"## 9. AI Disclosure Checkbox\n\n"
        f"- `{ai_box} I used AI assistance to find or write up this report`\n"
    )

    pii_report = audit_pii_and_secrets(rendered, extra_forbidden_terms=extra_forbidden_terms)
    if not pii_report["clean"]:
        raise ValueError(
            f"0-PII / Secret Gate blocked advisory export ({pii_report['hit_count']} hits): {pii_report['hits']}"
        )

    written_path = None
    if output_path is not None:
        out_p = Path(output_path)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(rendered, encoding="utf-8")
        written_path = str(out_p)

    return {
        "local_ref": local_ref,
        "repo_full_name": repo_full_name,
        "cvss": cvss,
        "cwe_ids": normalized_cwes,
        "verification_tier": verification_tier,
        "verification_gate": gate_report,
        "pii_audit": pii_report,
        "output_path": written_path,
        "markdown": rendered,
    }
