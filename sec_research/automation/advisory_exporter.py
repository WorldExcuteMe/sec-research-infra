"""Advisory Normalization, CVSS v3.1 Calculator, 0-PII/Secret Gate, and SARIF 2.1.0 Exporter (v2.4).

Synthesizes best practices from DefectDojo (normalized finding schema), OASIS SARIF 2.1.0
(interoperable code-scanning exchange), TruffleHog (fail-closed secret & PII gate),
and Archetype-Driven Human-CNA advisory authoring (decoupling form metadata from narrative structure).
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
    tool_version: str = "2.4.0",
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


# ── Human-CNA Style Linter (Archetype-Aware v2.4) ────────────────────────────

_INTERNAL_JARGON_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("execution_first", re.compile(r"\bexecution[- ]first\b", re.IGNORECASE)),
    ("tier_label", re.compile(r"\btier[- ]?[123]\b", re.IGNORECASE)),
    ("oracle_jargon", re.compile(r"(?:`?(?:pytest|test|isolated)`?\s+oracle|\boracle\s+verified\b)", re.IGNORECASE)),
    ("ast_outlier", re.compile(r"\bast\s+(?:guard\s+)?outlier\b", re.IGNORECASE)),
    ("sibling_omission", re.compile(r"\bsibling\s+omission\b", re.IGNORECASE)),
    ("internal_tier_enum", re.compile(r"\bL[123]_(?:UNIT_ORACLE|FRAMEWORK_INTEGRATION|REAL_STACK_E2E)\b")),
    ("seam_jargon", re.compile(r"\bseam\s+(?:miner|expansion|fingerprint)\b", re.IGNORECASE)),
)
_MD_TABLE_RE = re.compile(r"^\|.+\|\s*\n\|[-: |]+\|", re.MULTILINE)
_CODE_ANCHOR_RE = re.compile(r"(?:[A-Za-z0-9_./-]+\.(?:py|ts|tsx|js|jsx|go|rs|java|rb|php|c|cpp|h|yaml|yml|conf|template)(?::\d+(?:-\d+)?)?|`[^`]+:\d+`)")
_METHOD_CALL_IN_TITLE_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\.[A-Za-z_][A-Za-z0-9_]*\(\)")
_TITLE_META_PAREN_RE = re.compile(r"\((?:Sibling|Incomplete|Bypass|Variant|CVE-|GHSA-)[^)]*\)", re.IGNORECASE)
_FENCED_CODE_RE = re.compile(r"```([a-zA-Z0-9_-]*)\n(.*?)```", re.DOTALL)
_DIFF_HUNK_RE = re.compile(r"^@@\s+-(\d+)(?:,(\d+))?\s+\+(\d+)(?:,(\d+))?\s+@@", re.MULTILINE)


def _check_diff_sanity(diff_text: str) -> list[str]:
    """Detect obviously synthetic/abbreviated unified diff hunks that fail git apply."""
    issues: list[str] = []
    if not diff_text or not diff_text.strip():
        return issues
    lines = diff_text.splitlines()
    idx = 0
    while idx < len(lines):
        m = _DIFF_HUNK_RE.match(lines[idx])
        if m:
            old_count = int(m.group(2)) if m.group(2) is not None else 1
            new_count = int(m.group(4)) if m.group(4) is not None else 1
            idx += 1
            actual_old = 0
            actual_new = 0
            while idx < len(lines) and not lines[idx].startswith(("@@", "--- ", "+++ ")):
                ln = lines[idx]
                if ln.startswith("-"):
                    actual_old += 1
                elif ln.startswith("+"):
                    actual_new += 1
                elif ln.startswith(" ") or ln == "":
                    actual_old += 1
                    actual_new += 1
                idx += 1
            if actual_old != old_count or actual_new != new_count:
                issues.append(
                    f"Hunk header declares -{old_count}/+{new_count} lines but body has -{actual_old}/+{actual_new} lines; "
                    "attach a real `git diff` or describe fix invariants in prose."
                )
        else:
            idx += 1
    return issues


def lint_advisory_style(
    *,
    title: str,
    summary: str = "",
    details_md: str = "",
    poc_md: str = "",
    impact: str = "",
    patch_diff: str = "",
    description_md: str = "",
    archetype: str | None = None,
) -> dict[str, Any]:
    """Audit advisory conciseness & Human-CNA readiness against empirical GHSA/CNA benchmarks.

    Supports both:
    - Legacy segmented fields (`summary`, `details_md`, `poc_md`, `impact`)
    - Free-form Archetype-Driven `description_md` (single GitHub Description box)
    """
    from sec_research.automation.report_architect import NARRATIVE_ARCHETYPES

    t = (title or "").strip()
    s = (summary or "").strip()
    d = (details_md or "").strip()
    p = (poc_md or "").strip()
    imp = (impact or "").strip()
    full_freeform = (description_md or "").strip()

    if full_freeform and not (s or d or p or imp):
        prose = full_freeform
        # Extract any inline diff blocks from freeform body if patch_diff wasn't explicitly passed
        if not patch_diff:
            diff_blocks = re.findall(r"```diff\n(.*?)```", full_freeform, flags=re.DOTALL | re.IGNORECASE)
            patch_diff = "\n".join(diff_blocks)
    else:
        prose = "\n\n".join(part for part in (s, d, p, imp) if part)

    diff_lines = [ln for ln in (patch_diff or "").strip().splitlines() if ln.strip()]

    # Exclude fenced diff blocks when counting prose words so concise code fixes aren't penalized
    prose_no_diffs = re.sub(r"```diff\b.*?```", "", prose, flags=re.DOTALL | re.IGNORECASE)
    body_words = len(prose_no_diffs.split())
    body_lines = len(prose_no_diffs.splitlines())
    summary_words = len(s.split()) if s else 0
    title_chars = len(t)
    title_words = len(t.split())

    # Archetype-aware prose word budget (preserves 550w default when archetype is unspecified)
    word_budget = 550
    if archetype and archetype in NARRATIVE_ARCHETYPES:
        word_budget = int(NARRATIVE_ARCHETYPES[archetype]["max_prose_words"])

    jargon_hits: list[str] = []
    for name, rx in _INTERNAL_JARGON_PATTERNS:
        if rx.search(t) or rx.search(prose):
            jargon_hits.append(name)

    has_table = bool(_MD_TABLE_RE.search(prose))
    has_code_anchor = bool(_CODE_ANCHOR_RE.search(prose))
    code_blocks = _FENCED_CODE_RE.findall(prose)
    non_diff_code_blocks = [cb for cb in code_blocks if cb[0].lower() != "diff"]
    has_repro = (
        len(p.split()) >= 15
        if p or not full_freeform
        else (
            bool(non_diff_code_blocks)
            or bool(re.search(r"\b(?:reproduc|poc|proof of concept|steps to reproduce|curl|http/1\.|worker\s+1)\b", prose, re.IGNORECASE))
            and body_words >= 60
        )
    )

    warnings: list[dict[str, str]] = []
    if title_chars < 25:
        warnings.append({"code": "title_too_short", "message": f"Title is {title_chars} chars; aim for 45-95 chars describing impact + component."})
    elif title_chars > 100:
        warnings.append({"code": "title_too_long", "message": f"Title is {title_chars} chars (CNA median is 79, P75 is 89); trim to <= 95 chars."})
    if _METHOD_CALL_IN_TITLE_RE.search(t):
        warnings.append({"code": "title_method_call_style", "message": "Avoid raw Class.method() calls in the title; lead with plain-English security impact and component."})
    if _TITLE_META_PAREN_RE.search(t):
        warnings.append({"code": "title_parenthetical_tag", "message": "Move parenthetical meta-tags like '(Sibling Omission of ...)' out of the title into Details."})
    if summary_words > 110:
        warnings.append({"code": "summary_too_long", "message": f"Summary is {summary_words} words; tighten to 2-4 crisp sentences (45-95 words)."})
    if body_words > word_budget:
        warnings.append(
            {
                "code": "body_too_verbose",
                "message": (
                    f"Advisory prose is {body_words} words (budget <= {word_budget}w"
                    + (f" for archetype '{archetype}'" if archetype else ", CNA median 349w / P75 531w")
                    + "); trim repetition while keeping root cause, preconditions, and PoC."
                ),
            }
        )
    if has_table:
        warnings.append({"code": "markdown_table_in_body", "message": "Markdown tables rarely appear in published CNA advisories (0/71 sampled); prefer concise bullet points."})
    if jargon_hits:
        warnings.append({"code": "internal_ai_jargon", "message": f"Remove internal research/tooling terms from maintainer-facing text: {', '.join(jargon_hits)}."})
    if len(diff_lines) > 45:
        warnings.append({"code": "patch_diff_too_long", "message": f"Inline patch diff is {len(diff_lines)} lines; keep inline diff to <= 40 lines of minimal changed hunks."})
    if not has_code_anchor:
        warnings.append({"code": "missing_code_anchor", "message": "Include exact file:line anchors in Details so maintainers can verify immediately."})
    if not has_repro:
        warnings.append({"code": "missing_repro_steps", "message": "Proof of concept is too brief; include minimal concrete reproduction steps and observed vs expected result."})

    # Non-blocking craftsmanship suggestions to elevate human-researcher quality
    craft_suggestions: list[dict[str, str]] = []
    if has_code_anchor and not non_diff_code_blocks:
        craft_suggestions.append(
            {
                "code": "consider_quoting_source_or_http",
                "message": "Consider quoting 4-8 lines of actual upstream source code or a minimal HTTP/CLI reproducer instead of relying solely on file:line prose references.",
            }
        )
    for diff_issue in _check_diff_sanity(patch_diff):
        craft_suggestions.append({"code": "malformed_inline_diff_hunk", "message": diff_issue})
    if archetype == "race_state_machine" and not re.search(
        r"(?:asyncio|threading|concurrent|parallel|for\s+.*in\s+range|&|xargs\s+-P|worker\s+1)", prose, re.IGNORECASE
    ):
        craft_suggestions.append(
            {
                "code": "race_missing_concurrent_trigger",
                "message": "For CWE-362 / race conditions, include a short concurrent trigger script or interleaving timeline so maintainers can reproduce reliably.",
            }
        )

    return {
        "cna_ready": len(warnings) == 0,
        "warning_count": len(warnings),
        "warnings": warnings,
        "craft_suggestions": craft_suggestions,
        "metrics": {
            "archetype": archetype or "default",
            "word_budget": word_budget,
            "title_chars": title_chars,
            "title_words": title_words,
            "summary_words": summary_words,
            "body_words": body_words,
            "body_lines": body_lines,
            "patch_diff_lines": len(diff_lines),
            "code_block_count": len(non_diff_code_blocks),
            "has_markdown_table": has_table,
            "ai_jargon_hits": jargon_hits,
            "has_code_anchor": has_code_anchor,
            "has_repro_steps": has_repro,
        },
    }


def lint_advisory_markdown_file(path: str | Path, *, archetype: str | None = None) -> dict[str, Any]:
    """Lint a GitHub Draft Advisory submission sheet (single-Description OR legacy multi-section) for CNA style and 0-PII."""
    fp = Path(path)
    text = fp.read_text(encoding="utf-8", errors="replace")

    def _extract_section(header_pat: str) -> str:
        m = re.search(
            rf"^##\s+{header_pat}\b[^\n]*\n(.*?)(?=^##\s+|\Z)",
            text,
            flags=re.MULTILINE | re.DOTALL | re.IGNORECASE,
        )
        if not m:
            return ""
        body = m.group(1).strip()
        fenced = re.match(r"^(`{3,4})[a-zA-Z0-9_-]*\n(.*?)\n\1\s*$", body, flags=re.DOTALL)
        return fenced.group(2).strip() if fenced else body

    title = _extract_section(r"(?:1\.\s*)?Title")
    description_box = _extract_section(r"(?:2\.\s*)?Description")

    # Auto-detect archetype from checklist metadata if not passed explicitly
    detected_arch = archetype
    if not detected_arch:
        m_arch = re.search(r"\*\*Archetype\*\*:\s*`([a-z0-9_]+)`", text, re.IGNORECASE)
        if m_arch:
            detected_arch = m_arch.group(1).strip()

    if description_box:
        # Modern single-Description GitHub Advisory layout (supports free-form archetype headings!)
        diff_blocks = re.findall(r"```diff\n(.*?)```", description_box, flags=re.DOTALL | re.IGNORECASE)
        patch_diff = "\n".join(diff_blocks)
        style = lint_advisory_style(
            title=title or fp.stem,
            description_md=description_box,
            patch_diff=patch_diff,
            archetype=detected_arch,
        )
    else:
        # Legacy multi-section layout (`## 2. Summary` .. `## 5. Impact`)
        summary = _extract_section(r"(?:2\.\s*)?Summary")
        details = _extract_section(r"(?:3\.\s*)?Details")
        poc = _extract_section(r"(?:4\.\s*)?(?:Proof of concept|PoC)")
        impact = _extract_section(r"(?:5\.\s*)?Impact")
        diff_blocks = re.findall(r"```diff\n(.*?)```", details, flags=re.DOTALL | re.IGNORECASE)
        patch_diff = "\n".join(diff_blocks)

        if not title:
            m_h1 = re.search(r"^#\s+(.+)$", text, flags=re.MULTILINE)
            title = m_h1.group(1).strip() if m_h1 else fp.stem
            if not (summary or details or poc or impact):
                details = text

        style = lint_advisory_style(
            title=title,
            summary=summary,
            details_md=details,
            poc_md=poc,
            impact=impact,
            patch_diff=patch_diff,
            archetype=detected_arch,
        )

    pii = audit_pii_and_secrets(text)
    return {
        "file": str(fp),
        "title": title,
        "layout": "single_description" if description_box else "multi_section",
        "style": style,
        "pii_audit": pii,
        "overall_ready": style["cna_ready"] and pii["clean"],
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
    summary: str = "",
    details_md: str = "",
    poc_md: str = "",
    impact: str = "",
    description_md: str = "",
    archetype: str = "",
    cvss_vector: str,
    cwe_ids: list[str],
    ecosystem: str = "Other",
    package_name: str = "",
    patch_diff: str = "",
    preconditions: list[str] | None = None,
    not_affected: str = "",
    evidence_id: str = "",
    evidence_sha256: str = "",
    ai_assisted: bool = True,
    verification_tier: str = "L1_UNIT_ORACLE",
    enforce_verification_gate: bool = False,
    strict_cna_style: bool = False,
    repo_path: str | Path | None = None,
    claimed_routes: list[str] | None = None,
    extra_forbidden_terms: list[str] | None = None,
    output_path: str | Path | None = None,
) -> dict[str, Any]:
    """Render a Human-CNA-aligned 0-PII GitHub Draft Security Advisory form sheet.

    Supports two modes:
    - **Archetype Single-Description Mode** (`description_md` provided): decouples GitHub form metadata
      from narrative prose so each advisory uses its own bug-appropriate structure without forced boilerplate.
    - **Legacy Multi-Section Mode** (`description_md` omitted): preserves backward-compatible v2.3 fields.
    """
    cvss = calculate_cvss31(cvss_vector)
    normalized_cwes: list[str] = []
    for cwe in cwe_ids:
        c = cwe.strip().upper()
        if not _CWE_RE.match(c):
            raise ValueError(f"Invalid CWE identifier: {cwe!r} (expected format 'CWE-123')")
        normalized_cwes.append(c)
    if not normalized_cwes:
        raise ValueError("At least one CWE identifier is required.")

    use_single_desc = bool((description_md or "").strip())
    gate_summary = summary.strip() or description_md.strip()[:400]

    gate_report: dict[str, Any] | None = None
    if enforce_verification_gate:
        from sec_research.automation.verification_gate import check_verification_gate

        gate_report = check_verification_gate(
            verification_tier=verification_tier,
            cwe_ids=normalized_cwes,
            summary=gate_summary,
            repo_path=repo_path,
            claimed_routes=claimed_routes,
        )
        if not gate_report["passed"]:
            raise ValueError(f"Verification Gate blocked advisory export: {gate_report['blockers']}")

    pkg = package_name or repo_full_name.split("/")[-1]
    portal_url = f"https://github.com/{repo_full_name}/security/advisories/new"
    cwe_lines = "\n".join(f"- `{c}`" for c in normalized_cwes)
    ev_line = (
        f"- **Local Evidence**: `{evidence_id}` (SHA-256 `{evidence_sha256}`)\n"
        if evidence_id
        else ""
    )
    arch_line = f"- **Archetype**: `{archetype}`\n" if archetype else ""
    ai_box = "☑" if ai_assisted else "☐"

    if use_single_desc:
        body_md = description_md.strip()
        if patch_diff.strip() and "```diff" not in body_md:
            body_md += "\n\n### Suggested Fix\n\n```diff\n" + patch_diff.strip() + "\n```"

        style_report = lint_advisory_style(
            title=title,
            description_md=body_md,
            patch_diff=patch_diff,
            archetype=archetype or None,
        )
        if strict_cna_style and not style_report["cna_ready"]:
            raise ValueError(f"CNA Style Linter blocked advisory export: {style_report['warnings']}")

        m = style_report["metrics"]
        style_status = "PASS" if style_report["cna_ready"] else f"WARN ({style_report['warning_count']})"
        style_line = (
            f"- **CNA Style Lint**: `{style_status}` "
            f"(Title `{m['title_chars']}ch` | Prose `{m['body_words']}w/{m['word_budget']}w` | "
            f"CodeBlocks `{m['code_block_count']}` | AI-jargon `{len(m['ai_jargon_hits'])}` | Tables `{int(m['has_markdown_table'])}`)\n"
        )
        rendered = (
            f"# GitHub Draft Security Advisory — {local_ref}\n\n"
            f"> **Local Checklist (do not paste above the divider)**\n"
            f"- **Portal**: `{portal_url}`\n"
            f"- **Target**: `{repo_full_name}` (`{target_version}`, `HEAD {target_commit}`)\n"
            f"- **Verification Tier**: `{verification_tier}`\n"
            f"{arch_line}"
            f"{ev_line}"
            f"{style_line}\n"
            f"---\n\n"
            f"## 1. Title *\n\n"
            f"```text\n{title.strip()}\n```\n\n"
            f"## 2. Description * (Paste entire block into GitHub Description box)\n\n"
            f"````markdown\n{body_md}\n````\n\n"
            f"## 3. Affected products\n\n"
            f"- **Ecosystem**: `{ecosystem}`\n"
            f"- **Package name**: `{pkg}`\n"
            f"- **Affected versions**: `{target_version} (HEAD {target_commit})`\n"
            f"- **Patched versions**: *(leave blank)*\n\n"
            f"## 4. Severity\n\n"
            f"- **Severity**: `{cvss['severity']}` (**{cvss['score']:.1f}**)\n"
            f"- **CVSS v3.1**: `{cvss['vector']}`\n\n"
            f"## 5. Weaknesses (CWE)\n\n"
            f"{cwe_lines}\n\n"
            f"## 6. AI Disclosure Checkbox\n\n"
            f"- `{ai_box} I used AI assistance to find or write up this report`\n"
        )
    else:
        full_details = details_md.strip()
        if patch_diff.strip():
            full_details += "\n\n### Suggested Fix\n\n```diff\n" + patch_diff.strip() + "\n```"

        impact_parts: list[str] = [impact.strip()]
        if preconditions:
            pre_lines = "\n".join(f"- {item.strip()}" for item in preconditions if item.strip())
            if pre_lines:
                impact_parts.append("Preconditions:\n" + pre_lines)
        if not_affected.strip():
            impact_parts.append("Not affected: " + not_affected.strip())
        full_impact = "\n\n".join(p for p in impact_parts if p)

        style_report = lint_advisory_style(
            title=title,
            summary=summary,
            details_md=full_details,
            poc_md=poc_md,
            impact=full_impact,
            patch_diff=patch_diff,
            archetype=archetype or None,
        )
        if strict_cna_style and not style_report["cna_ready"]:
            raise ValueError(f"CNA Style Linter blocked advisory export: {style_report['warnings']}")

        m = style_report["metrics"]
        style_status = "PASS" if style_report["cna_ready"] else f"WARN ({style_report['warning_count']})"
        style_line = (
            f"- **CNA Style Lint**: `{style_status}` "
            f"(Title `{m['title_chars']}ch` | Prose `{m['body_words']}w` | AI-jargon `{len(m['ai_jargon_hits'])}` | Tables `{int(m['has_markdown_table'])}`)\n"
        )
        rendered = (
            f"# GitHub Draft Security Advisory — {local_ref}\n\n"
            f"> **Local Checklist (do not paste above the divider)**\n"
            f"- **Portal**: `{portal_url}`\n"
            f"- **Target**: `{repo_full_name}` (`{target_version}`, `HEAD {target_commit}`)\n"
            f"- **Verification Tier**: `{verification_tier}`\n"
            f"{arch_line}"
            f"{ev_line}"
            f"{style_line}\n"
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
            f"```text\n{full_impact}\n```\n\n"
            f"## 6. Affected products\n\n"
            f"- **Ecosystem**: `{ecosystem}`\n"
            f"- **Package name**: `{pkg}`\n"
            f"- **Affected versions**: `{target_version} (HEAD {target_commit})`\n"
            f"- **Patched versions**: *(leave blank)*\n\n"
            f"## 7. Severity\n\n"
            f"- **Severity**: `{cvss['severity']}` (**{cvss['score']:.1f}**)\n"
            f"- **CVSS v3.1**: `{cvss['vector']}`\n\n"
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
        "layout": "single_description" if use_single_desc else "multi_section",
        "archetype": archetype or "default",
        "cvss": cvss,
        "cwe_ids": normalized_cwes,
        "verification_tier": verification_tier,
        "verification_gate": gate_report,
        "style_lint": style_report,
        "pii_audit": pii_report,
        "output_path": written_path,
        "markdown": rendered,
    }
