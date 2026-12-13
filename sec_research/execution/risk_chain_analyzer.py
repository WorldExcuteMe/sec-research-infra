"""Defensive Architectural Risk Composition Analyzer (v2.8).

Purely defensive threat-modeling & remediation prioritization engine.
Identifies how a primary access-control, proxy, or data-exposure weakness interacts with
high-privilege architectural capabilities present in the codebase (e.g., code sandboxes,
plugin loaders, webhook/template engines, internal job buses) so engineering teams can
prioritize defense-in-depth hardening for Critical blast-radius pairs.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

SKIP_DIRS = frozenset({
    ".git", ".venv", "venv", "node_modules", "vendor", "dist", "build", "target",
    "__pycache__", "tests", "test", "testdata", "fixtures", "mocks", "docs",
})

# High-privilege architectural capabilities detectable in source code
ARCHITECTURAL_CAPABILITIES: dict[str, dict[str, Any]] = {
    "dynamic_code_or_sandbox": {
        "label": "Dynamic Code / Expression Sandbox",
        "pattern": re.compile(r"\b(?:CodeNode|sandbox|eval\(|exec\(|jinja2\.Template|vm\.runInContext|ImmutableSandboxedEnvironment)\b", re.IGNORECASE),
    },
    "plugin_or_extension_loader": {
        "label": "Plugin / Tool / Extension Loader",
        "pattern": re.compile(r"\b(?:install_plugin|load_plugin|plugin_daemon|importlib\.import_module|register_tool)\b", re.IGNORECASE),
    },
    "outbound_webhook_or_connector": {
        "label": "Outbound Webhook / External Connector",
        "pattern": re.compile(r"\b(?:webhook|external_agent|ssrf_proxy|callback_url|oauth_adapter)\b", re.IGNORECASE),
    },
    "internal_async_bus": {
        "label": "Shared Redis / Queue / Async Job Bus",
        "pattern": re.compile(r"\b(?:redis_client|celery|HSETNX|RunJobService|publish_event|queue\.enqueue)\b", re.IGNORECASE),
    },
    "archive_or_file_store": {
        "label": "File Upload / Archive Extraction Subsystem",
        "pattern": re.compile(r"\b(?:UploadFile|extractall|unpack_archive|replace_webapp_logo|signed.*download_url)\b", re.IGNORECASE),
    },
}

# Defensive 2-hop risk escalation matrix: (primary_cwe_group, capability_id) -> elevated risk guidance
RISK_COMPOSITION_RULES: tuple[dict[str, Any], ...] = (
    {
        "pattern_id": "COMP-AUTHZ-SANDBOX",
        "primary_cwes": {"CWE-862", "CWE-863", "CWE-285", "CWE-269"},
        "capability": "dynamic_code_or_sandbox",
        "elevated_tier": "Critical (Architectural Blast Radius)",
        "rationale": "An authorization gap combined with an application-level code/expression execution feature can escalate low-privilege callers into arbitrary logic execution.",
        "defense_in_depth": "Enforce RBAC at both the API gateway and execution-service layer, and isolate code/template evaluation inside an unprivileged OS/container sandbox.",
    },
    {
        "pattern_id": "COMP-AUTHZ-PLUGIN",
        "primary_cwes": {"CWE-862", "CWE-863", "CWE-287", "CWE-269"},
        "capability": "plugin_or_extension_loader",
        "elevated_tier": "Critical (Supply-Chain / Code-Load Blast Radius)",
        "rationale": "Privilege or role-check omissions paired with plugin/extension loading capabilities can expose administrative code-loading surfaces to non-admin users.",
        "defense_in_depth": "Require explicit Owner/Admin RBAC plus cryptographic signature/allowlist verification before loading plugins or extensions.",
    },
    {
        "pattern_id": "COMP-CRED-WEBHOOK",
        "primary_cwes": {"CWE-200", "CWE-522", "CWE-312", "CWE-918"},
        "capability": "outbound_webhook_or_connector",
        "elevated_tier": "High-to-Critical (Credential & Egress Boundary)",
        "rationale": "Stored secret exposure or cross-origin credential reuse in outbound connectors expands impact from local tenant scope to third-party integrated services.",
        "defense_in_depth": "Bind stored credentials strictly to their registered canonical origin, enforce write-only masking across all serializers, and route egress through an allowlisted proxy.",
    },
    {
        "pattern_id": "COMP-RACE-BUS",
        "primary_cwes": {"CWE-362", "CWE-367", "CWE-639"},
        "capability": "internal_async_bus",
        "elevated_tier": "High (Cross-App State / Token Leakage)",
        "rationale": "Unvalidated state written to a shared Redis/job bus before authorization checks allows concurrent readers to cross application or user isolation boundaries.",
        "defense_in_depth": "Authorize resource ownership strictly before mutating shared cache/queue keys, and scope every cache key and reader query by (tenant_id, app_id, caller_id).",
    },
    {
        "pattern_id": "COMP-PATH-STORAGE",
        "primary_cwes": {"CWE-22", "CWE-434", "CWE-862"},
        "capability": "archive_or_file_store",
        "elevated_tier": "High-to-Critical (Storage & Static-Asset Boundary)",
        "rationale": "File path traversal or missing ownership checks on file/archive subsystems can expose private tenant assets publicly or overwrite application files.",
        "defense_in_depth": "Canonicalize all file paths, enforce tenant + owner checks on file references, and serve user uploads from an isolated non-executable origin.",
    },
)


class ArchitecturalRiskComposer:
    """Identifies defensive 2-hop risk escalations between findings and codebase capabilities."""

    def detect_capabilities(self, repo_path: str | Path, *, max_files: int = 800) -> dict[str, list[str]]:
        root = Path(repo_path).resolve()
        if not root.exists():
            raise FileNotFoundError(f"Repository path not found: {root}")

        found: dict[str, list[str]] = {cap_id: [] for cap_id in ARCHITECTURAL_CAPABILITIES}
        scanned = 0
        for fp in sorted(root.rglob("*")):
            if scanned >= max_files:
                break
            if not fp.is_file() or fp.suffix.lower() not in (".py", ".ts", ".tsx", ".js", ".go", ".java"):
                continue
            if any(part in SKIP_DIRS for part in fp.relative_to(root).parts):
                continue
            scanned += 1
            rel = fp.relative_to(root).as_posix()
            txt = fp.read_text(encoding="utf-8", errors="replace")
            for cap_id, spec in ARCHITECTURAL_CAPABILITIES.items():
                if len(found[cap_id]) < 5 and spec["pattern"].search(txt):
                    found[cap_id].append(rel)
        return {k: v for k, v in found.items() if v}

    def compose(
        self,
        *,
        findings: list[dict[str, Any]],
        repo_path: str | Path | None = None,
        capabilities: dict[str, list[str]] | None = None,
    ) -> dict[str, Any]:
        """Map findings against detected architectural capabilities to highlight elevated defense-in-depth priorities."""
        detected_caps = capabilities if capabilities is not None else (
            self.detect_capabilities(repo_path) if repo_path else {}
        )
        escalations: list[dict[str, Any]] = []
        seen_pairs: set[tuple[str, str]] = set()

        for f in findings:
            fid = str(f.get("id") or f.get("local_ref") or f.get("rule_id") or "FINDING")
            cwes = {c.strip().upper() for c in (f.get("cwe_ids") or []) if c and c.strip()}
            for rule in RISK_COMPOSITION_RULES:
                cap_id = rule["capability"]
                if cap_id not in detected_caps:
                    continue
                if not (cwes & rule["primary_cwes"]):
                    continue
                key = (fid, rule["pattern_id"])
                if key in seen_pairs:
                    continue
                seen_pairs.add(key)
                escalations.append({
                    "pattern_id": rule["pattern_id"],
                    "finding_ref": fid,
                    "finding_title": str(f.get("title") or fid),
                    "matched_cwes": sorted(cwes & rule["primary_cwes"]),
                    "capability_id": cap_id,
                    "capability_label": ARCHITECTURAL_CAPABILITIES[cap_id]["label"],
                    "capability_evidence_files": detected_caps[cap_id][:3],
                    "elevated_tier": rule["elevated_tier"],
                    "rationale": rule["rationale"],
                    "defense_in_depth": rule["defense_in_depth"],
                })

        return {
            "findings_analyzed": len(findings),
            "capabilities_detected": list(detected_caps.keys()),
            "escalation_count": len(escalations),
            "escalations": escalations,
        }
