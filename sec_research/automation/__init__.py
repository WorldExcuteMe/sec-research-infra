"""Security Automation & Continuous Disclosure Engine (v2.4).

Synthesizes engineering patterns from GitHub's security-automation ecosystem:
- DefectDojo: location-drift-resistant AST symbol fingerprints, Reimport state machine, Disclosure SLA tracking
- zizmor: YAML-backed GitHub Actions CI/CD supply-chain auditor
- OASIS SARIF 2.1.0 + TruffleHog: standard SARIF exchange, exact CVSS v3.1 calculator, fail-closed 0-PII/secret gate
- Nuclei + Shannon/PentAGI: declarative YAML audit playbooks with differential changed-only mode
- Report Architect v2.4: archetype-driven narrative briefs, curated real-world GHSA exemplar bank, and batch anti-homogenization linting
"""
from __future__ import annotations

from sec_research.automation.advisory_exporter import (
    audit_pii_and_secrets,
    calculate_cvss31,
    export_sarif,
    lint_advisory_markdown_file,
    lint_advisory_style,
    render_github_advisory,
)
from sec_research.automation.gha_auditor import GitHubActionsAuditor
from sec_research.automation.lifecycle import (
    DisclosureTracker,
    SymbolFingerprintRegistry,
    compute_symbol_fingerprint,
)
from sec_research.automation.playbook_runner import AuditPlaybookRunner, load_playbook
from sec_research.automation.report_architect import (
    NARRATIVE_ARCHETYPES,
    ExemplarAdvisoryStore,
    classify_report_archetype,
    lint_batch_diversity,
)
from sec_research.automation.verification_gate import (
    DeploymentBlindSpotAuditor,
    VerificationTier,
    check_verification_gate,
    classify_sensitivity,
    validate_verification_receipt,
)

__all__ = [
    "calculate_cvss31",
    "audit_pii_and_secrets",
    "export_sarif",
    "lint_advisory_style",
    "lint_advisory_markdown_file",
    "render_github_advisory",
    "NARRATIVE_ARCHETYPES",
    "ExemplarAdvisoryStore",
    "classify_report_archetype",
    "lint_batch_diversity",
    "compute_symbol_fingerprint",
    "SymbolFingerprintRegistry",
    "DisclosureTracker",
    "GitHubActionsAuditor",
    "AuditPlaybookRunner",
    "load_playbook",
    "VerificationTier",
    "DeploymentBlindSpotAuditor",
    "classify_sensitivity",
    "check_verification_gate",
    "validate_verification_receipt",
]
