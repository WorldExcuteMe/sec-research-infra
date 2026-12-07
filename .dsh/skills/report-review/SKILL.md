---
name: report-review
description: Review security advisories against empirical Human-CNA style standards
  (concise title/prose, zero AI jargon, exact preconditions, reproducible PoC, and
  0-PII redaction).
whenToUse: Before delivering or exporting any GitHub Security Advisory / CNA submission.
metadata:
  level: 5
  category: Evaluation
  version: 2.0.0
  tools:
  - mcp__sec_research__auto_export_github_advisory
  - mcp__sec_research__auto_audit_blindspots
  - mcp__sec_research__report_generate
---

# report-review (Level 5 · Evaluation)

## Purpose
Review security advisories against empirical Human-CNA style standards (concise title/prose, zero AI jargon, exact preconditions, reproducible PoC, and 0-PII redaction).

## Preconditions
At least one independently verified finding exists with passed blindspot-audit and L2/L3 verification where required.

## Required Context
Draft advisory Markdown, exact file:line anchors, verification logs/hashes, and target disclosure policy.

## Inputs
Draft advisory path or structured fields (title, summary, details, poc, impact, patch_diff).

## Outputs
Concise CNA-ready advisory passing lint-advisory, blindspot-audit, and pii-audit.

## Tools
- `mcp__sec_research__auto_export_github_advisory`
- `mcp__sec_research__auto_audit_blindspots`
- `mcp__sec_research__report_generate`

## Workflow
1. Title (50-90 chars, plain English, impact-first): state '<Who/Component> <security impact> <short trigger>'; omit raw Class.method() calls and parenthetical meta-tags like '(Sibling Omission)'
2. Summary (2-4 crisp sentences, 45-95 words): state the flaw, concrete security outcome, and how sibling/intended controls behave
3. Details (Root Cause + compact Suggested Fix <= 40 diff lines): cite exact file:line anchors and 3-8 relevant code lines; avoid Markdown tables (0/71 published CNAs use them) and strip internal tooling jargon (Execution-First, Tier-1, Oracle, AST outlier, L1/L2/L3)
4. Proof of Concept: provide 3-5 concrete reproducible steps with minimal HTTP/curl/test command and exact observed vs expected behavior
5. Impact & Preconditions: list exact required role/config flags honestly AND explicitly state what is NOT affected (e.g., cross-tenant isolation or availability unaffected)
6. Run `python -m sec_research.cli lint-advisory <draft.md>` and `pii-audit` to confirm total prose <= 550 words (CNA median ~349w), 0 AI jargon, and 0 PII/local paths before human approval

## Limitations
Final external submission always requires explicit human review and approval.

## Safety Requirements
Never auto-submit reports to external platforms; keep local evidence hashes and checklists above the submission divider.

## Test Cases
- Verify lint-advisory flags >100-char title, internal AI jargon, and Markdown tables, and passes concise Human-CNA drafts

## Version
`2.0.0`
