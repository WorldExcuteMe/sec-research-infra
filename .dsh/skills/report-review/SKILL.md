---
name: report-review
description: Author and review non-formulaic Human-CNA advisories evaluated by the
  10-Dimension Universal Maintainer Rubric (no rigid word-count caps, self-contained
  inline GitHub PVR repro, No-Upward-Claim-Drift).
whenToUse: Before finalizing or exporting any GitHub Security Advisory / PVR submission
  after Independent Adversarial Validation.
metadata:
  level: 5
  category: Evaluation
  version: 2.0.0
  tools:
  - mcp__sec_research__auto_report_writing_brief
  - mcp__sec_research__eval_rubric_score
  - mcp__sec_research__eval_courtroom_adjudicate
  - mcp__sec_research__auto_export_github_advisory
  - mcp__sec_research__auto_lint_advisory_batch
  - mcp__sec_research__auto_audit_blindspots
---

# report-review (Level 5 · Evaluation)

## Purpose
Author and review non-formulaic Human-CNA advisories evaluated by the 10-Dimension Universal Maintainer Rubric (no rigid word-count caps, self-contained inline GitHub PVR repro, No-Upward-Claim-Drift).

## Preconditions
Clean-Context Adversarial Validator returned CONFIRMED or CONFIRMED_DOWNGRADED verdict ceiling.

## Required Context
VERIFICATION_VERDICT.md ceiling, exact file:line anchors, inline self-contained repro steps, and real upstream code excerpts.

## Inputs
CWE IDs, title/summary, verified evidence, validator_verdict JSON.

## Outputs
Maintainer-ready advisory passing eval_rubric_score (>=85/100 Critical, 0 hard vetoes), eval_courtroom_adjudicate, and 0-PII gate.

## Tools
- `mcp__sec_research__auto_report_writing_brief`
- `mcp__sec_research__eval_rubric_score`
- `mcp__sec_research__eval_courtroom_adjudicate`
- `mcp__sec_research__auto_export_github_advisory`
- `mcp__sec_research__auto_lint_advisory_batch`
- `mcp__sec_research__auto_audit_blindspots`

## Workflow
1. 1. Lock Validator Ceiling: Import VERIFICATION_VERDICT.md (`verified_max_cvss`, `required_caveats`, `rejected_claims`); never exceed verified impact.
2. 2. Archetype & Exemplar Brief: Call `auto_report_writing_brief` to align with bug mechanism and real human GHSA style.
3. 3. Two-Pass Authoring: Write dense, natural mechanism-driven prose with inline copy-pasteable PVR reproduction steps (no forced word-count cap and no external file dependency required).
4. 4. 10-Dimension Rubric & Courtroom Gate: Run `eval_rubric_score` + `eval_courtroom_adjudicate` (verifying 0 hard vetoes across accuracy, objectivity, cold reproducibility, local L3 verification, and threat-model alignment).
5. 5. Batch & PII Check: Run `cli lint-batch` (for multi-advisory waves) and `cli pii-audit` before human submission.

## Limitations
Final external submission always requires explicit human review and approval.

## Safety Requirements
Never auto-submit reports to external platforms; keep local evidence hashes and checklists above the submission divider.

## Test Cases
- Verify dense 1200-word Critical advisory is not blocked by word count and fails only on rubric vetoes or upward claim drift
- Verify lint-batch flags cookie-cutter batches with identical section skeletons and passes archetype-diverse drafts

## Version
`2.0.0`
