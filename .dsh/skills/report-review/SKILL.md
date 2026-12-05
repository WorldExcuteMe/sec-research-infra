---
name: report-review
description: Review generated security research reports for reproducibility, accurate
  impact, scope compliance, and secret redaction.
whenToUse: Before delivering any research report.
metadata:
  level: 5
  category: Evaluation
  version: 2.0.0
  tools:
  - mcp__sec_research__report_generate
---

# report-review (Level 5 · Evaluation)

## Purpose
Review generated security research reports for reproducibility, accurate impact, scope compliance, and secret redaction.

## Preconditions
At least one independently verified finding exists.

## Required Context
Generated report Markdown, evidence hashes, program policy.

## Inputs
project_id and generated report path.

## Outputs
Verified publication-ready report checklist.

## Tools
- `mcp__sec_research__report_generate`

## Workflow
1. Confirm zero unverified or speculative claims appear in report
2. Check all 9 required SRC report sections are complete
3. Verify all credentials/tokens are redacted

## Limitations
Final external submission always requires human approval.

## Safety Requirements
Never auto-submit reports to external platforms.

## Test Cases
- Verify report_generate refuses project with zero verified findings

## Version
`2.0.0`
