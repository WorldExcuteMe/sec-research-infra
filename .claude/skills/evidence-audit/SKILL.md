---
name: evidence-audit
description: Audit SHA-256 hash integrity, identity context, resource ownership, state
  change, and secret redaction for all evidence.
whenToUse: Before generating any report or closing a research engagement.
metadata:
  level: 5
  category: Evaluation
  version: 2.0.0
  tools:
  - mcp__sec_research__report_generate
---

# evidence-audit (Level 5 · Evaluation)

## Purpose
Audit SHA-256 hash integrity, identity context, resource ownership, state change, and secret redaction for all evidence.

## Preconditions
Evidence records stored in ResearchDB.

## Required Context
ev_id, finding status, raw archive directory.

## Inputs
ev_id or project_id.

## Outputs
Pass/fail integrity audit report.

## Tools
- `mcp__sec_research__report_generate`

## Workflow
1. Recompute SHA-256 of raw request and response files
2. Verify identity context and state delta completeness
3. Block report generation on any integrity failure

## Limitations
Detects tampering after recording; relies on honest capture at execution time.

## Safety Requirements
Ensure exported evidence redacts session cookies and bearer tokens.

## Test Cases
- Tamper with test evidence file and verify report generator refuses output

## Version
`2.0.0`
