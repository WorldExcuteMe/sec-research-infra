---
name: patch-analysis
description: Inspect security commit diffs in full code context to extract security
  invariants and identify potential incomplete fixes.
whenToUse: When a CVE/GHSA references a GitHub commit or PR patch.
metadata:
  level: 2
  category: Research
  version: 2.0.0
  tools:
  - mcp__sec_research__intel_sync
  - mcp__sec_research__analyze_cve_to_research
---

# patch-analysis (Level 2 · Research)

## Purpose
Inspect security commit diffs in full code context to extract security invariants and identify potential incomplete fixes.

## Preconditions
Patch diff archived in security_intelligence/03_patch_intelligence/.

## Required Context
Commit diff, surrounding call chain, added tests, authorization/input/state changes.

## Inputs
patch_id or vuln_id.

## Outputs
Security invariant candidate and sibling-sink review checklist.

## Tools
- `mcp__sec_research__intel_sync`
- `mcp__sec_research__analyze_cve_to_research`

## Workflow
1. Inspect changed files, added constraints, and regression tests
2. Check whether fix enforces a root invariant or a narrow point check
3. Identify sibling entry points requiring equivalent protection

## Limitations
Local diff snippets alone are insufficient without verifying full caller context.

## Safety Requirements
Do not execute untrusted code from cloned repositories outside isolation.

## Test Cases
- Fetch real GitHub security commit diff and extract added security constraints

## Version
`2.0.0`
