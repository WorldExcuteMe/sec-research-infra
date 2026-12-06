---
name: static-patch-analysis
description: Run local SAST (Bandit / AST rules) and Git commit diff inspection on
  authorized source repositories.
whenToUse: When source code or open-source security patches are in scope.
metadata:
  level: 4
  category: Execution
  version: 2.0.0
  tools:
  - mcp__sec_research__analyze_cve_to_research
  - mcp__sec_research__env_health_check
---

# static-patch-analysis (Level 4 · Execution)

## Purpose
Run local SAST (Bandit / AST rules) and Git commit diff inspection on authorized source repositories.

## Preconditions
Authorized local source tree or archived patch diff.

## Required Context
Target language, security invariant being audited.

## Inputs
Source path or commit SHA.

## Outputs
Candidate sink locations and patch invariant summary.

## Tools
- `mcp__sec_research__analyze_cve_to_research`
- `mcp__sec_research__env_health_check`

## Workflow
1. Run static analyzer on scoped source tree
2. Cross-check flagged sinks against full caller authorization context
3. Verify candidate dynamically in local build before confirming

## Limitations
Static findings are candidates only until context and reachability are verified.

## Safety Requirements
Never execute untrusted repo build scripts without review.

## Test Cases
- Run Bandit health check on local fixture

## Version
`2.0.0`
