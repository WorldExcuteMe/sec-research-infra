---
name: frontier-oss-patch-lineage
description: Audit GitHub open-source repositories via Patch Lineage, Security Invariant
  Mining, and cross-version behavioral comparison.
whenToUse: When conducting vulnerability research on open-source GitHub repositories,
  libraries, frameworks, or protocol implementations.
metadata:
  level: 2
  category: Frontier
  version: 2.0.0
  tools:
  - mcp__sec_research__frontier_scan_oss_repo
  - mcp__sec_research__frontier_ingest_github_evolution
---

# frontier-oss-patch-lineage (Level 2 · Frontier)

## Purpose
Audit GitHub open-source repositories via Patch Lineage, Security Invariant Mining, and cross-version behavioral comparison.

## Preconditions
Local clone of authorized OSS repository or archived patch commits.

## Required Context
Security commits, sibling route/handler code, unit/integration tests, OS/version branches.

## Inputs
repo_dir or repo_full_name.

## Outputs
Patch lineage family, candidate cross-route invariant inconsistencies, and local reproduction plan.

## Tools
- `mcp__sec_research__frontier_scan_oss_repo`
- `mcp__sec_research__frontier_ingest_github_evolution`

## Workflow
1. Ingest recent OSS commit evolution and cluster related CVE patches into a lineage
2. Scan sibling routes/branches for omitted security invariants
3. Verify candidate gaps in an isolated local build before reporting via responsible disclosure

## Limitations
Local diff or handler window inspection requires full call-chain verification.

## Safety Requirements
Follow responsible disclosure / GitHub Security Advisories for any verified OSS vulnerability.

## Test Cases
- Scan local fixture repository and detect unguarded sibling write route

## Version
`2.0.0`
