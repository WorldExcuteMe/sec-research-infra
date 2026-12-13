---
name: informal-correctness-proof
description: Construct an Anthropic-style Informal Correctness Proof (ICP) for crown-jewel
  trust boundaries to surface counterexamples where proof obligations fail.
whenToUse: During deep single-repo logic/Critical auditing before writing ad-hoc payloads.
metadata:
  level: 2
  category: Research
  version: 2.0.0
  tools:
  - mcp__sec_research__exec_icp_scaffold
  - mcp__sec_research__exec_cloud_native_audit
---

# informal-correctness-proof (Level 2 · Research)

## Purpose
Construct an Anthropic-style Informal Correctness Proof (ICP) for crown-jewel trust boundaries to surface counterexamples where proof obligations fail.

## Preconditions
Target repository cloned/opened locally and primary trust boundary selected.

## Required Context
Stated security invariant, caller preconditions, full source call chain.

## Inputs
repo, boundary_name, stated_invariant.

## Outputs
Persisted ICP proof sheet tracking unproven claims and Anti-Oracle-Cheating status.

## Tools
- `mcp__sec_research__exec_icp_scaffold`
- `mcp__sec_research__exec_cloud_native_audit`

## Workflow
1. Scaffold ICP proof sheet for selected boundary
2. Attempt to verify every proof obligation against unmodified source code
3. Turn unproven assumptions into falsifiable counterexamples verified on real boundary

## Limitations
Proof completeness depends on reading all sibling call paths and constructor defaults.

## Safety Requirements
Never relax assertions or mock security boundaries (Anti-Oracle-Cheating Guard).

## Test Cases
- Scaffold multi_tenant_sso_scim ICP sheet and verify oracle integrity checks

## Version
`2.0.0`
