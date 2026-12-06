---
name: differential-testing
description: Compare responses across identities, HTTP methods, API versions, or proxy
  layers to isolate security inconsistencies.
whenToUse: When testing authorization matrices, parser differentials, or patch completeness.
metadata:
  level: 4
  category: Execution
  version: 2.0.0
  tools:
  - mcp__sec_research__controlled_http_probe
---

# differential-testing (Level 4 · Execution)

## Purpose
Compare responses across identities, HTTP methods, API versions, or proxy layers to isolate security inconsistencies.

## Preconditions
Two controlled test contexts (e.g., User A vs User B, v1 vs v2).

## Required Context
Baseline response, mutated context, expected invariant.

## Inputs
Paired request specifications.

## Outputs
Structured diff showing invariant preservation or violation.

## Tools
- `mcp__sec_research__controlled_http_probe`

## Workflow
1. Capture baseline response in authorized owner context
2. Replay identical resource operation in non-owner or alternate-path context
3. Verify both HTTP response and persistent state delta

## Limitations
Dynamic timestamps/nonces must be normalized when comparing responses.

## Safety Requirements
Operate only on isolated test accounts and resources.

## Test Cases
- Detect cross-account differential leak in local lab fixture

## Version
`2.0.0`
