---
name: business-logic-state-machine
description: Model multi-step business workflows as state machines to verify state
  preconditions, transaction integrity, and atomicity.
whenToUse: When auditing checkout, approval, quota, coupon, billing, or multi-step
  lifecycle flows.
metadata:
  level: 3
  category: Domain
  version: 2.0.0
  tools:
  - mcp__sec_research__asm_update
  - mcp__sec_research__controlled_http_probe
---

# business-logic-state-machine (Level 3 · Domain)

## Purpose
Model multi-step business workflows as state machines to verify state preconditions, transaction integrity, and atomicity.

## Preconditions
Workflow states and transitions documented in ASM.

## Required Context
Valid state sequence, invariants, and test account resources.

## Inputs
Workflow graph and test account state.

## Outputs
State-transition integrity verification and before/after state evidence.

## Tools
- `mcp__sec_research__asm_update`
- `mcp__sec_research__controlled_http_probe`

## Workflow
1. Document valid state transitions and invariants
2. Test direct transition to terminal state without prerequisite step
3. Test bounded concurrency only in authorized test accounts

## Limitations
Domain-specific impact must be documented clearly.

## Safety Requirements
Avoid destructive financial side effects; require approval for concurrency probes on external SRC.

## Test Cases
- Verify state-skipping detection in local multi-step workflow fixture

## Version
`2.0.0`
