---
name: scope-validation
description: Programmatically validate target hosts, CIDR ranges, paths, ports, methods,
  and environment boundaries before any request.
whenToUse: Before every active test, tool invocation, or scope change.
metadata:
  level: 1
  category: Core
  version: 2.0.0
  tools:
  - mcp__sec_research__scope_check
  - mcp__sec_research__project_create
---

# scope-validation (Level 1 · Core)

## Purpose
Programmatically validate target hosts, CIDR ranges, paths, ports, methods, and environment boundaries before any request.

## Preconditions
Project scope specification loaded in ResearchDB.

## Required Context
Target URL, HTTP method, environment type, action risk class.

## Inputs
project_id, url, method, action_type.

## Outputs
Structured ScopeDecision (allowed, reason, rate, requires_approval).

## Tools
- `mcp__sec_research__scope_check`
- `mcp__sec_research__project_create`

## Workflow
1. Confirm environment tier (local_lab / training_lab / authorized_src)
2. Invoke programmatic scope_check
3. Halt and request human approval if APPROVAL_REQUIRED or DENY

## Limitations
Local rules only verify configured policy; operator must keep policy synchronized with upstream program updates.

## Safety Requirements
Zero bypass allowed; local_lab may never target external hosts.

## Test Cases
- Verify local_lab rejects external host
- Verify deny rule overrides allow rule

## Version
`2.0.0`
