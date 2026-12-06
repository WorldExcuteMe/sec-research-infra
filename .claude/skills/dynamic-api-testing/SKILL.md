---
name: dynamic-api-testing
description: Execute rate-bounded OpenAPI/GraphQL schema validation and stateful dynamic
  testing via Schemathesis and Scope Guard.
whenToUse: When an OpenAPI or GraphQL schema is available for an authorized API.
metadata:
  level: 4
  category: Execution
  version: 2.0.0
  tools:
  - mcp__sec_research__scope_check
  - mcp__sec_research__asm_update
---

# dynamic-api-testing (Level 4 · Execution)

## Purpose
Execute rate-bounded OpenAPI/GraphQL schema validation and stateful dynamic testing via Schemathesis and Scope Guard.

## Preconditions
Schema file and Scope Guard rate limits configured.

## Required Context
API schema, test credentials, allowed methods.

## Inputs
Schema URL/path and bounded test budget.

## Outputs
Contract deviations staged as unverified candidates.

## Tools
- `mcp__sec_research__scope_check`
- `mcp__sec_research__asm_update`

## Workflow
1. Validate API host and methods against Scope Guard
2. Run bounded schema checks against local/test environment
3. Triage anomalies into verifiable hypotheses rather than raw bug claims

## Limitations
500 errors alone do not prove a security vulnerability.

## Safety Requirements
Strictly enforce low RPS and exclude destructive endpoints.

## Test Cases
- Verify Schemathesis CLI health check in .venv

## Version
`2.0.0`
