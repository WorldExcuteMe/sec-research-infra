---
name: api-security
description: Audit REST and GraphQL APIs for schema drift, intra-API behavioral inconsistency,
  version divergence, and state flaws.
whenToUse: When target exposes REST, GraphQL, OpenAPI, or API Gateway surfaces.
metadata:
  level: 3
  category: Domain
  version: 2.0.0
  tools:
  - mcp__sec_research__asm_update
  - mcp__sec_research__controlled_http_probe
---

# api-security (Level 3 · Domain)

## Purpose
Audit REST and GraphQL APIs for schema drift, intra-API behavioral inconsistency, version divergence, and state flaws.

## Preconditions
API endpoints and auth model recorded in ASM.

## Required Context
OpenAPI/GraphQL schemas, API versions, gateway routing rules.

## Inputs
project_id, endpoint inventory.

## Outputs
API behavioral consistency hypotheses and differential test plan.

## Tools
- `mcp__sec_research__asm_update`
- `mcp__sec_research__controlled_http_probe`

## Workflow
1. Map API versions, verbs, and batch/GraphQL resolvers
2. Compare authorization and validation consistency across equivalent routes
3. Test bounded contract and schema boundary violations

## Limitations
Requires valid authenticated context for non-public endpoints.

## Safety Requirements
Respect API rate limits and avoid mutating non-test resources.

## Test Cases
- Detect missing ownership check on write route sibling of protected read route

## Version
`2.0.0`
