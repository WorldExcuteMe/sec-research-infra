---
name: authz-bola-matrix
description: Construct and execute a subject x object x operation authorization matrix
  covering read, write, and cross-tenant paths.
whenToUse: Whenever an application supports multiple users, roles, or tenants.
metadata:
  level: 3
  category: Domain
  version: 2.0.0
  tools:
  - mcp__sec_research__controlled_http_probe
  - mcp__sec_research__finding_validate_oracle
---

# authz-bola-matrix (Level 3 · Domain)

## Purpose
Construct and execute a subject x object x operation authorization matrix covering read, write, and cross-tenant paths.

## Preconditions
At least two self-owned isolated test accounts.

## Required Context
Object IDs owned by Test Account A and Test Account B; read and write endpoints.

## Inputs
Authorization matrix specification.

## Outputs
Cell-by-cell allowed/denied/violated results with SHA-256 evidence.

## Tools
- `mcp__sec_research__controlled_http_probe`
- `mcp__sec_research__finding_validate_oracle`

## Workflow
1. Enumerate subjects, owned objects, and read/write operations
2. Execute controlled cross-account differential requests using only self-owned test objects
3. Verify state delta independently via BOLA Oracle

## Limitations
Needs two isolated test accounts.

## Safety Requirements
Strictly limited to self-controlled test accounts and objects.

## Test Cases
- Run cross_account Oracle against local fixture positive and negative controls

## Version
`2.0.0`
