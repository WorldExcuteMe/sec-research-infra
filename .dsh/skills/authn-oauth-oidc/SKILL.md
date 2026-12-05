---
name: authn-oauth-oidc
description: Analyze OAuth 2.0, OIDC, SSO, JWT, and session lifecycle boundaries for
  token audience, issuer, and binding flaws.
whenToUse: When application uses federated login, JWTs, OAuth/OIDC, or multi-tenant
  SSO.
metadata:
  level: 3
  category: Domain
  version: 2.0.0
  tools:
  - mcp__sec_research__asm_update
  - mcp__sec_research__controlled_http_probe
---

# authn-oauth-oidc (Level 3 · Domain)

## Purpose
Analyze OAuth 2.0, OIDC, SSO, JWT, and session lifecycle boundaries for token audience, issuer, and binding flaws.

## Preconditions
Identity model documented in ASM.

## Required Context
Token claims, redirect flows, session rotation rules, tenant context propagation.

## Inputs
Identity model and isolated test accounts.

## Outputs
Verified authentication boundary assessment.

## Tools
- `mcp__sec_research__asm_update`
- `mcp__sec_research__controlled_http_probe`

## Workflow
1. Map token issuance, verification, and revocation boundaries
2. Verify aud/iss/exp/tenant claim enforcement across downstream services
3. Verify session invalidation and CSRF/state binding

## Limitations
Requires test accounts across roles/tenants.

## Safety Requirements
Never test against real user credentials or brute-force login endpoints.

## Test Cases
- Verify cross-tenant token replay rejection or confirmation in local lab

## Version
`2.0.0`
