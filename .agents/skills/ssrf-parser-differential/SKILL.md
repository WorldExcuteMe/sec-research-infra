---
name: ssrf-parser-differential
description: Assess server-side URL fetchers and webhooks for parser differentials,
  redirect handling, and egress boundary enforcement.
whenToUse: When endpoints fetch remote URLs, webhooks, avatars, or document imports.
metadata:
  level: 3
  category: Domain
  version: 2.0.0
  tools:
  - mcp__sec_research__controlled_http_probe
  - mcp__sec_research__finding_validate_oracle
---

# ssrf-parser-differential (Level 3 · Domain)

## Purpose
Assess server-side URL fetchers and webhooks for parser differentials, redirect handling, and egress boundary enforcement.

## Preconditions
Authorized local callback listener or interactsh endpoint.

## Required Context
URL parameters, redirect handling, egress allowlist.

## Inputs
Endpoint and controlled canary callback URL.

## Outputs
Verified egress validation verdict.

## Tools
- `mcp__sec_research__controlled_http_probe`
- `mcp__sec_research__finding_validate_oracle`

## Workflow
1. Test controlled callback reachability
2. Check redirect and hostname parser consistency
3. Validate negative control against disallowed internal destinations

## Limitations
Blind paths require verifiable OAST telemetry.

## Safety Requirements
Never exfiltrate cloud credentials or pivot into unauthorized internal networks.

## Test Cases
- Run SSRF whitelist Oracle against local mock server

## Version
`2.0.0`
