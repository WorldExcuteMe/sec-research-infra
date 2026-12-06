---
name: web-cache-smuggling
description: Evaluate reverse proxy, CDN, HTTP/2 downgrade, and web cache key consistency
  using isolated cache-buster probes.
whenToUse: When architecture includes CDN, reverse proxy, or shared web caching.
metadata:
  level: 3
  category: Domain
  version: 2.0.0
  tools:
  - mcp__sec_research__scope_check
  - mcp__sec_research__controlled_http_probe
---

# web-cache-smuggling (Level 3 · Domain)

## Purpose
Evaluate reverse proxy, CDN, HTTP/2 downgrade, and web cache key consistency using isolated cache-buster probes.

## Preconditions
Multi-layer HTTP architecture fingerprinted and authorized.

## Required Context
Proxy/origin stack, cache headers, HTTP/2 ALPN support.

## Inputs
Target host, isolated cache-buster parameter.

## Outputs
Parser/cache consistency verdict.

## Tools
- `mcp__sec_research__scope_check`
- `mcp__sec_research__controlled_http_probe`

## Workflow
1. Identify caching behavior and unkeyed inputs using unique cache-busters
2. Check parser normalization consistency between edge and origin
3. Confirm zero impact on shared user cache keys

## Limitations
High risk of affecting shared caches if cache-busters are omitted.

## Safety Requirements
Always isolate probes with unique cache-busters; never poison shared production pages.

## Test Cases
- Verify header normalization differential in local lab fixture

## Version
`2.0.0`
