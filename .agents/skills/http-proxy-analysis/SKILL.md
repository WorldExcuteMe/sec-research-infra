---
name: http-proxy-analysis
description: Capture, inspect, diff, and replay HTTP/HTTPS traffic via mitmproxy and
  controlled HTTP probes.
whenToUse: When analyzing live browser/API flows, headers, tokens, or differential
  responses.
metadata:
  level: 4
  category: Execution
  version: 2.0.0
  tools:
  - mcp__sec_research__controlled_http_probe
  - mcp__sec_research__asm_update
---

# http-proxy-analysis (Level 4 · Execution)

## Purpose
Capture, inspect, diff, and replay HTTP/HTTPS traffic via mitmproxy and controlled HTTP probes.

## Preconditions
mitmproxy installed in .venv and Scope Guard configured.

## Required Context
Project scope, identity contexts, target endpoints.

## Inputs
Captured flows or probe parameters.

## Outputs
Normalized ASM endpoints and redacted request/response evidence.

## Tools
- `mcp__sec_research__controlled_http_probe`
- `mcp__sec_research__asm_update`

## Workflow
1. Capture authorized traffic flows
2. Extract endpoints, parameters, and identity headers into ASM
3. Replay minimal differential mutations through Scope Guard

## Limitations
Encrypted traffic requires authorized local CA trust in isolated browser profile.

## Safety Requirements
Redact Authorization and Cookie headers before exporting artifacts.

## Test Cases
- Verify mitmproxy binary health check and controlled probe logging

## Version
`2.0.0`
