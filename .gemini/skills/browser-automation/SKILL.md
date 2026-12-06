---
name: browser-automation
description: Drive headless Microsoft Edge via Playwright/CDP for SPA route discovery,
  DOM verification, and authenticated workflow capture.
whenToUse: When target is a client-rendered SPA or requires real browser DOM execution
  proof.
metadata:
  level: 4
  category: Execution
  version: 2.0.0
  tools:
  - mcp__sec_research__scope_check
  - mcp__sec_research__env_health_check
---

# browser-automation (Level 4 · Execution)

## Purpose
Drive headless Microsoft Edge via Playwright/CDP for SPA route discovery, DOM verification, and authenticated workflow capture.

## Preconditions
Microsoft Edge and Playwright available in .venv.

## Required Context
Authorized local/target URL, isolated browser profile.

## Inputs
Target URL and verification assertion.

## Outputs
Captured DOM state, network API routes, and execution verdict.

## Tools
- `mcp__sec_research__scope_check`
- `mcp__sec_research__env_health_check`

## Workflow
1. Validate URL with Scope Guard
2. Launch isolated headless Edge via Playwright channel='msedge'
3. Capture XHR/fetch routes and verify DOM assertions

## Limitations
Avoid launching multiple concurrent browser instances under 15.2 GB RAM limit.

## Safety Requirements
Always use ephemeral browser contexts with zero persisted personal cookies.

## Test Cases
- Verify Playwright launches local Edge against 127.0.0.1 fixture

## Version
`2.0.0`
