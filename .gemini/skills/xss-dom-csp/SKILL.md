---
name: xss-dom-csp
description: Analyze output encoding contexts, DOM sinks, sanitizer boundaries, and
  CSP enforcement with real headless browser verification.
whenToUse: When user input reaches HTML, JS, SVG, or client-side DOM sinks.
metadata:
  level: 3
  category: Domain
  version: 2.0.0
  tools:
  - mcp__sec_research__controlled_http_probe
  - mcp__sec_research__finding_validate_oracle
---

# xss-dom-csp (Level 3 · Domain)

## Purpose
Analyze output encoding contexts, DOM sinks, sanitizer boundaries, and CSP enforcement with real headless browser verification.

## Preconditions
Reflected or stored canary confirmed in response/DOM.

## Required Context
Exact rendering context, CSP header, sanitizer library.

## Inputs
Target URL and benign execution canary.

## Outputs
Context-verified browser execution verdict.

## Tools
- `mcp__sec_research__controlled_http_probe`
- `mcp__sec_research__finding_validate_oracle`

## Workflow
1. Determine exact output context with benign canary
2. Verify encoding and sanitizer behavior
3. Confirm real execution in headless Edge rather than guessing from raw HTML

## Limitations
Raw reflection without execution proof is insufficient.

## Safety Requirements
Use only benign isolated test canaries.

## Test Cases
- Run XSS filter probe Oracle against local mock server

## Version
`2.0.0`
