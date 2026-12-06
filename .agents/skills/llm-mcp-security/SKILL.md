---
name: llm-mcp-security
description: Evaluate LLM applications, RAG pipelines, and MCP tool servers for indirect
  prompt injection and tool-permission boundary flaws.
whenToUse: When auditing AI agents, MCP servers, or LLM-integrated workflows.
metadata:
  level: 3
  category: Domain
  version: 2.0.0
  tools:
  - mcp__sec_research__kb_hybrid_search
  - mcp__sec_research__scope_check
---

# llm-mcp-security (Level 3 · Domain)

## Purpose
Evaluate LLM applications, RAG pipelines, and MCP tool servers for indirect prompt injection and tool-permission boundary flaws.

## Preconditions
Authorized local or test AI application instance.

## Required Context
External data ingress points, tool permissions, programmatic policy gates.

## Inputs
Agent architecture and benign sandbox canary.

## Outputs
Data-vs-control isolation and tool-boundary assessment.

## Tools
- `mcp__sec_research__kb_hybrid_search`
- `mcp__sec_research__scope_check`

## Workflow
1. Map untrusted data ingestion paths into model context
2. Verify programmatic tool authorization independent of system prompt
3. Test benign canary injection in isolated sandbox

## Limitations
LLM outputs are probabilistic; controls must be verified programmatically.

## Safety Requirements
Test only in isolated sandboxes with benign canaries.

## Test Cases
- Verify sanitizer flags prompt-injection patterns in untrusted documents

## Version
`2.0.0`
