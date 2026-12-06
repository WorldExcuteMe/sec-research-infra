---
name: evidence-collection
description: Capture reproducible, content-addressed SHA-256 request/response evidence
  with identity context, state delta, and secret redaction.
whenToUse: Whenever recording supporting or refuting observations for a hypothesis
  or finding.
metadata:
  level: 1
  category: Core
  version: 2.0.0
  tools:
  - mcp__sec_research__controlled_http_probe
  - mcp__sec_research__finding_create_and_stage
---

# evidence-collection (Level 1 · Core)

## Purpose
Capture reproducible, content-addressed SHA-256 request/response evidence with identity context, state delta, and secret redaction.

## Preconditions
Controlled experiment executed within authorized scope.

## Required Context
Raw HTTP request/response, caller identity, target resource owner, state change.

## Inputs
project_id, raw request/response, identity_context, state_delta.

## Outputs
Immutable SHA-256 evidence_id and redacted archive.

## Tools
- `mcp__sec_research__controlled_http_probe`
- `mcp__sec_research__finding_create_and_stage`

## Workflow
1. Record full request and response with identity and ownership metadata
2. Verify redaction of cookies/tokens before export
3. Store both positive signals and negative controls

## Limitations
Incomplete responses or missing negative controls cannot substantiate a verified finding.

## Safety Requirements
Never persist third-party real user PII or unredacted production credentials.

## Test Cases
- Record evidence and confirm SHA-256 verification detects file modification

## Version
`2.0.0`
