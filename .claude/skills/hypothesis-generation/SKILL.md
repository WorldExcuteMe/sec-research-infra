---
name: hypothesis-generation
description: Formulate testable, falsifiable security hypotheses grounded in application
  architecture and retrieved KB knowledge.
whenToUse: After building the Attack Surface Model and before running targeted experiments.
metadata:
  level: 2
  category: Research
  version: 2.0.0
  tools:
  - mcp__sec_research__hypotheses_generate
  - mcp__sec_research__kb_hybrid_search
---

# hypothesis-generation (Level 2 · Research)

## Purpose
Formulate testable, falsifiable security hypotheses grounded in application architecture and retrieved KB knowledge.

## Preconditions
ASM populated with architecture, endpoints, identity, and workflows.

## Required Context
KB paradigms, invariants, patterns, target boundaries.

## Inputs
project_id.

## Outputs
Prioritized hypotheses in 6-state lifecycle with falsification criteria and budgets.

## Tools
- `mcp__sec_research__hypotheses_generate`
- `mcp__sec_research__kb_hybrid_search`

## Workflow
1. Retrieve KB paradigms matching target stack
2. Propose hypotheses covering both read and write/state operations
3. Specify explicit falsification criteria and kill budget for every hypothesis

## Limitations
Hypotheses are unproven claims until confirmed by Independent Validator.

## Safety Requirements
Never generate out-of-scope or destructive hypotheses.

## Test Cases
- Generate hypotheses on local app and verify every entry includes falsification_criteria

## Version
`2.0.0`
