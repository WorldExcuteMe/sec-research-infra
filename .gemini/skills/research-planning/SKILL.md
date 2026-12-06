---
name: research-planning
description: Design a structured, hypothesis-driven security research plan scoped
  to target architecture, budget, and compliance rules.
whenToUse: At the start of any authorized research engagement or before executing
  experiments.
metadata:
  level: 1
  category: Core
  version: 2.0.0
  tools:
  - mcp__sec_research__kb_hybrid_search
  - mcp__sec_research__asm_update
  - mcp__sec_research__hypotheses_generate
---

# research-planning (Level 1 · Core)

## Purpose
Design a structured, hypothesis-driven security research plan scoped to target architecture, budget, and compliance rules.

## Preconditions
Authorized project profile exists with verified scope and budget.

## Required Context
Project scope, architecture summary, top relevant KB items.

## Inputs
project_id, architecture model, budget constraints.

## Outputs
Prioritized research plan JSON with kill budgets and falsification rules.

## Tools
- `mcp__sec_research__kb_hybrid_search`
- `mcp__sec_research__asm_update`
- `mcp__sec_research__hypotheses_generate`

## Workflow
1. Query KB for architecture-relevant patterns and invariants
2. Model application boundaries in ASM
3. Generate prioritized hypotheses with falsification criteria
4. Assign strict per-hypothesis request and time budgets

## Limitations
Plan quality depends on completeness of initial architecture and API inventory.

## Safety Requirements
Must enforce Scope Guard and stop on out-of-scope or ambiguous boundaries.

## Test Cases
- Create local_lab project and verify plan outputs ordered steps with falsification criteria

## Version
`2.0.0`
