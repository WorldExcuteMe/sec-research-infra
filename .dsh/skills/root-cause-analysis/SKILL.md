---
name: root-cause-analysis
description: Trace observed security failures back to the violated architectural invariant,
  parser assumption, or state constraint.
whenToUse: After confirming a vulnerability or analyzing a CVE/failed case.
metadata:
  level: 2
  category: Research
  version: 2.0.0
  tools:
  - mcp__sec_research__kb_hybrid_search
  - mcp__sec_research__analyze_cve_to_research
---

# root-cause-analysis (Level 2 · Research)

## Purpose
Trace observed security failures back to the violated architectural invariant, parser assumption, or state constraint.

## Preconditions
Reproducible evidence or source/patch artifacts.

## Required Context
Component interactions, trust boundary, preconditions, negative controls.

## Inputs
Finding or CVE details and evidence.

## Outputs
Root-cause statement and generalized invariant.

## Tools
- `mcp__sec_research__kb_hybrid_search`
- `mcp__sec_research__analyze_cve_to_research`

## Workflow
1. Identify exact trust boundary crossed
2. Separate root invariant failure from surface trigger details
3. Record generalized transfer question for future audits

## Limitations
Black-box root cause remains inferred unless corroborated by source or differential tests.

## Safety Requirements
Clearly tag inferred root causes vs confirmed source facts.

## Test Cases
- Map BOLA evidence to missing server-side ownership invariant

## Version
`2.0.0`
