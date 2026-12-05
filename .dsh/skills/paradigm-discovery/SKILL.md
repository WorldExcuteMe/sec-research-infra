---
name: paradigm-discovery
description: Abstract recurring architectural boundary failures across multiple papers
  and CVEs into evidence-backed Paradigm Cards.
whenToUse: When multiple independent vulnerabilities or papers reveal a structural
  weakness missed by legacy scanners.
metadata:
  level: 2
  category: Research
  version: 2.0.0
  tools:
  - mcp__sec_research__kb_hybrid_search
  - mcp__sec_research__kb_list_candidates
---

# paradigm-discovery (Level 2 · Research)

## Purpose
Abstract recurring architectural boundary failures across multiple papers and CVEs into evidence-backed Paradigm Cards.

## Preconditions
Supporting CVE/Patch/Paper evidence indexed in KB.

## Required Context
Architecture context, threat model, violated invariant, discovery signals, limitations.

## Inputs
Evidence links and 20-field Paradigm Card specification.

## Outputs
Staged Paradigm Card with explicit trust_status (Hypothesis until validated).

## Tools
- `mcp__sec_research__kb_hybrid_search`
- `mcp__sec_research__kb_list_candidates`

## Workflow
1. Verify the pattern reflects a real architectural/methodological shift rather than renaming a classic bug
2. Document discovery signals, validation method, and limitations
3. Stage as Hypothesis or Research-backed pending independent validation

## Limitations
Model speculation must never be marked Established or Independently Validated.

## Safety Requirements
Requires quality gate approval before entering production KB.

## Test Cases
- Confirm quality gate rejects a Paradigm Card lacking evidence citations

## Version
`2.0.0`
