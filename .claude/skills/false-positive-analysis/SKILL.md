---
name: false-positive-analysis
description: Systematically test falsification conditions and classify rejected findings
  into the 11-category failed_cases taxonomy.
whenToUse: Whenever an anomalous response is observed or a candidate fails validation.
metadata:
  level: 5
  category: Evaluation
  version: 2.0.0
  tools:
  - mcp__sec_research__kb_list_candidates
---

# false-positive-analysis (Level 5 · Evaluation)

## Purpose
Systematically test falsification conditions and classify rejected findings into the 11-category failed_cases taxonomy.

## Preconditions
Candidate or anomalous experiment recorded.

## Required Context
Normal business behavior, negative control response, program policy.

## Inputs
Experiment logs and rejected finding details.

## Outputs
Categorized failed_case entry and concrete lesson learned.

## Tools
- `mcp__sec_research__kb_list_candidates`

## Workflow
1. Test falsification criteria before assuming vulnerability
2. Check whether behavior is intended functionality or out-of-scope
3. Record structured attribution in failed_cases DB

## Limitations
Requires explicit negative controls.

## Safety Requirements
Stop falsification effort once hypothesis kill budget is reached.

## Test Cases
- Log rejected candidate and confirm failed_cases entry created

## Version
`2.0.0`
