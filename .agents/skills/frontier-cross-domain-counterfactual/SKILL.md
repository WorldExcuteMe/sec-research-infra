---
name: frontier-cross-domain-counterfactual
description: Synthesize cross-domain security mechanisms (anti-keyword-stitching)
  and run counterfactual assumption challenges.
whenToUse: When breaking out of common High-path convergence to uncover non-obvious
  cross-component or temporal flaws.
metadata:
  level: 2
  category: Frontier
  version: 2.0.0
  tools:
  - mcp__sec_research__frontier_run_discovery
  - mcp__sec_research__frontier_check_negative_kb
---

# frontier-cross-domain-counterfactual (Level 2 · Frontier)

## Purpose
Synthesize cross-domain security mechanisms (anti-keyword-stitching) and run counterfactual assumption challenges.

## Preconditions
Prior Art Map built for target domain.

## Required Context
Interacting architectural layers, baseline security assumptions, non-security protocol/DB specs.

## Inputs
research_area, target_context, focus_domains.

## Outputs
Mechanism-grounded cross-domain syntheses and counterfactual analyses with explicit counter-evidence.

## Tools
- `mcp__sec_research__frontier_run_discovery`
- `mcp__sec_research__frontier_check_negative_kb`

## Workflow
1. Explain Mechanism A, Mechanism B, interaction logic, and conflict explicitly
2. Challenge implicit baseline assumptions via counterfactual templates
3. Check Negative Knowledge Engine to avoid repeating falsified directions under identical scope

## Limitations
Synthesized ideas are unproven hypotheses until independently verified by experiment.

## Safety Requirements
Never treat unverified speculation as confirmed vulnerability.

## Test Cases
- Verify anti-keyword-stitching gate rejects brief syntheses without mechanism logic

## Version
`2.0.0`
