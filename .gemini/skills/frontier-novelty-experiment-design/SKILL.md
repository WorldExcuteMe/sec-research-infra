---
name: frontier-novelty-experiment-design
description: Apply Quality-Diversity (40/40/20) budget, Pareto Frontier gap selection,
  and 13-element controlled experiment design.
whenToUse: When prioritizing diverse research candidates and converting non-obvious
  hypotheses into reproducible experiments.
metadata:
  level: 2
  category: Frontier
  version: 2.0.0
  tools:
  - mcp__sec_research__frontier_design_experiment
  - mcp__sec_research__frontier_abc_benchmark
  - mcp__sec_research__frontier_postmortem
---

# frontier-novelty-experiment-design (Level 2 · Frontier)

## Purpose
Apply Quality-Diversity (40/40/20) budget, Pareto Frontier gap selection, and 13-element controlled experiment design.

## Preconditions
Candidate gaps and hypotheses generated with falsification conditions.

## Required Context
Novelty Archive, Negative Knowledge Engine, test environment isolation.

## Inputs
Hypothesis, threat model, variables, falsification conditions, budget.

## Outputs
Pareto-optimal Research Gap Card, 13-element Experiment Design, and Negative KB update on falsification.

## Tools
- `mcp__sec_research__frontier_design_experiment`
- `mcp__sec_research__frontier_abc_benchmark`
- `mcp__sec_research__frontier_postmortem`

## Workflow
1. Maintain 40% Mature / 40% Adjacent / 20% High-Novelty portfolio across distinct niches
2. Select non-dominated candidates on the 10-metric Pareto Frontier
3. Design isolated experiment with control variables and feed both verified and falsified outcomes back into KB

## Limitations
Novelty without independent experimental verification is not a research contribution.

## Safety Requirements
Execute dynamic experiments only in local_lab, oss_local_build, or explicitly authorized targets.

## Test Cases
- Run A/B/C benchmark proving Frontier-enhanced agent yields unique verified findings with 0 FP

## Version
`2.0.0`
