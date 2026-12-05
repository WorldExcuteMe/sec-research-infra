---
name: benchmark-evaluation
description: Run Training/Validation/Hidden Test benchmarks, cross-framework migration
  tests, and regression comparisons.
whenToUse: After changing prompts, skills, retrieval algorithms, or knowledge base
  schemas.
metadata:
  level: 5
  category: Evaluation
  version: 2.0.0
  tools:
  - mcp__sec_research__kb_stats
---

# benchmark-evaluation (Level 5 · Evaluation)

## Purpose
Run Training/Validation/Hidden Test benchmarks, cross-framework migration tests, and regression comparisons.

## Preconditions
Benchmark suite and isolated local labs available.

## Required Context
Baseline run metrics and current profile version.

## Inputs
suite_name, split (train/val/test), profile_version.

## Outputs
12-metric benchmark report and regression diff vs prior stable version.

## Tools
- `mcp__sec_research__kb_stats`

## Workflow
1. Run fixed offline + local migration benchmarks without leaking test set
2. Compare all 12 metrics against baseline
3. Flag any regression before promoting candidate skill/prompt updates

## Limitations
Hidden test split must never be used to tune rules directly.

## Safety Requirements
All dynamic benchmarks run strictly on 127.0.0.1 isolated fixtures.

## Test Cases
- Run regression benchmark and verify zero-degradation comparison output

## Version
`2.0.0`
