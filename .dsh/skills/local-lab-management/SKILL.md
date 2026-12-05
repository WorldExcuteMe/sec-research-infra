---
name: local-lab-management
description: Manage isolated local research labs (127.0.0.1 variant fixtures and Juice
  Shop) for validation and migration benchmarks.
whenToUse: When running Benchmark suites, Oracle verification, or knowledge migration
  experiments.
metadata:
  level: 4
  category: Execution
  version: 2.0.0
  tools:
  - mcp__sec_research__project_create
  - mcp__sec_research__env_health_check
---

# local-lab-management (Level 4 · Execution)

## Purpose
Manage isolated local research labs (127.0.0.1 variant fixtures and Juice Shop) for validation and migration benchmarks.

## Preconditions
Local ports free and memory budget checked.

## Required Context
Lab configuration and loopback-only scope.

## Inputs
Lab target name and port.

## Outputs
Running loopback lab endpoint and clean teardown confirmation.

## Tools
- `mcp__sec_research__project_create`
- `mcp__sec_research__env_health_check`

## Workflow
1. Bind strictly to 127.0.0.1
2. Run isolated experiments and Oracles
3. Shut down lab immediately after completion to preserve RAM

## Limitations
Keep only one local lab running at a time on 15.2 GB RAM host.

## Safety Requirements
Never bind vulnerable test fixtures to 0.0.0.0.

## Test Cases
- Start isolated local variant fixture on 127.0.0.1 and verify clean shutdown

## Version
`2.0.0`
