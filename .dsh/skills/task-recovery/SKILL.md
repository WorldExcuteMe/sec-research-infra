---
name: task-recovery
description: Resume interrupted multi-stage research tasks cleanly using persisted
  DB state, sync cursors, and hypothesis checkpoints.
whenToUse: After timeouts, rate-limit pauses, circuit breaker trips, or new agent
  sessions.
metadata:
  level: 1
  category: Core
  version: 2.0.0
  tools:
  - mcp__sec_research__kb_stats
  - mcp__sec_research__env_health_check
---

# task-recovery (Level 1 · Core)

## Purpose
Resume interrupted multi-stage research tasks cleanly using persisted DB state, sync cursors, and hypothesis checkpoints.

## Preconditions
Project state and sync runs stored in ResearchDB.

## Required Context
project_id or source_id, recent sync_runs and hypotheses states.

## Inputs
project_id, failure/timeout context.

## Outputs
Recovered state summary and next resumable step.

## Tools
- `mcp__sec_research__kb_stats`
- `mcp__sec_research__env_health_check`

## Workflow
1. Inspect persisted project hypotheses, experiments, and sync cursors
2. Verify environment health and circuit breaker cooldowns
3. Resume from last unverified checkpoint without duplicating work

## Limitations
Cannot recover external ephemeral lab sessions whose tokens expired.

## Safety Requirements
Re-verify scope and cooldown status before resuming active probes.

## Test Cases
- Verify incremental sync cursor resumes without duplicating existing records

## Version
`2.0.0`
