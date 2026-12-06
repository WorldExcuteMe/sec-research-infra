---
name: cloud-supply-chain
description: Review cloud IAM boundaries, container/K8s isolation, dependency ecosystems,
  and CI/CD workflow trust boundaries.
whenToUse: When authorized scope includes cloud configuration, IaC, CI/CD pipelines,
  or OSS dependencies.
metadata:
  level: 3
  category: Domain
  version: 2.0.0
  tools:
  - mcp__sec_research__kb_hybrid_search
  - mcp__sec_research__env_health_check
---

# cloud-supply-chain (Level 3 · Domain)

## Purpose
Review cloud IAM boundaries, container/K8s isolation, dependency ecosystems, and CI/CD workflow trust boundaries.

## Preconditions
Authorized repository, IaC, or cloud metadata access.

## Required Context
Dependencies, workflow triggers, IAM policies, container specs.

## Inputs
Repo path or dependency manifest.

## Outputs
Supply-chain and IAM trust boundary findings.

## Tools
- `mcp__sec_research__kb_hybrid_search`
- `mcp__sec_research__env_health_check`

## Workflow
1. Audit dependency lockfiles against OSV/GHSA intelligence
2. Review CI/CD untrusted-input triggers and token permissions
3. Verify least-privilege IAM and isolation boundaries

## Limitations
Requires access to manifests, configs, or authorized cloud definitions.

## Safety Requirements
Read-only static configuration audit by default.

## Test Cases
- Match vulnerable package versions against synced OSV database

## Version
`2.0.0`
