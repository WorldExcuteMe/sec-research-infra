---
name: cloud-native-k8s-sandbox
description: Audit Go/Kubernetes/Container/Sandbox/SSO control planes for Critical
  PodTemplate escalation, rootfs symlink escape, kubeconfig exec, and cross-tenant
  identity flaws.
whenToUse: When deeply auditing a single cloud-native, PaaS, sandbox, or multi-tenant
  SaaS repository.
metadata:
  level: 3
  category: Domain
  version: 2.0.0
  tools:
  - mcp__sec_research__exec_cloud_native_audit
  - mcp__sec_research__exec_icp_scaffold
  - mcp__sec_research__auto_pre_audit_gate
---

# cloud-native-k8s-sandbox (Level 3 · Domain)

## Purpose
Audit Go/Kubernetes/Container/Sandbox/SSO control planes for Critical PodTemplate escalation, rootfs symlink escape, kubeconfig exec, and cross-tenant identity flaws.

## Preconditions
Target passed Pre-Audit ROI Gate and is cloned locally.

## Required Context
K8s CRD handlers, rootfs helpers, Compose/kubeconfig parsers, SSO/SAML/SCIM lookup paths.

## Inputs
repo_path, optional subpath.

## Outputs
Ranked Critical leads mapped to ICP proof obligations.

## Tools
- `mcp__sec_research__exec_cloud_native_audit`
- `mcp__sec_research__exec_icp_scaffold`
- `mcp__sec_research__auto_pre_audit_gate`

## Workflow
1. Run Step-0 pre_audit_gate for dedup, anti-AI policy, PR collision, and image drift
2. Run CloudNativeCriticalAuditor and inspect sibling routes in a single deep context
3. Verify exploit & minimal patch on real unmodified boundary without subagent fan-out

## Limitations
Static hits require caller-context and negative-control proof before confirmation.

## Safety Requirements
All container/K8s/sandbox tests stay strictly inside local isolated test environments.

## Test Cases
- Detect PodTemplate escalation and rootfs symlink write while ignoring guarded code

## Version
`2.0.0`
