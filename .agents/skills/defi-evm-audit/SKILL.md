---
name: defi-evm-audit
description: Audit EVM/Solidity smart contracts via Zellic Forky-style upstream fork
  differential analysis, economic/EIP-7702 invariants, and local Foundry verification.
whenToUse: When auditing DeFi vaults, AMMs, lending markets, bridges, or EIP-7702
  smart accounts.
metadata:
  level: 3
  category: Domain
  version: 2.0.0
  tools:
  - mcp__sec_research__defi_fork_diff
  - mcp__sec_research__defi_invariant_harness
  - mcp__sec_research__auto_target_ledger
---

# defi-evm-audit (Level 3 · Domain)

## Purpose
Audit EVM/Solidity smart contracts via Zellic Forky-style upstream fork differential analysis, economic/EIP-7702 invariants, and local Foundry verification.

## Preconditions
Protocol passed AuditTargetLedger dedup check and Solidity source tree is local.

## Required Context
Target contracts, optional upstream fork baseline, Foundry toolchain.

## Inputs
target_dir, optional upstream_dir, protocol_name.

## Outputs
Ranked semantic fork deltas and local-only StdInvariant Foundry test harness.

## Tools
- `mcp__sec_research__defi_fork_diff`
- `mcp__sec_research__defi_invariant_harness`
- `mcp__sec_research__auto_target_ledger`

## Workflow
1. Check DeFi dedup ledger first
2. Diff target contracts against upstream reference to isolate modifier/math/callback deltas
3. Generate StdInvariant Foundry harness and verify strictly on local Anvil fork

## Limitations
Requires real Foundry execution on local fork to confirm economic extractability.

## Safety Requirements
NEVER broadcast transactions to live networks or mainnets.

## Test Cases
- Detect removed nonReentrant modifier in fork diff and generate valid Foundry harness

## Version
`2.0.0`
