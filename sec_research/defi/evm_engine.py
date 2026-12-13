"""First-Class EVM / DeFi Audit Engine (v3.0).

Includes:
1. EVM_INVARIANTS: 8 core economic, access-control, proxy, and EIP-7702 invariant specs.
2. ForkDifferentialAnalyzer (Zellic Forky style): compares a target Solidity directory
   against an upstream reference repo to isolate modified modifiers, rounding, callbacks,
   oracle math, upgradeability, and EIP-7702/signature handling.
3. generate_foundry_invariant_harness: emits clean StdInvariant Foundry test templates
   for strictly local Anvil/Foundry verification (zero live mainnet broadcast).
"""
from __future__ import annotations

import difflib
import hashlib
import os
import re
from pathlib import Path
from typing import Any

SKIP_SOL_DIRS = frozenset({".git", "node_modules", "lib", "out", "cache", "artifacts", "typechain-types"})

EVM_INVARIANTS: dict[str, dict[str, Any]] = {
    "erc4626_share_inflation_rounding": {
        "title": "ERC-4626 Vault Solvency & First-Depositor Inflation Guard",
        "severity": "Critical/High",
        "precondition": "Vault allows external deposit/mint/withdraw/redeem before liquidity threshold or with zero virtual offset.",
        "invariant_expr": "vault.convertToAssets(vault.totalSupply()) <= asset.balanceOf(address(vault))",
        "assertion_sol": "assertLe(target.convertToAssets(target.totalSupply()), underlying.balanceOf(address(target)), 'vault share insolvency');",
        "failure_mode": "Donation attack + rounding down shares to 0 steals subsequent depositors' funds.",
    },
    "amm_k_invariant_fot": {
        "title": "AMM Constant-Product / Liquidity Accounting & Fee-on-Transfer Safety",
        "severity": "Critical/High",
        "precondition": "Pool uses amount parameter rather than balanceOf(after) - balanceOf(before) or skips k verification in swap callback.",
        "invariant_expr": "uint256(reserve0) * uint256(reserve1) >= kLast",
        "assertion_sol": "assertGe(uint256(r0) * uint256(r1), kBaseline, 'AMM k invariant broken');",
        "failure_mode": "Fee-on-transfer deflation or reentrant callback drains pool reserves.",
    },
    "lending_health_factor_liquidation": {
        "title": "Lending Collateral Solvency & Self-Liquidation / Bad-Debt Bound",
        "severity": "Critical",
        "precondition": "Borrow/withdraw/liquidation modifies debt or collateral shares independently or misprices accrued interest.",
        "invariant_expr": "accountDebtValue <= accountCollateralValue * maxLTV",
        "assertion_sol": "assertTrue(target.isHealthy(actor) || target.canLiquidate(actor), 'unliquidatable insolvent account');",
        "failure_mode": "Stale interest index or bad-debt socialization skips seizing collateral, leaving protocol undercollateralized.",
    },
    "eip7702_delegation_signing_boundary": {
        "title": "EIP-7702 EOA Delegation, Cross-Chain Replay & Sponsor Isolation",
        "severity": "Critical",
        "precondition": "Contract verifies EIP-712 / EIP-7702 authorization tuples, 0xef0100 magic delegation, or sponsored relayer nonces.",
        "invariant_expr": "usedAuthDigest[digest] == true after execution && domainChainId == block.chainid",
        "assertion_sol": "assertTrue(target.nonce(signer) > prevNonce, 'EIP-7702 / permit nonce not consumed');",
        "failure_mode": "Missing chainId, verifyingContract, or persistent nonce allows cross-chain / relayer replay.",
    },
    "proxy_storage_collision_uninit": {
        "title": "Upgradeable Proxy Initialization Lock & Storage Slot Separation",
        "severity": "Critical",
        "precondition": "UUPS/Transparent/Beacon implementation leaves initialize() callable directly or alters storage layout.",
        "invariant_expr": "implementation.initialized() == true && proxyAdmin == expectedGovernance",
        "assertion_sol": "assertEq(target.owner(), expectedAdmin, 'proxy owner / initializer hijacked');",
        "failure_mode": "Uninitialized implementation + delegatecall selfdestruct or storage clash overwrites admin slot.",
    },
    "cross_chain_replay_domain_separator": {
        "title": "Bridge / Cross-Chain Message Replay & Source-Sender Authentication",
        "severity": "Critical",
        "precondition": "Receiver decodes cross-chain message without verifying canonical srcChainId, srcAddress, and replay bitmap.",
        "invariant_expr": "processedMessages[msgId] == true after first delivery",
        "assertion_sol": "assertTrue(target.processed(sampleMsgId), 'cross-chain message replay risk');",
        "failure_mode": "Unauthenticated cross-chain endpoint mints unbacked wrapped tokens.",
    },
    "flash_loan_callback_msg_sender": {
        "title": "Flash-Loan / Arbitrary External Callback Caller & CEI Enforcement",
        "severity": "Critical/High",
        "precondition": "Callback handler (`uniswapV3SwapCallback`, `onFlashLoan`, `receiveFlashLoan`) trusts caller without pool factory verification.",
        "invariant_expr": "msg.sender == authorizedPool && reentrancyLocked == true",
        "assertion_sol": "assertGe(address(target).balance, baselineEth, 'callback drained protocol ETH');",
        "failure_mode": "Attacker invokes callback directly to unlock collateral or falsify repayment.",
    },
    "oracle_stale_manipulation": {
        "title": "Oracle Freshness, Spot-Reserve Independence & Decimals Scaling",
        "severity": "Critical/High",
        "precondition": "Protocol prices collateral via Chainlink latestRoundData without updatedAt/round checks or uses spot AMM slot0/reserves.",
        "invariant_expr": "price > 0 && block.timestamp - updatedAt <= maxStaleDelay",
        "assertion_sol": "assertGt(target.getSafePrice(), 0, 'oracle returned zero or stale price');",
        "failure_mode": "Flash-loan spot price manipulation or stale L2 sequencer price triggers false liquidations or over-borrowing.",
    },
}

_SIGNAL_RULES: list[tuple[str, int, re.Pattern[str]]] = [
    (
        "modifier_removed_or_weakened",
        30,
        re.compile(r"\b(?:onlyOwner|onlyRole|nonReentrant|whenNotPaused|require\s*\(|revert\s+)\b"),
    ),
    (
        "external_call_or_callback_added",
        25,
        re.compile(r"(?:\.call\{|\bdelegatecall\b|\bsafeTransferFrom\b|\bflashLoan\b|Callback\b|\bonERC721Received\b)"),
    ),
    (
        "eip7702_or_signature_change",
        25,
        re.compile(r"\b(?:ecrecover|ECDSA|EIP712|DOMAIN_SEPARATOR|isValidSignature|chainid|nonce|0xef0100)\b", re.IGNORECASE),
    ),
    (
        "storage_or_upgrade_change",
        25,
        re.compile(r"\b(?:_disableInitializers|initializer|reinitializer|upgradeTo|__gap|StorageSlot)\b"),
    ),
    (
        "oracle_or_price_logic_changed",
        20,
        re.compile(r"\b(?:latestRoundData|getReserves|slot0|twap|oracle|priceFeed|updatedAt)\b", re.IGNORECASE),
    ),
    (
        "arithmetic_or_rounding_change",
        18,
        re.compile(r"(?:\bmulDiv\b|Math\.Rounding|\bunchecked\s*\{|>>|<<|\s/\s|\s\*\s)"),
    ),
]


def _collect_sol_files(base: Path, max_files: int) -> dict[str, Path]:
    found: dict[str, Path] = {}
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_SOL_DIRS)
        for fn in sorted(filenames):
            if not fn.endswith(".sol"):
                continue
            p = Path(dirpath) / fn
            rel = p.relative_to(base).as_posix()
            found[rel] = p
            if len(found) >= max_files:
                return found
    return found


class ForkDifferentialAnalyzer:
    """Compares a forked EVM target directory against an upstream canonical reference."""

    def diff_directories(
        self,
        upstream_dir: str | Path,
        target_dir: str | Path,
        *,
        max_files: int = 250,
    ) -> dict[str, Any]:
        up_root = Path(upstream_dir)
        tg_root = Path(target_dir)
        if not up_root.exists():
            raise FileNotFoundError(f"upstream_dir not found: {up_root}")
        if not tg_root.exists():
            raise FileNotFoundError(f"target_dir not found: {tg_root}")

        up_files = _collect_sol_files(up_root, max_files)
        tg_files = _collect_sol_files(tg_root, max_files)
        up_by_name: dict[str, list[str]] = {}
        for rel in up_files:
            up_by_name.setdefault(Path(rel).name, []).append(rel)

        changed_files: list[dict[str, Any]] = []
        new_files: list[str] = []
        unchanged_count = 0

        for rel, tg_path in sorted(tg_files.items()):
            up_rel = rel if rel in up_files else None
            if up_rel is None:
                cands = up_by_name.get(Path(rel).name, [])
                if len(cands) == 1:
                    up_rel = cands[0]
            if up_rel is None:
                new_files.append(rel)
                continue

            up_lines = up_files[up_rel].read_text(encoding="utf-8", errors="replace").splitlines()
            tg_lines = tg_path.read_text(encoding="utf-8", errors="replace").splitlines()
            if up_lines == tg_lines:
                unchanged_count += 1
                continue

            diff_lines = list(
                difflib.unified_diff(
                    up_lines, tg_lines, fromfile=f"upstream/{up_rel}", tofile=f"target/{rel}", n=2, lineterm=""
                )
            )
            added_lines = [l[1:] for l in diff_lines if l.startswith("+") and not l.startswith("+++")]
            removed_lines = [l[1:] for l in diff_lines if l.startswith("-") and not l.startswith("---")]

            signals: dict[str, int] = {}
            risk_score = 0
            for sig_name, weight, pat in _SIGNAL_RULES:
                if sig_name == "modifier_removed_or_weakened":
                    hits = sum(1 for ln in removed_lines if pat.search(ln))
                elif sig_name == "external_call_or_callback_added":
                    hits = sum(1 for ln in added_lines if pat.search(ln))
                else:
                    hits = sum(1 for ln in (added_lines + removed_lines) if pat.search(ln))
                if hits > 0:
                    signals[sig_name] = hits
                    risk_score += weight + min(hits, 5) * 3

            changed_files.append({
                "target_file": rel,
                "upstream_file": up_rel,
                "added_lines": len(added_lines),
                "removed_lines": len(removed_lines),
                "risk_score": risk_score,
                "semantic_signals": signals,
                "diff_excerpt": "\n".join(diff_lines[:45]),
            })

        changed_files.sort(key=lambda x: (-x["risk_score"], x["target_file"]))
        return {
            "upstream_dir": str(up_root),
            "target_dir": str(tg_root),
            "target_sol_count": len(tg_files),
            "unchanged_count": unchanged_count,
            "changed_count": len(changed_files),
            "new_custom_contracts": new_files,
            "ranked_deltas": changed_files,
        }


def generate_foundry_invariant_harness(
    *,
    protocol_name: str,
    contract_name: str,
    invariant_ids: list[str] | None = None,
    output_path: str | Path | None = None,
) -> dict[str, Any]:
    """Generate a clean StdInvariant Foundry test skeleton for local Anvil verification."""
    selected_ids = invariant_ids or list(EVM_INVARIANTS.keys())[:3]
    unknown = [i for i in selected_ids if i not in EVM_INVARIANTS]
    if unknown:
        raise ValueError(f"Unknown EVM invariant IDs: {unknown}. Available: {list(EVM_INVARIANTS.keys())}")

    safe_proto = re.sub(r"[^A-Za-z0-9_]", "", protocol_name) or "TargetProtocol"
    safe_contract = re.sub(r"[^A-Za-z0-9_]", "", contract_name) or "TargetContract"

    inv_blocks: list[str] = []
    for iid in selected_ids:
        spec = EVM_INVARIANTS[iid]
        fn_name = f"invariant_{iid}"
        inv_blocks.append(
            f"    /// @notice {spec['title']} ({spec['severity']})\n"
            f"    /// Failure mode: {spec['failure_mode']}\n"
            f"    function {fn_name}() public view {{\n"
            f"        // Replace stub assertions with real state reads against `target` on local Anvil fork.\n"
            f"        // Target invariant expression: {spec['invariant_expr']}\n"
            f"        assertTrue(address(target) != address(0), \"target not deployed\");\n"
            f"        // {spec['assertion_sol']}\n"
            f"    }}"
        )

    solidity_src = (
        "// SPDX-License-Identifier: MIT\n"
        "pragma solidity ^0.8.24;\n\n"
        "import \"forge-std/Test.sol\";\n"
        "import \"forge-std/StdInvariant.sol\";\n\n"
        f"/// @title {safe_proto} Local-Only Economic Invariant & PoC Harness\n"
        "/// @dev Run strictly against local Anvil (`anvil --fork-url ...`) or isolated local state (`forge test`).\n"
        "///      NEVER broadcast transactions to live networks.\n"
        f"contract {safe_proto}InvariantTest is StdInvariant, Test {{\n"
        f"    address internal target;\n"
        f"    uint256 internal constant INITIAL_BASELINE = 1e18;\n\n"
        f"    function setUp() public {{\n"
        f"        // Deploy {safe_contract} locally or etch/deploy canonical dependencies on local Anvil.\n"
        f"        target = address(uint160(uint256(keccak256(abi.encodePacked(\"{safe_contract}\")))));\n"
        f"        targetContract(target);\n"
        f"    }}\n\n"
        + "\n\n".join(inv_blocks)
        + "\n}\n"
    )

    sha = hashlib.sha256(solidity_src.encode("utf-8")).hexdigest()
    written_to = ""
    if output_path:
        out_p = Path(output_path)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(solidity_src, encoding="utf-8")
        written_to = str(out_p)

    return {
        "protocol_name": safe_proto,
        "contract_name": safe_contract,
        "selected_invariants": selected_ids,
        "sha256": sha,
        "written_to": written_to,
        "solidity_source": solidity_src,
    }

