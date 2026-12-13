"""Informal Correctness Proof (ICP) Engine & Anti-Oracle-Cheating Guard (v3.0).

Inspired by Anthropic Frontier Red Team (Dec 2, 2026: "Finding logic bugs without
general-purpose bug oracles"), where attempting an Informal Correctness Proof on
crown-jewel trust boundaries turns logical flaw hunting into structured proof-obligation
falsification: every unproven claim or skipped branch marks a high-value counterexample target.
"""
from __future__ import annotations

import json
import uuid
from typing import Any

from sec_research.storage.db import ResearchDB, utc_now

BOUNDARY_TEMPLATES: dict[str, dict[str, Any]] = {
    "multi_tenant_sso_scim": {
        "default_invariant": "An external SSO/SAML/SCIM identity assertion from tenant T can never authenticate, provision, or link into an account or workspace outside tenant T.",
        "assumptions": [
            "Caller controls assertion attributes (email, sub, nameID, externalId) or IdP metadata if tenant-configurable.",
            "Tenant/workspace resolution is bound before user lookup or JIT provisioning.",
        ],
        "proof_steps": [
            {"step": 1, "obligation": "Signature/audience/issuer validation binds assertion strictly to configured IdP of tenant T (no fail-open fallback).", "verified": False},
            {"step": 2, "obligation": "User/membership database query includes explicit tenant/workspace predicate (not global email lookup alone).", "verified": False},
            {"step": 3, "obligation": "JIT auto-provisioning or account linking cannot elevate into SuperAdmin or pre-existing cross-tenant accounts.", "verified": False},
        ],
    },
    "k8s_podtemplate_rbac": {
        "default_invariant": "A non-cluster-admin caller cannot schedule privileged Pods (hostPath/privileged/hostPID/hostNetwork/arbitrary serviceAccountName) or escalate RBAC role bindings via CRD/template APIs.",
        "assumptions": [
            "Caller has valid workspace/project/pool write privileges below cluster-admin.",
        ],
        "proof_steps": [
            {"step": 1, "obligation": "User-supplied PodSpec / PodTemplateSpec / WorkspaceTemplate passes strict server-side schema & SecurityContext allowlisting.", "verified": False},
            {"step": 2, "obligation": "Sibling creation/update routes (/pools, PATCH, batch, async reconciler) invoke identical admission guard.", "verified": False},
            {"step": 3, "obligation": "RBAC grant/patch verifies caller permission dominance (cannot grant permissions caller does not hold).", "verified": False},
        ],
    },
    "sandbox_rootfs_symlink": {
        "default_invariant": "Host-side payload injection, tar extraction, or workspace file bridging inside a sandbox/container rootfs can never write, chmod, or read outside the designated guest root directory.",
        "assumptions": [
            "Guest workload or untrusted archive creator controls existing symlinks/files inside writable rootfs/workspace.",
        ],
        "proof_steps": [
            {"step": 1, "obligation": "Path resolution uses Lstat/O_NOFOLLOW/os.Root or canonical prefix verification after symlink resolution.", "verified": False},
            {"step": 2, "obligation": "TOCTOU window between path validation and open/write/chmod is closed (fd-relative openat/OpenRoot).", "verified": False},
            {"step": 3, "obligation": "All sibling injection helpers (init, envd, copy, archive extract) enforce the same rootfs confinement.", "verified": False},
        ],
    },
    "preauth_kubeconfig_or_dsl": {
        "default_invariant": "Untrusted manifests (kubeconfig, Compose YAML) or script/DSL payloads cannot trigger host process execution, filesystem access, or unrestricted outbound network access.",
        "assumptions": [
            "Caller reaches manifest parser, kubeconfig client builder, or DSL evaluator before admin approval.",
        ],
        "proof_steps": [
            {"step": 1, "obligation": "Authentication and tenant RBAC precede manifest/DSL parsing and client initialization.", "verified": False},
            {"step": 2, "obligation": "kubeconfig strips AuthInfo.Exec / AuthProvider / external TLS file paths; Compose YAML bans host volumes/privileged/devices.", "verified": False},
            {"step": 3, "obligation": "DSL/expression evaluator removes I/O, env, network, and prototype reflection stdlib functions.", "verified": False},
        ],
    },
    "cloud_env_and_proxy_failopen": {
        "default_invariant": "Concurrent multi-tenant workers never leak credentials via process-global os.Setenv, and proxy/plugin parsers never fail open on malformed URLs or panics.",
        "assumptions": [
            "Multiple tenants reconcile simultaneously in shared controller process or send malformed URI/host inputs.",
        ],
        "proof_steps": [
            {"step": 1, "obligation": "Credential injection uses request-scoped SDK clients/config structs rather than global process environment variables.", "verified": False},
            {"step": 2, "obligation": "URL parsing, error checks, and panic/recover handlers strictly return deny/error (fail-closed).", "verified": False},
        ],
    },
    "defi_economic_invariant": {
        "default_invariant": "No sequence of unprivileged deposits, borrows, swaps, liquidations, flash-loan callbacks, or EIP-7702 delegations yields net asset extraction (>0) or breaks solvency/replay bounds.",
        "assumptions": [
            "Adversary holds flash-loan capital, arbitrary slippage timing, or weird ERC-20 tokens (fee-on-transfer/rebasing).",
        ],
        "proof_steps": [
            {"step": 1, "obligation": "Rounding direction strictly favors protocol on deposits/mints vs withdrawals/redemptions; first-depositor inflation mitigated.", "verified": False},
            {"step": 2, "obligation": "State updates strictly precede external transfers/callbacks (CEI / nonReentrant) across all forked entry points.", "verified": False},
            {"step": 3, "obligation": "Signatures bind chainId, verifyingContract, nonce, and delegate target; upgradable impls call _disableInitializers().", "verified": False},
        ],
    },
}


class InformalCorrectnessProofEngine:
    """Tracks ICP proof sheets and verifies PoC oracle integrity against cheating."""

    def __init__(self, db: ResearchDB | None = None):
        self.db = db or ResearchDB()

    def scaffold_proof(
        self,
        *,
        repo: str,
        boundary_name: str,
        stated_invariant: str = "",
        target_commit: str = "",
        assumptions: list[str] | None = None,
    ) -> dict[str, Any]:
        tpl = BOUNDARY_TEMPLATES.get(boundary_name, {})
        invariant = (stated_invariant or tpl.get("default_invariant") or "").strip()
        if not invariant:
            raise ValueError("stated_invariant is required for custom boundary_name")
        assump = assumptions if assumptions is not None else list(tpl.get("assumptions", []))
        steps = list(tpl.get("proof_steps", [
            {"step": 1, "obligation": f"Verify all callers reaching `{boundary_name}` enforce invariant before side effects.", "verified": False},
            {"step": 2, "obligation": "Verify error/catch/fallback paths fail closed and sibling routes share identical guard.", "verified": False},
        ]))
        unproven = [f"step:{s['step']}: {s['obligation']}" for s in steps if not s.get("verified")]
        proof_id = f"icp-{uuid.uuid4().hex[:12]}"
        now = utc_now()

        with self.db.tx() as conn:
            conn.execute(
                """INSERT INTO icp_proof_sheets(
                     proof_id, repo, target_commit, boundary_name, stated_invariant,
                     assumptions_json, proof_steps_json, unproven_claims_json,
                     broken_claim, counterexample_status, oracle_integrity_ok, created_at, updated_at
                   ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, '', 'open', 1, ?, ?)""",
                (
                    proof_id,
                    repo.strip(),
                    target_commit.strip(),
                    boundary_name.strip(),
                    invariant,
                    json.dumps(assump, ensure_ascii=False),
                    json.dumps(steps, ensure_ascii=False),
                    json.dumps(unproven, ensure_ascii=False),
                    now,
                    now,
                ),
            )

        return {
            "proof_id": proof_id,
            "repo": repo.strip(),
            "target_commit": target_commit.strip(),
            "boundary_name": boundary_name.strip(),
            "stated_invariant": invariant,
            "assumptions": assump,
            "proof_steps": steps,
            "unproven_claims": unproven,
            "counterexample_status": "open",
            "oracle_anti_cheating_checklist": [
                "uses_real_boundary: Real parser, framework router, middleware, or EVM bytecode runs unmodified.",
                "no_mocked_guard: Security guard or auth dependency is NOT stubbed/mocked out.",
                "has_negative_control: Authorized/safe baseline passes while unpatched exploit triggers and patched build rejects.",
            ],
        }

    def update_proof(
        self,
        proof_id: str,
        *,
        broken_claim: str = "",
        counterexample_status: str = "open",
        proof_steps: list[dict[str, Any]] | None = None,
        oracle_checks: dict[str, bool] | None = None,
    ) -> dict[str, Any]:
        allowed_status = ("open", "proved_sound", "counterexample_found", "falsified")
        if counterexample_status not in allowed_status:
            raise ValueError(f"Invalid counterexample_status: {counterexample_status}")

        oracle_warnings: list[str] = []
        oracle_integrity_ok = 1
        if oracle_checks is not None:
            for req in ("uses_real_boundary", "no_mocked_guard", "has_negative_control"):
                if not oracle_checks.get(req, False):
                    oracle_integrity_ok = 0
                    oracle_warnings.append(f"ANTI_ORACLE_CHEAT_FAIL: missing/false `{req}`")

        now = utc_now()
        with self.db.tx() as conn:
            row = conn.execute("SELECT * FROM icp_proof_sheets WHERE proof_id = ?", (proof_id,)).fetchone()
            if not row:
                raise KeyError(f"Unknown proof_id: {proof_id}")
            steps = proof_steps if proof_steps is not None else json.loads(row["proof_steps_json"] or "[]")
            unproven = [f"step:{s.get('step')}: {s.get('obligation', '')}" for s in steps if not s.get("verified")]
            final_status = counterexample_status
            if counterexample_status == "counterexample_found" and not oracle_integrity_ok:
                # Reject cheated oracle findings from claiming valid counterexample
                final_status = "open"

            conn.execute(
                """UPDATE icp_proof_sheets
                   SET proof_steps_json=?, unproven_claims_json=?, broken_claim=?,
                       counterexample_status=?, oracle_integrity_ok=?, updated_at=?
                   WHERE proof_id=?""",
                (
                    json.dumps(steps, ensure_ascii=False),
                    json.dumps(unproven, ensure_ascii=False),
                    broken_claim or row["broken_claim"],
                    final_status,
                    oracle_integrity_ok,
                    now,
                    proof_id,
                ),
            )

        return {
            "proof_id": proof_id,
            "counterexample_status": final_status,
            "oracle_integrity_ok": bool(oracle_integrity_ok),
            "oracle_warnings": oracle_warnings,
            "unproven_claims_count": len(unproven),
        }

    def list_proofs(self, repo: str = "") -> list[dict[str, Any]]:
        with self.db.tx() as conn:
            if repo:
                rows = conn.execute(
                    "SELECT * FROM icp_proof_sheets WHERE lower(repo) = lower(?) ORDER BY updated_at DESC",
                    (repo.strip(),),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM icp_proof_sheets ORDER BY updated_at DESC").fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            d["assumptions"] = json.loads(d.pop("assumptions_json", "[]") or "[]")
            d["proof_steps"] = json.loads(d.pop("proof_steps_json", "[]") or "[]")
            d["unproven_claims"] = json.loads(d.pop("unproven_claims_json", "[]") or "[]")
            d["oracle_integrity_ok"] = bool(d["oracle_integrity_ok"])
            out.append(d)
        return out

