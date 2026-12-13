"""Comprehensive test suite for sec-research-infra v3.0 Big Reform."""
from __future__ import annotations

import asyncio
import json
import tempfile
import unittest
from pathlib import Path

from sec_research.automation.pre_audit_gate import AuditTargetLedger, PreAuditROIGate
from sec_research.config import WORKSPACE_ROOT
from sec_research.defi.evm_engine import (
    EVM_INVARIANTS,
    ForkDifferentialAnalyzer,
    generate_foundry_invariant_harness,
)
from sec_research.eval.rsi_arena import verify_trust_plane
from sec_research.execution.cloud_native_auditor import CloudNativeCriticalAuditor
from sec_research.execution.icp_engine import InformalCorrectnessProofEngine
from sec_research.frontier.reasoning_bank import ANTI_TUNNEL_VISION_DIRECTIVE, ReasoningBank
from sec_research.intel.industry_feeds import IndustryIntelConnector
from sec_research.storage.db import ResearchDB


class TestV30Reform(unittest.TestCase):
    def test_migration_009_and_trust_plane_intact(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sec_v3_db_") as td:
            db = ResearchDB(Path(td) / "v3.db")
            stats = db.stats()
            for tbl in ("reasoning_strategies", "audit_target_ledger", "icp_proof_sheets", "industry_intel_items"):
                self.assertIn(tbl, stats)
                self.assertEqual(stats[tbl], 0)
        tp = verify_trust_plane()
        self.assertTrue(tp["intact"], tp)

    def test_reasoning_bank_flexibility_ace_and_demotion(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sec_v3_rb_") as td:
            db = ResearchDB(Path(td) / "rb.db")
            rb = ReasoningBank(db)
            seed_res = rb.seed_from_json()
            self.assertGreaterEqual(seed_res["total_in_db"], 18)

            res = rb.query_strategies(domain="iam_sso_multitenant", query="SAML workspace email lookup", limit=4)
            self.assertEqual(res["anti_tunnel_vision_directive"], ANTI_TUNNEL_VISION_DIRECTIVE)
            self.assertGreater(res["count"], 0)
            top = res["strategies"][0]
            self.assertTrue(top["when_to_apply"])
            self.assertTrue(top["when_NOT_to_apply"])

            distilled = rb.distill_experience(
                domain="cloud_native_k8s",
                outcome="success",
                title="Verify kubeconfig AuthInfo.Exec removal across all builders",
                principle="Any endpoint building RESTConfig from uploaded YAML must strip AuthInfo.Exec before dialing.",
                when_to_apply="Cluster import or multi-tenant kubeconfig preview endpoints.",
                when_not_to_apply="Local user developer workstation CLI explicitly acting under local OS identity.",
                abstraction_level="invariant_template",
                proof_obligation="Confirm AuthInfo.Exec == nil on unmarshaled clientcmd Config.",
            )
            self.assertEqual(distilled["action"], "ace_delta_inserted")
            sid = distilled["strategy_id"]

            # Repeated harmful feedback auto-demotes brittle strategy
            for _ in range(3):
                fb = rb.record_feedback(sid, helpful=False, note="no-op signal in this target")
            self.assertEqual(fb["status"], "demoted")

            active_res = rb.query_strategies(domain="cloud_native_k8s", query="AuthInfo.Exec", limit=20)
            self.assertNotIn(sid, [s["strategy_id"] for s in active_res["strategies"]])

    def test_icp_engine_and_anti_oracle_cheating_guard(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sec_v3_icp_") as td:
            db = ResearchDB(Path(td) / "icp.db")
            icp = InformalCorrectnessProofEngine(db)
            sheet = icp.scaffold_proof(
                repo="example/cloud-app",
                boundary_name="multi_tenant_sso_scim",
                target_commit="abc1234",
            )
            self.assertEqual(sheet["counterexample_status"], "open")
            self.assertGreaterEqual(len(sheet["unproven_claims"]), 3)

            # Attempt to claim counterexample while cheating the oracle -> MUST stay 'open'
            cheated = icp.update_proof(
                sheet["proof_id"],
                broken_claim="Global email lookup",
                counterexample_status="counterexample_found",
                oracle_checks={
                    "uses_real_boundary": True,
                    "no_mocked_guard": False,
                    "has_negative_control": True,
                },
            )
            self.assertFalse(cheated["oracle_integrity_ok"])
            self.assertEqual(cheated["counterexample_status"], "open")
            self.assertTrue(cheated["oracle_warnings"])

            # Valid uncheated oracle updates cleanly
            valid = icp.update_proof(
                sheet["proof_id"],
                broken_claim="Step 2: findUserByEmail lacks workspaceId filter",
                counterexample_status="counterexample_found",
                oracle_checks={
                    "uses_real_boundary": True,
                    "no_mocked_guard": True,
                    "has_negative_control": True,
                },
            )
            self.assertTrue(valid["oracle_integrity_ok"])
            self.assertEqual(valid["counterexample_status"], "counterexample_found")

    def test_cloud_native_critical_auditor_detects_vulns_and_ignores_guards(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sec_v3_cna_") as td:
            root = Path(td)
            (root / "controllers").mkdir()
            (root / "sso").mkdir()

            # Vulnerable Go handlers
            (root / "controllers" / "vuln.go").write_text(
                """package controllers
import (
    "net/url"
    "os"
    "k8s.io/client-go/tools/clientcmd"
)

func ReconcileVault(secret string) {
    os.Setenv("VAULT_TOKEN", secret)
}

func ParsePluginHost(raw string) bool {
    _, _ = url.Parse(raw)
    return true
}

func ImportCluster(raw []byte) {
    _, _ = clientcmd.RESTConfigFromKubeConfig(raw)
}

func InjectRootfs(rootfsPath string, data []byte) {
    _ = os.WriteFile(rootfsPath, data, 0644)
}
""",
                encoding="utf-8",
            )
            # Safe Go controls (must be ignored by safe_window_re)
            (root / "controllers" / "safe.go").write_text(
                """package controllers
import (
    "os"
    "k8s.io/client-go/tools/clientcmd"
)

func init() {
    os.Setenv("DEFAULT_MODE", "safe")
}

func ImportClusterSafe(raw []byte) {
    cfg, _ := clientcmd.Load(raw)
    for _, auth := range cfg.AuthInfos {
        auth.Exec = nil // rejectExec
    }
}

func InjectRootfsSafe(rootfsPath string, data []byte) {
    r, _ := os.OpenRoot(rootfsPath)
    _ = r
    _ = os.WriteFile(rootfsPath, data, 0644)
}
""",
                encoding="utf-8",
            )
            # Vulnerable SSO TS + Compose TS
            (root / "sso" / "acs.ts").write_text(
                """export async function handleSamlAcs(email: string) {
  return await db.findUserByEmail(email);
}
export async function deployCompose(yaml: string) {
  return runDockerCompose("docker compose up -d", yaml);
}
""",
                encoding="utf-8",
            )

            res = CloudNativeCriticalAuditor().analyze(root)
            hits_by_rule = {(l["rule_id"], l["file"]) for l in res["leads"]}
            self.assertIn(("go_global_env_mutation", "controllers/vuln.go"), hits_by_rule)
            self.assertIn(("go_url_parse_fail_open", "controllers/vuln.go"), hits_by_rule)
            self.assertIn(("kubeconfig_exec_preauth_sink", "controllers/vuln.go"), hits_by_rule)
            self.assertIn(("rootfs_symlink_escape", "controllers/vuln.go"), hits_by_rule)
            self.assertIn(("sso_saml_scim_tenant_confusion", "sso/acs.ts"), hits_by_rule)
            self.assertIn(("compose_yaml_host_escape", "sso/acs.ts"), hits_by_rule)

            # Negative controls on safe.go must not fire
            safe_hits = [l for l in res["leads"] if l["file"] == "controllers/safe.go"]
            self.assertEqual(safe_hits, [], f"Unexpected false positives on safe.go: {safe_hits}")

    def test_defi_fork_differential_and_foundry_harness(self) -> None:
        self.assertGreaterEqual(len(EVM_INVARIANTS), 8)
        with tempfile.TemporaryDirectory(prefix="sec_v3_defi_") as td:
            up = Path(td) / "upstream"
            tg = Path(td) / "target"
            up.mkdir()
            tg.mkdir()

            (up / "Vault.sol").write_text(
                """pragma solidity ^0.8.24;
contract Vault {
    function withdraw(uint256 shares) external nonReentrant {
        uint256 assets = shares.mulDiv(totalAssets(), totalSupply(), Math.Rounding.Floor);
        _burn(msg.sender, shares);
    }
}
""",
                encoding="utf-8",
            )
            (tg / "Vault.sol").write_text(
                """pragma solidity ^0.8.24;
contract Vault {
    function withdraw(uint256 shares) external {
        uint256 assets = shares.mulDiv(totalAssets(), totalSupply(), Math.Rounding.Ceil);
        msg.sender.call{value: assets}("");
        _burn(msg.sender, shares);
    }
}
""",
                encoding="utf-8",
            )
            diff_res = ForkDifferentialAnalyzer().diff_directories(up, tg)
            self.assertEqual(diff_res["changed_count"], 1)
            sigs = diff_res["ranked_deltas"][0]["semantic_signals"]
            self.assertIn("modifier_removed_or_weakened", sigs)
            self.assertIn("external_call_or_callback_added", sigs)
            self.assertIn("arithmetic_or_rounding_change", sigs)

            harness_path = Path(td) / "VaultInvariant.t.sol"
            h_res = generate_foundry_invariant_harness(
                protocol_name="MyVault",
                contract_name="Vault",
                invariant_ids=["erc4626_share_inflation_rounding", "eip7702_delegation_signing_boundary"],
                output_path=harness_path,
            )
            self.assertTrue(harness_path.exists())
            sol = harness_path.read_text(encoding="utf-8")
            self.assertIn("StdInvariant", sol)
            self.assertIn("invariant_erc4626_share_inflation_rounding", sol)
            self.assertIn("invariant_eip7702_delegation_signing_boundary", sol)

    def test_audit_target_ledger_and_pre_audit_roi_gate(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sec_v3_gate_") as td:
            db = ResearchDB(Path(td) / "gate.db")
            ledger = AuditTargetLedger(db)
            seeded = ledger.seed_from_registry_markdown()
            self.assertGreaterEqual(seeded["total_in_db"], 160)

            self.assertEqual(ledger.lookup("ToolJet/ToolJet", "web2")["entry"]["status"], "submitted")
            self.assertEqual(ledger.lookup("kubesphere/kubesphere", "web2")["entry"]["status"], "archived")
            self.assertEqual(ledger.lookup("casdoor/casdoor", "web2")["entry"]["status"], "excluded")
            self.assertTrue(ledger.lookup("Ammalgam DLEX", "defi_evm")["found"])

            gate = PreAuditROIGate(db)
            # 1. Archived / Submitted / Excluded targets must skip
            self.assertEqual(gate.evaluate("ToolJet/ToolJet")["verdict"], "SKIP_ALREADY_AUDITED")
            self.assertEqual(gate.evaluate("kubesphere/kubesphere")["verdict"], "SKIP_ALREADY_AUDITED")
            self.assertEqual(gate.evaluate("casdoor/casdoor")["verdict"], "SKIP_POLICY_OR_LOW_ROI")

            # 2. Anti-AI SECURITY.md must skip
            anti_ai = gate.evaluate(
                "fresh/repo-anti-ai",
                security_md_text="We strictly prohibit AI-generated reports; submissions are automatically closed.",
            )
            self.assertEqual(anti_ai["verdict"], "SKIP_POLICY_OR_LOW_ROI")

            # 3. Open PR collision + Dockerfile drift triggers WARN_VERIFY_COLLISION
            repo_dir = Path(td) / "fresh_repo"
            repo_dir.mkdir()
            (repo_dir / "SECURITY.md").write_text("Report via GitHub Private Vulnerability Reporting: security/advisories/new", encoding="utf-8")
            (repo_dir / "Dockerfile").write_text("FROM golang:1.23\n", encoding="utf-8")
            (repo_dir / "docker-compose.yml").write_text("services:\n  api:\n    image: acme/app:latest\n", encoding="utf-8")
            warn_res = gate.evaluate(
                "fresh/repo-collision",
                repo_path=repo_dir,
                open_prs=[{"number": "6025", "title": "fix(security): validate compose YAML volumes"}],
            )
            self.assertEqual(warn_res["verdict"], "WARN_VERIFY_COLLISION")
            self.assertTrue(warn_res["colliding_prs"])
            self.assertTrue(warn_res["drift_warnings"])

            # 4. Clean new target with PVR gets GO_DEEP_SINGLE_REPO
            clean_dir = Path(td) / "clean_repo"
            clean_dir.mkdir()
            (clean_dir / "SECURITY.md").write_text("Please use https://github.com/acme/clean/security/advisories/new", encoding="utf-8")
            go_res = gate.evaluate("acme/clean-target", repo_path=clean_dir, open_prs=[{"number": "12", "title": "docs: update README"}])
            self.assertEqual(go_res["verdict"], "GO_DEEP_SINGLE_REPO")
            self.assertGreaterEqual(go_res["roi_score"], 85)

            # 5. Archived and >180d stale repositories are flagged/blocked
            arch_res = gate.evaluate("acme/archived-repo", archived=True)
            self.assertEqual(arch_res["verdict"], "SKIP_POLICY_OR_LOW_ROI")
            self.assertEqual(arch_res["roi_score"], 0)

            stale_res = gate.evaluate("acme/stale-repo", pushed_at="2025-01-01T00:00:00Z")
            self.assertNotEqual(stale_res["verdict"], "GO_DEEP_SINGLE_REPO")
            self.assertTrue(stale_res["is_stale"])
            self.assertTrue(any("stale" in w.lower() for w in stale_res["warnings"]))

    def test_industry_intel_summary_only_and_mcp_tool_count(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sec_v3_ind_") as td:
            db = ResearchDB(Path(td) / "ind.db")
            conn = IndustryIntelConnector(db)
            seed_res = conn.seed_from_json()
            self.assertGreaterEqual(seed_res["total_in_db"], 11)
            items = conn.query_items(org="Anthropic")
            self.assertGreaterEqual(len(items), 3)
            self.assertTrue(all(it["fulltext_status"] == "summary_only" for it in items))

        # Verify zero hardcoded Linux /working_dir/ paths remain in scripts/
        for sp in sorted((WORKSPACE_ROOT / "scripts").glob("*.py")):
            self.assertNotIn("/working_dir/", sp.read_text(encoding="utf-8", errors="replace"), f"Hardcoded /working_dir/ in {sp.name}")

        # Verify MCP server imports cleanly and exposes >= 70 tools
        from mcp_server.sec_research_mcp import mcp
        tools = asyncio.run(mcp.list_tools())
        self.assertGreaterEqual(len(tools), 70)

