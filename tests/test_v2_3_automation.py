"""Tests for Security Automation & Continuous Disclosure Engine (v2.3)."""
from __future__ import annotations

import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path

import pytest

from sec_research.automation import (
    AuditPlaybookRunner,
    DisclosureTracker,
    GitHubActionsAuditor,
    SymbolFingerprintRegistry,
    audit_pii_and_secrets,
    calculate_cvss31,
    compute_symbol_fingerprint,
    export_sarif,
    render_github_advisory,
)
from sec_research.storage.db import ResearchDB


def test_cvss31_exact_scores_and_validation() -> None:
    r1 = calculate_cvss31("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N")
    assert r1["score"] == 7.7
    assert r1["severity"] == "High"

    r2 = calculate_cvss31("CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:L/A:N")
    assert r2["score"] == 5.9
    assert r2["severity"] == "Moderate"

    r3 = calculate_cvss31("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    assert r3["score"] == 9.8
    assert r3["severity"] == "Critical"

    r4 = calculate_cvss31("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N")
    assert r4["score"] == 0.0
    assert r4["severity"] == "None"

    with pytest.raises(ValueError):
        calculate_cvss31("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")


def test_pii_gate_and_advisory_renderer(tmp_path: Path) -> None:
    clean = audit_pii_and_secrets("Clean advisory prose with api/views.py:42 and CWE-862.")
    assert clean["clean"] is True
    assert clean["hit_count"] == 0

    dirty_text = (
        "Path C:\\Users\\Alice\\project\\file.py\n"
        "Token ghp_abcdefghijklmnopqrstuvwxyz123456\n"
        "Email tester@gmail.com\n"
    )
    dirty = audit_pii_and_secrets(dirty_text)
    assert dirty["clean"] is False
    assert dirty["hit_count"] >= 3

    out_md = tmp_path / "FORM-SUBMISSION-TEST.md"
    res = render_github_advisory(
        local_ref="TST-01",
        repo_full_name="org/repo",
        target_version="1.2.3",
        target_commit="abc12345",
        title="Missing role check in admin endpoint",
        summary="Admin endpoint omits role validation.",
        details_md="Line 42 lacks role check.",
        poc_md="Send POST /admin/settings as normal member.",
        impact="Normal member can modify admin settings.",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N",
        cwe_ids=["CWE-862"],
        patch_diff="--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-pass\n+require_admin()",
        output_path=out_md,
    )
    assert res["cvss"]["score"] == 5.4
    assert res["cvss"]["severity"] == "Moderate"
    assert res["pii_audit"]["clean"] is True
    content = out_md.read_text(encoding="utf-8")
    assert "````markdown" in content
    assert "```diff" in content
    assert "`Moderate` (**5.4**)" in content

    # Fail closed if local user path leaks into details
    with pytest.raises(ValueError, match="0-PII / Secret Gate"):
        render_github_advisory(
            local_ref="TST-02",
            repo_full_name="org/repo",
            target_version="1.2.3",
            target_commit="abc12345",
            title="Leak test",
            summary="Summary",
            details_md="Found in C:\\Users\\SecretUser\\repo\\app.py",
            poc_md="Steps",
            impact="Impact",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N",
            cwe_ids=["CWE-862"],
        )


def test_symbol_fingerprint_reimport_state_machine(tmp_path: Path) -> None:
    db = ResearchDB(tmp_path / "test_v23.db")
    reg = SymbolFingerprintRegistry(db)

    # Location-drift resistance: identical symbol/rule/file yields identical fingerprint
    fp1 = compute_symbol_fingerprint("org/repo", "api/views.py", "AdminView.post", "AST-GUARD:admin")
    fp2 = compute_symbol_fingerprint("ORG/REPO", "./api\\views.py", "AdminView.post", "ast-guard:admin")
    assert fp1 == fp2

    f_a = {"rel_path": "api/views.py", "line": 40, "symbol": "AdminView.post", "rule_id": "AST-GUARD:admin", "severity": "high"}
    f_b = {"rel_path": "api/views.py", "line": 88, "symbol": "HealthView.get", "rule_id": "AST-GUARD:admin", "severity": "medium"}

    # Pass 1: both are new
    r1 = reg.reimport_findings(repo="org/repo", findings=[f_a, f_b], source_tool="ast_guard_matrix", commit="c1")
    assert r1["counts"]["new"] == 2
    assert r1["counts"]["suppressed_falsified"] == 0

    # Mark HealthView.get as falsified_safe
    reg.mark_status(
        repo="org/repo",
        rel_path="api/views.py",
        symbol="HealthView.get",
        rule_id="AST-GUARD:admin",
        status="falsified_safe",
        source_tool="ast_guard_matrix",
        reason="Public health endpoint intentionally unauthenticated",
    )

    # Pass 2: f_a shifted from line 40 -> 95 (location drift!), f_b suppressed
    f_a_shifted = {**f_a, "line": 95}
    r2 = reg.reimport_findings(repo="org/repo", findings=[f_a_shifted, f_b], source_tool="ast_guard_matrix", commit="c2")
    assert r2["counts"]["still_active"] == 1
    assert r2["counts"]["suppressed_falsified"] == 1
    assert len(r2["actionable"]) == 1

    # Pass 3: f_a disappears with close_missing=True -> mitigated
    r3 = reg.reimport_findings(repo="org/repo", findings=[f_b], source_tool="ast_guard_matrix", commit="c3", close_missing=True)
    assert r3["counts"]["mitigated"] == 1

    # Pass 4: f_a reappears -> reopened!
    r4 = reg.reimport_findings(repo="org/repo", findings=[f_a_shifted], source_tool="ast_guard_matrix", commit="c4")
    assert r4["counts"]["reopened"] == 1


def test_disclosure_tracker_sla_and_git_recheck(tmp_path: Path) -> None:
    db = ResearchDB(tmp_path / "test_disc.db")
    tracker = DisclosureTracker(db)

    # Create a real temporary git repo with a vulnerable file + patch
    repo = tmp_path / "sample_repo"
    repo.mkdir()
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "ci@example.com"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "CI"], cwd=repo, check=True, capture_output=True)
    app_py = repo / "app.py"
    app_py.write_text("def endpoint():\n    return 'unsafe'\n", encoding="utf-8")
    subprocess.run(["git", "add", "app.py"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "initial"], cwd=repo, check=True, capture_output=True)

    # Generate valid unified diff patch
    app_py.write_text("def endpoint():\n    return 'safe'\n", encoding="utf-8")
    patch_text = subprocess.check_output(["git", "diff"], cwd=repo, text=True)
    patch_file = tmp_path / "fix.patch"
    patch_file.write_text(patch_text, encoding="utf-8")
    subprocess.run(["git", "checkout", "--", "app.py"], cwd=repo, check=True, capture_output=True)

    tracker.upsert_disclosure(
        disclosure_id="disc-01",
        repo_full_name="org/sample_repo",
        local_ref="SR-01",
        title="Sample unsafe endpoint",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        cwe_ids=["CWE-862"],
        status="submitted",
        advisory_id="GHSA-0000-0000-0001",
        patch_path=str(patch_file),
        submitted_at="2026-01-01T00:00:00Z",
        sla_days=90,
    )

    # Check SLA due_soon vs overdue
    board_due = tracker.board(now_utc=datetime(2026, 3, 25, tzinfo=timezone.utc))
    assert board_due["summary"]["due_soon_14d"] == 1
    board_over = tracker.board(now_utc=datetime(2026, 4, 15, tzinfo=timezone.utc))
    assert board_over["summary"]["overdue"] == 1

    # Recheck while still vulnerable -> patch applies cleanly
    rc1 = tracker.recheck_disclosure("disc-01", repo)
    assert rc1["patch_applies"] is True
    assert rc1["recheck_status"] == "still_unpatched"

    # Upstream fixes file -> patch no longer applies
    app_py.write_text("def endpoint():\n    return 'safe'\n", encoding="utf-8")
    subprocess.run(["git", "commit", "-am", "upstream fix"], cwd=repo, check=True, capture_output=True)
    rc2 = tracker.recheck_disclosure("disc-01", repo)
    assert rc2["patch_applies"] is False
    assert rc2["recheck_status"] == "patch_no_longer_applies_check_upstream_fix"


def test_github_actions_auditor_and_sarif(tmp_path: Path) -> None:
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)

    vuln_wf = wf_dir / "pr_target_bad.yml"
    vuln_wf.write_text(
        """name: Unsafe PR Target
on:
  pull_request_target:
permissions: write-all
jobs:
  triage:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: thirdparty/custom-action@main
      - name: Echo PR title
        run: echo "${{ github.event.pull_request.title }}"
      - uses: actions/upload-artifact@v4
        with:
          name: debug
          path: .
""",
        encoding="utf-8",
    )

    safe_wf = wf_dir / "safe_ci.yml"
    safe_wf.write_text(
        """name: Safe CI
on:
  pull_request:
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
        with:
          persist-credentials: false
      - name: Safe Echo
        env:
          PR_TITLE: ${{ github.event.pull_request.title }}
        run: echo "$PR_TITLE"
""",
        encoding="utf-8",
    )

    res = GitHubActionsAuditor().audit(tmp_path, repo_name="org/demo")
    rule_ids = {f["rule_id"] for f in res["findings"]}
    assert "GHA-001" in rule_ids  # pull_request_target + untrusted checkout
    assert "GHA-002" in rule_ids  # untrusted expression in run:
    assert "GHA-004" in rule_ids  # write-all
    assert "GHA-005" in rule_ids  # unpinned third-party action
    assert "GHA-006" in rule_ids  # artipacked
    assert all(f["rel_path"] == ".github/workflows/pr_target_bad.yml" for f in res["findings"])

    sarif_file = tmp_path / "gha.sarif.json"
    sarif_res = export_sarif(res["findings"], output_path=sarif_file)
    assert sarif_res["result_count"] == len(res["findings"])
    loaded = json.loads(sarif_file.read_text(encoding="utf-8"))
    assert loaded["version"] == "2.1.0"
    assert loaded["runs"][0]["results"][0]["partialFingerprints"]["secResearchSymbol/v1"]


def test_declarative_playbook_runner_end_to_end(tmp_path: Path) -> None:
    db = ResearchDB(tmp_path / "pb.db")
    repo = tmp_path / "mini_repo"
    (repo / ".github" / "workflows").mkdir(parents=True)
    (repo / ".github" / "workflows" / "ci.yml").write_text(
        """on: [pull_request_target]
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
""",
        encoding="utf-8",
    )

    sarif_out = tmp_path / "out.sarif.json"
    runner = AuditPlaybookRunner(db)
    run1 = runner.run(repo, repo_name="org/mini", sarif_output_path=sarif_out)
    assert run1["actionable_findings_count"] >= 1
    assert sarif_out.exists()
    assert db.stats()["pipeline_runs"] == 1

    # Mark GHA-001 as falsified_safe and re-run -> suppressed automatically!
    gha001 = next(f for f in run1["top_actionable"] if f["rule_id"] == "GHA-001")
    SymbolFingerprintRegistry(db).mark_status(
        repo="org/mini",
        rel_path=gha001["rel_path"],
        symbol=gha001["symbol"],
        rule_id="GHA-001",
        status="falsified_safe",
        source_tool="github_actions_auditor",
        reason="Test suppression",
    )
    run2 = runner.run(repo, repo_name="org/mini")
    assert run2["suppressed_falsified_count"] >= 1
    assert not any(f["rule_id"] == "GHA-001" for f in run2["top_actionable"])


def test_v23_mcp_tools_registered() -> None:
    import mcp_server.sec_research_mcp as srv

    for name in (
        "auto_audit_github_actions",
        "auto_audit_blindspots",
        "auto_run_playbook",
        "auto_mark_seam_fingerprint",
        "auto_disclosure_board",
        "auto_disclosure_recheck",
        "auto_export_github_advisory",
    ):
        assert hasattr(srv, name), f"Missing MCP tool: {name}"


def test_verification_gate_and_blindspot_auditor(tmp_path: Path) -> None:
    from sec_research.automation import (
        DeploymentBlindSpotAuditor,
        VerificationTier,
        check_verification_gate,
        classify_sensitivity,
    )

    # Sensitivity classification
    assert classify_sensitivity(cwe_ids=["CWE-862"], summary="Missing RBAC decorator")["sensitivity_class"] == "A"
    assert classify_sensitivity(cwe_ids=["CWE-362"], summary="Concurrent Redis race")["sensitivity_class"] == "B"
    assert classify_sensitivity(cwe_ids=["CWE-444"], summary="HTTP request smuggling")["sensitivity_class"] == "C"

    # Build a realistic mini repo with Nginx + Flask ProxyFix + route + role gate + discard hook
    (tmp_path / "docker" / "nginx").mkdir(parents=True)
    (tmp_path / "docker" / "nginx" / "proxy.conf.template").write_text(
        "server_name _;\nproxy_set_header Host $http_host;\n", encoding="utf-8"
    )
    (tmp_path / "api").mkdir()
    (tmp_path / "api" / "app.py").write_text(
        "from werkzeug.middleware.proxy_fix import ProxyFix\n"
        "app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_port=1)\n"
        "@app.before_request\ndef _req(): pass\n"
        "@ns.route('/apps/<string:app_id>/runs/<string:run_id>/events')\n"
        "def get_events():\n"
        "    self._require(ctx, manage=True)\n"
        "    try:\n        launch()\n    except BaseException:\n        store.discard(key)\n",
        encoding="utf-8",
    )

    audit = DeploymentBlindSpotAuditor().audit(
        tmp_path,
        claimed_routes=[
            "GET /openapi/v1/apps/<app_id>/runs/<run_id>/events",
            "GET /v1/workflows/run/<workflow_run_id>/events",  # Intentional wrong path!
        ],
        target_files=["api/app.py"],
    )
    assert audit["nginx_configs"][0]["forwards_raw_http_host"] is True
    assert len(audit["proxy_fix_configs"]) == 1
    assert len(audit["trusted_hosts_configs"]) == 0
    assert len(audit["global_middleware_hooks"]) == 1
    assert any("manage=True" in g for g in audit["target_file_guards"][0]["role_gates"])
    assert any("store.discard" in c for c in audit["target_file_guards"][0]["cleanup_or_rollback_hooks"])
    assert audit["all_claimed_routes_verified"] is False
    assert audit["route_verification"][0]["verified_in_source"] is True
    assert audit["route_verification"][1]["verified_in_source"] is False

    # Gate blocks Class-B finding verified only at L1_UNIT_ORACLE
    g_fail = check_verification_gate(
        verification_tier=VerificationTier.L1_UNIT_ORACLE,
        cwe_ids=["CWE-362"],
        summary="Concurrent race condition",
        repo_path=tmp_path,
        claimed_routes=["GET /openapi/v1/apps/<app_id>/runs/<run_id>/events"],
    )
    assert g_fail["passed"] is False
    assert any("L2_FRAMEWORK_INTEGRATION" in b for b in g_fail["blockers"])

    # Gate passes at L2_FRAMEWORK_INTEGRATION with real route
    g_pass = check_verification_gate(
        verification_tier=VerificationTier.L2_FRAMEWORK_INTEGRATION,
        cwe_ids=["CWE-362"],
        summary="Concurrent race condition",
        repo_path=tmp_path,
        claimed_routes=["GET /openapi/v1/apps/<app_id>/runs/<run_id>/events"],
    )
    assert g_pass["passed"] is True

    # render_github_advisory fails closed when enforce_verification_gate=True and route is wrong
    with pytest.raises(ValueError, match="Verification Gate blocked"):
        render_github_advisory(
            local_ref="TST-GATE",
            repo_full_name="org/repo",
            target_version="1.0.0",
            target_commit="deadbeef",
            title="Race test",
            summary="Concurrent race condition",
            details_md="Details",
            poc_md="PoC",
            impact="Impact",
            cvss_vector="CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:L/A:N",
            cwe_ids=["CWE-362"],
            verification_tier="L2_FRAMEWORK_INTEGRATION",
            enforce_verification_gate=True,
            repo_path=tmp_path,
            claimed_routes=["GET /v1/workflows/run/<workflow_run_id>/events"],
        )


def test_human_cna_style_linter_and_strict_mode(tmp_path: Path) -> None:
    from sec_research.automation.advisory_exporter import (
        lint_advisory_markdown_file,
        lint_advisory_style,
    )

    # 1. Verbose / AI-jargon / table / overlong title gets flagged
    bad = lint_advisory_style(
        title="RunJobService.start() stores unverified followed_run_id in Redis before authorization (Sibling Omission of CVE-2026-0001)",
        summary="This Execution-First Tier-1 finding was confirmed via an isolated pytest oracle and AST outlier scan.",
        details_md="| ColA | ColB |\n|---|---|\n| 1 | 2 |\nNo anchor here.",
        poc_md="Run test.",
        impact="Bad impact.",
    )
    assert bad["cna_ready"] is False
    codes = {w["code"] for w in bad["warnings"]}
    assert "title_too_long" in codes
    assert "title_method_call_style" in codes
    assert "title_parenthetical_tag" in codes
    assert "markdown_table_in_body" in codes
    assert "internal_ai_jargon" in codes
    assert "missing_code_anchor" in codes
    assert "missing_repro_steps" in codes

    # 2. Crisp Human-CNA advisory passes cleanly and renders with preconditions + not_affected
    out = tmp_path / "FORM-SUBMISSION-CLEAN.md"
    res = render_github_advisory(
        local_ref="OW-01",
        repo_full_name="org/demo",
        target_version="1.2.0",
        target_commit="abc12345",
        title="Unvalidated Host header in end-user OAuth redirects authorization codes externally",
        summary=(
            "End-user OAuth initiation derives the stored callback origin from Flask's request.url_root instead of a "
            "configured server origin. Under the default Nginx proxy configuration, a non-canonical Host header causes "
            "the trusted callback endpoint to redirect OAuth codes to an external origin."
        ),
        details_md=(
            "In `api/controllers/web/connection_oauth.py:87`, `callback_url` is built from `request.url_root`. "
            "Default `docker/nginx/proxy.conf.template:3` forwards the raw Host header and Flask `TRUSTED_HOSTS` is unset. "
            "On completion, `api/services/end_user_connection_oauth_adapters.py:94` reads the route with `redis_client.get` "
            "instead of single-use `getdel`, allowing repeated redirects during the 5-minute TTL."
        ),
        poc_md=(
            "1. Start the default Nginx + API stack with `APP_WEB_URL=https://app.example`.\n"
            "2. Send `POST /api/connections/oauth/authorization-url` with `Host: external.example`.\n"
            "3. Complete callback `GET /console/api/oauth/plugin/org/tool/callback?code=TEST&state=<state>` on the real host.\n"
            "4. Observed: HTTP 302 redirects to `http://external.example/...?code=TEST`; repeating step 3 redirects again.\n"
            "5. Expected: Redirects only to `APP_WEB_URL` and returns 404 on replay."
        ),
        impact="An external actor can receive third-party OAuth authorization codes for an end-user connection.",
        preconditions=[
            "Reverse proxy forwards client Host header (default Docker Nginx template).",
            "Flask TRUSTED_HOSTS is unset (default).",
        ],
        not_affected="Deployments enforcing a canonical Host header at the proxy or setting Flask TRUSTED_HOSTS.",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:L/A:N",
        cwe_ids=["CWE-601"],
        patch_diff="- callback_url=request.url_root + '/api/connections/oauth'\n+ callback_url=_trusted_callback_base()",
        strict_cna_style=True,
        output_path=out,
    )
    assert res["style_lint"]["cna_ready"] is True
    assert "Preconditions:" in res["markdown"]
    assert "Not affected:" in res["markdown"]

    file_lint = lint_advisory_markdown_file(out)
    assert file_lint["overall_ready"] is True
    assert file_lint["style"]["cna_ready"] is True
    assert file_lint["pii_audit"]["clean"] is True

