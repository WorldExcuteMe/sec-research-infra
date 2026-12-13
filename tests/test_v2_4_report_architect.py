"""Unit tests for Report Architecture v2.4 (Archetype Engine, Real GHSA Exemplar Bank, Batch Diversity Linter)."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from sec_research.automation import (
    ExemplarAdvisoryStore,
    classify_report_archetype,
    lint_advisory_markdown_file,
    lint_advisory_style,
    lint_batch_diversity,
    render_github_advisory,
)
from sec_research.storage.db import ResearchDB


class TestReportArchitectV24(unittest.TestCase):
    def test_archetype_classification(self) -> None:
        r_race = classify_report_archetype(
            cwe_ids=["CWE-362", "CWE-863"],
            title="Concurrent idempotency-key race discloses cross-app workflow outputs",
            summary="HSETNX writes followed_run_id to Redis before launch() checks ownership.",
        )
        self.assertEqual(r_race["archetype"], "race_state_machine")
        self.assertEqual(r_race["max_prose_words"], 850)

        r_authz = classify_report_archetype(
            cwe_ids=["CWE-862"],
            title="Missing RBAC permission check across snippet draft variable routes",
            summary="Legacy decorator becomes a no-op when RBAC_ENABLED=True.",
        )
        self.assertEqual(r_authz["archetype"], "authz_missing_guard")

        r_proxy = classify_report_archetype(
            cwe_ids=["CWE-601", "CWE-640"],
            title="Unvalidated Host header in OAuth callback redirects authorization codes externally",
            summary="Default Nginx forwards $http_host to Flask request.url_root.",
        )
        self.assertEqual(r_proxy["archetype"], "protocol_proxy_chain")

    def test_exemplar_store_seed_and_brief(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = ResearchDB(Path(td) / "test_v24.db")
            store = ExemplarAdvisoryStore(db)
            seeded = store.seed_from_json()
            self.assertTrue(seeded["seeded"])
            self.assertGreaterEqual(seeded["total_in_db"], 30)

            brief = store.build_writing_brief(
                cwe_ids=["CWE-362"],
                title="Concurrent idempotency-key race discloses workflow outputs",
                summary="Redis HSETNX runs before PG ownership verification.",
                repo_hint="dify",
                exemplar_limit=2,
            )
            self.assertEqual(brief["archetype"], "race_state_machine")
            self.assertEqual(len(brief["curated_exemplars"]), 2)
            repos = {ex["repo"] for ex in brief["curated_exemplars"]}
            self.assertEqual(len(repos), 2, "Exemplars should come from diverse repositories")
            self.assertTrue(all(ex["ghsa_id"].startswith("GHSA-") for ex in brief["curated_exemplars"]))

    def test_single_description_export_and_lint(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_md = Path(td) / "FORM-SUBMISSION-DF05.md"
            desc = """When following an existing workflow run with an `X-Dify-Idempotency-Key` header, `RunJobService.start()` writes the caller-supplied `followed_run_id` into Redis before `launch()` validates run ownership in PostgreSQL.

### Race Window

In `api/services/run_job/service.py:520-540`, `store.create()` runs `HSETNX` before `family.begin()` calls `launch()`. Although `GraphJobs.begin()` discards the key on failure, a second worker arriving during the DB query skips `launch()` and reads via `api/repositories/run_job_result_repository.py:60-77`:

```python
stmt = select(WorkflowRun).where(
    WorkflowRun.tenant_id == tenant_id,
    WorkflowRun.id == run_id,
)
```

```text
T1 Worker 1: HSETNX key -> 1 (created)
T2 Worker 1: SELECT workflow_runs ... WHERE app_id = app_a (in flight)
T3 Worker 2: HSETNX key -> 0 (cache hit) -> skips launch() -> returns App B outputs (200 OK)
T4 Worker 1: ownership check fails -> DELETE key -> 404 Not Found
```

### Reproduction

Run two concurrent requests with App A credentials targeting App B's `run_id` across Nginx + Gunicorn + Redis + PostgreSQL:

```python
import concurrent.futures, httpx

def req():
    return httpx.get(
        "http://127.0.0.1:18080/openapi/v1/apps/APP_A/runs/RUN_B/events",
        headers={"Authorization": "Bearer KEY_A", "X-Dify-Stream-Result": "job", "X-Dify-Idempotency-Key": "race-1"},
    ).status_code

with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
    print(list(pool.map(lambda _: req(), range(2))))
```

Observed: one worker returns `404` and the racing worker returns `200` with App B's outputs and paused `form_token`.

### Scope & Fix Principles

Impact is limited to same-tenant callers who already hold a valid app API key or MCP session and know another app's `workflow_run_id`; cross-tenant isolation and availability are unaffected. Validate ownership before populating shared idempotency keys, and bind `SQLAlchemyRunResultReader.run()` to `app_id` (and caller identity where applicable).
"""
            res = render_github_advisory(
                local_ref="DF-05",
                repo_full_name="langgenius/dify",
                target_version="<= 1.20.0",
                target_commit="bc56e758",
                title="Concurrent idempotency-key race discloses cross-app workflow outputs and form tokens",
                description_md=desc,
                archetype="race_state_machine",
                cvss_vector="CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:L/A:N",
                cwe_ids=["CWE-362", "CWE-863"],
                verification_tier="L3_REAL_STACK_E2E",
                strict_cna_style=True,
                output_path=out_md,
            )
            self.assertEqual(res["layout"], "single_description")
            self.assertTrue(res["style_lint"]["cna_ready"])
            self.assertTrue(res["pii_audit"]["clean"])
            self.assertEqual(res["style_lint"]["craft_suggestions"], [])

            file_lint = lint_advisory_markdown_file(out_md)
            self.assertEqual(file_lint["layout"], "single_description")
            self.assertTrue(file_lint["overall_ready"])

    def test_malformed_diff_craft_suggestion(self) -> None:
        style = lint_advisory_style(
            title="Concurrent idempotency-key race discloses cross-app workflow outputs",
            description_md=(
                "In `api/services/run_job/service.py:520`, state is written before authz.\n\n"
                "### Reproduction\n\nSend two parallel requests with curl to trigger HTTP 200 instead of 404.\n\n"
                "```diff\n@@ -525,2 +525,8 @@\n+line1\n+line2\n```"
            ),
            archetype="race_state_machine",
        )
        codes = {s["code"] for s in style["craft_suggestions"]}
        self.assertIn("malformed_inline_diff_hunk", codes)

    def test_batch_diversity_linter_catches_cookie_cutter_and_passes_diverse(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d_bad = Path(td) / "cookie_cutter"
            d_bad.mkdir()
            for i in range(4):
                (d_bad / f"FORM-SUBMISSION-0{i}.md").write_text(
                    f"## 1. Title *\n\n```text\nVulnerability {i}\n```\n\n"
                    f"## 2. Description *\n\n````markdown\n"
                    f"### Summary\n\nWhen calling endpoint {i}, access control is missing.\n\n"
                    f"### Details\n\n- `api/view_{i}.py:10`: missing check.\n\n"
                    f"### PoC\n\nSend request {i}.\n\n"
                    f"### Impact\n\nData leak.\n\n**Preconditions:**\n- Valid user.\n\n**Not affected:** Cross-tenant.\n\n"
                    f"### Suggested Fix\n\nAdd check.\n````\n",
                    encoding="utf-8",
                )
            bad_res = lint_batch_diversity(d_bad)
            self.assertFalse(bad_res["diverse_enough"])
            bad_codes = {w["code"] for w in bad_res["warnings"]}
            self.assertIn("homogenized_section_skeleton", bad_codes)
            self.assertIn("repeated_boilerplate_blocks", bad_codes)

            d_good = Path(td) / "diverse"
            d_good.mkdir()
            samples = [
                ("01.md", "### Race Window\n\nWorker 1 writes Redis before PG check.\n\n### Reproduction\n\nRun two threads.\n\n### Scope & Fix Principles\n\nSame-tenant only."),
                ("02.md", "### Guarded vs. Unguarded Routes\n\nCompare snippet_workflow.py with app_workflow.py across 10 routes.\n\n### Steps to Reproduce\n\nCall DELETE as normal member.\n\n### Remediation\n\nApply `@rbac_permission_required`."),
                ("03.md", "### End-to-End Request Chain\n\nClient Host header flows through default Nginx into Flask url_root.\n\n### Default Deployment Evidence\n\nSee `docker/nginx/proxy.conf.template:3`.\n\n### PoC\n\nReplay callback twice."),
                ("04.md", "### Expected Contract vs. Actual Behavior\n\n`Workflow.to_dict()` masks secrets, whereas draft variable endpoints return plaintext.\n\n### Observed Response\n\nJSON contains raw secret value and signed download URL."),
            ]
            for fname, body in samples:
                (d_good / fname).write_text(
                    f"## 1. Title *\n\n```text\nAdvisory {fname}\n```\n\n"
                    f"## 2. Description *\n\n````markdown\n{body}\n````\n",
                    encoding="utf-8",
                )
            good_res = lint_batch_diversity(d_good)
            self.assertTrue(good_res["diverse_enough"], f"Unexpected warnings: {good_res['warnings']}")

    def test_v24_mcp_tools_registered(self) -> None:
        import ast
        src = Path("mcp_server/sec_research_mcp.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        funcs = {node.name for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)}
        for name in (
            "auto_export_github_advisory",
            "auto_report_writing_brief",
            "auto_lint_advisory_batch",
            "auto_sync_exemplar_advisories",
        ):
            self.assertIn(name, funcs, f"Missing MCP tool definition: {name}")


if __name__ == "__main__":
    unittest.main()
