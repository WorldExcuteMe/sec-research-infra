"""Intelligent Security Research Engine (§10 & §11).

Implements:
- Project & Scope initialization (3-environment isolation)
- Application Analyst (architecture, API inventory, identity, authz matrix, ownership, workflows, trust boundaries)
- Knowledge-driven Hypothesis Researcher (6-state lifecycle + falsification criteria + KB provenance)
- Dynamic Research Planner (architecture- and budget-driven)
- Controlled Executor (Scope Guard Gateway + full experiment audit log)
- Independent Validator (logically isolated verification + Oracle runner + automatic failed-case logging)
- Evidence Auditor & SRC Report Generator (SHA-256 tamper-evident, secret-redacted)
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

import httpx

from sec_research.config import MODULE_DIRS, VENV_PYTHON
from sec_research.engine.verdict_eval import evaluate_verdict
from sec_research.kb.hybrid_search import HybridKnowledgeSearch
from sec_research.security.attesting_proxy import ScopedAttestingProxy
from sec_research.security.sanitizer import redact_secrets
from sec_research.security.scope_guard import ScopeGuardGateway
from sec_research.storage.db import ResearchDB, sha256_text, utc_now

HYP_STATES = ("Proposed", "Investigating", "Supported", "Rejected", "Inconclusive", "Verified")
FINDING_TRANSITIONS = {
    "open": {"candidate", "rejected", "insufficient", "blocked"},
    "candidate": {"verified", "rejected", "insufficient"},
    "verified": {"rejected"},
    "insufficient": {"candidate", "rejected", "blocked"},
    "blocked": {"open", "rejected"},
    "rejected": set(),
}


class ResearchEngine:
    def __init__(self, db: ResearchDB | None = None):
        self.db = db or ResearchDB()
        self.search = HybridKnowledgeSearch(self.db)

    # ------------------------------------------------------------------
    # 1. Project & Scope Management
    # ------------------------------------------------------------------
    def create_project(
        self,
        project_id: str,
        name: str,
        environment: str,
        scope_spec: dict,
        budget: dict | None = None,
    ) -> dict:
        if environment not in ("local_lab", "training_lab", "authorized_src"):
            raise ValueError("environment must be local_lab | training_lab | authorized_src")
        spec = dict(scope_spec)
        spec["project_id"] = project_id
        spec["environment"] = environment
        spec.setdefault("default", "deny")
        spec.setdefault("max_rps", 3.0)
        # Validate spec by instantiating gateway
        ScopeGuardGateway(spec)
        now = utc_now()
        with self.db.tx() as conn:
            conn.execute(
                """INSERT INTO projects(project_id, name, environment, scope_json, budget_json, admission_status, created_at, updated_at)
                   VALUES(?, ?, ?, ?, ?, 'ready', ?, ?)
                   ON CONFLICT(project_id) DO UPDATE SET
                     name=excluded.name, environment=excluded.environment,
                     scope_json=excluded.scope_json, budget_json=excluded.budget_json, updated_at=excluded.updated_at""",
                (project_id, name, environment, json.dumps(spec, ensure_ascii=False), json.dumps(budget or {"max_requests": 200, "max_minutes": 60}, ensure_ascii=False), now, now),
            )
            conn.execute(
                """INSERT OR IGNORE INTO attack_surfaces(project_id, updated_at) VALUES(?, ?)""",
                (project_id, now),
            )
        return {"project_id": project_id, "name": name, "environment": environment, "status": "ready"}

    def get_scope_gateway(self, project_id: str) -> ScopeGuardGateway:
        with self.db.tx() as conn:
            row = conn.execute("SELECT scope_json FROM projects WHERE project_id=?", (project_id,)).fetchone()
        if not row:
            raise KeyError(f"Project '{project_id}' not found")
        return ScopeGuardGateway(json.loads(row["scope_json"]))

    # ------------------------------------------------------------------
    # 2. Application Analyst (Deep Architecture & Attack Surface Modeling)
    # ------------------------------------------------------------------
    def update_attack_surface(
        self,
        project_id: str,
        *,
        architecture: dict | None = None,
        assets: list[dict] | None = None,
        endpoints: list[dict] | None = None,
        identity_model: dict | None = None,
        authz_matrix: list[dict] | None = None,
        resource_ownership: list[dict] | None = None,
        workflows: list[dict] | None = None,
        trust_boundaries: list[dict] | None = None,
    ) -> dict:
        gw = self.get_scope_gateway(project_id)
        now = utc_now()
        denied = 0
        with self.db.tx() as conn:
            row = conn.execute("SELECT * FROM attack_surfaces WHERE project_id=?", (project_id,)).fetchone()
            if not row:
                raise KeyError(f"Attack surface for '{project_id}' not initialized")
            cur_arch = json.loads(row["architecture_json"] or "{}")
            cur_assets = json.loads(row["assets_json"] or "{}")
            cur_eps = json.loads(row["endpoints_json"] or "{}")
            cur_id = json.loads(row["identity_model_json"] or "{}")
            cur_authz = json.loads(row["authz_matrix_json"] or "[]")
            cur_own = json.loads(row["resource_ownership_json"] or "[]")
            cur_wf = json.loads(row["workflows_json"] or "[]")
            cur_tb = json.loads(row["trust_boundaries_json"] or "[]")

            if architecture:
                cur_arch.update(architecture)
            if identity_model:
                cur_id.update(identity_model)
            for a in assets or []:
                host = a.get("host", "")
                scheme = a.get("scheme", "https")
                port = a.get("port")
                url = f"{scheme}://{host}:{port}/" if port else f"{scheme}://{host}/"
                if not gw.check(url, "GET").allowed:
                    denied += 1
                    continue
                cur_assets[host] = {**cur_assets.get(host, {}), **a}
            for ep in endpoints or []:
                host = ep.get("host", "")
                method = (ep.get("method") or "GET").upper()
                path = ep.get("path") or "/"
                scheme = ep.get("scheme", cur_assets.get(host, {}).get("scheme", "http" if host in ("127.0.0.1", "localhost") else "https"))
                port = ep.get("port") or cur_assets.get(host, {}).get("port")
                url = f"{scheme}://{host}:{port}{path}" if port else f"{scheme}://{host}{path}"
                if not gw.check(url, method).allowed:
                    denied += 1
                    continue
                key = f"{host} {method} {path}"
                prev = cur_eps.get(key, {})
                merged_params = sorted(set(prev.get("params", [])) | set(ep.get("params", [])))
                cur_eps[key] = {**prev, **ep, "method": method, "path": path, "params": merged_params}
            if authz_matrix:
                cur_authz.extend(authz_matrix)
            if resource_ownership:
                cur_own.extend(resource_ownership)
            if workflows:
                cur_wf.extend(workflows)
            if trust_boundaries:
                cur_tb.extend(trust_boundaries)

            conn.execute(
                """UPDATE attack_surfaces SET
                     architecture_json=?, assets_json=?, endpoints_json=?, identity_model_json=?,
                     authz_matrix_json=?, resource_ownership_json=?, workflows_json=?,
                     trust_boundaries_json=?, updated_at=?
                   WHERE project_id=?""",
                (
                    json.dumps(cur_arch, ensure_ascii=False), json.dumps(cur_assets, ensure_ascii=False),
                    json.dumps(cur_eps, ensure_ascii=False), json.dumps(cur_id, ensure_ascii=False),
                    json.dumps(cur_authz, ensure_ascii=False), json.dumps(cur_own, ensure_ascii=False),
                    json.dumps(cur_wf, ensure_ascii=False), json.dumps(cur_tb, ensure_ascii=False),
                    now, project_id,
                ),
            )
        return {
            "project_id": project_id,
            "assets": len(cur_assets),
            "endpoints": len(cur_eps),
            "workflows": len(cur_wf),
            "trust_boundaries": len(cur_tb),
            "scope_denied": denied,
        }

    def get_attack_surface(self, project_id: str) -> dict:
        with self.db.tx() as conn:
            row = conn.execute("SELECT * FROM attack_surfaces WHERE project_id=?", (project_id,)).fetchone()
        if not row:
            raise KeyError(f"Attack surface for '{project_id}' not found")
        return {
            "project_id": project_id,
            "architecture": json.loads(row["architecture_json"] or "{}"),
            "assets": json.loads(row["assets_json"] or "{}"),
            "endpoints": json.loads(row["endpoints_json"] or "{}"),
            "identity_model": json.loads(row["identity_model_json"] or "{}"),
            "authz_matrix": json.loads(row["authz_matrix_json"] or "[]"),
            "resource_ownership": json.loads(row["resource_ownership_json"] or "[]"),
            "workflows": json.loads(row["workflows_json"] or "[]"),
            "trust_boundaries": json.loads(row["trust_boundaries_json"] or "[]"),
        }

    # ------------------------------------------------------------------
    # 3. Knowledge-Driven Hypothesis Researcher
    # ------------------------------------------------------------------
    def generate_hypotheses(self, project_id: str) -> list[dict]:
        """Generate grounded hypotheses combining ASM, Identity/Workflow model, and KB Hybrid Search."""
        asm = self.get_attack_surface(project_id)
        eps = list(asm["endpoints"].values())
        arch_terms = " ".join(
            str(v) for v in (
                asm["architecture"].get("stack", []),
                asm["architecture"].get("gateway", ""),
                asm["identity_model"].get("scheme", ""),
                [tb.get("name", "") for tb in asm["trust_boundaries"]],
            )
        )
        # Retrieve relevant paradigms & patterns from Knowledge Base
        kb_hits = self.search.hybrid_query(
            f"{arch_terms} authorization API state machine parser differential tenant",
            doc_types=["paradigm", "pattern", "invariant"],
            limit=8,
            include_candidates=True,
        )
        kb_ids = [r["doc_id"] for r in kb_hits.get("results", [])]

        proposals: list[dict] = []

        def add_hyp(
            *, title: str, desc: str, feature: str, endpoint: str, cls: str, skill_id: str,
            boundary: str, preconditions: str, expected: str, falsification: str,
            val_method: str, risk: str, score: int, kb_refs: list[str],
        ) -> None:
            hid = "hyp-" + hashlib.sha1(f"{project_id}|{endpoint}|{cls}|{title}".encode()).hexdigest()[:10]
            proposals.append({
                "hyp_id": hid, "project_id": project_id, "title": title, "description": desc,
                "feature": feature, "endpoint": endpoint, "cls": cls, "skill_id": skill_id,
                "security_boundary": boundary, "preconditions": preconditions,
                "expected_signal": expected, "falsification_criteria": falsification,
                "validation_method": val_method, "risk_level": risk, "priority_score": score,
                "kill_budget": 15, "status": "Proposed", "source_knowledge_ids": kb_refs,
            })

        id_hints = ("id", "uid", "user", "order", "doc", "file", "tenant", "org", "account", "invoice", "item")
        url_hints = ("url", "uri", "callback", "webhook", "redirect", "target", "feed", "proxy", "image")
        admin_hints = ("admin", "manage", "role", "permission", "staff", "internal", "config", "export")

        # Endpoint & API Behavioral Hypotheses
        by_path_group: dict[str, list[dict]] = {}
        for ep in eps:
            ep_str = f"{ep['method']} {ep['path']}"
            params_l = [p.lower() for p in ep.get("params", [])]
            path_l = ep["path"].lower()
            is_write = ep["method"] in ("POST", "PUT", "PATCH", "DELETE")
            by_path_group.setdefault(path_l.split("?")[0], []).append(ep)

            if any(any(h in p for h in id_hints) for p in params_l) or re.search(r"/\d+|/\{[^}]*id[^}]*\}", path_l):
                add_hyp(
                    title=f"Object Ownership / BOLA on {ep_str}",
                    desc=f"Endpoint {ep_str} references an object identifier and may fail to bind resource ownership to the authenticated caller ({'write mutation' if is_write else 'read access'}).",
                    feature=ep.get("feature", "resource_access"),
                    endpoint=ep_str, cls="bola", skill_id="authz-bola-matrix",
                    boundary="Subject Identity -> Resource Owner / Tenant Boundary",
                    preconditions="Two isolated test accounts (User A & User B) with distinct owned resource IDs.",
                    expected="User A's token reads or modifies User B's resource (HTTP 2xx + User B private fields or verified state delta).",
                    falsification="Consistent HTTP 403/404 across GET/PUT/PATCH/DELETE with unchanged User B resource state.",
                    val_method="Dual-account controlled differential replay via Independent Validator / BOLA Oracle.",
                    risk="high" if is_write else "medium",
                    score=92 if is_write else 80,
                    kb_refs=["paradigm:intra_api_authz_inconsistency", *kb_ids[:2]],
                )

            if any(h in path_l for h in admin_hints) or ep.get("status") in (401, 403):
                add_hyp(
                    title=f"Function-Level / Path-Differential AuthZ Bypass on {ep_str}",
                    desc=f"Privileged endpoint {ep_str} may enforce authorization at proxy/middleware using client-controllable headers, path normalization, or method mismatch.",
                    feature=ep.get("feature", "admin_control"),
                    endpoint=ep_str, cls="authz_bypass", skill_id="authz-bola-matrix",
                    boundary="Edge/Middleware Policy -> Privileged Handler",
                    preconditions="Low-privilege test account or unauthenticated session.",
                    expected="Alternate HTTP verb, canonical path variant, or override header transitions 401/403 to 2xx with privileged action effect.",
                    falsification="All verb/header/path normalization variants return 401/403 with zero privileged state change.",
                    val_method="Differential authz probe + independent verification of privileged response/state.",
                    risk="high", score=86,
                    kb_refs=["paradigm:http_parser_cache_differential", "paradigm:intra_api_authz_inconsistency"],
                )

            if any(any(h in p for h in url_hints) for p in params_l):
                add_hyp(
                    title=f"Outbound Destination Validation Bypass (SSRF) on {ep_str}",
                    desc=f"Parameter in {ep_str} accepts URL/destination input and may allow parser differential or redirect bypass into internal services.",
                    feature=ep.get("feature", "outbound_fetch"),
                    endpoint=ep_str, cls="ssrf", skill_id="ssrf-parser-differential",
                    boundary="External User Input -> Server Outbound Network",
                    preconditions="Authorized local listener or interactsh OAST endpoint.",
                    expected="Server initiates verifiable outbound request to controlled probe or returns restricted internal response.",
                    falsification="Destination strictly validated after DNS/redirect resolution; zero OAST hit and blocked internal targets.",
                    val_method="OAST/local-callback oracle + negative control probe.",
                    risk="high", score=82, kb_refs=kb_ids[:2],
                )

            if ep.get("reflected") or "search" in path_l or "template" in path_l:
                add_hyp(
                    title=f"Context-Dependent Injection (XSS / SSTI) on {ep_str}",
                    desc=f"Reflected or template-processed input in {ep_str} may cross HTML/JS/Template execution boundary.",
                    feature=ep.get("feature", "rendering"),
                    endpoint=ep_str, cls="xss", skill_id="xss-dom-csp",
                    boundary="Untrusted Parameter -> Template / Browser Execution Context",
                    preconditions="Canary reflection probe confirms unencoded characters or expression evaluation.",
                    expected="Controlled canary executes in headless Edge DOM or evaluates benign arithmetic in server template.",
                    falsification="Output strictly context-encoded and CSP/sanitizer blocks execution across all contexts.",
                    val_method="Headless Edge Playwright/CDP execution proof or deterministic SSTI canary.",
                    risk="medium", score=72, kb_refs=kb_ids[:2],
                )

        # Multi-Tenant Identity Hypotheses
        if asm["identity_model"].get("multi_tenant") or asm["identity_model"].get("scheme") in ("oauth", "oidc", "jwt"):
            add_hyp(
                title="Multi-Tenant Token Audience / Tenant-Context Drift",
                desc="Identity token or X-Tenant-ID context may not be cryptographically bound to target resource tenant across all backend services.",
                feature="identity_tenant_isolation",
                endpoint="CROSS-ENDPOINT (AuthN -> AuthZ)", cls="authz_bypass", skill_id="authn-oauth-oidc",
                boundary="IdP Token Claims -> Service Tenant Context",
                preconditions="Two isolated test tenants (Tenant A & Tenant B).",
                expected="Tenant A token paired with Tenant B header/path/org_id accesses Tenant B resources.",
                falsification="Backend rejects mismatched tenant claim vs resource owner consistently with 403.",
                val_method="Cross-tenant differential token replay with independent verification.",
                risk="critical", score=95,
                kb_refs=["paradigm:multi_tenant_identity_delegation"],
            )

        # Workflow / State Machine Hypotheses
        for wf in asm["workflows"]:
            wname = wf.get("name", "business_workflow")
            steps = wf.get("steps", [])
            add_hyp(
                title=f"Workflow State-Machine Skipping / TOCTOU Race in {wname}",
                desc=f"Multi-step workflow '{wname}' ({' -> '.join(steps)}) may allow skipping prerequisite states or duplicate execution under bounded concurrency.",
                feature=wname,
                endpoint=steps[-1] if steps else wname, cls="business_logic", skill_id="business-logic-state-machine",
                boundary="Client Step Invocation -> Server State Precondition & Atomic Lock",
                preconditions="Self-owned test account with valid workflow entry state.",
                expected="Direct invocation of final step without prior approval succeeds, OR bounded concurrent requests apply single-use transition > 1 time.",
                falsification="Server enforces authoritative state machine precondition and atomic lock (exactly 1 transition succeeds).",
                val_method="Controlled state-skipping replay + bounded concurrent probe with before/after state evidence.",
                risk="high", score=90,
                kb_refs=["paradigm:state_machine_toctou"],
            )

        # Persist hypotheses
        now = utc_now()
        with self.db.tx() as conn:
            for h in proposals:
                conn.execute(
                    """INSERT INTO hypotheses(
                         hyp_id, project_id, title, description, feature, endpoint, cls, skill_id,
                         security_boundary, preconditions, expected_signal, falsification_criteria,
                         validation_method, risk_level, priority_score, kill_budget, status,
                         source_knowledge_ids_json, created_at, updated_at
                       ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                       ON CONFLICT(hyp_id) DO UPDATE SET
                         priority_score=excluded.priority_score, source_knowledge_ids_json=excluded.source_knowledge_ids_json,
                         updated_at=excluded.updated_at""",
                    (
                        h["hyp_id"], h["project_id"], h["title"], h["description"], h["feature"],
                        h["endpoint"], h["cls"], h["skill_id"], h["security_boundary"], h["preconditions"],
                        h["expected_signal"], h["falsification_criteria"], h["validation_method"],
                        h["risk_level"], h["priority_score"], h["kill_budget"], h["status"],
                        json.dumps(h["source_knowledge_ids"], ensure_ascii=False), now, now,
                    ),
                )

        proposals.sort(key=lambda x: (-x["priority_score"], x["hyp_id"]))
        return proposals

    def update_hypothesis_status(self, hyp_id: str, new_status: str) -> dict:
        if new_status not in HYP_STATES:
            raise ValueError(f"Invalid hypothesis status: {new_status}")
        with self.db.tx() as conn:
            cur = conn.execute("SELECT status FROM hypotheses WHERE hyp_id=?", (hyp_id,)).fetchone()
            if not cur:
                raise KeyError(f"Hypothesis '{hyp_id}' not found")
            conn.execute("UPDATE hypotheses SET status=?, updated_at=? WHERE hyp_id=?", (new_status, utc_now(), hyp_id))
        return {"hyp_id": hyp_id, "from": cur["status"], "to": new_status}

    # ------------------------------------------------------------------
    # 4. Dynamic Research Planner
    # ------------------------------------------------------------------
    def build_research_plan(self, project_id: str, max_steps: int = 10) -> dict:
        with self.db.tx() as conn:
            proj = conn.execute("SELECT * FROM projects WHERE project_id=?", (project_id,)).fetchone()
            if not proj:
                raise KeyError(f"Project '{project_id}' not found")
            hyps = [dict(r) for r in conn.execute(
                "SELECT * FROM hypotheses WHERE project_id=? AND status IN ('Proposed','Investigating','Supported') ORDER BY priority_score DESC LIMIT ?",
                (project_id, max_steps),
            ).fetchall()]
        budget = json.loads(proj["budget_json"] or "{}")
        steps = []
        for idx, h in enumerate(hyps, start=1):
            steps.append({
                "step": idx,
                "hyp_id": h["hyp_id"],
                "title": h["title"],
                "cls": h["cls"],
                "skill_id": h["skill_id"],
                "endpoint": h["endpoint"],
                "priority_score": h["priority_score"],
                "kill_budget_requests": h["kill_budget"],
                "expected_signal": h["expected_signal"],
                "falsification_criteria": h["falsification_criteria"],
                "validation_method": h["validation_method"],
                "kb_sources": json.loads(h["source_knowledge_ids_json"] or "[]"),
            })
        return {
            "project_id": project_id,
            "environment": proj["environment"],
            "budget": budget,
            "total_planned_steps": len(steps),
            "plan": steps,
        }

    # ------------------------------------------------------------------
    # 5. Controlled Executor (Scope Guard + Experiment Audit Log)
    # ------------------------------------------------------------------
    def execute_http_probe(
        self,
        project_id: str,
        url: str,
        method: str = "GET",
        headers: dict | None = None,
        body: str = "",
        identity_context: str = "anonymous",
        hyp_id: str | None = None,
        action_type: str = "read_probe",
        approved_high_risk: bool = False,
        timeout: float = 15.0,
    ) -> dict:
        gw = self.get_scope_gateway(project_id)
        decision = gw.check(
            url, method=method, action_type=action_type,
            consume_rate=True, approved_high_risk=approved_high_risk,
        )
        exp_id = f"exp-{uuid.uuid4().hex[:10]}"
        t0 = time.monotonic()

        if not decision.allowed:
            self._log_experiment(
                exp_id, project_id, hyp_id, "http_probe",
                {"url": url, "method": method, "action_type": action_type},
                f"BLOCKED: {decision.reason}", None, identity_context, url,
                "blocked", decision.reason, 0,
            )
            return {"exp_id": exp_id, "allowed": False, "scope_decision": decision.as_dict(), "status_code": 0}

        req_headers = dict(headers or {})
        send_url = decision.normalized_url or url
        raw_req = f"{method.upper()} {send_url} HTTP/1.1\n" + "\n".join(f"{k}: {v}" for k, v in req_headers.items()) + f"\n\n{body}"
        status_code = 0
        raw_resp = ""
        err = ""
        resp_body = ""
        resp_headers: dict = {}
        try:
            # trust_env=False prevents ambient HTTP_PROXY/HTTPS_PROXY from redirecting approved (host, port) (Fixes F9)
            with httpx.Client(timeout=timeout, follow_redirects=False, trust_env=False) as client:
                r = client.request(method.upper(), send_url, headers=req_headers, content=body.encode("utf-8") if body else None)
                status_code = r.status_code
                resp_headers = dict(r.headers)
                resp_body = r.text[:8000]
                raw_resp = f"HTTP/1.1 {status_code}\n" + "\n".join(f"{k}: {v}" for k, v in resp_headers.items()) + f"\n\n{resp_body}"
            gw.record_outcome(send_url, status_code, timed_out=False)
        except Exception as exc:
            err = repr(exc)[:300]
            raw_resp = f"ERROR {err}"
            gw.record_outcome(send_url, None, timed_out=True)

        dur_ms = int((time.monotonic() - t0) * 1000)
        exp_dir = MODULE_DIRS["experiment_records"] / project_id
        exp_dir.mkdir(parents=True, exist_ok=True)
        out_path = exp_dir / f"{exp_id}.json"
        out_path.write_text(
            json.dumps({
                "exp_id": exp_id, "url": url, "method": method.upper(),
                "identity_context": identity_context, "status_code": status_code,
                "raw_request_redacted": redact_secrets(raw_req),
                "raw_response_redacted": redact_secrets(raw_resp),
                "error": err, "duration_ms": dur_ms,
            }, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        self._log_experiment(
            exp_id, project_id, hyp_id, "http_probe",
            {"url": url, "method": method.upper(), "action_type": action_type},
            f"HTTP {status_code} ({len(resp_body)} bytes)", str(out_path),
            identity_context, url, "error" if err else "ok", err, dur_ms,
        )
        return {
            "exp_id": exp_id, "allowed": True, "status_code": status_code,
            "headers": resp_headers, "body": resp_body,
            "raw_request": raw_req, "raw_response": raw_resp,
            "error": err, "duration_ms": dur_ms,
        }

    def _log_experiment(
        self, exp_id: str, project_id: str, hyp_id: str | None, tool_name: str,
        inp: dict, summary: str, out_path: str | None, identity: str,
        target: str, status: str, err: str, dur_ms: int,
    ) -> None:
        with self.db.tx() as conn:
            conn.execute(
                """INSERT INTO experiments(exp_id, project_id, hyp_id, tool_name, input_json, output_summary, output_path, identity_context, target, status, error_message, duration_ms, executed_at)
                   VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    exp_id, project_id, hyp_id, tool_name,
                    redact_secrets(json.dumps(inp, ensure_ascii=False)),
                    redact_secrets(summary), out_path, identity, target, status, err, dur_ms, utc_now(),
                ),
            )

    # ------------------------------------------------------------------
    # 6. Evidence Auditor (Project-Scoped, Immutable SHA-256 + Provenance)
    # ------------------------------------------------------------------
    def record_evidence(
        self,
        project_id: str,
        request_raw: str,
        response_raw: str,
        *,
        identity_context: str = "",
        resource_owner: str = "",
        state_delta: str = "",
        note: str = "",
        redact_before_store: bool = True,
        provenance: str = "unattested",
        attested_tx_count: int = 0,
        host_tx_sha256: str = "",
    ) -> dict:
        req = redact_secrets(request_raw) if redact_before_store else request_raw
        res = redact_secrets(response_raw) if redact_before_store else response_raw
        combined_sha = sha256_text(req + "\x00" + res)
        req_sha = sha256_text(req)
        res_sha = sha256_text(res)
        # Project-scoped, injective, collision-proof ev_id; never overwrites another project's row (Fixes F8/C4)
        ev_id = "ev-" + sha256_text(
            f"{project_id}\x00{combined_sha}\x00{identity_context}\x00{resource_owner}\x00{state_delta}\x00{uuid.uuid4().hex}"
        )[:20]
        ev_dir = MODULE_DIRS["evidence_records"] / project_id / ev_id
        ev_dir.mkdir(parents=True, exist_ok=True)
        (ev_dir / "request.txt").write_bytes(req.encode("utf-8"))
        (ev_dir / "response.txt").write_bytes(res.encode("utf-8"))
        meta = {
            "ev_id": ev_id, "project_id": project_id, "sha256": combined_sha,
            "request_sha256": req_sha, "response_sha256": res_sha,
            "identity_context": identity_context, "resource_owner": resource_owner,
            "state_delta": state_delta, "note": note,
            "provenance": provenance, "attested_tx_count": attested_tx_count,
            "host_tx_sha256": host_tx_sha256, "created_at": utc_now(),
        }
        (ev_dir / "meta.json").write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")
        with self.db.tx() as conn:
            conn.execute(
                """INSERT INTO evidence_records(
                     ev_id, project_id, sha256, request_sha256, response_sha256,
                     identity_context, resource_owner, state_delta, file_dir, note,
                     integrity_verified, provenance, attested_tx_count, host_tx_sha256, created_at
                   ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)""",
                (
                    ev_id, project_id, combined_sha, req_sha, res_sha,
                    identity_context, resource_owner, state_delta, str(ev_dir), note,
                    provenance, int(attested_tx_count), host_tx_sha256, meta["created_at"],
                ),
            )
        return meta

    def audit_evidence(
        self,
        ev_id: str,
        *,
        expected_project_id: str | None = None,
        require_host_attested: bool = False,
    ) -> dict:
        """Verify disk-vs-DB SHA-256 integrity, project ownership, path containment, and optional wire provenance."""
        with self.db.tx() as conn:
            row = conn.execute("SELECT * FROM evidence_records WHERE ev_id=?", (ev_id,)).fetchone()
        if not row:
            return {"ev_id": ev_id, "valid": False, "issues": ["Evidence record missing in DB"]}
        row_d = dict(row)
        ev_dir = Path(row_d["file_dir"])
        issues: list[str] = []

        if expected_project_id and row_d["project_id"] != expected_project_id:
            issues.append(f"Project ownership mismatch: evidence belongs to '{row_d['project_id']}', expected '{expected_project_id}'")

        expected_root = (MODULE_DIRS["evidence_records"] / row_d["project_id"]).resolve()
        try:
            ev_dir.resolve().relative_to(expected_root)
        except ValueError:
            issues.append(f"Evidence directory '{ev_dir}' escapes project evidence root '{expected_root}'")

        if not (ev_dir / "request.txt").exists() or not (ev_dir / "response.txt").exists():
            issues.append("Missing raw request.txt or response.txt on disk")
            return {"ev_id": ev_id, "valid": False, "issues": issues}

        req = (ev_dir / "request.txt").read_bytes().decode("utf-8")
        res = (ev_dir / "response.txt").read_bytes().decode("utf-8")
        if sha256_text(req + "\x00" + res) != row_d["sha256"]:
            issues.append("SHA-256 tamper detected: stored files do not match recorded hash")
        if sha256_text(req) != row_d["request_sha256"]:
            issues.append("Request SHA-256 mismatch")
        if sha256_text(res) != row_d["response_sha256"]:
            issues.append("Response SHA-256 mismatch")
        if not req.strip():
            issues.append("Empty request evidence")
        if not res.strip():
            issues.append("Empty response evidence")
        if require_host_attested:
            if row_d.get("provenance") != "host_attested_wire" or int(row_d.get("attested_tx_count") or 0) < 1 or not row_d.get("host_tx_sha256"):
                issues.append(f"Evidence lacks host wire attestation (provenance={row_d.get('provenance')}, tx_count={row_d.get('attested_tx_count')})")
        return {
            "ev_id": ev_id,
            "project_id": row_d["project_id"],
            "valid": len(issues) == 0,
            "issues": issues,
            "provenance": row_d.get("provenance", "unattested"),
            "attested_tx_count": int(row_d.get("attested_tx_count") or 0),
            "identity_context": row_d["identity_context"],
            "resource_owner": row_d["resource_owner"],
            "state_delta": row_d["state_delta"],
        }

    # ------------------------------------------------------------------
    # 7. Findings State Machine & Independent Validator
    # ------------------------------------------------------------------
    def create_finding(
        self,
        project_id: str,
        title: str,
        cls: str,
        target: str,
        endpoint: str,
        hyp_id: str | None = None,
        severity: str = "medium",
        root_cause: str = "",
        impact: str = "",
    ) -> dict:
        now = utc_now()
        with self.db.tx() as conn:
            cur = conn.execute(
                """INSERT INTO findings(project_id, hyp_id, title, cls, target, endpoint, status, severity, root_cause, impact, created_at, updated_at)
                   VALUES(?, ?, ?, ?, ?, ?, 'open', ?, ?, ?, ?, ?)""",
                (project_id, hyp_id, title, cls, target, endpoint, severity, root_cause, impact, now, now),
            )
            fid = int(cur.lastrowid)
            conn.execute(
                "INSERT INTO finding_transitions(finding_id, from_status, to_status, actor, reason, at) VALUES(?, NULL, 'open', 'researcher', 'created', ?)",
                (fid, now),
            )
        return {"finding_id": fid, "status": "open"}

    def transition_finding(
        self,
        finding_id: int,
        to_status: str,
        *,
        actor: str = "researcher",
        reason: str = "",
        verdict: str | None = None,
        evidence_id: str | None = None,
        validator_independent: bool = False,
        validator_report: dict | None = None,
    ) -> dict:
        now = utc_now()
        with self.db.tx() as conn:
            row = conn.execute("SELECT * FROM findings WHERE finding_id=?", (finding_id,)).fetchone()
            if not row:
                raise KeyError(f"Finding {finding_id} not found")
            cur = row["status"]
            if to_status not in FINDING_TRANSITIONS.get(cur, set()):
                raise ValueError(f"Illegal finding transition: {cur} -> {to_status}")
            if to_status == "candidate" and not (verdict or row["verdict"]):
                raise ValueError("Candidate finding must specify verifiable verdict criteria")
            if to_status == "verified":
                eid = evidence_id or row["evidence_id"]
                if not eid:
                    raise ValueError("Verified finding requires evidence_id")
                audit = self.audit_evidence(eid, expected_project_id=row["project_id"])
                if not audit["valid"]:
                    raise ValueError(f"Evidence audit failed for {eid}: {audit['issues']}")
                if not validator_independent:
                    raise ValueError("Only Independent Validator may promote finding to verified")
                # Enforce executable verdict evaluation against stored evidence response (Fixes C3)
                eff_verdict = verdict or row["verdict"]
                ev_row = conn.execute("SELECT file_dir FROM evidence_records WHERE ev_id=?", (eid,)).fetchone()
                raw_res = (Path(ev_row["file_dir"]) / "response.txt").read_text(encoding="utf-8")
                vcheck = evaluate_verdict(eff_verdict, raw_res)
                if not vcheck["passed"]:
                    raise ValueError(f"Verdict criteria not satisfied by evidence {eid}: {'; '.join(vcheck['reasons'])}")
            if to_status == "rejected" and not reason:
                raise ValueError("Rejected finding requires explicit reason")

            vr_json = json.dumps(validator_report, ensure_ascii=False) if validator_report is not None else None
            conn.execute(
                """UPDATE findings SET status=?, verdict=COALESCE(?, verdict), evidence_id=COALESCE(?, evidence_id),
                     validator_independent=CASE WHEN ? THEN 1 ELSE validator_independent END,
                     validator_report_json=COALESCE(?, validator_report_json),
                     updated_at=?
                   WHERE finding_id=?""",
                (
                    to_status, verdict, evidence_id, 1 if validator_independent else 0,
                    vr_json, now, finding_id,
                ),
            )
            conn.execute(
                "INSERT INTO finding_transitions(finding_id, from_status, to_status, actor, reason, evidence_id, at) VALUES(?, ?, ?, ?, ?, ?, ?)",
                (finding_id, cur, to_status, actor, reason, evidence_id, now),
            )
            updated = dict(conn.execute("SELECT * FROM findings WHERE finding_id=?", (finding_id,)).fetchone())
        return updated

    def validate_candidate_with_oracle(
        self,
        finding_id: int,
        oracle_path: str | Path,
        ctx: dict | None = None,
        timeout: int = 90,
        require_wire_attestation: bool = True,
    ) -> dict:
        """Independent Validator: runs Oracle subprocess behind a Host-Side Scoped Attesting Proxy.

        Trust-plane guarantees (Fixes C1, C2, C3, F7, F9):
        - ScopeGuardGateway runs in the HOST process inside ScopedAttestingProxy (not trusted to subprocess).
        - Out-of-scope or deny-rule attempts by the subprocess are blocked at the host proxy and fail validation.
        - Zero-traffic fabricated transcripts (0 host-observed wire transactions) are deterministically rejected.
        - Recorded evidence uses the HOST-OBSERVED wire transcript (`provenance='host_attested_wire'`).
        - The finding's `verdict` rule is programmatically evaluated against the observed wire response.
        """
        with self.db.tx() as conn:
            row = conn.execute("SELECT * FROM findings WHERE finding_id=?", (finding_id,)).fetchone()
            if not row:
                raise KeyError(f"Finding {finding_id} not found")
            finding = dict(row)
            proj = dict(conn.execute("SELECT * FROM projects WHERE project_id=?", (finding["project_id"],)).fetchone())

        if finding["status"] != "candidate":
            raise ValueError(f"Finding {finding_id} status is '{finding['status']}'; only 'candidate' may be validated")

        oracle_file = Path(oracle_path)
        if not oracle_file.exists():
            raise FileNotFoundError(f"Oracle script not found: {oracle_file}")

        scope_spec = json.loads(proj["scope_json"])
        host_gw = ScopeGuardGateway(scope_spec)
        py_exe = str(VENV_PYTHON) if VENV_PYTHON.exists() else sys.executable

        with ScopedAttestingProxy(host_gw) as attesting_proxy:
            oracle_ctx = {**(ctx or {}), "_scope": scope_spec, "proxy": attesting_proxy.proxy_url}
            payload = {"finding": finding, "ctx": oracle_ctx}
            sub_env = dict(os.environ)
            sub_env["HTTP_PROXY"] = attesting_proxy.proxy_url
            sub_env["HTTPS_PROXY"] = attesting_proxy.proxy_url
            sub_env["http_proxy"] = attesting_proxy.proxy_url
            sub_env["https_proxy"] = attesting_proxy.proxy_url
            sub_env["NO_PROXY"] = ""
            sub_env["no_proxy"] = ""

            with tempfile.TemporaryDirectory() as tmp:
                ctx_path = Path(tmp) / "ctx.json"
                out_path = Path(tmp) / "out.json"
                ctx_path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
                proc = subprocess.run(
                    [py_exe, str(oracle_file), "--ctx", str(ctx_path), "--out", str(out_path)],
                    capture_output=True, text=True, timeout=timeout, env=sub_env,
                )
                if not out_path.exists():
                    result = {"ok": False, "detail": f"Oracle produced no output: {(proc.stderr or proc.stdout)[:300]}", "request": "", "response": ""}
                else:
                    result = json.loads(out_path.read_text(encoding="utf-8"))

            blocked_attempts = list(attesting_proxy.blocked_attempts)
            observed_txs = list(attesting_proxy.observed_transactions)

        oracle_ok = bool(result.get("ok"))
        detail = result.get("detail", "")
        rejection_reasons: list[str] = []

        # C1 enforcement: any blocked scope violation fails validation immediately
        if blocked_attempts:
            rejection_reasons.append(f"Host Scope Guard blocked {len(blocked_attempts)} unauthorized subprocess request(s): {blocked_attempts[0]}")

        # C2 enforcement: reject zero-traffic / bypassed / fabricated transcripts
        if require_wire_attestation and not observed_txs:
            rejection_reasons.append("Zero host-attested wire transactions observed (subprocess sent no traffic through host gateway or attempted direct socket bypass)")

        # Authoritative evidence comes from HOST-OBSERVED wire transactions when available
        decisive_tx = None
        if observed_txs:
            # Prefer a host-observed tx whose response matches the finding verdict, else last observed tx
            for tx in reversed(observed_txs):
                if evaluate_verdict(finding["verdict"], tx.raw_response, status_code=tx.status_code, body=tx.response_body)["passed"]:
                    decisive_tx = tx
                    break
            if decisive_tx is None:
                decisive_tx = observed_txs[-1]
            ev_req = decisive_tx.raw_request
            ev_res = decisive_tx.raw_response
            ev_prov = "host_attested_wire"
            ev_tx_sha = decisive_tx.wire_sha256
        else:
            ev_req = result.get("request", "")
            ev_res = result.get("response", "")
            ev_prov = "unattested"
            ev_tx_sha = ""

        # C3 enforcement: evaluate finding's verdict rule against actual response
        verdict_eval = evaluate_verdict(
            finding["verdict"], ev_res,
            status_code=decisive_tx.status_code if decisive_tx else None,
            body=decisive_tx.response_body if decisive_tx else None,
        )
        if oracle_ok and not verdict_eval["passed"]:
            rejection_reasons.append(f"Verdict evaluation failed: {'; '.join(verdict_eval['reasons'])}")

        ev = self.record_evidence(
            finding["project_id"], ev_req, ev_res,
            identity_context=result.get("identity_context", "validator"),
            resource_owner=result.get("resource_owner", ""),
            state_delta=result.get("state_delta", ""),
            note=detail[:300],
            provenance=ev_prov,
            attested_tx_count=len(observed_txs),
            host_tx_sha256=ev_tx_sha,
        ) if (ev_req or ev_res) else None

        final_ok = oracle_ok and bool(ev) and not rejection_reasons
        validator_report = {
            "oracle": str(oracle_file),
            "oracle_reported_ok": oracle_ok,
            "reproducible": final_ok,
            "detail": detail,
            "evidence_id": ev["ev_id"] if ev else None,
            "provenance": ev_prov,
            "attested_tx_count": len(observed_txs),
            "blocked_attempts": blocked_attempts,
            "verdict_eval": verdict_eval,
            "rejection_reasons": rejection_reasons,
            "validated_at": utc_now(),
        }

        if final_ok and ev:
            updated = self.transition_finding(
                finding_id, "verified", actor="independent_validator", reason=detail or "Independent host-attested oracle confirmed",
                evidence_id=ev["ev_id"], validator_independent=True, validator_report=validator_report,
            )
            if finding.get("hyp_id"):
                self.update_hypothesis_status(finding["hyp_id"], "Verified")
        else:
            fail_reason = "; ".join(rejection_reasons) if rejection_reasons else (detail or ("Oracle returned ok=True without raw request/response evidence" if oracle_ok else "Oracle rejected candidate"))
            updated = self.transition_finding(
                finding_id, "rejected", actor="independent_validator", reason=fail_reason,
                validator_independent=True, validator_report=validator_report,
            )
            if finding.get("hyp_id"):
                self.update_hypothesis_status(finding["hyp_id"], "Rejected")
            fail_cat = "scope_restriction" if blocked_attempts else ("insufficient_evidence" if oracle_ok else "wrong_hypothesis")
            self.record_failed_case(
                project_id=finding["project_id"], hyp_id=finding.get("hyp_id"), finding_id=finding_id,
                category=fail_cat,
                summary=f"Candidate finding #{finding_id} rejected by Independent Validator",
                root_cause=fail_reason,
                lesson="Ensure candidate meets scope boundaries, routes through host-attested proxy, and satisfies explicit verdict criteria.",
                evidence_ref=ev["ev_id"] if ev else "",
            )

        return {"ok": final_ok, "detail": fail_reason if not final_ok else detail, "evidence": ev, "finding": updated, "validator_report": validator_report}

    def record_failed_case(
        self,
        *,
        project_id: str,
        category: str,
        summary: str,
        root_cause: str,
        lesson: str,
        hyp_id: str | None = None,
        finding_id: int | None = None,
        evidence_ref: str = "",
    ) -> dict:
        fid = f"fail-{uuid.uuid4().hex[:10]}"
        now = utc_now()
        with self.db.tx() as conn:
            conn.execute(
                """INSERT INTO failed_cases(fail_id, project_id, hyp_id, finding_id, category, summary, root_cause, lesson_learned, evidence_ref, created_at)
                   VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (fid, project_id, hyp_id, finding_id, category, summary, root_cause, lesson, evidence_ref, now),
            )
        return {"fail_id": fid, "category": category, "created_at": now}

    # ------------------------------------------------------------------
    # 8. SRC Report Generator (§11.4 — Verified Findings Only + Redacted)
    # ------------------------------------------------------------------
    def generate_src_report(self, project_id: str, out_dir: Path | None = None) -> Path:
        with self.db.tx() as conn:
            proj = conn.execute("SELECT * FROM projects WHERE project_id=?", (project_id,)).fetchone()
            if not proj:
                raise KeyError(f"Project '{project_id}' not found")
            verified = [dict(r) for r in conn.execute(
                "SELECT * FROM findings WHERE project_id=? AND status='verified' ORDER BY finding_id",
                (project_id,),
            ).fetchall()]
        if not verified:
            raise ValueError(f"Project '{project_id}' has 0 verified findings; refusing to generate report")

        lines = [
            f"# Security Research Report — {proj['name']} (`{project_id}`)",
            "",
            f"- Environment: `{proj['environment']}`",
            f"- Generated At: `{utc_now()}`",
            f"- Independently Verified Findings: **{len(verified)}**",
            "",
        ]
        for f in verified:
            audit = self.audit_evidence(f["evidence_id"], expected_project_id=project_id)
            if not audit["valid"]:
                raise ValueError(f"Evidence integrity check failed for finding #{f['finding_id']}: {audit['issues']}")
            with self.db.tx() as conn:
                ev_row = dict(conn.execute("SELECT * FROM evidence_records WHERE ev_id=?", (f["evidence_id"],)).fetchone())
            ev_dir = Path(ev_row["file_dir"])
            req_txt = redact_secrets((ev_dir / "request.txt").read_text(encoding="utf-8"))
            res_txt = redact_secrets((ev_dir / "response.txt").read_text(encoding="utf-8"))[:3000]
            lines += [
                f"## Finding #{f['finding_id']}: {f['title']}",
                "",
                f"- **Summary**: {f['verdict']}",
                f"- **Affected Asset**: `{f['target']}` (`{f['endpoint']}`)",
                f"- **Severity**: `{f['severity']}` | **Class**: `{f['cls']}`",
                f"- **Preconditions**: Identity=`{ev_row['identity_context'] or 'specified in request'}`, Resource Owner=`{ev_row['resource_owner'] or 'verified'}`",
                f"- **Root Cause**: {f['root_cause'] or 'Violated server-side security invariant confirmed by independent validation.'}",
                f"- **Impact**: {f['impact'] or 'Verified unauthorized access / boundary violation.'}",
                f"- **Evidence ID (SHA-256)**: `{f['evidence_id']}` (`{ev_row['sha256']}`)",
                f"- **State Delta**: {ev_row['state_delta'] or 'Captured in response evidence'}",
                "",
                "### Reproduction Request (Secret-Redacted)",
                "```http",
                req_txt.strip(),
                "```",
                "",
                "### Observed Response",
                "```http",
                res_txt.strip(),
                "```",
                "",
                "### Security Recommendation",
                "Enforce the underlying security invariant centrally on the server side across every route, verb, version, and tenant boundary, and add automated regression tests covering cross-account/cross-boundary access.",
                "",
            ]

        target_dir = out_dir or (MODULE_DIRS["research_memory"] / project_id)
        target_dir.mkdir(parents=True, exist_ok=True)
        out_file = target_dir / f"report-{project_id}-{time.strftime('%Y%m%d')}.md"
        out_file.write_text("\n".join(lines), encoding="utf-8")
        return out_file
