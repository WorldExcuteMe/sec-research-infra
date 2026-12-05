"""Security Invariant Miner (§8): mines 7 invariant classes from CVEs, patches, OpenAPI specs, and OSS source code."""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from sec_research.storage.db import ResearchDB, utc_now

INVARIANT_CATEGORIES = (
    "Identity Invariants",
    "Authorization Invariants",
    "Ownership Invariants",
    "Tenant Isolation Invariants",
    "State Transition Invariants",
    "Data Integrity Invariants",
    "Service Trust Invariants",
)

ROUTE_DECORATOR_RE = re.compile(r"@\w+\.(get|post|put|patch|delete|route)\(\s*['\"]([^'\"]+)['\"]", re.IGNORECASE)
AUTH_GUARD_RE = re.compile(r"\b(Depends|login_required|permission_required|authorize|check_owner|require_role|verify_token|current_user|tenant_id)\b", re.IGNORECASE)
STATE_CHECK_RE = re.compile(r"\b(status\s*==|state\s*==|assert.*state|transaction|atomic|select_for_update|lock)\b", re.IGNORECASE)


class SecurityInvariantMiner:
    def __init__(self, db: ResearchDB | None = None):
        self.db = db or ResearchDB()

    def upsert_invariant(
        self,
        *,
        name: str,
        statement: str,
        domain: str,
        architecture_context: str,
        violation_pattern: str,
        verification_strategy: str,
        source_entity_type: str,
        source_entity_id: str,
        evidence: list[str],
        confidence: float = 0.72,
    ) -> dict:
        inv_id = "inv:" + hashlib.sha1(f"{domain}|{source_entity_id}|{name}".encode()).hexdigest()[:12]
        now = utc_now()
        with self.db.tx() as conn:
            conn.execute(
                """INSERT INTO security_invariants(
                     invariant_id, name, statement, domain, architecture_context, violation_pattern,
                     verification_strategy, source_entity_type, source_entity_id, evidence_json,
                     confidence, lifecycle_state, created_at, updated_at
                   ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'candidate_staged', ?, ?)
                   ON CONFLICT(invariant_id) DO UPDATE SET
                     statement=excluded.statement, confidence=excluded.confidence, updated_at=excluded.updated_at""",
                (
                    inv_id, name, statement, domain, architecture_context, violation_pattern,
                    verification_strategy, source_entity_type, source_entity_id,
                    json.dumps(evidence, ensure_ascii=False), confidence, now, now,
                ),
            )
            self.db.add_relation(conn, source_entity_id, source_entity_type, inv_id, "invariant", "yields_invariant", source_ref="invariant_miner")
            self.db.upsert_fts(conn, inv_id, "invariant", f"{domain}: {name}", f"{statement} {violation_pattern}", f"invariant {domain}")
        return {"invariant_id": inv_id, "domain": domain, "name": name, "statement": statement}

    def mine_from_patches_and_standards(self) -> list[dict]:
        """Extract structured invariants across all 7 categories from stored patches, CVEs, and architectures."""
        out: list[dict] = []
        with self.db.tx() as conn:
            patches = [dict(r) for r in conn.execute("SELECT * FROM patches ORDER BY created_at DESC LIMIT 20").fetchall()]
            for p in patches:
                constraints = json.loads(p["added_constraints_json"] or "[]")
                msg_l = (p["commit_message"] or "").lower()
                if any(k in msg_l for k in ("owner", "private", "reclaim", "permission", "auth")):
                    dom = "Ownership Invariants"
                    stmt = f"Operations in {p['repo_full_name']} must verify principal ownership / path confinement before reading or mutating private resources."
                elif any(k in msg_l for k in ("state", "lock", "race", "atomic", "limit", "dos", "work")):
                    dom = "Data Integrity Invariants"
                    stmt = f"Resource processing in {p['repo_full_name']} must enforce bounded work/state invariants against crafted inputs."
                else:
                    dom = "Authorization Invariants"
                    stmt = f"Security boundary fixed in {p['repo_full_name']} ({p['commit_sha'][:10]}) must hold across all sibling entry points."
                out.append(self.upsert_invariant(
                    name=f"Patch Invariant ({p['repo_full_name']} {p['commit_sha'][:8]})",
                    statement=stmt,
                    domain=dom,
                    architecture_context=p["repo_full_name"],
                    violation_pattern=f"Omission of constraints {constraints or ['security guard']} on sibling route or platform branch.",
                    verification_strategy="Compare sibling handlers/branches and validate via isolated differential unit test.",
                    source_entity_type="patch",
                    source_entity_id=p["patch_id"],
                    evidence=[p["commit_url"], p["vuln_id"] or p["patch_id"]],
                    confidence=0.80,
                ))

        # Ensure foundational 7-category baseline invariants linked to architecture models
        core_seeds = [
            ("Identity Invariants", "Verified Principal Binding", "Authenticated subject claims (sub, iss, aud) must be verified cryptographically before authorization.", "arch:identity_federation"),
            ("Tenant Isolation Invariants", "Mandatory Tenant Scoping", "Every data query in multi-tenant storage must enforce an authoritative tenant_id predicate derived from verified identity.", "arch:identity_federation"),
            ("State Transition Invariants", "Authoritative Precondition Check", "Terminal business state transitions must verify required intermediate state inside an atomic transaction.", "arch:business_workflow"),
            ("Service Trust Invariants", "Zero Implicit Internal Header Trust", "Downstream services must authenticate upstream callers and never trust spoofable client-supplied identity headers.", "arch:modern_api_gateway"),
        ]
        for dom, name, stmt, aid in core_seeds:
            out.append(self.upsert_invariant(
                name=name, statement=stmt, domain=dom, architecture_context=aid,
                violation_pattern=f"Component fails to enforce {name} consistently across alternate paths or versions.",
                verification_strategy="Differential cross-context replay with negative controls.",
                source_entity_type="architecture", source_entity_id=aid,
                evidence=[f"KB:{aid}"], confidence=0.85,
            ))
        return out

    def scan_oss_source_inconsistency(self, repo_dir: str | Path, max_files: int = 80) -> dict:
        """Scan an authorized local / GitHub OSS repository for cross-route auth/state invariant inconsistencies.

        Outputs candidate inconsistencies only — requires full call-chain review & dynamic verification.
        """
        root = Path(repo_dir)
        if not root.exists():
            raise FileNotFoundError(f"Repository directory not found: {root}")

        guarded_routes: list[dict] = []
        unguarded_routes: list[dict] = []
        scanned = 0

        for py_file in sorted(root.rglob("*.py")):
            if any(part in (".venv", "venv", "node_modules", ".git", "__pycache__", "tests") for part in py_file.parts):
                continue
            scanned += 1
            if scanned > max_files:
                break
            text = py_file.read_text(encoding="utf-8", errors="replace")
            lines = text.splitlines()
            for idx, ln in enumerate(lines):
                m = ROUTE_DECORATOR_RE.search(ln)
                if not m:
                    continue
                window = "\n".join(lines[idx: min(len(lines), idx + 15)])
                entry = {
                    "file": str(py_file.relative_to(root)),
                    "line": idx + 1,
                    "method": m.group(1).upper(),
                    "path": m.group(2),
                    "has_auth_guard": bool(AUTH_GUARD_RE.search(window)),
                    "has_state_check": bool(STATE_CHECK_RE.search(window)),
                }
                if entry["has_auth_guard"]:
                    guarded_routes.append(entry)
                else:
                    unguarded_routes.append(entry)

        inconsistencies = []
        if guarded_routes and unguarded_routes:
            # Flag write/id-bearing routes lacking guards when sibling routes in same repo enforce guards
            for u in unguarded_routes:
                if u["method"] in ("POST", "PUT", "PATCH", "DELETE") or "{" in u["path"] or "/admin" in u["path"].lower():
                    inconsistencies.append({
                        **u,
                        "signal": "Sibling routes enforce auth guards while this state-changing or parameterized route shows no local guard in handler window",
                        "caveat": "Candidate only: verify global middleware/router-level dependencies before asserting vulnerability.",
                    })

        return {
            "repo_dir": str(root),
            "files_scanned": scanned,
            "guarded_routes_count": len(guarded_routes),
            "unguarded_routes_count": len(unguarded_routes),
            "candidate_inconsistencies": inconsistencies[:25],
        }
