"""Patch Lineage Analyzer (§9): studies vulnerability families & fix evolution across commits, versions, and projects."""
from __future__ import annotations

import hashlib
import json

from sec_research.storage.db import ResearchDB, utc_now


class PatchLineageAnalyzer:
    def __init__(self, db: ResearchDB | None = None):
        self.db = db or ResearchDB()

    def build_lineages(self) -> list[dict]:
        """Cluster stored patches into vulnerability families and identify incomplete-fix / sibling-gap signals."""
        with self.db.tx() as conn:
            patches = [dict(r) for r in conn.execute("SELECT * FROM patches ORDER BY created_at DESC").fetchall()]

        families: dict[str, list[dict]] = {}
        for p in patches:
            msg = (p["commit_message"] or "").lower()
            files = " ".join(json.loads(p["changed_files_json"] or "[]")).lower()
            blob = f"{msg} {files}"
            if any(k in blob for k in ("symlink", "link", "path", "archive", "tar", "unpack", "reclaim", "private")):
                fam = "Path / Archive / Resource Confinement Family"
            elif any(k in blob for k in ("auth", "perm", "role", "tenant", "owner", "token")):
                fam = "Authorization & Identity Enforcement Family"
            elif any(k in blob for k in ("dos", "limit", "work", "regex", "wrap", "memory", "loop")):
                fam = "Algorithmic / Resource Exhaustion Guard Family"
            else:
                fam = "General Boundary Hardening Family"
            families.setdefault(fam, []).append(p)

        results = []
        now = utc_now()
        with self.db.tx() as conn:
            for fam, items in families.items():
                projects = sorted({p["repo_full_name"] for p in items})
                cves = sorted({p["vuln_id"] for p in items if p.get("vuln_id")})
                patch_ids = [p["patch_id"] for p in items]
                incomplete_signals = []
                for p in items:
                    tests = json.loads(p["added_tests_json"] or "[]")
                    msg = (p["commit_message"] or "").lower()
                    if not tests:
                        incomplete_signals.append(f"{p['patch_id']} ({p['repo_full_name']}): no dedicated security regression test detected in commit diff")
                    if any(os_kw in msg for os_kw in ("windows", "linux", "macos", "posix")):
                        incomplete_signals.append(f"{p['patch_id']} ({p['repo_full_name']}): OS-specific guard change — verify parity on alternate platforms")

                if "Confinement" in fam:
                    rc = "Unbounded path, symlink, or archive extraction crossing intended file/resource boundary"
                    inv = "All filesystem/archive targets must be canonicalized and confined inside base root across Windows & POSIX."
                elif "Authorization" in fam:
                    rc = "Missing or inconsistent authorization/ownership check across equivalent routes"
                    inv = "Every entry point accessing protected resources must enforce centralized subject-owner-tenant checks."
                elif "Exhaustion" in fam:
                    rc = "Missing upper bound on untrusted input work/expansion cost"
                    inv = "Parsers and formatters must bound CPU, memory, and expansion factor proportional to trusted limits."
                else:
                    rc = "Local boundary validation gap"
                    inv = "Security constraints must cover all equivalent input parsers and callers."

                potential_gaps = [
                    f"Inspect sibling entrypoints and alternate OS branches across {', '.join(projects)} for uniform enforcement of: {inv}",
                    "Check downstream OSS libraries sharing the same parsing/confinement pattern.",
                ]
                lid = "lin:" + hashlib.sha1(fam.encode()).hexdigest()[:10]
                conn.execute(
                    """INSERT INTO patch_lineages(
                         lineage_id, vuln_family, common_root_cause, security_invariant,
                         cves_json, patches_json, projects_json, fix_evolution_summary,
                         incomplete_fix_signals_json, potential_gaps_json, lifecycle_state, created_at, updated_at
                       ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'candidate_staged', ?, ?)
                       ON CONFLICT(lineage_id) DO UPDATE SET
                         cves_json=excluded.cves_json, patches_json=excluded.patches_json,
                         projects_json=excluded.projects_json, incomplete_fix_signals_json=excluded.incomplete_fix_signals_json,
                         updated_at=excluded.updated_at""",
                    (
                        lid, fam, rc, inv,
                        json.dumps(cves, ensure_ascii=False),
                        json.dumps(patch_ids, ensure_ascii=False),
                        json.dumps(projects, ensure_ascii=False),
                        f"Analyzed {len(items)} patches across {len(projects)} repositories ({', '.join(projects)}).",
                        json.dumps(incomplete_signals, ensure_ascii=False),
                        json.dumps(potential_gaps, ensure_ascii=False), now, now,
                    ),
                )
                for pid in patch_ids:
                    self.db.add_relation(conn, pid, "patch", lid, "patch_lineage", "belongs_to_lineage", source_ref="patch_lineage_analyzer")
                self.db.upsert_fts(conn, lid, "patch_lineage", fam, f"{rc} {inv} {' '.join(projects)}", f"patch_lineage {' '.join(cves)}")
                results.append({
                    "lineage_id": lid, "vuln_family": fam, "projects": projects, "cves": cves,
                    "patch_count": len(items), "security_invariant": inv,
                    "incomplete_fix_signals": incomplete_signals, "potential_gaps": potential_gaps,
                })
        return results
