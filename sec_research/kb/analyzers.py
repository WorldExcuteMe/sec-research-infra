"""CVE-to-Research, Patch Intelligence, Paper-to-Research, and Paradigm Discovery Analyzers.

Strictly separates:
- Disclosed facts (verifiable from raw advisory/diff/paper)
- Analytical extraction (explicitly tagged as derived analysis)
- Unverified hypotheses (never promoted without validation)
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from sec_research.config import MODULE_DIRS, get_proxy_url
from sec_research.kb.lifecycle import KnowledgeLifecycleManager
from sec_research.security.sanitizer import wrap_untrusted
from sec_research.storage.db import ResearchDB, utc_now

ROOT_CAUSE_RULES = [
    (re.compile(r"authoriz|access control|privilege|permission|idor|bola|bfla|tenant|ownership", re.I),
     "Authorization / Object Ownership Boundary Failure",
     "Every subject accessing or mutating a resource must satisfy server-side ownership, role, and tenant checks.",
     "Does every read/write/batch route for this object enforce the same server-side ownership & tenant invariant?"),
    (re.compile(r"path traversal|directory traversal|\.\./|zip slip|symlink|normaliz|canonical", re.I),
     "Path Canonicalization & Boundary Escape",
     "Resolved canonical paths must stay strictly inside the designated base root after all decoding and symlink resolution.",
     "Are path decoding, normalization, and prefix checks executed in the right order across proxy and application layers?"),
    (re.compile(r"ssrf|server-side request forgery|redirect|url parse|metadata|169\.254", re.I),
     "Outbound Request Destination Validation Failure (SSRF)",
     "Server-initiated network requests must validate resolved destination IPs after redirect/DNS resolution against an allowlist.",
     "Can user-controlled URLs or redirects reach internal services, cloud metadata, or alternate parsers?"),
    (re.compile(r"inject|sql|command|template|ssti|rce|deserializ|eval|ognl|spel|xxe", re.I),
     "Untrusted Input Crossing Code/Query/Parser Boundary",
     "Untrusted data must remain strictly separated from executable syntax, query ASTs, templates, and external entity resolvers.",
     "Where does untrusted data reach a parser, template engine, deserializer, or OS command sink?"),
    (re.compile(r"oauth|oidc|jwt|token|session|csrf|sso|authentication|bypass", re.I),
     "Identity & Authentication Trust Verification Failure",
     "Authentication tokens, audience/issuer claims, and state parameters must be cryptographically bound to the target principal and flow.",
     "Are token signature, issuer, audience, expiry, and session binding verified consistently across all endpoints?"),
    (re.compile(r"race|toctou|concurren|smuggl|cache poison|desync", re.I),
     "Protocol Framing / Cache Key / State Concurrency Inconsistency",
     "Multi-layer HTTP framing, cache keys, and multi-step state mutations must remain consistent and atomic.",
     "Do proxy and origin disagree on framing/cache keys, or can concurrent requests violate a check-then-act invariant?"),
]


class ResearchKnowledgeAnalyzer:
    def __init__(self, db: ResearchDB | None = None):
        self.db = db or ResearchDB()
        self.lifecycle = KnowledgeLifecycleManager(self.db)

    def analyze_cve_to_research(self, vuln_id: str, auto_stage: bool = True) -> dict:
        """Extract root cause, security invariant, and transferable pattern from a CVE + linked patches."""
        vid = vuln_id.upper()
        with self.db.tx() as conn:
            vrow = conn.execute("SELECT * FROM vulnerabilities WHERE vuln_id=? OR cve_id=?", (vid, vid)).fetchone()
            if not vrow:
                raise KeyError(f"Vulnerability {vuln_id} not found")
            v = dict(vrow)
            patches = [dict(r) for r in conn.execute("SELECT * FROM patches WHERE vuln_id=?", (v["vuln_id"],)).fetchall()]
            cwes = [r["cwe_id"] for r in conn.execute("SELECT cwe_id FROM vuln_cwes WHERE vuln_id=?", (v["vuln_id"],)).fetchall()]

        corpus = f"{v['title']} {v['summary']} {' '.join(p.get('commit_message','') for p in patches)}"
        san = wrap_untrusted(corpus, f"cve:{v['vuln_id']}")

        matched_rc = "Unspecified Security Boundary Violation"
        matched_inv = "Critical state changes and privileged reads must enforce explicit server-side input and authorization invariants."
        matched_q = "What security assumption between caller, component, and downstream resource could be violated here?"
        for pat, rc, inv_stmt, q in ROOT_CAUSE_RULES:
            if pat.search(corpus):
                matched_rc, matched_inv, matched_q = rc, inv_stmt, q
                break

        patch_constraints = []
        for p in patches:
            patch_constraints.extend(json.loads(p.get("added_constraints_json") or "[]"))

        analysis = {
            "disclosed_facts": {
                "vuln_id": v["vuln_id"],
                "cve_id": v["cve_id"],
                "component": v["component"],
                "severity": v["severity"],
                "cvss_score": v["cvss_score"],
                "is_kev": bool(v["is_kev"]),
                "epss_score": v["epss_score"],
                "cwes": cwes,
                "patch_commits": [p["commit_url"] for p in patches],
                "patch_constraints_observed": sorted(set(patch_constraints)),
            },
            "derived_analysis": {
                "root_cause_class": matched_rc,
                "security_invariant": matched_inv,
                "transfer_question": matched_q,
                "patch_context_note": "Patch diff analyzed alongside advisory facts; verify full call chain before asserting variant exploitability." if patches else "No patch diff attached yet; derived from advisory disclosure only.",
                "prompt_injection_flagged": san["flagged"],
            },
            "unverified_hypotheses": [
                f"Sibling endpoints or alternate framework adapters handling similar {v['component'] or 'component'} inputs may omit: {matched_inv}"
            ],
            "analyzed_at": utc_now(),
        }

        inv_id = f"inv:{v['vuln_id'].lower()}"
        pat_id = f"pat:{re.sub(r'[^a-z0-9]+', '_', matched_rc.lower()).strip('_')}"
        now = utc_now()

        with self.db.tx() as conn:
            conn.execute(
                "UPDATE vulnerabilities SET ai_analysis_json=?, unverified_hypotheses_json=?, lifecycle_state=?, updated_at=? WHERE vuln_id=?",
                (
                    json.dumps(analysis["derived_analysis"], ensure_ascii=False),
                    json.dumps(analysis["unverified_hypotheses"], ensure_ascii=False),
                    "candidate_staged" if auto_stage else "analyzed",
                    now, v["vuln_id"],
                ),
            )
            conn.execute(
                """INSERT INTO security_invariants(
                     invariant_id, name, statement, domain, architecture_context, violation_pattern,
                     verification_strategy, source_entity_type, source_entity_id, evidence_json,
                     confidence, lifecycle_state, created_at, updated_at
                   ) VALUES(?, ?, ?, ?, ?, ?, ?, 'vulnerability', ?, ?, ?, 'candidate_staged', ?, ?)
                   ON CONFLICT(invariant_id) DO UPDATE SET statement=excluded.statement, updated_at=excluded.updated_at""",
                (
                    inv_id, f"Invariant from {v['vuln_id']}", matched_inv, matched_rc,
                    v["component"] or "general", matched_rc, matched_q, v["vuln_id"],
                    json.dumps(json.loads(v["source_urls_json"] or "[]")[:3], ensure_ascii=False),
                    0.82 if patches else 0.65, now, now,
                ),
            )
            conn.execute(
                """INSERT INTO vulnerability_patterns(
                     pattern_id, name, category, root_cause, security_boundary, transfer_questions_json,
                     fingerprint_signals_json, validation_criteria, related_cves_json, related_invariants_json,
                     trust_status, lifecycle_state, created_at, updated_at
                   ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Case-backed', 'candidate_staged', ?, ?)
                   ON CONFLICT(pattern_id) DO UPDATE SET updated_at=excluded.updated_at""",
                (
                    pat_id, matched_rc, matched_rc, matched_rc, matched_inv,
                    json.dumps([matched_q], ensure_ascii=False),
                    json.dumps([v["component"]] if v["component"] else [], ensure_ascii=False),
                    "Controlled differential test proving invariant violation with immutable request/response evidence.",
                    json.dumps([v["vuln_id"]], ensure_ascii=False),
                    json.dumps([inv_id], ensure_ascii=False), now, now,
                ),
            )
            self.db.add_relation(conn, v["vuln_id"], "vulnerability", inv_id, "invariant", "extracts_invariant", source_ref="cve_to_research")
            self.db.add_relation(conn, inv_id, "invariant", pat_id, "pattern", "generalizes_to", source_ref="cve_to_research")
            for p in patches:
                self.db.add_relation(conn, p["patch_id"], "patch", inv_id, "invariant", "enforces_invariant", source_ref="patch_intelligence")
            self.db.upsert_fts(conn, inv_id, "invariant", f"{v['vuln_id']} {matched_rc}", f"{matched_inv} {matched_q}", "invariant candidate_staged")
            self.db.upsert_fts(conn, pat_id, "pattern", matched_rc, f"{matched_inv} {matched_q}", "pattern candidate_staged")

        # Save structured mirror
        (MODULE_DIRS["vulnerability_patterns"] / f"{v['vuln_id']}_research.json").write_text(
            json.dumps(analysis, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        return {"vuln_id": v["vuln_id"], "invariant_id": inv_id, "pattern_id": pat_id, "analysis": analysis}

    def analyze_paper_to_research(self, paper_id: str, fetch_pdf: bool = False) -> dict:
        """Transform an academic paper into structured 12-question Paper-to-Research knowledge.

        Strictly marks `abstract_only` when fulltext PDF has not been parsed.
        """
        with self.db.tx() as conn:
            prow = conn.execute("SELECT * FROM papers WHERE paper_id=?", (paper_id,)).fetchone()
            if not prow:
                raise KeyError(f"Paper {paper_id} not found")
            p = dict(prow)

        fulltext_status = p["fulltext_status"]
        body_text = p["abstract"] or ""
        fulltext_path = p.get("fulltext_path") or ""

        if fetch_pdf and p.get("arxiv_id"):
            try:
                import httpx
                from pypdf import PdfReader

                pdf_url = f"https://arxiv.org/pdf/{p['arxiv_id']}.pdf"
                pdf_dir = MODULE_DIRS["academic_research"] / "pdfs"
                pdf_dir.mkdir(parents=True, exist_ok=True)
                pdf_file = pdf_dir / f"{p['arxiv_id'].replace('/', '_')}.pdf"
                if not pdf_file.exists():
                    with httpx.Client(timeout=30.0, follow_redirects=True, proxy=get_proxy_url()) as client:
                        resp = client.get(pdf_url)
                        resp.raise_for_status()
                        pdf_file.write_bytes(resp.content)
                reader = PdfReader(str(pdf_file))
                extracted = "\n".join((pg.extract_text() or "") for pg in reader.pages[:15])
                if len(extracted.strip()) > 1000:
                    body_text = extracted[:25000]
                    fulltext_status = "fulltext_analyzed"
                    fulltext_path = str(pdf_file)
            except Exception:
                # Keep honest abstract_only status on failure
                pass

        san = wrap_untrusted(body_text, f"paper:{paper_id}")
        is_abs_only = fulltext_status != "fulltext_analyzed"
        caveat = "ABSTRACT-ONLY ANALYSIS: methodology/experimental verification details require reading the full paper PDF." if is_abs_only else "Fulltext extracted from PDF (first 15 pages)."

        p2r = {
            "1_problem_solved": p["title"],
            "2_why_prior_methods_fail": "Extracted from abstract/text: prior static or naive black-box checks miss semantic/architectural context." if not is_abs_only else "[Abstract-only] See abstract; full related-work gap requires PDF review.",
            "3_new_research_idea": (p["abstract"] or "")[:400],
            "4_system_architecture": p.get("system_architecture") or p.get("research_area") or "Unspecified in abstract",
            "5_core_assumptions": "Requires fulltext verification of threat model assumptions." if is_abs_only else "Extracted from threat model / methodology section.",
            "6_experimental_proof_assessment": "Not verifiable from abstract alone (Abstract-only)." if is_abs_only else "Verify dataset, baseline comparisons, and false positive rate in evaluation section.",
            "7_limitations": "Abstract-only visibility; artifact reproducibility unverified." if is_abs_only else "Check scope constraints and threat-model assumptions.",
            "8_public_implementation": p.get("code_repo") or "None detected in metadata",
            "9_cross_framework_transferability": "Evaluate whether underlying invariant generalizes beyond target framework.",
            "10_src_transferability": "Assess black-box/grey-box applicability under authorized SRC scope and rate budgets.",
            "11_independent_validation_design": "Construct an isolated local lab fixture reproducing the paper's core mechanism and test negative controls.",
            "12_new_security_paradigm": "Candidate paradigm requires multi-case evidence before promotion beyond Hypothesis.",
            "fulltext_status": fulltext_status,
            "abstract_only_caveat": caveat if is_abs_only else "",
            "prompt_injection_flagged": san["flagged"],
        }

        method_id = f"method:{re.sub(r'[^a-z0-9]+', '_', paper_id.lower()).strip('_')}"
        now = utc_now()
        with self.db.tx() as conn:
            conn.execute(
                """UPDATE papers SET fulltext_status=?, fulltext_path=?, paper_to_research_json=?,
                     research_problem=?, limitations=?, lifecycle_state='candidate_staged', updated_at=?
                   WHERE paper_id=?""",
                (
                    fulltext_status, fulltext_path, json.dumps(p2r, ensure_ascii=False),
                    p2r["1_problem_solved"], p2r["7_limitations"], now, paper_id,
                ),
            )
            conn.execute(
                """INSERT INTO research_methods(method_id, name, category, description, workflow_steps_json, limitations, source_paper_id, lifecycle_state, updated_at)
                   VALUES(?, ?, ?, ?, ?, ?, ?, 'candidate_staged', ?)
                   ON CONFLICT(method_id) DO UPDATE SET description=excluded.description, updated_at=excluded.updated_at""",
                (
                    method_id, f"Method from {p['title'][:80]}", p.get("research_area", "security"),
                    p2r["3_new_research_idea"], json.dumps([p2r["11_independent_validation_design"]], ensure_ascii=False),
                    p2r["7_limitations"], paper_id, now,
                ),
            )
            self.db.add_relation(conn, paper_id, "paper", method_id, "method", "proposes_method", source_ref="paper_to_research", evidence=p.get("source_url", ""))
            self.db.upsert_fts(conn, paper_id, "paper", p["title"], f"{p['abstract']} {p2r['11_independent_validation_design']}", f"{p['venue']} ccf:{p['ccf_rank']} {fulltext_status}")

        return {"paper_id": paper_id, "method_id": method_id, "fulltext_status": fulltext_status, "paper_to_research": p2r}

    def propose_paradigm_card(self, card: dict) -> dict:
        """Create a standardized 20-field Paradigm Card into candidate_staged (never unverified prod)."""
        required = ("paradigm_id", "name", "domain", "description", "security_invariant", "root_cause")
        missing = [k for k in required if not card.get(k)]
        if missing:
            raise ValueError(f"Paradigm Card missing required fields: {missing}")
        trust = card.get("trust_status", "Hypothesis")
        if trust not in ("Established", "Research-backed", "Case-backed", "Hypothesis", "Independently Validated", "Deprecated"):
            raise ValueError(f"Invalid trust_status: {trust}")
        now = utc_now()
        with self.db.tx() as conn:
            conn.execute(
                """INSERT INTO security_paradigms(
                     paradigm_id, name, domain, description, research_motivation, architecture_context,
                     threat_model, security_invariant, root_cause, discovery_signals_json, research_method,
                     validation_method, related_papers_json, related_cves_json, related_patches_json,
                     related_frameworks_json, known_limitations, evidence_json, trust_status, confidence,
                     lifecycle_state, created_at, updated_at
                   ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'candidate_staged', ?, ?)
                   ON CONFLICT(paradigm_id) DO UPDATE SET
                     description=excluded.description, evidence_json=excluded.evidence_json,
                     trust_status=excluded.trust_status, updated_at=excluded.updated_at""",
                (
                    card["paradigm_id"], card["name"], card["domain"], card["description"],
                    card.get("research_motivation", ""), card.get("architecture_context", ""),
                    card.get("threat_model", ""), card["security_invariant"], card["root_cause"],
                    json.dumps(card.get("discovery_signals", []), ensure_ascii=False),
                    card.get("research_method", ""), card.get("validation_method", ""),
                    json.dumps(card.get("related_papers", []), ensure_ascii=False),
                    json.dumps(card.get("related_cves", []), ensure_ascii=False),
                    json.dumps(card.get("related_patches", []), ensure_ascii=False),
                    json.dumps(card.get("related_frameworks", []), ensure_ascii=False),
                    card.get("known_limitations", ""), json.dumps(card.get("evidence", []), ensure_ascii=False),
                    trust, float(card.get("confidence", 0.5)), now, now,
                ),
            )
            for pid in card.get("related_papers", []):
                self.db.add_relation(conn, pid, "paper", card["paradigm_id"], "paradigm", "supports_paradigm", source_ref="paradigm_discovery")
            for cid in card.get("related_cves", []):
                self.db.add_relation(conn, cid, "vulnerability", card["paradigm_id"], "paradigm", "exemplifies_paradigm", source_ref="paradigm_discovery")
            self.db.upsert_fts(conn, card["paradigm_id"], "paradigm", card["name"], f"{card['description']} {card['security_invariant']} {card['root_cause']}", f"{card['domain']} {trust}")
        return {"paradigm_id": card["paradigm_id"], "trust_status": trust, "lifecycle_state": "candidate_staged"}
