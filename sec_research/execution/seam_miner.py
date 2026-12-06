"""Zero-Lag Frontier Seam Miner (Execution-First v2.2).

Replaces lagging NVD/arXiv feeds with two primary-source executable scanners:
1. PatchSiblingExpander: parses fresh `.sec.patch` / security commit diffs directly from git,
   extracts newly introduced guard symbols and attack-surface anchor tokens, and scans
   untouched sibling files/handlers across the repo for incomplete-fix parity gaps.
2. SpecInvariantAuditor: maps concrete protocol specifications (RFC 9700 OAuth2 BCP,
   SAML 2.0 Core, HTTP Proxy Normalization, Auth Flow State Machine, MCP Tool Boundary)
   into code-anchored invariant checks over target source files or fresh PR diffs.
"""
from __future__ import annotations

import os
import re
import subprocess
from collections import Counter
from pathlib import Path
from typing import Any

from sec_research.execution.ast_guard_matrix import SKIP_DIRS, TEST_FILE_RE
from sec_research.security.sanitizer import sanitize_untrusted_text

DIFF_FILE_RE = re.compile(r"^\+\+\+ b/(.+)$")
IDENT_CALL_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]{3,})\s*\(")
HEADER_OR_FIELD_RE = re.compile(r"""['"]([A-Za-z][A-Za-z0-9_-]{3,40})['"]""")

SECURITY_SYMBOL_RE = re.compile(
    r"(norm|canon|allow|deny|block|perm|auth|policy|check|verify|valid|sanit|escape|"
    r"revoke|hash|digest|family|reuse|limit|max_|min_|size|bound|ttl|expire|safe|"
    r"internal|trusted|origin|host|scheme|redirect|scope|tenant|owner|type|pending|csrf|inflate)",
    re.IGNORECASE,
)

GENERIC_STOPWORDS = frozenset({
    "return", "import", "from", "class", "const", "struct", "error", "errors", "string",
    "format", "print", "debug", "logger", "logging", "super", "append", "extend", "update",
    "get_object", "filter", "values", "items", "length", "clone", "unwrap", "expect",
    "default", "false", "true", "none", "null", "self", "this", "context", "request", "response",
    "test", "assert", "mock", "patch", "kwargs", "args", "dict", "list", "tuple",
})

# Protocol Specification Invariant Suites (zero NVD lag: directly derived from primary specs)
SPEC_INVARIANT_SUITES: dict[str, list[dict[str, Any]]] = {
    "oauth2_rfc9700": [
        {
            "id": "RFC9700-4.14.2-RTR",
            "spec": "RFC 9700 §4.14.2 (Refresh Token Rotation & Family Reuse Detection)",
            "trigger_re": r"\b(refresh_token|RefreshToken|token_family|rotate_refresh|grant_type.*refresh)\b",
            "expected_guard_re": r"\b(revoke|revoked|delete|family|reuse|hash|digest|sha256|atomic|select_for_update)\b",
            "risk_antipattern_re": r"(refresh_token\s*==|token\.token\b|raw_token)",
            "audit_question": "On refresh token reuse or race condition, is the ENTIRE token family atomically revoked and are tokens compared/stored via constant-time hash?",
        },
        {
            "id": "RFC9700-4.1-REDIRECT",
            "spec": "RFC 9700 §4.1 (Exact redirect_uri Matching & Open Redirect Prevention)",
            "trigger_re": r"\b(redirect_uri|post_logout_redirect_uri|callback_url|allowed_redirect)\b",
            "expected_guard_re": r"\b(exact|strict|urlparse|urlsplit|allowed_redirect|is_safe_url|regex|fullmatch)\b",
            "risk_antipattern_re": r"(startswith\(|re\.search\(|re\.match\([^)]*\.\*)",
            "audit_question": "Does redirect_uri validation enforce exact origin/path matching without prefix/unanchored-regex confusion or open redirect chains?",
        },
        {
            "id": "RFC9700-4.4-JWT-FED",
            "spec": "RFC 9700 / RFC 7523 (JWT Bearer & Federated User Matching)",
            "trigger_re": r"\b(jwt_federation|federated|client_assertion|id_token|base_fed|iss\b|aud\b)\b",
            "expected_guard_re": r"\b(issuer|audience|verify_aud|verify_iss|exp\b|nbf\b|sub\b|alg|algorithms)\b",
            "risk_antipattern_re": r"(verify_signature['\"]?\s*[:=]\s*False|options=\{\"verify_|filter\(.*email|username__iexact)",
            "audit_question": "Does federated JWT user matching strictly bind (iss, aud, sub) and reject ambiguous/unverified claim matching?",
        },
    ],
    "saml2_core": [
        {
            "id": "SAML2-AUTHZ-SKIP",
            "spec": "SAML 2.0 Core & IdP Authorization Precondition",
            "trigger_re": r"\b(authorization_flow|skip_flow|empty_flow|saml|SAMLProvider|AuthnRequest|SSOView)\b",
            "expected_guard_re": r"\b(policy_engine|PolicyEngine|check_access|has_perm|binding|pass_policy|is_authenticated)\b",
            "risk_antipattern_re": r"(if\s+not\s+.*authorization_flow|skip.*flow|bypass.*flow)",
            "audit_question": "When an authorization flow is empty or skipped, are provider/application access policies and bindings STILL enforced before issuing a SAML assertion?",
        },
        {
            "id": "SAML2-INFLATE-XML",
            "spec": "SAML 2.0 HTTP-Redirect Binding (Decompression & XML Signature Integrity)",
            "trigger_re": r"\b(decompress|inflate|zlib|b64decode|SAMLRequest|SAMLResponse|xmlsec|etree)\b",
            "expected_guard_re": r"\b(max_length|max_size|MAX_|limit|verify_signature|defusedxml|resolve_entities)\b",
            "risk_antipattern_re": r"(zlib\.decompress\([^,)]+\)|fromstring\(|resolve_entities\s*=\s*True)",
            "audit_question": "Are all SAML decompression/parsing entrypoints bounded against zip-bombs and immune to XML signature wrapping?",
        },
    ],
    "http_proxy_normalization": [
        {
            "id": "HTTP-PROXY-ALLOWLIST-NORM",
            "spec": "RFC 3986 / RFC 9110 (Reverse Proxy × Forward-Auth Path Normalization Parity)",
            "trigger_re": r"\b(allowlist|skip_path|X-Original-Uri|X-Forwarded-Uri|x-original-uri|x-forwarded-uri|forward_auth|skip_path_regex)\b",
            "expected_guard_re": r"\b(normalize|clean_path|canonical|percent_decode|dot_segment|resolve_dots)\b",
            "risk_antipattern_re": r"(Regex::new|re\.compile|is_match\([^)]*raw|raw_uri|original_uri)",
            "audit_question": "Is the path normalized identically across ALL reverse-proxy modes (Nginx, Traefik, Envoy, Caddy, direct proxy) BEFORE allowlist regex matching?",
        },
        {
            "id": "HTTP-HEADER-TRUST",
            "spec": "RFC 9110 §7.6 / Forwarded Header Trust Boundary",
            "trigger_re": r"\b(X-Forwarded-Host|X-Forwarded-Proto|X-Original-URL|X-Authentik-|Host\b)\b",
            "expected_guard_re": r"\b(trusted_proxy|strip|remove|overwrite|sanitize|validate_host|allowed_hosts)\b",
            "risk_antipattern_re": r"(headers\.get\(['\"]x-forwarded-host|headers\.get\(['\"]x-original-url)",
            "audit_question": "Are client-supplied forwarding/identity headers stripped or overwritten unconditionally on every proxy branch?",
        },
    ],
    "auth_flow_state_machine": [
        {
            "id": "FLOW-PENDING-USER-STATE",
            "spec": "Authentication Flow Pre-Login State Isolation (Session / Pending-User Binding)",
            "trigger_re": r"\b(pending_user|PLAN_CONTEXT_PENDING_USER|session_key|UserConsent|consent|reauthenticate)\b",
            "expected_guard_re": r"\b(is_authenticated|verify|authenticate|login\(|check_password|challenge_valid|current_stage)\b",
            "risk_antipattern_re": r"(UserConsent\.objects\.(create|update_or_create|get_or_create)|\.save\(\))",
            "audit_question": "Can an unauthenticated caller persist durable state (e.g., UserConsent, device, token) for an arbitrary pending_user BEFORE completing authentication/MFA?",
        },
        {
            "id": "POLICY-FAIL-OPEN-CACHE",
            "spec": "Policy Evaluation Fail-Closed & Cache Key Isolation",
            "trigger_re": r"\b(PolicyEngine|PolicyProcess|ak_call_policy|cache\.get|policy_cache|passing)\b",
            "expected_guard_re": r"\b(fail_closed|passing=False|PolicyResult\(False|user\.pk|request\.|cache_key)\b",
            "risk_antipattern_re": r"(except\s*(Exception|BaseException)?\s*:[\s\S]{0,120}(return\s+True|PolicyResult\(\s*True))",
            "audit_question": "Do policy evaluation errors fail closed everywhere, and do policy cache keys prevent cross-user / cross-context authorization bleed?",
        },
    ],
    "mcp_tool_boundary": [
        {
            "id": "MCP-RESOURCE-TYPE-CONFUSION",
            "spec": "MCP / Delegated Admin Policy Resource-Type Binding",
            "trigger_re": r"\b(access_policy|AccessControlPolicy|ResourceType|mcp|tool_call|ReadWriteUserIDs)\b",
            "expected_guard_re": r"\b(policy\.Type|ResourceType|checkAnalysisSource|CanManage|verify_owner|scope_check)\b",
            "risk_antipattern_re": r"(GetPolicy\([^)]+\)(?![\s\S]{0,200}\.Type))",
            "audit_question": "Are policy/resource lookups bound to their exact ResourceType and authorized source context across all CRUD endpoints?",
        },
    ],
}


def _git_show_diff(repo: Path, commit_sha: str) -> str:
    if not re.match(r"^[0-9a-fA-F]{6,40}$", commit_sha):
        raise ValueError(f"Invalid git commit SHA: {commit_sha!r}")
    proc = subprocess.run(
        ["git", "-C", str(repo), "show", "--unified=3", "--no-color", commit_sha],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        shell=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git show failed for {commit_sha}: {proc.stderr.strip()[:200]}")
    return proc.stdout


def _extract_diff_signals(diff_text: str) -> dict[str, Any]:
    modified_files: list[str] = []
    added_lines: list[str] = []
    removed_lines: list[str] = []
    context_lines: list[str] = []

    current_file = ""
    for line in diff_text.splitlines():
        m = DIFF_FILE_RE.match(line)
        if m:
            current_file = m.group(1)
            if not TEST_FILE_RE.search(current_file) and not current_file.endswith((".md", ".txt", ".json", ".yaml", ".yml", ".lock")):
                modified_files.append(current_file)
            continue
        if not current_file or TEST_FILE_RE.search(current_file):
            continue
        if line.startswith("+") and not line.startswith("+++"):
            added_lines.append(line[1:])
        elif line.startswith("-") and not line.startswith("---"):
            removed_lines.append(line[1:])
        elif line.startswith(" "):
            context_lines.append(line[1:])

    added_blob = "\n".join(added_lines)
    removed_blob = "\n".join(removed_lines)
    context_blob = "\n".join(context_lines + removed_lines)

    added_calls = Counter(
        c for c in IDENT_CALL_RE.findall(added_blob)
        if c.lower() not in GENERIC_STOPWORDS and SECURITY_SYMBOL_RE.search(c)
    )
    removed_calls = set(IDENT_CALL_RE.findall(removed_blob))
    new_guard_symbols = [
        sym for sym, _ in added_calls.most_common(12)
        if sym not in removed_calls
    ]

    # Also extract newly added security-relevant identifiers (non-call constants/fields/methods)
    if len(new_guard_symbols) < 4:
        extra_idents = Counter(
            w for w in re.findall(r"\b([A-Za-z_][A-Za-z0-9_]{4,})\b", added_blob)
            if w.lower() not in GENERIC_STOPWORDS and SECURITY_SYMBOL_RE.search(w) and w not in removed_blob
        )
        for sym, _ in extra_idents.most_common(8):
            if sym not in new_guard_symbols:
                new_guard_symbols.append(sym)

    # Extract attack-surface anchors (headers, field names, domain tokens present in patched area)
    anchor_counts: Counter[str] = Counter()
    for tok in HEADER_OR_FIELD_RE.findall(context_blob + "\n" + added_blob):
        if tok.lower() not in GENERIC_STOPWORDS and (
            "-" in tok or "_" in tok or SECURITY_SYMBOL_RE.search(tok)
        ):
            anchor_counts[tok] += 1
    for tok in re.findall(r"\b([A-Za-z_][A-Za-z0-9_]{4,})\b", context_blob):
        if tok.lower() not in GENERIC_STOPWORDS and SECURITY_SYMBOL_RE.search(tok):
            anchor_counts[tok] += 1

    surface_anchors = [tok for tok, _ in anchor_counts.most_common(12) if tok not in new_guard_symbols]

    # Commit subject line
    subject = ""
    for line in diff_text.splitlines()[:10]:
        if line.startswith("    ") and line.strip():
            subject = line.strip()
            break

    return {
        "subject": sanitize_untrusted_text(subject, 200)["clean_text"],
        "modified_code_files": sorted(set(modified_files)),
        "new_guard_symbols": new_guard_symbols[:10],
        "surface_anchors": surface_anchors[:10],
        "added_line_count": len(added_lines),
        "removed_line_count": len(removed_lines),
    }


def _find_candidate_sibling_files(repo: Path, modified_files: list[str], max_siblings: int = 250) -> list[tuple[Path, str, int]]:
    """Find untouched sibling files sharing extension & subsystem/parallel module proximity."""
    modified_set = set(modified_files)
    exts = {Path(f).suffix for f in modified_files if Path(f).suffix}
    if not exts:
        return []

    same_dirs = {Path(f).parent.as_posix() for f in modified_files}
    grandparent_dirs = {Path(f).parent.parent.as_posix() for f in modified_files if len(Path(f).parts) >= 3}
    top_roots = {Path(f).parts[0] for f in modified_files if Path(f).parts}

    scored: list[tuple[int, Path, str]] = []
    for root_name in sorted(top_roots):
        walk_root = repo / root_name
        if not walk_root.exists():
            continue
        for dirpath, dirnames, filenames in os.walk(walk_root):
            dirnames[:] = [d for d in sorted(dirnames) if d not in SKIP_DIRS and not d.startswith(".")]
            for fn in sorted(filenames):
                if Path(fn).suffix not in exts:
                    continue
                fp = Path(dirpath) / fn
                rel = fp.relative_to(repo).as_posix()
                if rel in modified_set or TEST_FILE_RE.search(rel):
                    continue
                parent = Path(rel).parent.as_posix()
                gp = Path(rel).parent.parent.as_posix() if len(Path(rel).parts) >= 3 else ""
                proximity = 3 if parent in same_dirs else (2 if gp in grandparent_dirs else 1)
                scored.append((proximity, fp, rel))

    scored.sort(key=lambda x: (-x[0], x[2]))
    return [(fp, rel, prox) for prox, fp, rel in scored[:max_siblings]]


class PatchSiblingExpander:
    """Expands a fresh security commit / .sec.patch across untouched sibling modules to hunt incomplete fixes."""

    def expand_commit(
        self,
        repo_path: str | Path,
        commit_sha: str,
        *,
        max_siblings: int = 250,
        top_leads: int = 20,
    ) -> dict[str, Any]:
        repo = Path(repo_path).resolve()
        if not repo.exists():
            raise FileNotFoundError(f"Repository path not found: {repo}")

        diff_text = _git_show_diff(repo, commit_sha)
        sig = _extract_diff_signals(diff_text)
        mod_files = sig["modified_code_files"]
        new_guards = sig["new_guard_symbols"]
        anchors = sig["surface_anchors"]

        if not mod_files:
            return {
                "commit_sha": commit_sha,
                **sig,
                "sibling_leads": [],
                "note": "Commit modified no non-test source files.",
            }

        siblings = _find_candidate_sibling_files(repo, mod_files, max_siblings=max_siblings)
        leads: list[dict[str, Any]] = []

        for fp, rel, proximity in siblings:
            try:
                content = fp.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            matched_anchors = [a for a in anchors if a in content]
            if not matched_anchors:
                continue
            present_guards = [g for g in new_guards if g in content]
            missing_guards = [g for g in new_guards if g not in content]
            if new_guards and not missing_guards:
                continue  # Already enforces all newly added patch guards

            # Find first few line numbers of the strongest anchor match
            first_anchor = matched_anchors[0]
            anchor_lines: list[int] = []
            for idx, line in enumerate(content.splitlines(), start=1):
                if first_anchor in line:
                    anchor_lines.append(idx)
                    if len(anchor_lines) >= 5:
                        break

            gap_score = round(
                proximity * 2.0
                + len(matched_anchors) * 1.5
                + (len(missing_guards) / max(1, len(new_guards))) * 3.0,
                2,
            )
            leads.append({
                "gap_score": gap_score,
                "sibling_file": rel,
                "proximity_tier": {3: "same_directory", 2: "same_subsystem", 1: "parallel_module"}.get(proximity, "repo"),
                "matched_surface_anchors": matched_anchors[:8],
                "anchor_lines": anchor_lines,
                "missing_patch_guards": missing_guards[:8],
                "present_patch_guards": present_guards[:6],
            })

        leads.sort(key=lambda x: (-x["gap_score"], x["sibling_file"]))
        return {
            "repo_path": str(repo),
            "commit_sha": commit_sha,
            **sig,
            "siblings_scanned": len(siblings),
            "sibling_gap_count": len(leads),
            "sibling_leads": leads[:top_leads],
        }

    def expand_fresh_security_commits(
        self,
        repo_path: str | Path,
        *,
        since_days: int = 14,
        max_commits: int = 6,
        top_leads_per_commit: int = 8,
    ) -> dict[str, Any]:
        """Chain FreshPRZeroDayDeltaScanner -> PatchSiblingExpander automatically on recent security fixes."""
        from sec_research.frontier.fresh_pr_scanner import FreshPRZeroDayDeltaScanner

        scan = FreshPRZeroDayDeltaScanner().scan(str(repo_path), since_days=since_days, limit=40, min_score=2.0)
        sec_commits = [
            c for c in scan.get("candidates", [])
            if c.get("strategy") == "incomplete_fix_hunt"
        ][:max_commits]

        expansions: list[dict[str, Any]] = []
        for c in sec_commits:
            exp = self.expand_commit(repo_path, c["sha"], top_leads=top_leads_per_commit)
            exp["age_days"] = c.get("age_days")
            exp["fresh_pr_score"] = c.get("score")
            expansions.append(exp)

        return {
            "repo_path": str(Path(repo_path).resolve()),
            "since_days": since_days,
            "security_commits_expanded": len(expansions),
            "expansions": expansions,
        }


class SpecInvariantAuditor:
    """Audits source files (or fresh PR changed files) against executable protocol-spec invariant suites."""

    def audit(
        self,
        repo_path: str | Path,
        *,
        suites: list[str] | None = None,
        subpath: str | None = None,
        target_files: list[str] | None = None,
        max_files: int = 400,
        top_leads: int = 30,
    ) -> dict[str, Any]:
        repo = Path(repo_path).resolve()
        if not repo.exists():
            raise FileNotFoundError(f"Repository path not found: {repo}")

        selected_suites = suites or list(SPEC_INVARIANT_SUITES.keys())
        unknown = [s for s in selected_suites if s not in SPEC_INVARIANT_SUITES]
        if unknown:
            raise ValueError(f"Unknown spec suites: {unknown}. Available: {list(SPEC_INVARIANT_SUITES.keys())}")

        files_to_scan: list[tuple[Path, str]] = []
        if target_files:
            for rel in target_files:
                fp = (repo / rel).resolve()
                try:
                    fp.relative_to(repo)
                except ValueError:
                    continue
                if fp.exists() and fp.is_file() and not TEST_FILE_RE.search(rel):
                    files_to_scan.append((fp, fp.relative_to(repo).as_posix()))
        else:
            walk_root = (repo / subpath).resolve() if subpath else repo
            try:
                walk_root.relative_to(repo)
            except ValueError as exc:
                raise ValueError("subpath must stay inside repo_path") from exc
            exts = (".py", ".go", ".rs", ".ts", ".tsx", ".js")
            for dirpath, dirnames, filenames in os.walk(walk_root):
                dirnames[:] = [d for d in sorted(dirnames) if d not in SKIP_DIRS and not d.startswith(".")]
                for fn in sorted(filenames):
                    if not fn.endswith(exts):
                        continue
                    fp = Path(dirpath) / fn
                    rel = fp.relative_to(repo).as_posix()
                    if TEST_FILE_RE.search(rel):
                        continue
                    files_to_scan.append((fp, rel))
                    if len(files_to_scan) >= max_files:
                        break
                if len(files_to_scan) >= max_files:
                    break

        compiled_rules: list[tuple[str, dict[str, Any], re.Pattern[str], re.Pattern[str], re.Pattern[str]]] = []
        for sname in selected_suites:
            for inv in SPEC_INVARIANT_SUITES[sname]:
                compiled_rules.append((
                    sname,
                    inv,
                    re.compile(inv["trigger_re"], re.IGNORECASE),
                    re.compile(inv["expected_guard_re"], re.IGNORECASE),
                    re.compile(inv["risk_antipattern_re"], re.IGNORECASE),
                ))

        leads: list[dict[str, Any]] = []
        for fp, rel in files_to_scan:
            try:
                src = fp.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for sname, inv, trig_re, guard_re, anti_re in compiled_rules:
                t_matches = list(trig_re.finditer(src))
                if not t_matches:
                    continue
                has_guard = bool(guard_re.search(src))
                anti_matches = list(anti_re.finditer(src))

                if not has_guard or anti_matches:
                    anchor_lines = sorted({src.count("\n", 0, m.start()) + 1 for m in (anti_matches or t_matches)[:5]})
                    risk_score = 3.0 if (anti_matches and not has_guard) else (2.2 if anti_matches else 1.5)
                    leads.append({
                        "risk_score": risk_score,
                        "suite": sname,
                        "invariant_id": inv["id"],
                        "spec": inv["spec"],
                        "file": rel,
                        "anchor_lines": anchor_lines,
                        "trigger_hits": len(t_matches),
                        "expected_guard_present_in_file": has_guard,
                        "antipattern_hits": len(anti_matches),
                        "antipattern_excerpts": [
                            sanitize_untrusted_text(m.group(0), 100)["clean_text"] for m in anti_matches[:3]
                        ],
                        "audit_question": inv["audit_question"],
                    })

        leads.sort(key=lambda x: (-x["risk_score"], -x["antipattern_hits"], x["file"]))
        return {
            "repo_path": str(repo),
            "suites_checked": selected_suites,
            "files_scanned": len(files_to_scan),
            "seam_lead_count": len(leads),
            "top_leads": leads[:top_leads],
        }
