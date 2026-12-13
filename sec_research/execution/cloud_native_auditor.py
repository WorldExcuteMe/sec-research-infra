"""Cloud-Native, Go, Kubernetes, Sandbox & Multi-Tenant SSO Critical Auditor (v3.0).

Deterministic static analyzer across Go / TS / JS / Python / Rust / YAML encoding
high-ROI Critical (CVSS 9.0–10.0) vulnerability classes with explicit sibling/guard
negative-control checks to suppress noise before manual ICP verification.
"""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

SKIP_DIRS = frozenset({
    ".git", ".venv", "venv", "node_modules", "vendor", "dist", "build", "target",
    "__pycache__", "migrations", "testdata", "fixtures", "mocks", "docs", "examples",
})

TEST_FILE_RE = re.compile(
    r"(^test_|_test\.(?:go|py|rs|ts|js)$|\.test\.(?:ts|tsx|js|jsx)$|\.spec\.(?:ts|tsx|js|jsx)$|/tests?/|/__tests__/)",
    re.IGNORECASE,
)

SUPPORTED_EXTS = frozenset({".go", ".ts", ".tsx", ".js", ".mjs", ".py", ".rs", ".yaml", ".yml"})

RULE_SPECS: list[dict[str, Any]] = [
    {
        "rule_id": "go_global_env_mutation",
        "severity_hint": "High-Critical",
        "cwe": "CWE-362",
        "icp_boundary": "cloud_env_and_proxy_failopen",
        "extensions": (".go",),
        "sink_re": re.compile(r"\bos\.(?:Setenv|Unsetenv)\s*\("),
        "safe_window_re": re.compile(r"\bfunc\s+(?:main|init|Test)\b", re.IGNORECASE),
        "rationale": "Process-global os.Setenv in multi-tenant controllers causes cross-tenant credential poisoning under concurrency.",
    },
    {
        "rule_id": "go_url_parse_fail_open",
        "severity_hint": "High-Critical",
        "cwe": "CWE-755",
        "icp_boundary": "cloud_env_and_proxy_failopen",
        "extensions": (".go",),
        "sink_re": re.compile(r"(?:_,\s*_|\w+,\s*_)\s*:?=\s*url\.Parse\s*\(|\brecover\s*\(\s*\).*?(?:return\s+true|Continue|ActionContinue)"),
        "safe_window_re": re.compile(r"\b(?:ActionPause|SendHttpResponse|StatusForbidden|StatusBadRequest)\b"),
        "rationale": "Ignored url.Parse error or fail-open panic recover() allows proxy/Wasm routing & auth bypass.",
    },
    {
        "rule_id": "k8s_podtemplate_rbac_privesc",
        "severity_hint": "Critical",
        "cwe": "CWE-269",
        "icp_boundary": "k8s_podtemplate_rbac",
        "extensions": (".go", ".py", ".ts", ".js"),
        "sink_re": re.compile(
            r"(?:PodTemplateSpec|PodSpec|ClusterRoleBinding|workspacetemplate)",
            re.IGNORECASE,
        ),
        "context_required_re": re.compile(
            r"(?:req\.|body|input|payload|unmarshal|json\.Decode|ShouldBindJSON|BindJSON|Patch|Update|Create)",
            re.IGNORECASE,
        ),
        "safe_window_re": re.compile(
            r"(?:stripSecurityContext|validatePodSpec|DisallowHostPath|AllowPrivilegeEscalation\s*==\s*false|CheckPermissionEscalation|rbac\.Authorize)",
            re.IGNORECASE,
        ),
        "rationale": "Caller-supplied PodTemplateSpec or RBAC/WorkspaceTemplate written to Kubernetes without privilege escalation guard.",
    },
    {
        "rule_id": "kubeconfig_exec_preauth_sink",
        "severity_hint": "Critical",
        "cwe": "CWE-78",
        "icp_boundary": "preauth_kubeconfig_or_dsl",
        "extensions": (".go", ".py", ".ts", ".js"),
        "sink_re": re.compile(
            r"(?:RESTConfigFromKubeConfig|BuildConfigFromFlags|clientcmd\.Load|load_kube_config_from_dict|loadFromString)"
        ),
        "safe_window_re": re.compile(
            r"(?:ExecProvider|AuthInfo\.Exec\s*=\s*nil|exec\s*not\s*allowed|rejectExec|sanitizeKubeconfig)",
            re.IGNORECASE,
        ),
        "rationale": "Parsing untrusted kubeconfig without stripping AuthInfo.Exec allows arbitrary OS command execution when connecting.",
    },
    {
        "rule_id": "rootfs_symlink_escape",
        "severity_hint": "Critical",
        "cwe": "CWE-59",
        "icp_boundary": "sandbox_rootfs_symlink",
        "extensions": (".go", ".py", ".rs", ".ts", ".js"),
        "sink_re": re.compile(
            r"(?:os\.WriteFile|os\.OpenFile|tar\.NewReader|extractall|shutil\.unpack_archive)\s*\("
        ),
        "context_required_re": re.compile(r"(?:rootfs|sandbox|container|workspace|envd|bundle)", re.IGNORECASE),
        "safe_window_re": re.compile(
            r"(?:os\.OpenRoot|os\.Root|O_NOFOLLOW|Lstat|EvalSymlinks|safe_extract|is_symlink|resolve_in_root)",
            re.IGNORECASE,
        ),
        "rationale": "Host-side write/extract into sandbox rootfs without Lstat/O_NOFOLLOW/os.Root enables symlink escape onto host.",
    },
    {
        "rule_id": "compose_yaml_host_escape",
        "severity_hint": "Critical",
        "cwe": "CWE-94",
        "icp_boundary": "preauth_kubeconfig_or_dsl",
        "extensions": (".ts", ".js", ".go", ".py"),
        "sink_re": re.compile(
            r"(?:docker[\s-]*compose|compose\.update|composeFile|yaml\.(?:load|parse|Unmarshal))",
            re.IGNORECASE,
        ),
        "context_required_re": re.compile(r"(?:compose|services|volumes|yaml)", re.IGNORECASE),
        "safe_window_re": re.compile(
            r"(?:validateCompose|bannedVolumes|SafeLoader|disallowHostVolumes|disallowPrivileged|checkComposeSecurity)",
            re.IGNORECASE,
        ),
        "rationale": "Unvalidated Docker Compose YAML written/deployed allows host bind volumes, privileged mode, or socket mounts.",
    },
    {
        "rule_id": "sso_saml_scim_tenant_confusion",
        "severity_hint": "Critical",
        "cwe": "CWE-287",
        "icp_boundary": "multi_tenant_sso_scim",
        "extensions": (".ts", ".js", ".go", ".py"),
        "sink_re": re.compile(
            r"(?:findUserByEmail|GetUserByEmail|findOne\s*\(\s*\{\s*email|WHERE\s+email\s*=|scim.*user|saml.*acs)",
            re.IGNORECASE,
        ),
        "path_hint_re": re.compile(r"(?:sso|saml|oidc|scim|oauth|auth|callback|acs)", re.IGNORECASE),
        "safe_window_re": re.compile(
            r"(?:workspace_?id|tenant_?id|organization_?id|org_?id|project_?id|domain_id)",
            re.IGNORECASE,
        ),
        "rationale": "Identity lookup in SSO/SAML/SCIM path matches email/user without active workspace/tenant predicate.",
    },
    {
        "rule_id": "unfiltered_script_dsl_rce",
        "severity_hint": "Critical",
        "cwe": "CWE-94",
        "icp_boundary": "preauth_kubeconfig_or_dsl",
        "extensions": (".rs", ".go", ".py", ".ts", ".js"),
        "sink_re": re.compile(
            r"(?:vrl::stdlib::all|vm\.runInNewContext|eval\s*\(|cel\.NewEnv|lua\.DoString|jinja2\.Template\s*\()"
        ),
        "safe_window_re": re.compile(
            r"(?:ImmutableSandboxedEnvironment|SandboxedEnvironment|allowlisted_funcs|restricted_stdlib|literal_eval)",
            re.IGNORECASE,
        ),
        "rationale": "Unfiltered script/DSL stdlib or eval evaluator exposed to tenant/RPC inputs leads to file read, SSRF, or RCE.",
    },
]

_SEV_WEIGHT = {"Critical": 100, "High-Critical": 85, "High": 70}


class CloudNativeCriticalAuditor:
    """Scans source trees for Critical Web2 / Go / K8s / Sandbox / SSO boundary patterns."""

    def analyze(
        self,
        repo_path: str | Path,
        *,
        subpath: str | None = None,
        top_leads: int = 30,
        max_files: int = 4000,
    ) -> dict[str, Any]:
        root = Path(repo_path)
        scan_root = (root / subpath) if subpath else root
        if not scan_root.exists():
            raise FileNotFoundError(f"Path does not exist: {scan_root}")

        files_scanned = 0
        leads: list[dict[str, Any]] = []
        rule_counts: dict[str, int] = {}

        for dirpath, dirnames, filenames in os.walk(scan_root):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            for fname in sorted(filenames):
                if files_scanned >= max_files:
                    break
                fpath = Path(dirpath) / fname
                if fpath.suffix.lower() not in SUPPORTED_EXTS:
                    continue
                rel = fpath.relative_to(root).as_posix()
                if TEST_FILE_RE.search("/" + rel):
                    continue
                files_scanned += 1
                try:
                    text = fpath.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                lines = text.splitlines()
                ext = fpath.suffix.lower()

                for spec in RULE_SPECS:
                    if ext not in spec["extensions"]:
                        continue
                    path_re = spec.get("path_hint_re")
                    if path_re and not path_re.search(rel):
                        continue
                    for idx, line in enumerate(lines, 1):
                        if not spec["sink_re"].search(line):
                            continue
                        lo = max(0, idx - 16)
                        hi = min(len(lines), idx + 16)
                        window = "\n".join(lines[lo:hi])
                        ctx_re = spec.get("context_required_re")
                        if ctx_re and not ctx_re.search(window):
                            continue
                        safe_re = spec.get("safe_window_re")
                        if safe_re and safe_re.search(window):
                            continue
                        rule_id = spec["rule_id"]
                        rule_counts[rule_id] = rule_counts.get(rule_id, 0) + 1
                        leads.append({
                            "rule_id": rule_id,
                            "cwe": spec["cwe"],
                            "severity_hint": spec["severity_hint"],
                            "score": _SEV_WEIGHT.get(spec["severity_hint"], 70),
                            "file": rel,
                            "line": idx,
                            "snippet": line.strip()[:180],
                            "icp_boundary": spec["icp_boundary"],
                            "rationale": spec["rationale"],
                        })

        leads.sort(key=lambda x: (-x["score"], x["file"], x["line"]))
        trimmed = leads[: max(1, top_leads)]
        return {
            "repo_path": str(root),
            "files_scanned": files_scanned,
            "total_leads": len(leads),
            "returned_leads": len(trimmed),
            "by_rule": rule_counts,
            "leads": trimmed,
            "recommended_next_step": "Pick top lead, read full caller/callee chain in single context, and run exec_icp_scaffold to formalize proof obligations.",
        }

