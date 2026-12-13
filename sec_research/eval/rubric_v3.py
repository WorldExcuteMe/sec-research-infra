"""10-Dimension Universal Maintainer Rubric, No-Upward-Claim-Drift Gate & Clean Validator Handoff (v3.1).

Upgrades report evaluation from rigid word-count budgets to a universal 10-dimension
strict-maintainer rubric (8 user dimensions + 2 maintainer-critical dimensions):
  1. technical_depth (强技术难度)
  2. factual_and_code_accuracy (强准确性, veto < 8)
  3. logical_rigor_and_boundary (强严谨性)
  4. third_party_reproducibility (强可复现性, veto < 7)
  5. human_cna_authenticity (强人类报告口吻性)
  6. signal_to_noise_conciseness (报告精简性 — information density / anti-filler, NO rigid word-count cap)
  7. objective_factuality (客观事实性, veto < 8)
  8. local_isolated_verifiability (强本地复现性, veto < 7)
  9. threat_model_and_impact_alignment (威胁模型与影响真实性, veto < 7)
 10. actionable_remediation_and_sibling_coverage (修复可执行性与同类覆盖)

Also enforces the No-Upward-Claim-Drift Iron Law against an Independent Clean-Context
Adversarial Validator verdict, and builds Cold Sealed Handoffs for local Docker/WSL L3 audits.
"""
from __future__ import annotations

import re
from typing import Any

from sec_research.automation.advisory_exporter import (
    audit_pii_and_secrets,
    calculate_cvss31,
    lint_advisory_style,
)

LENGTH_TELEMETRY_CODES = frozenset({
    "body_too_verbose",
    "summary_too_long",
    "patch_diff_too_long",
    "title_too_long",
})

UNIVERSAL_RUBRIC_DIMENSIONS: tuple[dict[str, Any], ...] = (
    {
        "id": "technical_depth",
        "zh_name": "强技术难度",
        "en_name": "Technical Depth & Non-Triviality",
        "veto_floor": None,
        "maintainer_lens": "Does the report uncover a real trust-boundary, invariant, or cross-component bug rather than a trivial lint/noise pattern?",
    },
    {
        "id": "factual_and_code_accuracy",
        "zh_name": "强准确性",
        "en_name": "Factual & Code Anchor Accuracy",
        "veto_floor": 8.0,
        "maintainer_lens": "Are every file:line anchor, symbol name, default flag, and constructor invariant 100% accurate on the target commit?",
    },
    {
        "id": "logical_rigor_and_boundary",
        "zh_name": "强严谨性",
        "en_name": "Logical Rigor & Boundary Completeness",
        "veto_floor": None,
        "maintainer_lens": "Are preconditions, caller reachability, error paths, and negative controls completely derived without hand-waving?",
    },
    {
        "id": "third_party_reproducibility",
        "zh_name": "强可复现性",
        "en_name": "Cold Third-Party Reproducibility",
        "veto_floor": 7.0,
        "maintainer_lens": "Can an independent maintainer or researcher reproduce the flaw step-by-step using inline self-contained GitHub PVR steps without hidden state?",
    },
    {
        "id": "human_cna_authenticity",
        "zh_name": "强人类报告口吻性",
        "en_name": "Human CNA Voice & Zero AI Slop",
        "veto_floor": None,
        "maintainer_lens": "Does the advisory read like a seasoned security engineer (mechanism-driven, zero robotic boilerplate or internal pipeline jargon)?",
    },
    {
        "id": "signal_to_noise_conciseness",
        "zh_name": "报告精简性",
        "en_name": "Signal-to-Noise Density (No Word Cap)",
        "veto_floor": None,
        "maintainer_lens": "Is every paragraph high-density technical signal with zero repetitive fluff, while allowing whatever length complex root causes genuinely require?",
    },
    {
        "id": "objective_factuality",
        "zh_name": "客观事实性",
        "en_name": "Objective Factuality & No Exaggeration",
        "veto_floor": 8.0,
        "maintainer_lens": "Are claims strictly bounded to observed execution facts and Validator ceilings with zero hype or speculation presented as proof?",
    },
    {
        "id": "local_isolated_verifiability",
        "zh_name": "强本地复现性",
        "en_name": "Local Isolated Stack Verification (L2.5/L3)",
        "veto_floor": 7.0,
        "maintainer_lens": "Was the bug independently verified in local Docker/WSL/hermetic runtime comparing unpatched vs minimal-patched behavior without mocking the guard?",
    },
    {
        "id": "threat_model_and_impact_alignment",
        "zh_name": "威胁模型与影响真实性",
        "en_name": "Threat Model & Maintainer Calibration",
        "veto_floor": 7.0,
        "maintainer_lens": "Does the claimed CVSS/impact match realistic attacker capabilities and project security boundaries rather than 'already trusted admin' noise?",
    },
    {
        "id": "actionable_remediation_and_sibling_coverage",
        "zh_name": "修复可执行性与同类覆盖",
        "en_name": "Actionable Fix & Sibling Route Coverage",
        "veto_floor": None,
        "maintainer_lens": "Are concrete invariant fix principles (or verified patch guidance) and affected sibling endpoints clearly identified?",
    },
)

_FIX_SIGNAL_RE = re.compile(
    r"(?:remediation|mitigation|suggested fix|fix principle|root[- ]cause fix|```diff|validate|enforce|invariant)",
    re.IGNORECASE,
)
_PRECONDITION_SIGNAL_RE = re.compile(
    r"(?:precondition|prerequisite|impact|scope|default|attacker|unauthenticated|authenticated|privilege|role|tenant|flag)",
    re.IGNORECASE,
)
_HYPE_RE = re.compile(
    r"\b(?:catastrophic|devastating|trivial total pwnage|guaranteed 100% hack|end-of-world|immediately destroys)\b",
    re.IGNORECASE,
)
_REPRO_INLINE_RE = re.compile(
    r"(?:```(?:bash|sh|python|http|yaml|json|go|ts|solidity|text)?\n|curl\s+|http/1\.|step\s+1|reproduc|poc|proof of concept|docker\s+compose)",
    re.IGNORECASE,
)


def check_claim_drift(
    *,
    final_report_md: str,
    final_cvss_vector: str,
    validator_verdict: dict[str, Any],
) -> dict[str, Any]:
    """Enforce the No-Upward-Claim-Drift Iron Law against an Independent Validator verdict."""
    cvss = calculate_cvss31(final_cvss_vector)
    final_score = float(cvss["score"])
    drift_violations: list[str] = []

    raw_status = str(validator_verdict.get("status", "")).strip().upper()
    if raw_status not in ("CONFIRMED", "CONFIRMED_DOWNGRADED"):
        drift_violations.append(
            f"Validator status is `{raw_status or 'UNSPECIFIED'}` (must be CONFIRMED or CONFIRMED_DOWNGRADED before drafting final disclosure)."
        )

    vmax = validator_verdict.get("verified_max_cvss")
    if vmax is not None:
        vmax_f = float(vmax)
        if final_score > vmax_f + 1e-9:
            drift_violations.append(
                f"Upward CVSS drift blocked: final CVSS {final_score:.1f} exceeds Validator ceiling {vmax_f:.1f}."
            )

    body_low = (final_report_md or "").lower()
    for rej in validator_verdict.get("rejected_claims", []) or []:
        tok = str(rej).strip()
        if tok and tok.lower() in body_low:
            drift_violations.append(
                f"Rejected claim re-introduced in final report: `{tok}`."
            )

    for cav in validator_verdict.get("required_caveats", []) or []:
        tok = str(cav).strip()
        if tok and tok.lower() not in body_low:
            drift_violations.append(
                f"Validator-required caveat omitted from final report: `{tok}`."
            )

    return {
        "passed": len(drift_violations) == 0,
        "drift_violations": drift_violations,
        "validator_status": raw_status,
        "final_cvss": final_score,
        "verified_max_cvss": float(vmax) if vmax is not None else None,
    }


def evaluate_universal_rubric(
    *,
    title: str,
    description_md: str,
    cvss_vector: str,
    verification_tier: str = "L2_5_MINIMAL_HERMETIC_STACK",
    verification_receipt: dict[str, Any] | None = None,
    validator_verdict: dict[str, Any] | None = None,
    dimension_scores: dict[str, float] | None = None,
    is_critical: bool | None = None,
) -> dict[str, Any]:
    """Score an advisory on all 10 universal maintainer dimensions (zero hard word-count blockers)."""
    cvss = calculate_cvss31(cvss_vector)
    critical_flag = is_critical if is_critical is not None else (cvss["score"] >= 9.0)
    min_total = 85.0 if critical_flag else 80.0

    style = lint_advisory_style(title=title, description_md=description_md)
    pii = audit_pii_and_secrets(f"{title}\n{description_md}")
    metrics = style["metrics"]
    blob = f"{title}\n{description_md}"

    # Split hard style defects from length-only telemetry
    non_length_warnings = [w for w in style["warnings"] if w["code"] not in LENGTH_TELEMETRY_CODES]
    length_telemetry = [w for w in style["warnings"] if w["code"] in LENGTH_TELEMETRY_CODES]

    # Automated baseline heuristic scores (overridable by adversarial human/agent review via dimension_scores)
    lines = [ln.strip() for ln in description_md.splitlines() if ln.strip()]
    unique_ratio = (len(set(lines)) / len(lines)) if lines else 1.0
    boilerplate_hits = len(re.findall(r"\*\*(?:Preconditions|Not affected|Remediation Summary)\*\*:", description_md, re.IGNORECASE))

    receipt = verification_receipt or {}
    has_receipt = bool(receipt.get("target_commit") and receipt.get("unpatched_observed") and receipt.get("patched_observed"))
    l3_stack = bool(receipt.get("stack_components")) and verification_tier in ("L3_REAL_STACK_E2E", "L2_5_MINIMAL_HERMETIC_STACK")

    drift_res = (
        check_claim_drift(
            final_report_md=f"{title}\n{description_md}",
            final_cvss_vector=cvss_vector,
            validator_verdict=validator_verdict,
        )
        if validator_verdict is not None
        else {"passed": True, "drift_violations": [], "validator_status": "NOT_SUPPLIED", "final_cvss": cvss["score"], "verified_max_cvss": None}
    )

    auto_scores: dict[str, float] = {
        "technical_depth": 8.5 if (metrics["has_code_anchor"] and cvss["score"] >= 7.0) else 7.0,
        "factual_and_code_accuracy": 9.0 if (metrics["has_code_anchor"] and not any(s["code"] == "malformed_inline_diff_hunk" for s in style["craft_suggestions"])) else 6.5,
        "logical_rigor_and_boundary": 8.5 if (_PRECONDITION_SIGNAL_RE.search(blob) and metrics["has_code_anchor"]) else 6.5,
        "third_party_reproducibility": 9.0 if (metrics["has_repro_steps"] and _REPRO_INLINE_RE.search(description_md)) else 6.0,
        "human_cna_authenticity": max(4.0, 9.5 - 2.0 * len(metrics["ai_jargon_hits"]) - (1.5 if metrics["has_markdown_table"] else 0.0) - (1.0 if boilerplate_hits >= 2 else 0.0)),
        "signal_to_noise_conciseness": round(min(10.0, 6.0 + 4.0 * unique_ratio - 0.8 * boilerplate_hits), 2),
        "objective_factuality": 9.0 if (drift_res["passed"] and not _HYPE_RE.search(blob) and pii["clean"]) else 5.5,
        "local_isolated_verifiability": 9.5 if (has_receipt and l3_stack) else (8.0 if has_receipt else 5.0),
        "threat_model_and_impact_alignment": 8.5 if (_PRECONDITION_SIGNAL_RE.search(blob) and drift_res["passed"]) else 6.0,
        "actionable_remediation_and_sibling_coverage": 8.5 if _FIX_SIGNAL_RE.search(blob) else 6.5,
    }

    final_scores: dict[str, float] = {}
    hard_vetoes: list[str] = []
    for dim in UNIVERSAL_RUBRIC_DIMENSIONS:
        did = dim["id"]
        val = float((dimension_scores or {}).get(did, auto_scores[did]))
        val = max(0.0, min(10.0, round(val, 2)))
        final_scores[did] = val
        floor = dim["veto_floor"]
        if floor is not None and val < floor:
            hard_vetoes.append(
                f"VETO `{dim['zh_name']}` ({did}): score {val:.1f} < floor {floor:.1f}."
            )

    if not drift_res["passed"]:
        hard_vetoes.extend(drift_res["drift_violations"])
    if not pii["clean"]:
        hard_vetoes.append(f"VETO `0-PII`: detected {pii['hit_count']} sensitive token/path leaks.")

    total_score = round(sum(final_scores.values()), 2)
    passed = (len(hard_vetoes) == 0) and (total_score >= min_total)

    return {
        "passed": passed,
        "total_score": total_score,
        "max_score": 100.0,
        "min_required_score": min_total,
        "is_critical_threshold": critical_flag,
        "word_count_blocking": False,
        "word_count_telemetry": metrics["body_words"],
        "length_telemetry_warnings": length_telemetry,
        "non_length_style_warnings": non_length_warnings,
        "dimension_scores": final_scores,
        "hard_vetoes": hard_vetoes,
        "claim_drift": drift_res,
        "pii_clean": pii["clean"],
    }


def build_clean_validator_handoff(
    *,
    repo: str,
    target_commit: str,
    draft_path: str,
    local_repo_path: str = "",
    claimed_cvss_vector: str = "",
    summary_facts: str = "",
) -> dict[str, Any]:
    """Generate a Cold Sealed Handoff prompt for 1 clean-context Adversarial Validator subagent."""
    prompt = f"""你是独立的【冷验证对抗审核员 & 最严苛仓库核心维护者】（零历史发现上下文）。
你的职责不是“帮研究 Agent 证明它对”，而是先站在反对者、审核员与最挑剔 Maintainer 的立场上**质疑、反证并独立冷验证**这份候选漏洞。

### 冷交接输入（已剥离研究说服性叙事）
- **目标仓库**: `{repo}`
- **锁定 Commit / 版本**: `{target_commit}`
- **本地只读源码路径**: `{local_repo_path or '<请在缺失时向用户/主 Agent Grill Me 索取>'}`
- **待审初稿路径**: `{draft_path}`
- **声称 CVSS**: `{claimed_cvss_vector or '<待你独立校准>'}`
- **核心事实摘要**: {summary_facts or '请直接阅读初稿并自行对照真实源码核验，禁止轻信初稿断言。'}

### 强制对抗验证规则
1. **先 Grill Me，禁止乱猜**：若缺少环境变量、默认配置、Docker/WSL 启动依赖、测试账号角色或前提开关信息，立即暂停并提问确认，不要脑补或改弱测试条件。
2. **禁止 Oracle 作弊（Anti-Oracle-Cheating）**：必须在本地隔离 Docker / WSL2 / 真实运行时栈上对**未修改的默认部署**做冷启动复现（如 `docker compose down -v` 后重新拉起），严禁 Mock 掉鉴权中间件、修改默认配置来凑漏洞或削弱断言。
3. **三态对照 + 同类检查**：核实 ① 正常越权拒绝对照组（Negative Control）→ ② Unpatched 真实触发 → ③ Minimal-Patch 最小根因修复后失效；对照文档/源码与历史 Issue 排查是否属于 *Working as Intended*、是否依赖非默认开启的配置、是否遗漏构造器默认值或前置拦截器。
4. **他人 100% 可复现性与 GitHub PVR 兼容**：确认最终复现步骤仅用内联 Markdown 文本/命令（不依赖外部不可上传附件）即可让陌生工程师独立复现。

### 你必须输出的客观裁决单（`VERIFICATION_VERDICT.md` + JSON Ceiling）
在回复末尾附带结构化 JSON（研究 Agent 写终稿时**受其事实上限硬约束，严禁向上漂移**）：
```json
{{
  "status": "CONFIRMED | CONFIRMED_DOWNGRADED | REJECTED | NOT_REPRODUCIBLE | WORKING_AS_INTENDED",
  "verified_max_cvss": 0.0,
  "verified_cvss_vector": "CVSS:3.1/...",
  "local_stack_used": ["docker", "wsl2", "..."],
  "verified_preconditions": ["..."],
  "required_caveats": ["必须在终稿写明的限定条件/非默认开关/阈值"],
  "rejected_claims": ["被证伪或无实证支撑、终稿严禁再写的声明短语"],
  "inline_pvr_repro_ready": true
}}
```
"""
    return {
        "repo": repo,
        "target_commit": target_commit,
        "draft_path": draft_path,
        "subagent_invocation_policy": {
            "TypeName": "self",
            "Role": "Independent Adversarial Validator",
            "context_isolation": "zero_shared_discovery_history",
        },
        "handoff_prompt": prompt,
    }
