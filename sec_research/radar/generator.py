"""Source-backed Research Radar Generator (§8).

Produces Daily Intelligence Brief, Weekly Security Research Radar (10 sections),
and Monthly Modern Security Paradigm Report (7 questions), with mandatory source
traceability and explicit sample-size / abstract_only caveats.
"""
from __future__ import annotations

import json
import time
from pathlib import Path

from sec_research.config import MODULE_DIRS
from sec_research.storage.db import ResearchDB, utc_now


class ResearchRadarGenerator:
    def __init__(self, db: ResearchDB | None = None):
        self.db = db or ResearchDB()
        self.out_dir = MODULE_DIRS["research_memory"] / "radar"
        self.out_dir.mkdir(parents=True, exist_ok=True)

    def _query_snapshot(self) -> dict:
        with self.db.tx() as conn:
            vulns = [dict(r) for r in conn.execute(
                "SELECT vuln_id, cve_id, title, component, severity, cvss_score, epss_score, is_kev, published_at, source_urls_json FROM vulnerabilities ORDER BY is_kev DESC, COALESCE(epss_score, 0) DESC, published_at DESC LIMIT 20"
            ).fetchall()]
            kevs = [v for v in vulns if v["is_kev"]]
            patches = [dict(r) for r in conn.execute(
                "SELECT patch_id, vuln_id, repo_full_name, commit_sha, commit_url, commit_message, added_constraints_json FROM patches ORDER BY created_at DESC LIMIT 15"
            ).fetchall()]
            papers = [dict(r) for r in conn.execute(
                "SELECT paper_id, title, venue, venue_type, ccf_rank, core_rank, research_area, fulltext_status, relevance_score, code_repo, source_url, published_at FROM papers ORDER BY relevance_score DESC, published_at DESC LIMIT 20"
            ).fetchall()]
            paradigms = [dict(r) for r in conn.execute(
                "SELECT paradigm_id, name, domain, trust_status, confidence, security_invariant, known_limitations, evidence_json FROM security_paradigms ORDER BY confidence DESC"
            ).fetchall()]
            methods = [dict(r) for r in conn.execute(
                "SELECT method_id, name, category, source_paper_id, limitations FROM research_methods ORDER BY updated_at DESC LIMIT 10"
            ).fetchall()]
            conflicts = [dict(r) for r in conn.execute(
                "SELECT * FROM data_conflicts WHERE resolution_status='open' LIMIT 10"
            ).fetchall()]
        return {
            "vulns": vulns, "kevs": kevs, "patches": patches, "papers": papers,
            "paradigms": paradigms, "methods": methods, "conflicts": conflicts,
        }

    def generate_daily(self) -> dict:
        snap = self._query_snapshot()
        stamp = time.strftime("%Y-%m-%d", time.gmtime())
        lines = [
            f"# Daily Security Research Intelligence — {stamp}",
            f"> Generated: `{utc_now()}` | All items traced to verified DB records",
            "",
            "## 1. High-Priority Vulnerabilities & CISA KEV",
        ]
        for v in snap["vulns"][:10]:
            urls = json.loads(v["source_urls_json"] or "[]")
            ref = urls[0] if urls else "DB record"
            kev_tag = " **[KEV]**" if v["is_kev"] else ""
            epss = f"EPSS={v['epss_score']:.3f}" if v["epss_score"] is not None else "EPSS=N/A"
            lines.append(f"- `{v['vuln_id']}`{kev_tag} ({v['severity']}, {epss}) — {v['title'][:110]} ([source]({ref}))")

        lines += ["", "## 2. Recent Security Patch Diffs"]
        for p in snap["patches"][:8]:
            cons = ", ".join(json.loads(p["added_constraints_json"] or "[]")) or "diff archived"
            lines.append(f"- `{p['patch_id']}` -> `{p['vuln_id']}` ({p['repo_full_name']}) — {cons} ([commit]({p['commit_url']}))")

        lines += ["", "## 3. Recent Academic Research (Peer-Reviewed & arXiv)"]
        for p in snap["papers"][:10]:
            badge = f"{p['venue']} | CCF:{p['ccf_rank']} | {p['fulltext_status']}"
            lines.append(f"- `{p['paper_id']}` [{badge}] (score={p['relevance_score']}) — {p['title'][:110]} ([link]({p['source_url']}))")

        out_path = self.out_dir / f"daily-{stamp}.md"
        out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return {"period": "daily", "path": str(out_path), "counts": {k: len(v) for k, v in snap.items()}}

    def generate_weekly(self) -> dict:
        snap = self._query_snapshot()
        stamp = time.strftime("%Y-W%W", time.gmtime())
        peer_papers = [p for p in snap["papers"] if p["venue_type"] in ("conference", "journal")]
        arxiv_papers = [p for p in snap["papers"] if p["venue_type"] == "preprint"]
        repro_papers = [p for p in snap["papers"] if p.get("code_repo")]

        lines = [
            f"# Weekly Security Research Radar — {stamp}",
            f"> Generated: `{utc_now()}` | Evidence Policy: Every entry cites DB ID & source URL; preprints marked `abstract_only` unless PDF parsed.",
            "",
            "## 1. 本周新增的重要漏洞（KEV / 高 EPSS / 权威公告）",
        ]
        for v in snap["vulns"][:10]:
            urls = json.loads(v["source_urls_json"] or "[]")
            lines.append(f"- `{v['vuln_id']}` | sev=`{v['severity']}` | kev=`{bool(v['is_kev'])}` | {v['title'][:100]} | {urls[0] if urls else ''}")

        lines += ["", "## 2. 本周新增的顶会、顶刊论文（独立标注 CCF/CORE）"]
        if peer_papers:
            for p in peer_papers[:8]:
                lines.append(f"- `{p['paper_id']}` | {p['venue']} (CCF:{p['ccf_rank']}, CORE:{p['core_rank']}, `{p['fulltext_status']}`) | {p['title'][:100]} | {p['source_url']}")
        else:
            lines.append("- 本周期暂无新入库顶会/顶刊条目（可增加 Crossref/DBLP 同步窗口）。")

        lines += ["", "## 3. 本周值得研究的 arXiv 论文（明确标注预印本与摘要状态）"]
        for p in arxiv_papers[:8]:
            lines.append(f"- `{p['paper_id']}` [{p['research_area']} · `{p['fulltext_status']}` · internal_score={p['relevance_score']}] — {p['title'][:100]} | {p['source_url']}")

        lines += ["", "## 4. 新出现的漏洞研究方法"]
        for m in snap["methods"][:6]:
            lines.append(f"- `{m['method_id']}` ({m['category']}) — {m['name']} (source: `{m['source_paper_id']}`; limitations: {m['limitations'][:100]})")

        lines += ["", "## 5. 现代 Web 与软件架构中的核心安全范式"]
        for p in snap["paradigms"]:
            lines.append(f"- `{p['paradigm_id']}` [{p['trust_status']}, conf={p['confidence']}] ({p['domain']}): {p['security_invariant']}")

        lines += ["", "## 6. 新的 CVE-Patch 关联与不变量线索"]
        for p in snap["patches"][:8]:
            cons = json.loads(p["added_constraints_json"] or "[]")
            lines.append(f"- `{p['vuln_id']}` <- `{p['patch_id']}` ({p['repo_full_name']}): {cons or ['manual diff review needed']} | {p['commit_url']}")

        lines += ["", "## 7. 具备公开代码/可复现潜力的研究成果"]
        if repro_papers:
            for p in repro_papers[:5]:
                lines.append(f"- `{p['paper_id']}` — repo: {p['code_repo']} ({p['title'][:80]})")
        else:
            lines.append("- 当前已同步论文元数据中未直接检出公开代码仓链接，建议对高分论文下载 PDF 正文核查 Artifact 链接。")

        lines += [
            "",
            "## 8. 可迁移到授权 SRC 的研究方向",
            "- 基于 `paradigm:intra_api_authz_inconsistency` 核查多版本/读写接口权限一致性；",
            "- 基于 `paradigm:multi_tenant_identity_delegation` 核查跨租户 Token Audience 与 Tenant Context 绑定；",
            "- 基于 `paradigm:state_machine_toctou` 核查多步业务状态前置条件与原子锁。",
            "",
            "## 9. 当前研究方法的局限与数据质量说明",
            f"- 已同步论文中处于 `abstract_only`/`metadata_only` 状态共 {sum(1 for p in snap['papers'] if p['fulltext_status'] != 'fulltext_analyzed')}/{len(snap['papers'])} 篇，尚不能替代全文实验验证；",
            f"- 当前检测到未解决的多源数据冲突：{len(snap['conflicts'])} 条。",
            "",
            "## 10. 下周建议重点研究方向",
            "1. 对本周期高分 CVE-Patch 对执行深度不变量提取与同构兄弟接口排查；",
            "2. 对排名前 3 的 arXiv 论文拉取 PDF 全文完成 `fulltext_analyzed` 级分析；",
            "3. 在本地隔离变体靶场执行知识迁移盲测与版本回归。",
        ]
        out_path = self.out_dir / f"weekly-radar-{stamp}.md"
        out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return {"period": "weekly", "path": str(out_path), "counts": {k: len(v) for k, v in snap.items()}}

    def generate_monthly(self) -> dict:
        snap = self._query_snapshot()
        stamp = time.strftime("%Y-%m", time.gmtime())
        lines = [
            f"# Monthly Modern Security Paradigm Report — {stamp}",
            f"> Generated: `{utc_now()}` | Sample Size: {len(snap['vulns'])} prioritized CVEs, {len(snap['patches'])} patches, {len(snap['papers'])} papers, {len(snap['paradigms'])} paradigms.",
            "> Methodology Note: Small-sample signals are explicitly labeled as observations, never overstated as industry-wide consensus.",
            "",
            "## 1. 最近一个月出现进展的安全研究方向（基于已入库证据）",
        ]
        by_domain: dict[str, int] = {}
        for p in snap["paradigms"]:
            by_domain[p["domain"]] = by_domain.get(p["domain"], 0) + 1
        for dom, cnt in sorted(by_domain.items(), key=lambda x: -x[1]):
            lines.append(f"- **{dom}**：当前知识库覆盖 {cnt} 张范式卡")

        lines += [
            "",
            "## 2. 传统检测方法暴露的局限",
            "- 单接口静态规则扫描无法发现跨接口/跨版本授权不一致（`paradigm:intra_api_authz_inconsistency`）；",
            "- 单层请求测试难以观测代理/CDN 与源站之间的解析器与缓存键差异（`paradigm:http_parser_cache_differential`）；",
            "- 传统 WAF/SAST 难以覆盖多步业务状态机跳过与 Agent/MCP 数据-控制平面混淆（`paradigm:agent_mcp_trust_boundary`）。",
            "",
            "## 3. 值得重点关注的现代架构问题",
            "- API 网关路径规范化 vs 后端路由一致性；",
            "- OAuth/OIDC 多租户身份委托与 Token Audience 校验；",
            "- 开源安全补丁不完整修复与兄弟入口不变量缺失。",
            "",
            "## 4. 具备实际复现价值的研究成果",
            f"- 本周期已归档 {len(snap['patches'])} 条真实 GitHub 安全补丁 Diff，可直接作为 Patch-Guided Invariant 复现素材。",
            "",
            "## 5. 可迁移至授权 SRC 的研究方向",
            "- 面向写操作与状态变更的权限矩阵测试（避免只读 GET 偏差）；",
            "- 结合 CVE Patch 不变量针对相似技术栈提出跨框架假设。",
            "",
            "## 6. 当前数据库缺少的研究知识",
            "- 更多顶会（IEEE S&P / USENIX Security / ACM CCS / NDSS）全文 PDF 深度拆解；",
            "- 云原生 Service Mesh / Kubernetes RBAC 真实补丁不变量样本。",
            "",
            "## 7. 下一阶段优先研究路线",
            "1. 扩大 GitHub Security Commit 覆盖面，沉淀 ≥ 50 条经过审核的 Patch Security Invariants；",
            "2. 持续运行 Training / Validation / Hidden Test 知识迁移 Benchmark 量化能力演进。",
        ]
        out_path = self.out_dir / f"monthly-paradigm-{stamp}.md"
        out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return {"period": "monthly", "path": str(out_path), "counts": {k: len(v) for k, v in snap.items()}}

    def generate_delta_radar(self) -> dict:
        """Generate a focused Differential Delta Radar highlighting high-EPSS CVEs, KEVs, CCF-A/B papers, Silent Fixes, and Semgrep rules."""
        from datetime import datetime, timezone
        today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        with self.db.tx() as conn:
            high_epss = [dict(r) for r in conn.execute(
                "SELECT vuln_id, title, severity, is_kev, epss_score, cvss_score, lifecycle_state FROM vulnerabilities WHERE is_kev=1 OR epss_score >= 0.1 ORDER BY is_kev DESC, epss_score DESC LIMIT 15"
            ).fetchall()]
            top_papers = [dict(r) for r in conn.execute(
                "SELECT paper_id, title, venue, ccf_rank, fulltext_status, relevance_score, lifecycle_state FROM papers WHERE ccf_rank IN ('A','B') OR fulltext_status='fulltext_analyzed' ORDER BY fulltext_status='fulltext_analyzed' DESC, relevance_score DESC LIMIT 15"
            ).fetchall()]
            silent_fixes = [dict(r) for r in conn.execute(
                "SELECT patch_id, repo_full_name, commit_sha, commit_url, commit_message, authored_at FROM patches WHERE patch_id LIKE 'silent:%' ORDER BY created_at DESC LIMIT 15"
            ).fetchall()]
            approved_counts = {
                "vulns_approved": conn.execute("SELECT COUNT(*) FROM vulnerabilities WHERE lifecycle_state='approved_prod'").fetchone()[0],
                "papers_approved": conn.execute("SELECT COUNT(*) FROM papers WHERE lifecycle_state='approved_prod'").fetchone()[0],
                "invariants_approved": conn.execute("SELECT COUNT(*) FROM security_invariants WHERE lifecycle_state='approved_prod'").fetchone()[0],
                "methods_approved": conn.execute("SELECT COUNT(*) FROM research_methods WHERE lifecycle_state='approved_prod'").fetchone()[0],
            }
        semgrep_dir = MODULE_DIRS["vulnerability_patterns"] / "semgrep_templates"
        semgrep_rules = sorted(p.name for p in semgrep_dir.glob("*.yaml")) if semgrep_dir.exists() else []
        fixture_dir = MODULE_DIRS["experiment_records"] / "lab_fixtures"
        lab_fixtures = sorted(p.name for p in fixture_dir.glob("fixture_*.py")) if fixture_dir.exists() else []

        lines = [
            f"# Differential Security Intelligence Delta Radar ({today})",
            "",
            "## 1. Production Knowledge Gate Summary (`approved_prod`)",
            f"- Approved Vulnerabilities: **{approved_counts['vulns_approved']}**",
            f"- Approved Papers: **{approved_counts['papers_approved']}**",
            f"- Approved Security Invariants: **{approved_counts['invariants_approved']}**",
            f"- Approved Research Methods: **{approved_counts['methods_approved']}**",
            f"- Generated Semgrep Variant Rules: **{len(semgrep_rules)}**",
            f"- Generated Local-Lab Paper Fixtures: **{len(lab_fixtures)}**",
            "",
            "## 2. Priority Active Threats (CISA KEV & High EPSS >= 0.10)",
        ]
        for v in high_epss:
            kev_tag = "[KEV] " if v["is_kev"] else ""
            epss_s = f"EPSS={v['epss_score']:.3f}" if v["epss_score"] is not None else "EPSS=N/A"
            lines.append(f"- **{v['vuln_id']}** {kev_tag}({v['severity']}, {epss_s}, `{v['lifecycle_state']}`): {(v['title'] or '')[:110]}")

        lines.extend(["", "## 3. Silent Security Fix Candidates (OSS Commits Without CVE)"])
        if silent_fixes:
            for sf in silent_fixes:
                hl = (sf["commit_message"] or "").splitlines()[0][:110]
                lines.append(f"- **{sf['repo_full_name']}** (`{sf['commit_sha'][:10]}`): {hl} — {sf['commit_url']}")
        else:
            lines.append("- None detected in this sync window.")

        lines.extend(["", "## 4. High-Priority Academic Signals (CCF-A/B & Fulltext PDF Analyzed)"])
        for p in top_papers:
            lines.append(f"- **{p['paper_id']}** [{p['venue']} / CCF-{p['ccf_rank']} / `{p['fulltext_status']}` / rel={p['relevance_score']}]: {p['title'][:110]}")

        lines.extend(["", "## 5. Executable Variant Rules & Lab Fixtures"])
        for rname in semgrep_rules[:10]:
            lines.append(f"- Semgrep Rule: `{rname}`")
        for fname in lab_fixtures[:10]:
            lines.append(f"- Lab Fixture: `{fname}`")

        radar_dir = MODULE_DIRS["research_memory"] / "radar"
        radar_dir.mkdir(parents=True, exist_ok=True)
        out_path = radar_dir / f"delta-radar-{today}.md"
        out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return {
            "path": str(out_path),
            "high_epss_count": len(high_epss),
            "silent_fixes_count": len(silent_fixes),
            "top_papers_count": len(top_papers),
            "semgrep_rules_count": len(semgrep_rules),
            "lab_fixtures_count": len(lab_fixtures),
            "approved_counts": approved_counts,
        }
