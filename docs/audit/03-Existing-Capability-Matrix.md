# 03 · Existing Capability Matrix（现有能力评估矩阵）

> 审计日期：2026-12-06 | 状态定义严格遵循任务书 §1.4：`Implemented` / `Tested` / `Verified` / `Partial` / `Planned` / `Blocked`

---

## 1. 七大子系统能力对照矩阵

| 目标子系统 | 子能力 | 现有对应实现 | 实测状态 | 处置策略 | 关键差距说明 |
|---|---|---|---|---|---|
| **1. Research Orchestrator** | Agent 主循环 / 会话 / 上下文 / Token 计量 | Web DSH 原生插件（`dsh-agent-loop`, `dsh-compaction`, `dsh-token-meter`） | `Verified` | `KEEP` | 运行在 `127.0.0.1:3080`，但默认 Preset 为 `redteam`，未配置研究工作区 `AGENTS.md` |
| | 研究任务分解与状态持久化 | `tools/loop.py`（CLI） | `Tested` | `REFACTOR` | 仅为本地命令行脚本，未暴露为 DSH MCP 服务，无任务预算/失败断点恢复 |
| | 多角色与子任务协作 | DSH `dsh-subagent`（原生可用） | `Partial` | `ADD` | 尚未定义 `sec-research` 预设及独立验证者（Validator）隔离调用规范 |
| **2. Security Intelligence Center** | CVE / NVD / OSV / GHSA / KEV / EPSS 同步 | 无 | `Planned` | `ADD` | **完全空白**；但网络代理 `127.0.0.1:7890` 与 `gh` CLI 实测可达外部 API |
| | 顶会 / 期刊 / arXiv 论文采集与解析 | 无 | `Planned` | `ADD` | **完全空白**；本地已有 `pymupdf`/`pypdf`（32 位 py）可用于 PDF 正文提取 |
| | GitHub Security Commit / Patch Diff 采集 | 无 | `Planned` | `ADD` | **完全空白**；本机 `gh` CLI 已登录（含 `repo` 权限），可直接复用 |
| | 统一 Connector Framework（断点/重试/去重/告警） | 无 | `Planned` | `ADD` | **完全空白** |
| **3. Research Knowledge Base** | WSTG / ASVS 结构化底座 | `knowledge/*.json` + `tools/kb.py` | `Tested` | `REFACTOR` | WSTG 4.2/5.0 混用、`INPV-19` 错标、110 条 stub 空白、ASVS 含 `[DELETED]` 且漏 L1 |
| | 知识图谱（关系查询/路径/缺口） | `tools/graph.py` + `runs/_system/graph.db` | `Tested` | `REFACTOR` | 仅 58 节点/59 边，缺 CVE/Paper/Patch/Invariant/Paradigm/Method/Evidence 实体 |
| | 全文检索（FTS5）+ 向量检索 + 混合检索 | 无（仅 DSH `redteam/knowledge.db` 有空 FTS5 表） | `Planned` | `ADD` | 需建立统一混合检索引擎（精确 ID + SQL + FTS5 + 向量相似度 + 图关联） |
| | CVE-to-Research & Patch Intelligence | 仅方法论文档 `06-方法论/CVE模式迁移法.md` | `Planned` | `ADD` | 文档提及的 `runs/knowledge/cve-patterns.md` 尚不存在，无结构化入库闭环 |
| | Paradigm Discovery（范式发现与卡片） | 无 | `Planned` | `ADD` | **完全空白**；需建立 Paradigm Card、可信度状态与事实/推论分离机制 |
| | Knowledge Lifecycle（候选区/审核/版本/冲突保留） | 无 | `Planned` | `ADD` | **完全空白**；目前直接覆写 JSON/SQLite |
| **4. Research Engine** | 应用理解与攻击面建模（ASM） | `tools/asm.py` + `tools/asm_collect.py` | `Tested` | `IMPROVE` | 仅覆盖 host/endpoint/param；缺身份/权限矩阵/状态机/资源归属/信任边界 |
| | 假设驱动生成（Hypothesis Engine） | `tools/hypothesis.py` | `Tested` | `REFACTOR` | 硬编码 6 类启发式规则，未接入知识库/CVE/论文/范式，无 6 态生命周期与反证条件 |
| | 动态研究计划（Research Planner） | 无 | `Planned` | `ADD` | 缺基于架构与预算的动态计划生成器 |
| | 受控执行与调用审计（Execution Agent） | `tools/recon.py` + 零散脚本 | `Partial` | `REFACTOR` | 缺统一执行审计日志（工具/输入/输出/身份/耗时/状态）与限速熔断 |
| | 独立验证器（Independent Validator） | `tools/oracle.py` + `oracles/`（5 类） | `Tested` | `IMPROVE` | 仅覆盖 5/17 类，缺浏览器/OAST/并发/状态机 Oracle；未接入 Scope Guard |
| | 证据审计器（Evidence Auditor） | `tools/evidence.py` + `tools/report.py` | `Tested` | `IMPROVE` | SHA-256 防篡改优秀；缺身份上下文、状态变化与敏感信息脱敏审计 |
| **5. Execution Environment** | 程序级 Scope Guard 与环境隔离 | `tools/scope_guard.py` + `tools/scope_engine.py` | `Partial` | `REFACTOR` | 两套系统分裂，限速未强制，无 Local Lab / Training Lab / SRC 三环境硬隔离 |
| | Go 攻击面工具链（PD 全家桶） | 已安装于 `C:\Users\Asus\go\bin\` + 15,012 nuclei 模板 | `Verified`（独立 CLI） / `Blocked`（DSH 与流水线未接入） | `IMPROVE` | 未入系统 PATH、未写入 DSH `config.json`、未接入 `asm_collect` |
| | Web 代理与浏览器自动化 | Edge + `tools/cdp_*.js`（零散脚本） | `Partial` | `REFACTOR` | 无 Burp/Caido/mitmproxy/Playwright；CDP 脚本硬编码目标路径 |
| | 代码安全分析（SAST / 依赖 / Git Patch） | 无（仅 `ghidra`/`jadx`/`apktool` 存于 `~/Tools`） | `Planned` | `ADD` | 缺少 Semgrep、Git Patch Diff 分析器、OpenAPI/Schemathesis |
| | 工具注册表与健康检查 | `tools/preflight.py`（极简） | `Partial` | `REPLACE` | 需建立完整 Tool Registry + Environment Health Check 报告 |
| **6. Evaluation & Evolution** | 离线裁决盲测 | `tools/review_eval.py` + `06-方法论/评估/cases.json` | `Tested` | `IMPROVE` | 仅 8 题短文本；需扩展为 Training / Validation / Hidden Test 三集 |
| | 知识迁移与版本回归 Benchmark | 无（`Agent能力三层模型.md` 标为 `未做 ⏸`） | `Planned` | `ADD` | 需结合本地 Juice Shop + 自建隔离变体靶场实现可量化回归 |
| | 自动化研究复盘与失败案例库 | `tools/review.py` + `tools/graph_sync.py` | `Tested` | `IMPROVE` | 需从 C1–C10 扩展至 14 项 Postmortem，建立独立 `failed_cases` 库与候选审批区 |
| **7. Research Radar & Dashboard** | 每日情报 / 每周雷达 / 每月趋势 | 无 | `Planned` | `ADD` | **完全空白** |
| | Research Dashboard Web UI | 无（DSH 仅有传统红队右侧栏） | `Planned` | `ADD` | 需轻量级本地 Web UI（8 大视图，零重型前端框架负担） |

---

## 2. Skills 体系现状分层对照（三地合并盘点：共 36 个文件）

| 目标分层 | 目标要求 | 工作区 `skills/` (17) | 全局 `~/.dsh/skills/` (15) | Redteam `~/.dsh/redteam/skills/` (4) | 缺口与冲突 |
|---|---|---|---|---|---|
| **Level 1: Core Skills** | Research Planning, Scope Validation, Evidence Collection, Knowledge Retrieval, Task Recovery | 0 | 2 (`scope-discipline`, `hypothesis-driven-hunting`) | 1 (`evidence-discipline`) | 缺 `research-planning`, `knowledge-retrieval`, `task-recovery`；规则与 `00-合规` 存在旧口径残留 |
| **Level 2: Research Skills** | CVE Analysis, Patch Analysis, Paper Analysis, Paradigm Discovery, Root Cause Analysis, Hypothesis Generation | 0 | 1 (`cve-pattern-transfer`) | 0 | **严重缺失 5/6 核心研究技能**（Paper/Patch/Paradigm/RCA/Hypothesis） |
| **Level 3: Security Domain Skills** | API, AuthN, AuthZ, Business Logic, Web Cache, SSRF, Smuggling, Cloud, Supply Chain, LLM App Sec | 15（原子类） | 7 (`api-surface`, `auth-bypass`, `authz-matrix`, `idor-bola`, `business-logic`, `source-review`, `chain-building`) | 0 | **重复严重**（如 `authz-bola` vs `idor-bola`、`business-logic` 重复）；缺 Cloud/IAM、Supply Chain、LLM/MCP App Security、OAuth/OIDC/Multi-tenancy |
| **Level 4: Execution Skills** | HTTP Analysis, Browser Automation, Static Analysis, Dynamic Analysis, API Testing, Differential Testing, Local Lab Mgmt | 2 (`recon-fingerprint`, `client-dom`) | 4 (`web-recon`, `oob-verification`, `apk-reverse`, `native-binary-re`) | 3 (`fscan`, `gogo`, `suo5` 内网向) | 缺 Differential Testing、Dynamic/API Fuzzing、Local Lab Management；Browser/HTTP 代理未标准化 |
| **Level 5: Evaluation Skills** | Vulnerability Verification, Evidence Audit, False Positive Analysis, Report Review, Benchmark Evaluation | 0 | 1 (`report-writing`) | 0 | **缺失 4/5 评估技能**（Verification / Evidence Audit / FP Analysis / Benchmark Eval） |
