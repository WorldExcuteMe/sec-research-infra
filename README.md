# sec-research-infra

**AI Security Research Infrastructure 2.0** — 以现代网络安全研究为核心、持续安全情报为知识源、漏洞根因与补丁安全不变量为研究基础、假设驱动实验与独立验证为执行方式、Benchmark 驱动持续进化的本地 AI 安全研究基础设施。

> **Universal Multi-Agent Security Research Infrastructure 2.1** — Works out-of-the-box with **Gemini CLI, Claude Code, Codex CLI, Cursor, Antigravity, Web DSH, and any terminal/MCP Agent**. Integrates a **33-tool cross-platform MCP Server** (`scripts/run_mcp.py`), a **5-Level / 35-Skill** taxonomy synced across `.agents/` `.gemini/` `.claude/` `.dsh/`, a **15-module Hybrid Research Knowledge Base**, **Research Frontier Engine 1.0** (Prior Art / Contradiction Mining / Cross-domain Synthesis / Counterfactual / QD Novelty / Negative Knowledge / Pareto Gap / Patch Lineage / A-B-C Benchmark), a **Programmatic Scope Guard Gateway**, and a lightweight **9-View Research Dashboard**.

---

## 核心理念（Why Not Another Automated Scanner?）

传统自动化扫描器从 Payload 出发重复已知特征；`sec-research-infra` 围绕三个核心能力构建现代安全研究闭环：

1. **Modern Security Intelligence Center**：持续增量同步 8 大权威与学术数据源（NVD CVE 2.0、CISA KEV、FIRST EPSS、OSV、GitHub GHSA、GitHub Security Patch Diffs、arXiv `cs.CR/SE/PL/NI/AI/DC`、Crossref 顶会顶刊索引），具备断点游标、多源冲突保留、不可变原始留存与质量分级。
2. **CVE / Patch / Paper-to-Research & Paradigm Discovery**：通过五路混合检索（精确 ID / SQL / FTS5 / 256 维本地向量 / 溯源图谱）和 13 步知识生命周期审批（`raw_ingested → candidate_staged → reviewed → approved_prod → validated`），将外部情报转化为安全不变量（Security Invariant）、可迁移模式与现代安全范式卡（Paradigm Card），严格分离事实与推论并强制标注 `abstract_only`。
3. **Hypothesis-Driven Research Engine & Independent Verification**：先检索知识、再建应用架构/身份/权限矩阵/状态机/信任边界模型，提出带**反证条件**的 6 态假设，经过程序级 **Scope Guard Gateway** 执行受控实验，由逻辑独立的 Validator + Oracle 验证并通过 SHA-256 证据审计后才允许进入报告；每次任务结束后执行 14 项自动复盘与 12 指标回归 Benchmark。

---

## 系统架构

```mermaid
flowchart LR
    DSH["Web DSH (127.0.0.1:3080)<br/>DeepSeek 4.1 Flash + AGENTS.md + 31 Skills"] <--> MCP["MCP Server<br/>(18 mcp__sec_research__* tools)"]
    MCP <--> CORE["Research Engine & Orchestrator<br/>(ASM · Hypothesis · Planner · Validator · Auditor)"]
    INTEL["8 Intelligence Connectors<br/>(NVD/KEV/EPSS/OSV/GHSA/Patches/arXiv/Crossref)"] --> KB["15-Module Knowledge Base<br/>(SQLite WAL + FTS5 + Vector + Graph<br/>PG/pgvector Schema Compatible)"]
    CORE <--> KB
    CORE --> SG["Programmatic Scope Guard Gateway<br/>(3-Env Isolation · Rate Limit · Circuit Breaker · Approval)"]
    SG --> TOOLS["20 Verified Local Tools<br/>(PD Suite · mitmproxy · Playwright/Edge · Schemathesis · Bandit)"]
    KB --> RADAR["Research Radar<br/>(Daily / Weekly / Monthly)"]
    KB --> DASH["Research Dashboard<br/>(FastAPI · 8 Views · 127.0.0.1:8788)"]
    CORE --> EVAL["Evaluation & Evolution<br/>(12 Metrics · Migration Lab · 14-Pt Postmortem)"]
```

---

## 仓库目录结构

```text
sec-research-infra/
├── AGENTS.md                        # Web DSH 自动加载的工作区研究准则与红线
├── .dsh/skills/                     # 5 层 31 个 DSH 原生标准化 Skills (L1 Core -> L5 Eval)
├── sec_research/                    # Infrastructure 2.0 核心引擎
│   ├── config.py                    # 路径、预算、代理与 15 模块布局管理
│   ├── cli.py                       # 统一 CLI (sync/search/radar/benchmark/health/backup/dashboard)
│   ├── storage/                     # SQLite WAL + FTS5 管理器、版本迁移、在线一致性备份/恢复
│   ├── security/                    # 程序级 Scope Guard Gateway、防 Prompt Injection 脱敏层
│   ├── intel/                       # 8 大数据源 Connector Framework 与顶会 CCF/CORE 目录
│   ├── kb/                          # 五路混合检索、CVE/Patch/Paper-to-Research、范式与生命周期
│   ├── engine/                      # ASM、知识驱动假设引擎、受控执行、独立验证、证据审计与报告
│   ├── env/                         # 20 工具注册表、自动化健康检查、ProjectDiscovery JSON 接入
│   ├── skills/                      # 5 层 Skills 生成、YAML 校验与数据库同步
│   ├── radar/                       # 每日情报 / 每周研究雷达 / 每月现代安全范式趋势报告
│   └── eval/                        # 三集分离 Benchmark、127.0.0.1 变体迁移靶场与 14 项复盘
├── mcp_server/                      # 挂载到 Web DSH 的 18 工具原生 MCP Server (stdio)
├── dashboard/                       # 轻量本地 Research Dashboard (FastAPI + 零构建静态 HTML)
├── security_intelligence/           # SQL 迁移、PostgreSQL+pgvector 兼容 DDL、范式与源清单
├── config/environments/             # 三环境硬隔离模板 (local_lab / training_lab / authorized_src)
├── benchmarks/splits/               # Training / Validation / Hidden Test 防泄漏数据切分
├── tools/ & oracles/ & knowledge/   # 向后兼容的既有研究闭环模块与 107 项单测（Oracle 已接 Scope Guard）
├── tests/                           # Infrastructure 2.0 自动化测试套件 (pytest)
└── docs/
    ├── audit/                       # Phase 0 工作区全面只读审计报告 (01–06)
    ├── architecture/                # Phase 1 系统架构、数据库 ERD、ADRs 与验收标准
    ├── operations/                  # 部署运维手册、备份恢复方案与重构前后八项验收报告
    ├── compliance/                  # 授权范围纪律与合规红线
    ├── selection/                   # 目标筛选与打分体系
    ├── playbooks/                   # 漏洞优先级与靶场验证判据速查表
    ├── reports/                     # EN/CN 报告模板与常见 N/A 规避指南
    ├── methodology/                 # 研究作战手册、CVE 模式迁移法、RE 路线图与历史复盘
    ├── eval/                        # 离线裁决盲测集 (cases.json / reference.json) 与靶场校准记录
    └── archive/v1/                  # 已由 2.0 取代的 v1 历史规划存档
```

---

## 快速开始

### 1. 环境准备（Windows 64-bit Python 3.12）

```powershell
# 创建并激活 64 位 Python 3.12 虚拟环境
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install fastapi uvicorn httpx pydantic pyyaml numpy pypdf mcp pytest hpack h2 playwright mitmproxy schemathesis bandit

# 初始化数据库并导入清理后的 WSTG / ASVS / 现代架构 / 初始范式卡
.\.venv\Scripts\python.exe -m sec_research.cli seed
.\.venv\Scripts\python.exe -m sec_research.cli skills-sync
```

### 2. 日常核心工作流

```powershell
# 增量同步 8 大安全情报与学术源 + 延迟构建向量索引
.\.venv\Scripts\python.exe -m sec_research.cli sync

# 五路混合检索（精确 ID / SQL / FTS5 / 向量 / 知识图谱）
.\.venv\Scripts\python.exe -m sec_research.cli search "multi-tenant token audience authorization"

# 生成可溯源研究雷达（每日 / 每周 / 每月）
.\.venv\Scripts\python.exe -m sec_research.cli radar --period all

# 运行研究前沿发现（Prior Art -> Contradictions -> Cross-domain -> Counterfactual -> QD Pareto）
.\.venv\Scripts\python.exe -m sec_research.cli frontier --area "API Security" --context "Modern Multi-Tenant API / GitHub OSS"

# 运行 A/B/C 三组控制变量对照 Benchmark（Baseline vs Knowledge vs Frontier，12 项指标）
.\.venv\Scripts\python.exe -m sec_research.cli abc-benchmark --rounds 2

# 运行本地隔离变体知识迁移与 12 指标回归 Benchmark
.\.venv\Scripts\python.exe -m sec_research.cli benchmark

# 运行环境与 20 工具全栈健康检查
.\.venv\Scripts\python.exe -m sec_research.cli health

# 按需启动 8 视图 Research Dashboard（仅监听 127.0.0.1:8788，用完 Ctrl+C 释放内存）
.\.venv\Scripts\python.exe -m sec_research.cli dashboard --port 8788

# 在线一致性备份与校验恢复
.\.venv\Scripts\python.exe -m sec_research.cli backup --label daily
```

### 3. 运行全量回归测试

```powershell
# Infrastructure 2.0 核心测试套件 (pytest)
.\.venv\Scripts\python.exe -m pytest tests/test_infra_v2.py -v

# 既有研究闭环 107 项兼容性单测 + 离线裁决盲测
py -3 -B -m unittest discover -s tools/tests
py -3 -B tools/review_eval.py
```

#### 4. 多 Agent 开箱即用接入（Gemini CLI / Claude Code / Codex / Cursor / Web DSH）

本工作区已内置跨平台 MCP 启动器（`scripts/run_mcp.py`）、通用指令文件与 4 套自动同步的 Skills 目录，任何 Agent 进入根目录即可直接调用全部 33 个 MCP 工具、知识库、工作流与 35 个 Skills：

- **Gemini CLI**：自动读取 `GEMINI.md` + `.gemini/settings.json` + `.gemini/skills/`（进入目录运行 `gemini`，输入 `/mcp list` 即可确认连接）。
- **Claude Code**：自动读取 `CLAUDE.md` + `.mcp.json` + `.claude/skills/`。
- **Cursor / Antigravity / VS Code**：自动读取 `.cursor/rules/sec-research.mdc` + `.cursor/mcp.json` / `.mcp.json`。
- **OpenAI Codex CLI**：自动读取 `AGENTS.md` + `.agents/skills/`，MCP 片段见 `config/agents/codex-mcp.toml`。
- **Web DeepSeek Harness（向后兼容）**：自动读取 `AGENTS.md` + `.dsh/skills/`，MCP 片段见 `config/agents/dsh-cordis.patch.yml`。
- **一键校验与刷新**：在任意新机器/新环境运行 `python -m sec_research.cli agent-bootstrap` 即可同步全部多 Agent Skills 并校验环境就绪状态。

---

## 安全边界与合规纪律

- **程序级 Scope Guard 零绕过**：严格隔离 `local_lab`（仅 `127.0.0.1`/`localhost`）、`training_lab`、`authorized_src` 三环境；强制执行 Host/CIDR/Path/Port/Method 白名单、令牌桶限速、5xx 自动熔断与高危操作人工审批。详见 [docs/compliance/scope-discipline-and-redlines.md](docs/compliance/scope-discipline-and-redlines.md)。
- **不可信外部数据隔离**：所有 CVE 描述、论文 PDF、GitHub Diff、网页与工具输出均标记为 `UNTRUSTED_DATA`；新提炼知识必须经过 `candidate_staged` 审核门禁方可进入正式知识库。
- **独立验证与证据完备性**：未通过独立验证器复现与 SHA-256 哈希完整性校验的发现，程序级拒绝升级为 `verified` 或写入正式报告。
- **仅限授权研究**：本项目仅用于本地安全靶场、学术安全研究与明确书面授权的 SRC / Bug Bounty 项目。

---

## 文档导航

- 全面审计与技术债务：[docs/audit/01-Workspace-Audit.md](docs/audit/01-Workspace-Audit.md) · [docs/audit/06-Refactoring-Plan.md](docs/audit/06-Refactoring-Plan.md)
- 系统架构与数据库 ERD：[docs/architecture/01-Architecture-Overview.md](docs/architecture/01-Architecture-Overview.md) · [docs/architecture/02-Database-ERD-and-Schema.md](docs/architecture/02-Database-ERD-and-Schema.md)
- 部署运维与备份恢复：[docs/operations/Deployment-and-Operations.md](docs/operations/Deployment-and-Operations.md)
- 研究前沿引擎（Frontier 1.0）审计、架构、A/B/C 实验与 DeepSeek 启动词：[docs/frontier/00-Phase0-Audit.md](docs/frontier/00-Phase0-Audit.md) · [docs/frontier/01-Phase1-Architecture.md](docs/frontier/01-Phase1-Architecture.md) · [docs/frontier/02-Acceptance-and-ABC-Report.md](docs/frontier/02-Acceptance-and-ABC-Report.md) · [docs/frontier/DeepSeek-Launch-Prompt.md](docs/frontier/DeepSeek-Launch-Prompt.md)
- 重构前后对比与八项验收：[docs/operations/Refactoring-Comparison-and-Acceptance.md](docs/operations/Refactoring-Comparison-and-Acceptance.md)
