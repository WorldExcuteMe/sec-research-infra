# sec-research-infra

**AI Security Research Infrastructure 2.8** — 面向现代网络安全研究与持续对抗进化的通用多 Agent 安全研究基础设施，整合 **Execution-First 跨文件深度静态分析**、**Proof-Carrying 分级验证门禁**、**原型驱动人类级报告架构师**、**Tool-Making RSI 竞技场**与**对抗审查法庭**。

> **Universal Multi-Agent Workspace (v2.8)** — 开箱即用兼容 **Gemini CLI、Claude Code、Codex CLI、Cursor、Google Antigravity、Web DSH 与任意终端 Agent**。内置 **61 个跨平台 MCP 工具**（`scripts/run_mcp.py`）、**5 层 35 个标准化 Skills**（同步至 `.agents/` `.gemini/` `.claude/` `.dsh/`）、**8 个 SQLite WAL + FTS5 版本迁移**（`001`–`008`）、**46 篇精选真实人类 GHSA 范例库**、**24 条真实 Critical（CVSS ≥ 9.0）防御性结构基因**、**12 组 Train/Holdout 离线基准夹具**、**程序级 Scope Guard 网关**以及 **FastAPI 本地 Research Dashboard**。

## 核心能力演进（v2.0 → v2.8）

1. **Intelligence & Knowledge Base（v2.0–v2.1）**：增量同步 NVD / CISA KEV / FIRST EPSS / OSV / GitHub GHSA / Patches / Silent Fixes / arXiv / Crossref / OpenAlex 顶会源，支持中英双语五路混合检索（精确 ID / SQL / FTS5 / 256 维本地向量 / 溯源图谱）与生命周期审批门禁。
2. **Execution-First & Automation（v2.2–v2.3）**：新鲜 PR 扫描（`fresh-prs`）、补丁兄弟扩散（`seam-expand`）、AST 守卫矩阵（`ast-matrix`）、协议不变量审计（`spec-audit`）、GitHub Actions 供应链审计（`gha-audit`）、位置漂移免疫符号指纹（`fp-mark`）、披露 SLA 看板（`disclosure-board`）与 OASIS SARIF 2.1.0 导出。
3. **Archetype-Driven Report Architect（v2.4）**：按 6 类漏洞机理原型自动检索 46 篇精选真实人类 GHSA 范例（`report-brief`），支持单 `Description` 自由叙事模式、残缺 diff hunk 校验、0-PII/密钥门禁与同批次反同质化检查（`lint-batch`）。
4. **Proof-Carrying L2.5 Gate & Critical Surface Mapping（v2.5）**：`verification_gate.py` 升级为收据证明门禁（`L1 / L2 / L2.5 / L3`）+ 多语言盲区适配器（Python / TS-JS / Go / Java + Nginx / Traefik / Caddy / Envoy / K8s Ingress）；新增未授权入口到 7 类高危 Sink 的静态可达性分析器（`preauth-map`）与 24 条真实 Critical 防御性结构基因库（`critical-patterns`）。
5. **Tool-Making RSI Arena & Adversarial Courtroom（v2.6–v2.7）**：不可变信任面校验 + Train/Holdout 离线静态基准集 + Champion-Challenger 严格淘汰晋级（`rsi-benchmark` / `rsi-trial` / `rsi-leaderboard`）；Red Prover vs. Blue Falsifier 对抗审查法庭（`eval_courtroom_adjudicate`）与真实维护者审核结果回流编译器（`triage-feedback` / `falsifier-rules`）。
6. **Deep Defensive Analysis Suite（v2.8）**：新增 **Sink-First 跨文件逆向调用链切片器**（`sink-slice` / `exec_sink_first_slice`，从 6 类高危 Sink 逆向 BFS 最多 5 跳回溯至 HTTP 入口并标注路径上的鉴权守卫）、**防御性架构风险组合分析器**（`risk-compose` / `exec_compose_risk_chains`，将单点发现与代码库内高权限能力做 2-hop 纵深防御升级评估）以及 **URL/路径规范化一致性 QA 套件**（`parser-qa` / `exec_parser_consistency_qa`）。

## 系统架构

```mermaid
flowchart LR
    AGENTS["Multi-Agent Clients<br/>(Gemini CLI · Claude Code · Codex · Cursor · Antigravity · DSH)"] <--> MCP["Cross-Platform MCP Server<br/>(61 mcp__sec_research__* tools · 35 Skills)"]
    MCP <--> EXEC["Execution-First & Deep Analysis v2.8<br/>(Sink-First Slicer · PreAuth Mapper · Risk Composer · Parser QA · AST Matrix)"]
    MCP <--> CORE["Research Engine & KB<br/>(SQLite WAL + FTS5 + Vector + 46 GHSA Exemplars + 24 Critical Patterns)"]
    EXEC --> GATE["Immutable Trust Plane<br/>(Scope Guard · Proof-Carrying L1-L3 Gate · 0-PII Gate · Holdout Suite)"]
    GATE --> REPORT["Report Architect v2.4 & Courtroom v2.7<br/>(Archetype Brief · Batch Diversity · Blue Falsifier · Triage Feedback)"]
    GATE --> RSI["Tool-Making RSI Arena v2.6<br/>(Train/Holdout Benchmark · Champion-Challenger Promotion)"]
```

## 仓库目录结构

```text
sec-research-infra/
├── AGENTS.md / GEMINI.md / CLAUDE.md  # 多 Agent 通用研究准则与安全红线
├── .mcp.json / .gemini/ / .cursor/ / .agents/ / .dsh/  # 跨 Agent MCP 与 35 Skills 同步目录
├── scripts/run_mcp.py                 # 跨平台 MCP 启动器 (Windows / macOS / Linux)
├── playbooks/execution_first_v23.yaml # 声明式审计编排 Playbook
├── sec_research/
│   ├── automation/                    # Advisory Exporter v2.4 · Report Architect · Verification Gate v2.5 · GHA · Lifecycle · Playbook
│   ├── execution/                     # Sink-First Slicer / Risk Composer / Parser QA v2.8 · PreAuth Mapper v2.5 · AST Matrix · Seam Miner
│   ├── eval/                          # RSI Arena v2.6 · Adversarial Courtroom & Triage Compiler v2.7 · Benchmark · Postmortem
│   ├── intel/                         # 情报源连接器 · 顶会目录 · Critical CNA 防御基因库 v2.5
│   ├── frontier/                      # Fresh PR Scanner · Prior Art · Contradiction · Counterfactual · QD Novelty · A/B/C
│   ├── kb/                            # 五路混合检索 · 深度分析 · 生命周期 · Seed 导入
│   ├── security/                      # Scope Guard Gateway · Attesting Proxy · Prompt-Injection 脱敏
│   ├── storage/                       # SQLite WAL + FTS5 管理器与在线一致性备份/恢复
│   ├── skills/ & radar/ & engine/     # 5 层 35 Skills 同步 · 研究雷达 · 研究引擎
│   └── cli.py                         # 统一 CLI 入口
├── mcp_server/sec_research_mcp.py     # 61 工具原生 MCP Server (stdio)
├── dashboard/app.py                   # 本地 Research Dashboard (FastAPI · 127.0.0.1:8788)
├── knowledge/                         # WSTG / ASVS / Graph / 46 篇 GHSA 范例库 / 24 条 Critical 结构基因
├── benchmarks/critical_suite/         # 12 组 Train/Holdout 离线静态分析基准夹具
├── security_intelligence/db/migrations/ # 001–008 增量 SQL 迁移脚本
├── tests/                             # 全套自动化测试 (v2.1 – v2.8)
└── tools/ & oracles/ & docs/          # 既有研究闭环与架构/合规/方法论文档
```

## 快速开始

### 1. 环境初始化与数据导入

```bash
# 安装核心依赖（Windows 可用 .\.venv\Scripts\python.exe）
python -m pip install fastapi uvicorn httpx pydantic pyyaml numpy pypdf mcp pytest

# 初始化数据库（自动执行 001-008 迁移并导入 WSTG / ASVS / 46 篇 GHSA 范例 / 24 条 Critical 基因）
python -m sec_research.cli seed
python -m sec_research.cli agent-bootstrap
```

### 2. 核心高频命令

```bash
# 1) 跨文件深度静态分析、风险组合与规范化 QA（v2.5–v2.8）
python -m sec_research.cli sink-slice <target_repo_path> --max-depth 5
python -m sec_research.cli preauth-map <target_repo_path>
python -m sec_research.cli risk-compose <findings.json> --repo-path <target_repo_path>
python -m sec_research.cli parser-qa
python -m sec_research.cli ast-matrix <target_repo_path>
python -m sec_research.cli blindspot-audit <target_repo_path> --route "GET /api/..."

# 2) 原型驱动报告撰写与批次反同质化校验
python -m sec_research.cli report-brief --cwe CWE-362 --title "Concurrent race in ..."
python -m sec_research.cli lint-advisory <draft.md> --archetype race_state_machine
python -m sec_research.cli lint-batch <drafts_dir/>
python -m sec_research.cli pii-audit <drafts_dir/>

# 3) Critical 基因库、RSI 竞技场与真实审核结果回流
python -m sec_research.cli critical-patterns --boundary sandbox_escape --limit 5
python -m sec_research.cli rsi-benchmark --pack v2
python -m sec_research.cli rsi-leaderboard
python -m sec_research.cli triage-feedback --repo org/repo --outcome downgraded --reason "..." --cwe CWE-362
python -m sec_research.cli falsifier-rules
```

### 3. 运行全量单元测试

```bash
python -m unittest tests/test_v2_4_report_architect.py tests/test_v2_5_rsi_phase1.py tests/test_v2_6_rsi_arena.py tests/test_v2_7_courtroom.py tests/test_v2_8_deep_analysis.py -v
python -m pytest tests/test_v2_3_automation.py tests/test_infra_v2.py -v
```

## 安全边界与合规纪律

- **程序级 Scope Guard 零绕过**：严格隔离 `local_lab`（仅 `127.0.0.1`/`localhost`）、`training_lab`、`authorized_src` 三环境；详见 [docs/compliance/scope-discipline-and-redlines.md](docs/compliance/scope-discipline-and-redlines.md)。
- **不可变信任面保护**：`scope_guard.py`、`verification_gate.py`、`advisory_exporter.py`（0-PII 门禁）与 `benchmarks/critical_suite/holdout/` 对 RSI 进化严格只读。
- **仅限授权研究**：本项目仅用于本地安全靶场、防御性静态分析、学术安全研究与明确书面授权的 SRC / Bug Bounty 项目。
