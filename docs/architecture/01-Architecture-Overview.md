# 01 · Architecture Overview（系统架构、数据流、Agent 工作流、模块依赖与安全边界）

> 版本：2.0-draft | 目标运行时：Web DeepSeek Harness (`http://127.0.0.1:3080/`) + DeepSeek 4.1 Flash + Windows 11 原生 64 位 Python 3.12

---

## 1. 总体系统架构图（Architecture Diagram）

```mermaid
flowchart TB
    subgraph DSH["Web DeepSeek Harness (127.0.0.1:3080 · Cordis Runtime)"]
        LLM["DeepSeek 4.1 Flash (reasoningEffort: max)"]
        NATIVE["DSH 原生能力: AgentLoop / Compaction / Subagent / Checkpoint / TokenMeter / Approval"]
        INST["dsh-agent-instructions (Workspace AGENTS.md)"]
        SKILLS["dsh-skill-filesystem (.dsh/skills/ · 5-Level Skills)"]
        MCP_CLIENT["dsh-mcp-client (mcp__sec_research__*)"]
    end

    subgraph MCP["Local MCP Gateway (mcp_server/)"]
        MCP_SRV["sec-research MCP Server (stdio / streamable-http)"]
    end

    subgraph CORE["AI Security Research Infrastructure 2.0 (sec_research/)"]
        ORCH["1. Research Orchestrator (状态/预算/任务编排)"]
        INTEL["2. Security Intelligence Center (Connector Framework)"]
        KB["3. Research Knowledge Base (15 模块 · 混合检索 · 图谱 · 生命周期)"]
        ENGINE["4. Intelligent Research Engine (AppAnalyst / Hypothesis / Planner / Validator / Auditor)"]
        RADAR["5. Research Radar (Daily / Weekly / Monthly 趋势与新范式)"]
        EVAL["6. Evaluation & Evolution (Benchmark / Migration / Postmortem / FailedCases)"]
        DASH["7. Research Dashboard (FastAPI + 轻量静态 UI · 8 视图)"]
    end

    subgraph EXEC["Local Execution & Security Boundary"]
        SG["Programmatic Scope Guard Gateway (Host/CIDR/Path/Port/Method/TokenBucket/CircuitBreaker)"]
        REG["Tool Registry & Environment Health Check"]
        ENV1["Local Lab (127.0.0.1 / Juice Shop / 隔离变体靶场)"]
        ENV2["Training Lab (WSA / 练习靶场)"]
        ENV3["Authorized SRC Target (强 Scope + 人工审批门禁)"]
    end

    subgraph DATA["Persistent Storage (security_intelligence/)"]
        DB["Primary Store: SQLite 3.53 WAL + FTS5 + Hybrid Vector Index (PG/pgvector Schema 兼容)"]
        RAW["Immutable Raw Snapshots (CVE JSON / Paper PDF / Patch Diff / Evidence SHA-256)"]
    end

    LLM <--> NATIVE
    NATIVE <--> INST
    NATIVE <--> SKILLS
    NATIVE <--> MCP_CLIENT
    MCP_CLIENT <--> MCP_SRV
    MCP_SRV <--> ORCH
    MCP_SRV <--> KB
    MCP_SRV <--> ENGINE
    MCP_SRV <--> SG

    INTEL -->|"增量采集 + 去重 + 质量分级"| RAW
    INTEL -->|"结构化入库 (未审核候选)"| DB
    KB <--> DB
    KB <--> RAW
    ENGINE <--> KB
    ENGINE -->|"所有主动测试强制经网关"| SG
    SG --> REG
    REG --> ENV1
    REG --> ENV2
    REG -.->|"需显式授权与高危人工审批"| ENV3
    RADAR <--> DB
    EVAL <--> DB
    EVAL <--> ENV1
    DASH <--> DB
```

---

## 2. 端到端数据流图（Data Flow Diagram）

```mermaid
flowchart LR
    subgraph EXT["不可信外部数据源 (Untrusted Input Zone)"]
        S_P0["P0 权威源: NVD / CVE / OSV / GHSA / KEV / EPSS / GitHub Commits"]
        S_P1["P1 学术源: arXiv (cs.CR/SE/PL/AI/NI/DC) / 顶会顶刊索引 (S&P/USENIX/CCS/NDSS/ICSE/FSE/WWW)"]
        S_P2["P2 补充源: 高质量安全博客 / PoC / 研究报告 (质量筛选)"]
    end

    subgraph INGEST["采集与清洗层 (无 LLM 阻塞)"]
        CONN["Connector Framework (Cursor/Retry/RateLimit/Dedup)"]
        SAN["Untrusted Content Sanitizer (去指令注入标记 · 原始只读快照)"]
        RAW_STORE["Raw Archive (原件留存 + SHA-256 + Source Reliability)"]
    end

    subgraph ANALYSIS["按需深度研究与知识生命周期"]
        TRIAGE["Priority Queue (KEV/EPSS/VenueRank/Relevance Score)"]
        EXTRACT["CVE/Patch/Paper-to-Research (事实 vs 推论严格分离 · Abstract-only 显式标注)"]
        CAND["Candidate Knowledge Staging (未审核候选区)"]
        GATE["Quality Audit / Human Approval Gate"]
        PROD_KB["Production Knowledge Base (FTS5 + Vector + Knowledge Graph + Paradigm Cards)"]
    end

    subgraph RESEARCH["假设驱动研究与进化闭环"]
        ASM["Application Analyst (架构/API/身份/权限/状态机/边界)"]
        HYP["Hypothesis Researcher (假设 + 前置 + 预期 + 反证 + 预算)"]
        EXEC["Controlled Executor (via Scope Guard Gateway + 全审计日志)"]
        VAL["Independent Validator (隔离上下文 / Oracle 复跑)"]
        AUD["Evidence Auditor (SHA-256 完整性 + 脱敏检查)"]
        POST["14-Point Postmortem + Failed Cases + Benchmark Regression"]
    end

    S_P0 --> CONN
    S_P1 --> CONN
    S_P2 --> CONN
    CONN --> SAN --> RAW_STORE --> TRIAGE --> EXTRACT --> CAND --> GATE --> PROD_KB
    PROD_KB -->|"混合检索 Top-K"| ASM
    PROD_KB -->|"模式/不变量/范式"| HYP
    ASM --> HYP --> EXEC --> VAL --> AUD
    VAL -->|"失败归因"| POST
    AUD -->|"已验证发现"| POST
    POST -->|"候选知识/Skill/Benchmark 更新"| CAND
```

---

## 3. Agent 工作流（Agent Workflow — 充分复用 DSH 原生能力）

遵循任务书 §10.1：**不为了堆砌 Agent 数量增加复杂度**。默认单主会话 + 5 层 Skills + MCP 工具；仅在**独立验证（Independent Validator）**和**并行多源分析**时通过 DSH 原生 `dsh-subagent` 开启干净上下文子会话。

```mermaid
sequenceDiagram
    participant U as User (Web DSH 127.0.0.1:3080)
    participant O as Research Orchestrator (主会话 · DeepSeek 4.1 Flash)
    participant MCP as sec-research MCP Server
    participant SG as Scope Guard Gateway
    participant V as Independent Validator (干净上下文 Subagent / Oracle)
    participant E as Evidence Auditor & Postmortem

    U->>O: 下达研究任务 (Target / Scope / Budget / Mode)
    O->>MCP: scope_validate + load_project_profile
    MCP-->>O: 环境类别 (local_lab / training_lab / authorized_src) + 授权边界
    O->>MCP: kb_hybrid_search (技术栈/架构/最新 CVE/Paper/Paradigm)
    MCP-->>O: Top-K 结构化研究知识 (仅正式库已审核条目 + 来源证据)
    O->>MCP: asm_upsert (建立架构/API/身份/权限矩阵/状态机/边界模型)
    O->>MCP: hypothesis_propose (假设 + 安全边界 + 预期 + 反证条件 + 预算)
    O->>MCP: plan_build (按架构与预算动态排序实验步骤)
    loop 受控实验循环 (预算内)
        O->>SG: exec_tool / http_probe / browser_probe / static_scan
        alt 越界 / 超速 / 高危操作
            SG-->>O: BLOCKED (退出码 2 / 触发人工审批)
        else 合法受控执行
            SG-->>O: 脱敏摘要 + 原始执行日志 ID
        end
    end
    O->>MCP: finding_promote_candidate (必须绑定 verdict_rule 与反证记录)
    O->>V: 派发隔离验证 (仅传递最小复现上下文，不传递说服性推理)
    V->>SG: 独立复现 / 运行 Oracle 子进程
    SG-->>V: 原始请求/响应 + SHA-256 证据 ID
    V-->>MCP: Verified 或 Rejected (含失败归因)
    MCP->>E: Evidence Auditor 完整性校验 + 14 项 Postmortem
    E-->>O: 报告草案 + 候选知识/Skill 更新 (进入 Staging 审批区)
    O-->>U: 交付可独立复核的研究报告与证据哈希
```

---

## 4. 模块依赖拓扑（Module Dependency）

```mermaid
flowchart TD
    CONFIG["sec_research/config.py (路径/环境/预算/代理)"]
    STORE["sec_research/storage/ (DB 连接/迁移/FTS5/向量/图谱/Raw)"]
    SCOPE["sec_research/security/scope_guard.py (统一范围网关/限速/熔断/脱敏)"]
    INTEL["sec_research/intel/ (Connectors: NVD/CVE/OSV/GHSA/KEV/EPSS/arXiv/Venues/Patch)"]
    KB["sec_research/kb/ (混合检索/CVE-to-Research/Patch-Invariant/Paper-to-Research/Paradigm/Lifecycle)"]
    ENGINE["sec_research/engine/ (ASM/Hypothesis/Planner/Executor/Validator/Auditor/Report)"]
    ENV["sec_research/env/ (ToolRegistry/HealthCheck/PD-Runner/Browser/SAST/Lab)"]
    RADAR["sec_research/radar/ (Daily/Weekly/Monthly 趋势生成器)"]
    EVAL["sec_research/eval/ (Benchmark/Migration/FailedCases/Postmortem/Regression)"]
    MCP["mcp_server/server.py (DSH MCP 桥接层)"]
    DASH["dashboard/app.py (FastAPI 轻量控制台)"]
    LEGACY["tools/*.py (向后兼容薄适配层 · 保障 107 既有单测)"]

    STORE --> CONFIG
    SCOPE --> CONFIG
    INTEL --> STORE
    INTEL --> CONFIG
    KB --> STORE
    ENV --> SCOPE
    ENV --> CONFIG
    ENGINE --> KB
    ENGINE --> SCOPE
    ENGINE --> ENV
    ENGINE --> STORE
    RADAR --> KB
    RADAR --> STORE
    EVAL --> ENGINE
    EVAL --> KB
    EVAL --> STORE
    MCP --> ENGINE
    MCP --> KB
    MCP --> SCOPE
    MCP --> RADAR
    MCP --> EVAL
    MCP --> ENV
    DASH --> STORE
    DASH --> KB
    DASH --> RADAR
    DASH --> EVAL
    DASH --> ENV
    LEGACY --> SCOPE
    LEGACY --> ENGINE
    LEGACY --> KB
```

---

## 5. 安全边界与数据治理设计（Security Boundary）

### 5.1 程序级 Scope Guard Gateway（不依赖 Prompt）
所有网络与主动扫描调用（包括 `oracles/_common.py`、Go PD 工具封装、HTTP/H2 客户端、Playwright/CDP、Schemathesis）必须经过 `sec_research/security/scope_guard.py`：
1. **三环境硬隔离**：
   - `local_lab`：仅允许 `127.0.0.1` / `localhost` / `::1` 与显式配置的本地靶场端口。
   - `training_lab`：仅允许显式登记的练习靶场域名（如 PortSwigger Academy 单次会话域名），禁止自动切换到外部资产。
   - `authorized_src`：必须存在带签发日期、资产列表、禁止资产、允许/禁止测试类型、速率上限与数据边界的项目配置；缺失任一必填项直接拒绝（`Blocked`）。
2. **多维规则裁决顺序**：`Global Forbidden` → `Project Deny`（支持主机/通配/CIDR/路径/端口/方法）→ `Project Allow`（支持主机/通配/CIDR/路径 glob/端口白名单/方法白名单）→ `Default Deny`。
3. **程序级限速与熔断**：内置按目标主机隔离的 Token Bucket（强制 `max_rps` 与 `max_concurrency`）+ 连续 5xx / 超时自动熔断冷却窗口。
4. **高风险操作人工审批门禁**：涉及写/删除/批量并发/真实用户数据/外带/破坏性载荷/授权边界模糊的操作，返回 `APPROVAL_REQUIRED` 并挂起，交由人工显式批准。

### 5.2 凭据管理与日志脱敏
- API Key（`NVD_API_KEY`、`GITHUB_TOKEN` 等）仅通过环境变量或 `gh auth token` 运行时读取，严禁写入代码、JSON 配置或 Git 仓库。
- 日志、证据导出、MCP 响应自动经过 Secret Redactor（脱敏 `Authorization`、`Cookie`、`Set-Cookie`、`X-API-Key`、JWT、`sk-*`、`gho_*` 等模式）。

### 5.3 不可信外部输入与 Prompt Injection 防护
- **数据面与控制面隔离**：论文 PDF、CVE 描述、GitHub Commit/PR、博客网页、工具输出一律视为 `UNTRUSTED_DATA`：
  1. 原始资料先落地只读存储并加哈希，不直接拼入 System Prompt；
  2. 传入模型分析前经过结构化封装（显式 XML 数据边界标签 + 剥离/转义疑似指令覆盖段落 + 严格禁止在分析阶段挂载任何主动发包/写核心配置工具）；
  3. 外部知识仅能先进入 `candidate` 候选区，严禁直接修改核心 Harness、Scope Guard、安全策略或正式生产知识库。
