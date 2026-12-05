# 03 · ADRs, Resource Estimation & Acceptance Criteria（架构决策记录、资源估算与验收标准）

> 版本：2.0-draft | 严格基于本机实测硬件与 DSH 实测架构制定

---

## 1. Architecture Decision Records（ADRs）

### ADR-001：主数据库采用 SQLite 3.53 (WAL + FTS5 + 轻量向量索引) 并保持 PostgreSQL + pgvector Schema 兼容
- **背景**：任务书 §7.1 优先推荐 PostgreSQL + pgvector，但同时明确“不允许为了技术先进而引入没有实际价值的复杂依赖”且 §18 要求尊重真实本地硬件限制。本机实测：Windows 11 家庭版无 Hyper-V/Docker/WSL2、未安装 PostgreSQL、总 RAM 15.2 GB 且剩余仅 0.7 GB；而 DSH 内置 64 位 Python 3.12.14 自带 SQLite `3.53.1`（实测 FTS5 可用）。
- **决策**：默认采用零守护进程开销的 **SQLite 3.53 (WAL 模式 + FTS5 + `embeddings` 轻量向量表 + 关系图谱表)** 作为本机单库引擎，并同步维护一份 100% 等价的 PostgreSQL + pgvector DDL 与导出器。（将在 Grill Me 中向用户确认是否维持此推荐或改用原生安装 PostgreSQL。）
- **权衡**：极大降低内存占用（~20–50 MB vs PostgreSQL 常驻 ~300–500 MB）、零服务崩溃风险、单文件一致性热备；当数据规模达数十万篇论文/CVE 或迁至服务器时可无缝切换至 PostgreSQL。

### ADR-002：通过 Web DSH 原生 `dsh-mcp-client` 与 `.dsh/skills` 集成，严禁重写 Harness
- **背景**：实测 Web DSH (`127.0.0.1:3080`) 原生内置 `dsh-agent-loop`、`dsh-compaction`、`dsh-subagent`、`dsh-token-meter`、`dsh-mcp-client`、`dsh-skill-filesystem`、`dsh-agent-instructions`。现有工作区资产与 DSH 断联的根因是没有 MCP 桥接、没有 `AGENTS.md`、且 `skills/` 路径与 front-matter 不符合 DSH 规范。
- **决策**：
  1. 构建本地 Python MCP Server（`mcp_server/sec_research_mcp.py`，支持 stdio 及可选 Streamable HTTP），通过 `cordis.patch.yml` 暴露为 `mcp__sec_research__*`；
  2. 将 5 层重构后的 Skills 统一放置于 `<workspace>/.dsh/skills/<name>/SKILL.md`（使用标准 DSH `name`/`description` + 研究 `metadata` YAML front-matter），让 Web DSH 自动热发现；
  3. 编写工作区根 `AGENTS.md` 固化研究纪律、MCP 工具优先级与证据红线，并在工作区初始化独立 `.git` 固定项目根边界；
  4. 新增独立 `sec-research` DSH Agent Preset，避免与偏内网攻防的 `redteam` 预设耦合。

### ADR-003：程序级 Scope Guard Gateway 统一取代分裂的 `scope_guard.py` 与 `scope_engine.py`
- **背景**：现有两套范围校验相互独立，且 `oracles/_common.py` 绕过范围校验，存在越界与超速风险；同时 DSH `web` profile 含 `dsh-purge` 与 `prompt-inject.md`，绝不能依赖 Prompt 保障安全边界。
- **决策**：所有出网请求、工具调用与 Oracle 执行必须经过统一程序级 `ScopeGuardGateway`（支持三环境硬隔离、Host/CIDR/Path/Port/Method、Token-Bucket 限速、5xx 自动熔断、高危动作人工审批门禁与日志自动脱敏）。旧 CLI 保留为向后兼容封装以维持 107 项既有测试通过。

### ADR-004：采用 64 位 Python 3.12 独立 `.venv`，与系统 32 位 Python 3.14 解耦
- **背景**：系统默认 `py -3` 指向 32 位 Python 3.14，缺乏主流现代扩展轮子；本机同时装有 64 位 `py -3.12` 与 DSH 内置 64 位 Python 3.12.14。
- **决策**：新基础设施（`sec_research/`、`mcp_server/`、`dashboard/`）运行在 64 位 Python 3.12 `.venv`；既有 `tools/*.py` 保持纯标准库兼容，保障原有命令与测试在两个解释器下均可通过。

### ADR-005：数据采集与 LLM 深度分析严格解耦（先入库、后分级、按需分析、延迟向量化）
- **背景**：本机内存紧张且需要控制 DeepSeek 4.1 Flash Token 成本与外部 API 限流。
- **决策**：
  1. **Sync Pipeline（零 LLM 调用）**：纯确定性增量抓取、去重、质量分级、原始留存、FTS5 索引与轻量本地词汇向量化；
  2. **Deep Research Pipeline（按优先级与预算触发）**：仅对高优先级条目（KEV、高 EPSS、高危 Patch、CCF-A/核心顶会论文或当前项目相关组件）执行分阶段结构化深度分析，并记录 Token/耗时/成本/重试/输出质量；
  3. **不可信输入隔离**：深度分析阶段不授予任何外部发包工具权限，仅产出结构化候选知识进入 Staging 区。

### ADR-006：轻量化本地 Research Dashboard（FastAPI + 原生静态 HTML/CSS/JS）
- **背景**：任务书 §17 明确“不要为了 Dashboard 引入过重的前后端框架，不要为了美观影响核心可靠性”。
- **决策**：使用轻量 FastAPI（或 stdlib `http.server` 降级）+ 单页原生 HTML/JS 静态资源（零 Webpack/Vite/Node 常驻构建进程），监听 `127.0.0.1:8788`（按需启停），直接只读查询 `security_intelligence/db/research.db` 提供全部 8 大视图。

---

## 2. 本机资源占用估算（Resource Estimation）

基于实测硬件：**AMD Ryzen 9 7940HX (16C/32T) · 15.2 GB RAM (空闲 0.7 GB) · RTX 4060 8GB · C 盘剩余 142.6 GB**

| 组件 / 场景 | 常驻内存 (RAM) | 峰值内存 | 磁盘增长估算 (首月 / 年) | CPU / GPU 占用 | 控制措施 |
|---|---:|---:|---|---|---|
| Web DSH (`127.0.0.1:3080`)（已有） | ~400–800 MB | ~1.2 GB | — | 低 | 保持现状不增重插件 |
| `sec-research` MCP Server (stdio) | ~35–60 MB | ~150 MB | — | 极低 | 懒加载索引，按查询分页返回 |
| SQLite 3.53 WAL + FTS5 + 向量索引 | ~20–50 MB | ~180 MB (批量检索) | ~300 MB / ~2–4 GB | 极低 (CPU) | `PRAGMA cache_size=-16000` (16MB 上限)，分批延迟向量化 |
| Intelligence Sync Worker (按需批运行) | 0 MB (非常驻) | ~120 MB | ~500 MB / ~5–10 GB (原始 JSON/PDF/Diff) | 低 | 增量游标 + PDF 仅按优先级下载 + 磁盘配额上限 |
| Research Dashboard (按需启动) | 0 MB (非常驻) / ~45 MB (运行时) | ~80 MB | < 5 MB | 极低 | 无前端打包进程、纯服务端 API + 轻量静态页 |
| Local Lab (Juice Shop / 隔离变体靶场) | 0 MB (按需启停) | ~250–350 MB | ~300 MB | 低 | 仅 Benchmark/验证阶段按需拉起，测完即停 |
| Go PD 工具 / Semgrep / Edge Playwright | 0 MB (按需执行) | ~150–400 MB (单次) | ~200 MB (工具缓存) | 中 (受控并发 ≤ 3) | Scope Guard 强制并发上限，复用本机已有 Edge |
| **系统新增常驻总开销** | **~55–110 MB** | **< 500 MB (常规)** | **< 1.5 GB (首月)** | **极低** | **完美适配 15.2 GB 紧张内存环境** |

---

## 3. 分阶段与最高验收标准（Acceptance Criteria）

### 3.1 Phase 2–8 分阶段硬验收门禁

| 阶段 | 验收检查项 | 通过标准（必须有实跑命令与输出证据） |
|---|---|---|
| **Phase 2** | 情报采集系统 | 成功从 ≥ 5 个真实权威源（NVD/CVE, OSV, GHSA, CISA KEV, EPSS, arXiv, GitHub Commit）拉取真实增量数据；二次运行实现 0 重复插入且游标推进；模拟网络错误可记录日志并恢复；多源冲突保留测试通过 |
| **Phase 3** | 研究知识库与生命周期 | 15 模块 Schema 落库；WSTG/ASVS 缺陷修复并导入；精确/SQL/FTS5/向量/图谱五路混合检索测试全过；至少完成真实 CVE-Patch-Invariant、真实论文（区分全文与 Abstract-only）及 Paradigm Card 端到端入库并通过候选区审批晋升 |
| **Phase 4** | 智能研究引擎与 DSH 集成 | Web DSH 配置文件挂载 `sec-research` MCP 且自检通过；5 层 Skills 完整落位 `.dsh/skills/` 并全部通过格式与图谱同步测试；跑通从知识检索→攻击面建模→假设生成（含反证）→受控执行→独立验证→证据审计→报告的端到端闭环；完成 DeepSeek 4.1 Flash 能力基线测试 |
| **Phase 5** | 本地执行环境与 Scope Guard | Tool Registry 纳入所有可用本机工具（含 9 个 Go PD 工具 + 15,012 nuclei 模板 + 浏览器/代理/SAST/API 工具）；每个纳入工具通过实际最小调用测试；Scope Guard 实测拦截止界请求与超速请求；三环境配置物理隔离；生成完整 Environment Health Report |
| **Phase 6** | Research Radar | 基于真实同步数据库生成 Daily Intel、Weekly Research Radar（10 项全覆盖）、Monthly Modern Paradigm Report（7 项全覆盖），每条结论附真实可追溯来源与 ID |
| **Phase 7** | Benchmark & Evolution | 建立 Training / Validation / Hidden Test 三隔离数据集（防泄漏）；扩展离线盲测集 + 本地隔离多框架变体靶场实现知识迁移测试；12 项核心指标可量化统计；11 类失败案例入库；14 项自动 Research Postmortem 输出候选变更区；版本回归脚本对比重构前后基线 |
| **Phase 8** | 整体集成与 Dashboard | Research Dashboard 8 大视图实测加载真实数据库数据；8 项最高验收标准逐条验证通过；完成备份/恢复实测、部署与运维文档、重构前后全维度对比报告与未完成/后续路线图 |

### 3.2 对应任务书第二十二部分八项最高验收标准映射

1. **验收一（情报更新）** ← Phase 2 增量同步实跑日志 + Phase 6 Radar 实测报告
2. **验收二（知识理解）** ← Phase 3 CVE-Patch-Invariant 提取 + Paper-to-Research 结构化产出 + 混合检索验证
3. **验收三（范式发现）** ← Phase 3/6 Paradigm Card 证据链 + 事实/推论分离校验 + 可信度状态审计
4. **验收四（知识迁移）** ← Phase 7 本地隔离多框架变体盲测（学习原始漏洞模式 → 在不同框架/路由变体独立发现并验证）
5. **验收五（独立研究）** ← Phase 4 面对陌生授权本地应用完成完整 ASM + 假设 + 动态计划 + 受控测试
6. **验收六（独立验证）** ← Phase 4/7 独立 Validator/Oracle 对正样本、负样本与误报样本的区分精度实测
7. **验收七（环境可靠性）** ← Phase 5/8 Environment Health Check 全绿 + Scope Guard 越界拦截实测 + 107+ 既有单测零退化
8. **验收八（持续进化）** ← Phase 7 14 项 Postmortem + 失败案例入库 + 候选审批流 + 版本回归对照无退化证据
