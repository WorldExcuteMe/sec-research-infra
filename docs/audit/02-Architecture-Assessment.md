# 02 · Architecture Assessment（现有架构与 DSH Harness 深度评估）

> 审计日期：2026-12-06 | 运行基础：Web DeepSeek Harness（`http://127.0.0.1:3080/`，`@deepseek-ai/dsh` `0.2.1-rc.2`）+ DeepSeek 4.1 Flash

---

## 1. DeepSeek Harness (DSH) 实际架构审计

通过只读检查 `C:\Users\Asus\.dsh\`、`C:\Users\Asus\dsh-official\` 及运行端口 `127.0.0.1:3080`（实测 TCP 存活），确认 DSH 当前真实架构如下：

### 1.1 运行机制
- **底座框架**：基于 Cordis 插件容器（`@deepseek-ai/cordis` ~4.0.5）的 Node.js 应用，由 `@deepseek-ai/dsh-base` + `@deepseek-ai/dsh-web-app` 组装，通过 `C:\Users\Asus\.dsh\profiles\web\cordis.patch.yml` 应用用户级补丁。
- **当前模型配置**：
  - `web/cordis.patch.yml`：`provider: deepseek-account`, `model: deepseek-flash`, `reasoningEffort: max`。
  - `desktop/cordis.patch.yml`：同时配置了 `llm-pi-ai` 多模型路由（含 `DeepSeek-V4.1-Flash`，contextWindow `1,048,576`）。
- **当前默认 Preset**：`selectedDefault: redteam`（定义在 `C:\Users\Asus\.dsh\.agent-presets\redteam\agent.cordis.yml`，共 19 个插件，主打“攻防演练红队指挥官 + 5 个子角色 + `dsh-redteam-store` SQLite 资产库 + 右侧栏 UI”）。
- **内置运行时**：`C:\Users\Asus\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\` 自带独立 Node.js、pnpm 及 **64 位 Python 3.12.14（SQLite 3.53.1，支持 FTS5）**。

### 1.2 DSH 原生能力清单（严禁重复造轮子）

| 能力域 | DSH 原生包 | 状态 | 重构复用策略 |
|---|---|---|---|
| Agent Loop / 重试 / 超时 / Token 计量 | `dsh-agent-loop`, `dsh-llm-retry`, `dsh-timeout`, `dsh-token-meter` | 原生可用 | **KEEP & REUSE**：不自建外层 Agent 循环 |
| 上下文压缩与大结果卸载 | `dsh-compaction`, `dsh-compaction-tool-result-pruner`, `dsh-spill-local` | 原生可用 | **KEEP & REUSE**：配合短结构化 MCP 返回值减少膨胀 |
| 会话持久化、检查点与检索 | `dsh-session-persistence-jsonl`, `dsh-session-checkpoint-policy`, `dsh-session-query-sqlite` | 原生可用 | **KEEP & REUSE**：会话状态交 DSH，研究状态持久化入业务 DB |
| 子智能体派发与上下文分叉 | `dsh-subagent`, `dsh-subagent-spawn-in-process`, `dsh-subagent-fork-in-process`, `dsh-tool-subagent` | 原生可用 | **KEEP & REUSE**：仅在需独立上下文（如 Independent Validator）或并行研究时派发 |
| MCP 客户端与资源桥接 | `dsh-mcp-client`, `dsh-mcp-resources` | **原生可用但未配置任何 Server** | **CORE INTEGRATION**：在 `web/cordis.patch.yml` 注册本地 `sec-research` MCP Server，将情报/知识库/研究引擎/Scope Guard 暴露为 `mcp__sec_research__*` |
| 本地 Skill 加载与热监控 | `dsh-skill`, `dsh-skill-filesystem`, `dsh-tool-skill` | **已启用但未发现工作区 `skills/`** | **FIX**：按 DSH 规范放置 `<workspace>/.dsh/skills/<name>/SKILL.md` 并统一 front-matter |
| 工作区指令加载 | `dsh-agent-instructions`（加载 `AGENTS.md` / `CLAUDE.md`） | **已启用但工作区无 `AGENTS.md` 且无 `.git`** | **ADD**：初始化工作区 `.git` + 编写 `AGENTS.md` 规范研究纪律与 MCP 使用 |
| 定时调度与后台作业 | `dsh-schedule`, `dsh-tool-schedule`, `dsh-jobs-local` | 原生可用 | **REUSE**：可辅助触发每日/每周 Research Radar 与增量同步 |
| 人工审批、权限预设与脱敏 | `dsh-user-approval`, `dsh-permission-presets`, `dsh-secret-mask` | 原生可用 | **REUSE + 补强**：高危操作走 DSH 审批 + 程序级 Scope Guard 双保险 |
| 计划模式 / 目标驱动 / 工作流 | `dsh-plan-mode`, `dsh-goal`, `dsh-workflow` | 原生可用 | **REUSE**：承载长周期研究任务 |

---

## 2. 现有工作区与 DSH 之间的五大结构性断裂

### 断裂一：工作区与 Web DSH 完全失联（“两张皮”）
1. **Skill 三地分裂且互不可见**：
   - 工作区 `skills/`（17 个，使用自定义 `id/wstg/asvs/classes/oracle` front-matter，无 `name/description`）：**DSH `dsh-skill-filesystem` 根本不扫描根目录 `skills/`**（只扫描 `.dsh/skills`、`.agents/skills`、`customSkillDirs`、`~/.dsh/skills`）。
   - `~/.dsh/skills/`（15 个，含 `hypothesis-driven-hunting`、`authz-matrix`、`cve-pattern-transfer`、`scope-discipline` 等）：Web DSH 看得到，但工作区 `tools/graph_skills.py` 和 `tools/hypothesis.py` 完全读不到。
   - `~/.dsh/redteam/skills/`（4 个，含内网工具 `fscan`/`gogo`/`suo5` 和 `evidence-discipline`）：偏传统红队内网打点，与现代应用安全研究定位错位。
2. **代码资产未注册到 DSH**：`tools/` 里的 8 件套（ASM/Hypothesis/Findings/Oracle/Evidence/Graph/Review/Report）没有任何 MCP 接口，Web DSH 里的 DeepSeek 4.1 Flash 只能靠盲猜 shell 命令或完全绕过它们。
3. **工具链装在硬盘却在 DSH 里全空**：`C:\Users\Asus\go\bin\` 已装好 9 个 Go 安全工具，`C:\Users\Asus\nuclei-templates` 已有 15,012 条模板，但 `C:\Users\Asus\.dsh\redteam\config.json` 中所有工具路径和 `nucleiTemplatesDir` 全部为空字符串 `""`；系统 PATH 也未加入 `C:\Users\Asus\go\bin`。
4. **DSH 自带知识库为空**：`C:\Users\Asus\.dsh\redteam\knowledge.db` 仅有面向传统 PoC/EXP 的单表 `poc` + `poc_fts`，且**实际记录数为 0**。

### 断裂二：缺少“现代安全情报 + 学术研究 + Patch-to-Research”知识上游
- 现有 `knowledge/` 仅包含静态的 OWASP WSTG 4.2/5.0 与 ASVS 4.0.3 检查项。
- **完全没有**：CVE / NVD / OSV / GHSA / CISA KEV / EPSS 增量同步、学术顶会/期刊/arXiv 论文采集与全文分析、GitHub Commit/Patch Diff 根因提取、安全不变量（Security Invariant）抽象、现代安全范式卡片（Paradigm Card）和知识生命周期审核流。
- 结果：Agent 只能重复教科书式 6 类固定启发式规则，无法吸收 2025–2026 年的新架构漏洞模式与学术研究方法。

### 断裂三：研究引擎仍是规则查表，不是假设驱动的智能研究引擎
- `tools/hypothesis.py` 仅靠参数名关键字（`ID_HINTS`/`URL_HINTS`/`ADMIN_HINTS`）硬编码 6 条规则，11/17 工作区 Skill 根本无法被触发。
- `tools/asm.py` 只能记录 `host/method/path/params`，无法表达**身份模型（OAuth/OIDC/Session/Tenant）、权限矩阵、业务状态机、资源归属关系、代理/CDN/网关拓扑和信任边界**。
- 历史真实项目复盘（`06-方法论/自我检讨-2026-12.md` & `经验总表.md`）证实：11 个真实目标、~1,900 次请求、**0 个可提交漏洞**，核心根因是：无代理/改包闭环、只读不写、缺对象面与准入评估、无业务状态机建模、工具链未打通。

### 断裂四：安全边界与治理存在高危缺口
1. **双套 Scope 系统分裂且未程序化拦截**：`tools/scope_guard.py`（主机级，被 `tools/scope.json` 中 6–7 个路径规则打崩）与 `tools/scope_engine.py`（engagement 级，不强制限速/熔断）互不互通；`oracles/_common.py` 发包**完全不经 Scope Guard**。
2. **DSH Web Profile 存在治理风险**：`~/.dsh/profiles/web/cordis.patch.yml` 加载了第三方 `dsh-purge`（配置了 `hooksDenyBypass: true`），且 `~/.dsh/prompt-inject.md` 存在外部越狱/指令覆盖文本——若直接用于研究模式，可能削弱人工审批与安全边界防护，需要通过专用研究 Preset + 独立程序级 Scope Guard 网关进行硬隔离（不依赖 Prompt 约束）。
3. **无不可信外部输入隔离**：尚未建立针对论文/CVE 描述/网页/GitHub Repo/工具输出的 Prompt Injection 防护与“事实 vs 推论”分离机制。

### 断裂五：评估体系无法衡量真实安全研究能力
- `tools/review_eval.py` 仅测试 8 道短文本裁决题；`深度作战手册.md` 的基线对比表为空。
- 缺少 Training / Validation / Hidden Test 三分离数据集，缺少知识迁移测试（如学完一个授权漏洞后在隔离变体上验证），缺少版本回归对比与失败案例结构化数据库。

---

## 3. DeepSeek 4.1 Flash 模型能力适配评估状态

- **现状**：**尚未在本地完成实测基线（Status: `Planned`）**。当前仅有 DSH 配置文件声明 `model: deepseek-flash`（`reasoningEffort: max`）及 `DeepSeek-V4.1-Flash`（`contextWindow: 1M`）。
- **架构要求（Phase 4/7 必测）**：不得基于宣传指标假设模型能力。将在 Phase 4 与 Phase 7 通过标准化微基准测试实测 DeepSeek 4.1 Flash 的：
  1. MCP 工具调用准确率与参数合规率；
  2. 严格 JSON Schema 输出稳定性；
  3. 论文/Patch 根因分析与安全不变量提取质量；
  4. 陌生应用攻击面建模与假设生成区分度；
  5. 多轮长任务退化与防幻觉表现（基于事实/推论分离）。
- **先验适配原则**：采用“**分阶段结构化微任务 + 混合检索精准注入 Top-K + 严格数据与模型解耦**”策略，禁止向单轮上下文倾倒整批 CVE/论文/全量扫描输出。
