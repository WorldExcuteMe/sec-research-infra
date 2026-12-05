# 06 · Refactoring Plan（分阶段重构总计划、模块处置与回滚方案）

> 制定日期：2026-12-06 | 严格遵循 `Spec → Audit → Architecture → Plan → Approval → Implementation → Testing → Integration → Acceptance`

---

## 1. 现有模块处置总表（KEEP / IMPROVE / REFACTOR / REPLACE / REMOVE / ADD）

| 模块 / 路径 | 处置 | 原因与依赖关系 | 迁移方式 | 回滚方案 |
|---|---|---|---|---|
| Web DSH (`@deepseek-ai/dsh-base`, `dsh-web-app`) | `KEEP` | 运行稳定，原生提供 Loop/Compaction/Subagent/MCP/Skill/Schedule/TokenMeter | 仅通过 `web/cordis.patch.yml` 增量挂载 MCP 与 Preset，不改核心包 | 备份 `cordis.patch.yml.bak-<ts>`，一键覆盖还原 |
| `tools/evidence.py`, `tools/review_eval.py`, `tools/h2raw.py`, `00-合规/`, `04-报告/` | `KEEP` / `IMPROVE` | 设计干净、测试通过、经验价值高 | 向后兼容扩展字段（身份上下文/脱敏/多集 Benchmark） | Git 分支回退，保留原 107 项单测全绿 |
| `tools/findings.py`, `tools/oracle.py`, `tools/asm.py`, `tools/asm_collect.py`, `tools/review.py`, `tools/report.py`, `tools/taxonomy.py`, `tools/recon.py`, `tools/screen.py`, `oracles/*` | `IMPROVE` | 核心闭环骨架优秀，但缺现代架构建模、PD JSON 接入、Scope 强制网关与失败案例归因 | 保持既有函数/CLI 兼容接口，将内部存储接入统一 `sec_research` 引擎 | 保留原 `tools/` 入口兼容层，可按模块回退 |
| `tools/scope_guard.py` + `tools/scope_engine.py` | `REFACTOR` | 双套系统分裂、路径规则冲突、限速/熔断未执行 | 统一到 `sec_research/scope_guard.py`（支持 Host/CIDR/Path/Port/Method/TokenBucket/CircuitBreaker/三环境隔离），旧 CLI 作为薄封装保留兼容 | 保留原 `tools/scope_guard.py` / `scope_engine.py` 单测作为回归护栏 |
| `tools/hypothesis.py`, `tools/graph.py`, `tools/graph_skills.py`, `tools/loop.py` | `REFACTOR` | 硬编码 6 规则、图谱缺现代实体、仅扫描不可见 `skills/` | 升级为知识驱动的 Research Engine，并封装为 MCP 工具；旧 CLI 命令全部保留兼容 | Git 分支回退 + 旧 `graph.db` 迁移前自动快照 |
| `skills/` (17) + `~/.dsh/skills/` (15) | `REFACTOR` | 三地分裂、工作区 skills 对 DSH 不可见、缺 L1/L2/L5 关键研究技能、存在合规冲突 | 重构为 5 层标准 Skills 存放于 `<workspace>/.dsh/skills/<name>/SKILL.md`（兼容 DSH `name/description` + 研究 `metadata`），保留 `skills/` 同步索引避免破坏现有单测 | 迁移前完整备份旧 `skills/` 与 `~/.dsh/skills/` 清单 |
| `tools/kb.py` + `knowledge/*.json` | `REPLACE`（平滑兼容） | 仅静态 WSTG/ASVS，含版本分裂与错标，无法支撑现代安全情报与混合检索 | 修正 WSTG/ASVS 数据缺陷并导入新 `security_intelligence/` 数据库；保留 `tools/kb.py` 兼容接口 | 原 `knowledge/*.json` 只读保留为种子备份 |
| `tools/preflight.py` | `REPLACE` | 检查项过少、未识别 `C:\Users\Asus\go\bin`、DB、MCP、DSH、Scope Guard | 升级为完整 `Environment Health Check`（输出 JSON + Markdown 报告） | 保留 `tools/preflight.py` 转发调用 |
| `tools/krisp_battery.py`, `pixiv_battery.py`, `mc_cert*.ps1`, `recon.sh`, `clean-targets.*` | `REMOVE`（归档而非销毁） | 一次性目标脚本/不可运行脚本/清理残留污染通用目录 | 移动至 `runs/_archive_legacy/`（永不直接物理删除有历史价值文件），仅清理空残留锁文件 | 从 `runs/_archive_legacy/` 原样移回即可 |
| `sec_research/` + `security_intelligence/` + `mcp_server/` + `dashboard/` + `benchmarks/` + `AGENTS.md` | `ADD` | 支撑 AI Security Research Infrastructure 2.0 七大子系统与 Web DSH 原生集成 | 按 Phase 2–8 分阶段增量建设，每阶段独立测试与验收 | 独立新目录与新数据库文件，零破坏既有资产 |

---

## 2. 分阶段实施路线与独立验收门禁（Phase 0 → Phase 8）

| 阶段 | 核心交付内容 | 优先级 | 独立验收标准（必须实跑取证） |
|---|---|---|---|
| **Phase 0（当前已完成）** | 6 份只读审计报告（`01`–`06`） | P0 | 107/107 既有单测基线实测 + 本地硬件/DSH/工具实测记录 |
| **Phase 1（当前已完成待审批）** | 完整技术架构、数据库 ERD、数据流、Agent 工作流、安全边界、ADR、资源估算、验收标准 | P0 | 通过 Grill Me 消除所有硬约束不确定性，获得用户确认后启动实施 |
| **Phase 2: Security Intelligence Center** | 统一 Connector Framework；接入 NVD/CVE、OSV、GHSA（经 `gh`）、CISA KEV、EPSS、arXiv（cs.CR/SE/PL/AI/NI/DC）、顶会论文索引（S&P/USENIX/CCS/NDSS/ICSE/FSE/WWW 等 CCF/CORE 元数据）、GitHub Security Commit/Patch 采集；支持增量同步、断点续传、去重、失败重试、告警、源质量等级 | P0 | 实跑增量同步拿到真实最新 CVE/OSV/GHSA/KEV/EPSS/arXiv/Patch 记录；重复执行证明去重与断点续传有效；模拟失败验证恢复机制 |
| **Phase 3: Research Knowledge Base** | 15 模块统一数据库 Schema；修正并导入 WSTG/ASVS；构建精确+SQL+FTS5+向量+图谱五路混合检索；实现 CVE-to-Research、Patch Intelligence（Security Invariant 提取）、Paper-to-Research（区分全文 vs Abstract-only）、Paradigm Card（含可信度状态与事实/推论分离）、13 步 Knowledge Lifecycle 候选审批流 | P0 / P1 | 针对真实现代漏洞与论文跑通完整入库、混合检索、知识图谱关联与候选审核晋升；验证冲突来源保留不被盲目覆盖 |
| **Phase 4: Research Engine & DSH Integration** | 构建 `sec-research` MCP Server 接入 Web DSH (`127.0.0.1:3080`)；编写工作区 `AGENTS.md` 与 `sec-research` DSH Preset；重构 5 层 Skills 到 `.dsh/skills/`；实现 Application Analyst（含身份/权限/状态机/边界模型）、知识驱动 Hypothesis Researcher（6 态+反证）、Research Planner、Controlled Executor（全审计日志）、Independent Validator（隔离校验）、Evidence Auditor；完成 DeepSeek 4.1 Flash 能力实测与 Prompt/粒度适配 | P0 / P1 | 端到端跑通“情报/知识检索 → 攻击面建模 → 假设生成 → 受控实验 → 独立验证 → 证据审计 → 报告”完整闭环；验证 Web DSH 可直接调用 `mcp__sec_research__*` 与 5 层 Skills |
| **Phase 5: Local Execution Environment** | 64 位 Python `.venv`；Tool Registry（纳入 Go PD 全家桶 9 工具 + 15,012 nuclei 模板 + Edge/Playwright + mitmproxy + Semgrep + Schemathesis + h2raw + Git Patch 工具）；统一程序级 Scope Guard（Host/CIDR/Path/Port/Method/TokenBucket/熔断/三环境隔离）；Environment Health Check；回填 DSH 工具路径；修复 `oracles/_common.py` 强制过 Scope Guard 并新增浏览器/OAST/并发/状态机 Oracle | P1 | 每个注册工具实跑最小健康测试（含 DSH/Python 调用并解析结果）；验证未授权目标被 Scope Guard 拦截（退出码 2） |
| **Phase 6: Research Radar** | 每日情报简报、Weekly Security Research Radar（10 项必答）、Monthly Modern Security Paradigm Report（7 项必答）、新范式候选排序、全结论强制附来源与证据链接 | P1 / P2 | 基于真实同步数据库生成三类可溯源报告（含真实 CVE/KEV/arXiv/Patch 引用与 Abstract-only 标注），严禁空泛新闻摘要 |
| **Phase 7: Benchmark & Evolution** | Training / Validation / Hidden Test 三集分离（防泄漏）；12 项核心指标统计；基于本地隔离靶场（含 Juice Shop + 自建多框架授权/状态机变体）实现知识迁移盲测；独立 `failed_cases` 归因库（11 类归因）；14 项自动 Research Postmortem + 候选变更审核区；版本回归对照脚本 | P1 | 量化输出重构前后对比（含 107+ 既有单测 + 扩展裁决盲测 + 变体迁移测试 + 版本回归报告） |
| **Phase 8: Full Integration & Research Dashboard** | 轻量级本地 Research Dashboard（FastAPI + 静态 HTML，8 大视图：Overview/Intelligence/Academic/Paradigm Radar/Knowledge Base/Research Workspace/Evaluation/Environment）；8 项最高验收标准全链路贯通验证；备份与恢复方案；部署文档、运维文档、重构前后总对比报告、未完成事项与下一阶段路线图 | P1 / P2 | Dashboard 实测可访问且数据实时来自真实 DB；通过全部 8 项最高验收标准并留存真实运行证据 |

---

## 3. 风险控制与停线机制

1. **零破坏原则**：重构全程保持既有 `tools/tests/`（107 项单测）与 `tools/review_eval.py` 100% 通过，任何接口升级提供向后兼容包装。
2. **内存安全红线**：本机总 RAM 15.2 GB，严禁启动常驻高内存守护进程；数据同步与 LLM 深度分析严格解耦（先入库原始记录，按优先级分批/按需深度研究与延迟向量化）。
3. **安全边界红线**：禁止任何未经人工审批对真实外部授权目标执行破坏性/越界/高并发测试；所有自动测试与验证均在 Local Lab / Training Lab 隔离环境执行；所有外部资料（论文/CVE/网页/工具输出）标记为不可信数据，严禁获得 Harness 工具执行权限。
4. **不可抗力升级机制**：任何涉及系统级安装（如 PostgreSQL/代理工具）、DSH 全局配置文件修改（`~/.dsh/profiles/web/cordis.patch.yml`）或外部 API 限流/凭据缺口，统一通过 **Grill Me** 向用户确认后再执行。
