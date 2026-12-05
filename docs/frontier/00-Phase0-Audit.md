# Phase 0 · Research Frontier Engine 1.0 增量审计报告

> 审计日期：2026-12-06 | 审计模式：只读增量审计 | 审计基线：AI Security Research Infrastructure 2.0 (`sec-research-infra` commit `c912844`)

---

## 一、十项核心根因诊断（为什么现有 Agent 仍会向常见 High 路径收敛？）

| # | 诊断问题 | 现有 v2.0 代码实测证据 | 根因定性 |
|---|---|---|---|
| **1** | 为什么 Agent 总是优先选择常见 High 路线？ | `sec_research/engine/research_engine.py:213-295` 的 `generate_hypotheses()` 按固定静态优先级打分（`bola=92/80`, `authz_bypass=86`, `ssrf=82`, `xss=72`, `business_logic=90`），`build_research_plan()` 仅按 `priority_score DESC` 截断 Top-N | **Reward-only 排序导致策略收敛**：缺乏 Exploration 配额（40/40/20）与 Quality-Diversity 生态位保护 |
| **2** | 是否存在知识检索造成的路径依赖？ | `HybridKnowledgeSearch.hybrid_query()` 仅按 RRF 相似度召回最匹配当前输入关键词的 Top-K（如查 BOLA 永远返回 BOLA 范式与已有 CVE） | **相似检索天然强化局部最优**：没有“已有研究边界绘制”和“跨领域远距离连接”机制 |
| **3** | 是否存在研究策略收敛？ | `generate_hypotheses()` 仅输出 6 类固定安全类别；无 `Research Descriptor`（10 维行为特征）与 Niche 保留 | **缺乏多样性约束与重复惩罚**，长期收敛于高频已知漏洞类别 |
| **4** | 是否缺少研究空白识别？ | `ResearchDB` 有 52 条漏洞、22 篇论文、6 份补丁，但无 `Prior Art Map` 与 `Research Gap Card`，无法回答“什么条件已覆盖、什么条件未覆盖” | **完全缺失（Planned）** |
| **5** | 是否缺少跨领域知识关联？ | `knowledge_relations` 仅记录单域直连边（`CVE->CWE`、`CVE->Patch`、`Paradigm->Arch`），无 Pairwise/Multi-domain 机制交互综合器 | **完全缺失（Planned）** |
| **6** | 是否缺少反事实推理？ | 假设生成仅从正向特征匹配（参数名含 `id`/`url`/`admin`），无“基线安全假设 → 反转假设 → 预期边界破坏 → 反证条件”的 Counterfactual 推理器 | **完全缺失（Planned）** |
| **7** | 是否缺少负知识管理？ | 现有 `failed_cases` 仅记录 11 类失败归因，**但生成新假设时从不回查历史已证伪/已覆盖/无效方向，且无适用条件与重新激活机制** | **Partial → 需升级为 Negative Knowledge Engine** |
| **8** | 是否缺少新颖性评价？ | 无 `Novelty Archive`、无多维结构化去重（对比安全假设/架构/根因/方法而非仅文本相似度）、无 10 维指标与 Pareto Frontier 排序 | **完全缺失（Planned）** |
| **9** | 是否缺少独立实验验证？ | 现有 `validate_candidate_with_oracle` + `ScopeGuardGateway` + `EvidenceAuditor` 已实现独立验证底座，但缺少**13 项科学实验设计（自变量/因变量/控制变量/基线/反证条件）**与实验结果反向更新负知识库闭环 | **Implemented（验证底座已有）+ 缺 Experiment Designer 与负知识回灌** |
| **10** | 是否缺少研究方向多样性管理？ | 无 Exploitation / Exploration 预算切分，无 Quality-Diversity Archive 跨生态位保留 | **完全缺失（Planned）** |

---

## 二、Existing Capability Map（已有能力复用清单 · 严禁重复造轮子）

| 现有模块 | 文件路径 | 实测状态 | Frontier 1.0 复用策略 |
|---|---|---|---|
| **主数据库与迁移器** | `sec_research/storage/db.py` + `001_initial_schema.sql`（29 表 + `kb_fts`） | `Verified` | **直接复用**：仅追加 `002_frontier_engine.sql` 增量表，复用 `kb_fts`、`embeddings`、`knowledge_relations`、`knowledge_revisions` |
| **8 源安全情报中心** | `sec_research/intel/connectors.py` | `Verified` | **直接复用**：新增非安全架构/协议标准/SE 演化来源接入，绝不重建采集框架 |
| **五路混合检索与生命周期** | `sec_research/kb/{hybrid_search,lifecycle,analyzers}.py` | `Verified` | **直接复用**：所有 Frontier 新实体均纳入 `kb_fts`、`embeddings` 与 `candidate_staged` 审核流 |
| **安全不变量表** | `001_initial_schema.sql:security_invariants` | `Verified` | **直接复用与增强**：`Security Invariant Miner` 扩展写入 7 大类不变量（从源码/测试/Patch/OpenAPI/标准提取并做跨组件一致性对比） |
| **研究引擎与独立验证器** | `sec_research/engine/research_engine.py` + `oracles/` | `Verified` | **直接复用**：Frontier 假设与实验设计直接下发至 `ResearchEngine` 执行受控探测、独立 Oracle 验证与 SHA-256 证据审计 |
| **程序级 Scope Guard 与脱敏** | `sec_research/security/{scope_guard,sanitizer}.py` | `Verified` | **强制复用**：所有 Frontier 实验与外部资料解析强制走现有网关与防 Prompt Injection 信封 |
| **Web DSH 原生 MCP & Skills** | `mcp_server/sec_research_mcp.py` + `.dsh/skills/` | `Verified` | **增量扩展**：在现有 MCP Server 中新增 Frontier 工具（`mcp__sec_research__frontier_*`），无需改动 DSH 核心 Harness |
| **Benchmark 与 8 视图 Dashboard** | `sec_research/eval/benchmark.py` + `dashboard/app.py` | `Verified` | **增量扩展**：新增 A/B/C 三组对照基准与 Dashboard 第 9 视图 `Frontier Lab` |

---

## 三、Missing Capability List（Frontier 1.0 净新增 12 大模块）

1. **Prior Art Mapper**（`sec_research/frontier/prior_art.py`）
2. **Contradiction Miner**（`sec_research/frontier/contradiction.py`）
3. **Cross-domain Synthesizer**（`sec_research/frontier/synthesizer.py`）
4. **Counterfactual Research Engine**（`sec_research/frontier/counterfactual.py`）
5. **Security Invariant Miner**（`sec_research/frontier/invariant_miner.py` — 增强复用现有 `security_invariants` 表）
6. **Novelty Search Engine & QD Archive**（`sec_research/frontier/novelty.py`）
7. **Negative Knowledge Engine**（`sec_research/frontier/negative_kb.py`）
8. **Research Gap Evaluator (Pareto Frontier)**（`sec_research/frontier/gap_evaluator.py`）
9. **Patch Lineage Analyzer**（`sec_research/frontier/patch_lineage.py`）
10. **Differential Research Engine**（`sec_research/frontier/differential.py`）
11. **Non-Security Knowledge & SE Evolution Ingestor**（`sec_research/frontier/non_sec_intel.py`）
12. **Frontier Hypothesis Engine + Experiment Designer + Frontier Postmortem + A/B/C Benchmark**（`sec_research/frontier/{hypothesis_engine,experiment_designer,postmortem,abc_benchmark}.py`）

---

## 四、Duplicate Module Analysis & Database Migration Plan

- **去重原则**：
  - 不新建第二套情报采集器、不新建第二套数据库、不新建第二套 MCP Server、不新建第二套 Scope Guard、不新建第二套 Oracle Runner。
  - `security_invariants`、`hypotheses`、`experiments`、`findings`、`evidence_records`、`failed_cases`、`knowledge_relations`、`kb_fts`、`embeddings` 全部原地复用。
- **数据库迁移计划（零破坏增量迁移）**：
  - 新增 `security_intelligence/db/migrations/002_frontier_engine.sql`（11 张净新增表，全部 `CREATE TABLE IF NOT EXISTS`，`ResearchDB.migrate()` 自动按版本号增量应用，0 数据丢失）。
  - 同步提供 PostgreSQL + pgvector 增量 DDL `security_intelligence/db/schema_postgres_frontier.sql`。
  - 迁移前既有 SQLite 在线备份 `research-v2-release.db` 已就绪，可随时回滚。
