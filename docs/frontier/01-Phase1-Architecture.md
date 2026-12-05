# Phase 1 · Research Frontier Engine 1.0 增量架构设计

> 版本：1.0 | 集成基线：AI Security Research Infrastructure 2.0 | 原则：Exploitation + Exploration 双轨协同、独立验证、零虚假完成

---

## 1. 增量架构图（无缝嵌入 Infrastructure 2.0）

```mermaid
flowchart TB
    subgraph EXISTING["AI Security Research Infrastructure 2.0 (原样复用)"]
        INTEL["Security Intelligence Center (8 源 + 新增非安全/SE 演化源)"]
        KB["Research Knowledge Base (SQLite WAL + FTS5 + 向量 + 溯源图谱 + 候选审批)"]
        RE["Research Engine (ASM · ScopeGuard · ControlledExecutor · IndependentValidator · EvidenceAuditor)"]
        MCP["Web DSH Native MCP Server (mcp__sec_research__*)"]
        DASH["Lightweight Research Dashboard (新增 Frontier Lab 视图)"]
    end

    subgraph FRONTIER["Research Frontier Engine 1.0 (sec_research/frontier/)"]
        PA["1. Prior Art Mapper (研究边界绘制)"]
        CM["2. Contradiction Miner (8 类假设冲突挖掘)"]
        CS["3. Cross-domain Synthesizer (6 法跨领域组合 · 反关键词拼接)"]
        CF["4. Counterfactual Engine (8 模板反事实假设挑战)"]
        IM["5. Security Invariant Miner (7 类不变量 · 源码/测试/Patch/Schema)"]
        PL["6. Patch Lineage Analyzer (跨项目/跨版本修复演进与不完整修复)"]
        DR["7. Differential Research Engine (语义/角色/版本/状态行为对比)"]
        NK["8. Negative Knowledge Engine (10 类负知识 · 条件化激活)"]
        NS["9. Novelty Search & QD Archive (10 维 Descriptor · 40/40/20 预算)"]
        RG["10. Research Gap Evaluator (10 维指标 · Pareto Frontier)"]
        FH["11. Frontier Hypothesis Engine (7 类别多样化非显而易见假设)"]
        ED["12. Experiment Designer (13 要素受控实验设计与独立验证回灌)"]
    end

    INTEL --> KB
    KB --> PA --> CM
    KB --> IM --> PL
    PA --> CS
    PA --> CF
    CM --> FH
    CS --> FH
    CF --> FH
    IM --> FH
    PL --> FH
    DR --> FH
    NK -.->|"查重 / 降权 / 条件重激活"| NS
    FH --> NS --> RG --> ED
    ED -->|"受控执行 & 独立验证"| RE
    RE -->|"Verified 发现"| KB
    RE -->|"Rejected / 证伪 + 适用条件"| NK
    RE -->|"14 项 Frontier Postmortem"| KB
    FRONTIER <--> MCP
    FRONTIER <--> DASH
```

---

## 2. 双目标研究预算与非显而易见发现机制（Exploitation vs Exploration）

| 探索桶 | 初始预算占比 | 假设来源 | 防退化与防空想护栏 |
|---|---:|---|---|
| **Mature Research (Exploitation)** | **40%** | 现有 `ResearchEngine` + 成熟 CVE/WSTG/范式路径 | 保持基础漏洞覆盖不退化 |
| **Adjacent-Domain Exploration** | **40%** | Patch Lineage + Security Invariant 跨组件差异 + Differential Research | 必须提供现有 CVE/Patch/源码证据与反证条件 |
| **High-Novelty Exploration** | **20%** | Prior Art Gap + Contradiction Miner + Cross-domain Synthesis + Counterfactual | 严禁关键词拼接；必须通过 7 项机制解释审查、Pareto Frontier 筛选，并转化为隔离实验验证 |

> **铁律**：高新颖性文本 **≠** 研究成果。只有经 Independent Validator 独立复现并通过 SHA-256 证据审计的结果，才计为 Verified Finding；被证伪的探索假设同样记录实验条件并沉淀至 `negative_knowledge`。

---

## 3. 10 维评价指标与 Pareto Frontier 多目标选择（§12）

不对 10 个指标做简单线性加权，而是计算 **Pareto Frontier（帕累托前沿）**：
- 最大化维度（8 项）：`novelty`, `evidence`, `research_gap`, `falsifiability`, `security_impact`, `testability`, `generalization_potential`, `practical_relevance`
- 最小化维度（2 项）：`cost`, `prior_art_risk`
- 凡不被任何其他候选在所有维度上严格支配的 Research Gap Card 均标记 `is_pareto_optimal = 1`，跨生态位保留高新颖性、高影响、高可验证性与高跨领域候选。

---

## 4. A/B/C 对照实验设计（§18）

| 实验组 | 配置 | 相同控制条件 |
|---|---|---|
| **Agent A (Baseline)** | Infrastructure 2.0 基础规则与传统单域假设 | 同一多场景隔离隐藏测试集（含：经典显式缺陷、跨组件不变量/协议差异缺陷、跨版本/补丁不完整修复缺陷、反事实隐含假设缺陷、负样本安全对照）· 同一 Scope Guard · 可比预算与相同 Independent Validator |
| **Agent B (Knowledge-enhanced)** | A + CVE/Patch 深度分析 + Security Invariant Mining + Patch Lineage | 同上 |
| **Agent C (Frontier-enhanced)** | B + Prior Art Mapping + Contradiction Mining + Cross-domain Synthesis + Counterfactual + Novelty QD + Negative Knowledge + Pareto Gap Evaluation | 同上 |

统计全部 **12 项核心指标**：Direction Diversity、Prior Art Duplication Rate、Novel Hypothesis Count、Supported Rate、Falsification Rate、Verified Finding Count、Unique Verified Finding Count、Generalization、Evidence Quality、Research Efficiency、Token Consumption、Cost per Verified Finding。

---

## 5. 资源预算与 DeepSeek 4.1 Flash 适配

- **新增内存开销**：~10–25 MB（全部模块复用同一个 SQLite WAL 连接与现有 MCP 进程，**0 新增常驻守护进程**）。
- **DeepSeek 4.1 Flash 分阶段调用规范**：通过 MCP 工具将长链路拆为短上下文结构化 JSON 步骤（`frontier_prior_art` → `frontier_contradictions` → `frontier_synthesize` → `frontier_evaluate_gaps` → `frontier_design_experiment`），避免单轮灌入大量文献。
- **扩展目标平台支持（不仅限 H1）**：全面支持 **GitHub 开源项目源码/Commit/PR 审计**（通过 `gh` + Patch Lineage + Invariant Miner + 本地隔离复现）、**协议与标准实现差异分析**（OAuth/OIDC/HTTP/GraphQL/MCP）、**云原生/多租户架构研究**以及 **授权 SRC / Bug Bounty**。
