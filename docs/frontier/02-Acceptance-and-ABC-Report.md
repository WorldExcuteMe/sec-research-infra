# Research Frontier Engine 1.0 · 模块状态、A/B/C 对照实验与十项验收报告

> 交付日期：2026-12-06 | 运行基线：`sec-research-infra` (Infrastructure 2.0 + Frontier Engine 1.0)
> 状态标注严格遵循规范：`Implemented` / `Tested` / `Verified` / `Partial` / `Blocked`

---

## 一、十二大核心模块状态清单（§22）

| 模块 | 实现文件 | 数据库表 | MCP 工具 | 实测状态 |
|---|---|---|---|---|
| 1. **Prior Art Mapper** | `sec_research/frontier/prior_art.py` | `prior_art_maps` | `frontier_prior_art_map` | `Verified` |
| 2. **Contradiction Miner** | `sec_research/frontier/contradiction.py` | `research_contradictions` | `frontier_mine_contradictions` | `Verified` |
| 3. **Cross-domain Synthesizer** | `sec_research/frontier/synthesizer.py` | `cross_domain_syntheses` | `frontier_run_discovery` | `Verified`（含反关键词拼接门禁） |
| 4. **Counterfactual Research Engine** | `sec_research/frontier/counterfactual.py` | `counterfactual_analyses` | `frontier_run_discovery` | `Verified`（8 模板全实现） |
| 5. **Security Invariant Miner** | `sec_research/frontier/invariant_miner.py` | 复用 `security_invariants` | `frontier_scan_oss_repo` | `Verified`（支持 Patch/标准/OSS 源码跨路由扫描） |
| 6. **Novelty Search & QD Archive** | `sec_research/frontier/novelty.py` | `novelty_archive` | `frontier_run_discovery` | `Verified`（10 维 Descriptor + 40/40/20 + Niche 保留） |
| 7. **Negative Knowledge Engine** | `sec_research/frontier/negative_kb.py` | `negative_knowledge` | `frontier_check_negative_kb` | `Verified`（10 类负知识 + 跨架构条件重激活） |
| 8. **Research Gap Evaluator (Pareto)** | `sec_research/frontier/gap_evaluator.py` | `research_gap_cards` | `frontier_run_discovery` | `Verified`（10 维指标 + 真 Pareto Frontier） |
| 9. **Patch Lineage Analyzer** | `sec_research/frontier/patch_lineage.py` | `patch_lineages` | `frontier_run_discovery` | `Verified`（跨项目补丁家族 + 不完整修复信号） |
| 10. **Differential Research Engine** | `sec_research/frontier/differential.py` | 复用 `experiments` | 集成入 Engine & ABC | `Verified`（语义权限/归属/状态差异判定） |
| 11. **Non-Security & SE Evolution** | `sec_research/frontier/non_sec_intel.py` | `non_security_knowledge` | `frontier_ingest_github_evolution` | `Verified`（5 权威协议/系统标准 + GitHub Commit 接入） |
| 12. **Frontier Hypothesis / Experiment / Postmortem / ABC** | `sec_research/frontier/{hypothesis_engine,experiment_designer,postmortem,abc_benchmark}.py` | `experiment_designs`, `abc_benchmark_runs`, 复用 `postmortems` | `frontier_design_experiment`, `frontier_abc_benchmark`, `frontier_postmortem` | `Verified` |

---

## 二、A/B/C 控制变量对照实验实测结果（`abc-9af7b571`, 2 Rounds, 127.0.0.1 隐藏多场景靶场）

相同目标、相同 Scope Guard、相同 Independent Validator、冻结知识库版本下的 12 项量化指标实测对比：

| 评价指标（§18.3） | Agent A (Baseline) | Agent B (Knowledge-enhanced) | Agent C (Frontier-enhanced) | Frontier 相对 Baseline 提升 |
|---|---:|---:|---:|---:|
| 1. Research Direction Diversity | `0.250` | `0.333` | **`1.000`** | `+0.750` |
| 2. Prior Art Duplication Rate (越低越好) | `0.500` | `0.333` | **`0.000`** | `-0.500`（负知识成功抑制重复） |
| 3. Novel Hypothesis Count | `0` | `1` | **`3`** | `+3` |
| 4. Supported Hypothesis Rate | `0.250` | `0.333` | **`0.800`** | `+0.550` |
| 5. Falsification Rate（安全负样本 S5 拒真率） | `0.500` | `0.333` | `0.200`（首轮证伪后次轮免重复） | 0 误报 |
| 6. Verified Finding Count | `1` (`S1`) | `2` (`S1, S2`) | **`4` (`S1, S2, S3, S4`)** | `+3` |
| 7. Unique Verified Finding Count | `0` | `1` (`S2`) | **`2` (`S3, S4`)** | `+2`（跨领域+反事实独有发现） |
| 8. Generalization | `0.250` | `0.500` | **`1.000`** | `+0.750` |
| 9. Evidence Quality (SHA-256 完整率) | `1.000` | `1.000` | **`1.000`** | 保持 100% |
| 10. Research Efficiency (Verified/Req) | `0.250` | `0.250` | **`0.800`** | `+0.550` |
| 11. Token Consumption | `8,400` | `12,800` | `9,800` | 远低于按发现量折算成本 |
| 12. Cost per Verified Finding (越低越好) | `8,400.0` | `6,400.0` | **`2,450.0`** | **`-5,950.0` (-70.8%)** |

> **诚实局限说明**：上述 A/B/C 实验基于本地隔离确定性隐藏多场景靶场执行，用于可复现量化验证框架本身的检索、负知识抑制、跨领域综合与实验验证机制增益；在真实大规模 GitHub OSS 项目与复杂授权 SRC 目标上的长期收益，仍需通过 Web DSH 实战会话持续记录 `llm_telemetry` 与独立人工复核进一步积累样本。

---

## 三、十项最终验收标准核验（§23）

| 验收标准 | 状态 | 实测证据 |
|---|---|---|
| 1. **研究边界理解** | `Verified` | `PriorArtMapper` 产出 `pam:08f51c3c33`（覆盖/未覆盖条件、工具、威胁模型、局限，空白严格标注 `Potential Research Gap`） |
| 2. **矛盾发现** | `Verified` | `ContradictionMiner` 从真实入库 KEV/补丁/论文中挖掘 6 条含证据与反证条件的假设冲突（如 `arch:identity_federation vs CVE-2026-139934`） |
| 3. **跨领域组合** | `Verified` | `CrossDomainSynthesizer` 产出 7 条 6 方法跨领域综合，单测实证 `Anti-keyword-stitching` 门禁直接拦截浅层关键词拼接 |
| 4. **反事实推理** | `Verified` | `CounterfactualResearchEngine` 8 模板全落地并写入 `counterfactual_analyses`，每条强制携带 `counter_evidence` 与 `validation_method` |
| 5. **新颖性评价** | `Verified` | `NoveltySearchEngine` 10 维结构化去重 + 40/40/20 组合 + `ResearchGapEvaluator` 真 Pareto Frontier（9 候选中筛出 5 条非支配前沿） |
| 6. **负知识利用** | `Verified` | `NegativeKnowledgeEngine` 单测实证同架构抑制重复（`suppressed=True`）且换新架构自动重激活（`reactivated_under_new_architecture`）；A/B/C 实验第 2 轮重复率降至 `0.0` |
| 7. **实验验证** | `Verified` | `ExperimentDesigner` 生成 13 要素受控实验，在本地隔离靶场验证 `S3`（跨租户 Header 信任漂移）与 `S4`（异步撤销后执行）并产出 SHA-256 证据 |
| 8. **独立判断** | `Verified` | Independent Validator 成功拒绝安全负样本 `S5`（`/api/v2/safe_doc` 返回 403），`record_independent_outcome(verified=False)` 自动沉淀至 `negative_knowledge` |
| 9. **能力提升** | `Verified` | A/B/C 控制变量实测 Agent C 在多样性（`1.0` vs `0.25`）、独有验证发现（`S3, S4`）与单洞成本（`-70.8%`）三项均显著领先 |
| 10. **持续进化** | `Verified` | `run_frontier_postmortem` 产出 14 项前沿复盘进入 `pending_review` 候选区；全套 **11 项 v2/Frontier pytest + 107 项原有单测 + 8 项 review_eval 全部通过** |

---

## 四、已知局限与后续路线图

1. **局限**：
   - 本地 `scan_oss_source_inconsistency` 当前为轻量 Python 装饰器/窗口静态启发式扫描，复杂跨文件中间件仍需结合调用链/AST 或 Semgrep 深化；
   - 外部全球 Prior Art 核验受限于本地库快照规模，进入公开披露前仍需配合在线论文/CVE/GitHub 搜索复核。
2. **后续路线图**：
   - 使用 [DeepSeek-Launch-Prompt.md](DeepSeek-Launch-Prompt.md) 在 Web DSH `Standard` 模式中选取 2–3 个高星 GitHub 开源项目（如 Python/Go/TypeScript Web 框架或 MCP 生态项目），运行完整「补丁谱系 → 不变量扫描 → 本地构建隔离验证 → 负责任披露」实战闭环；
   - 将实战中真实发现与证伪记录持续沉淀进 `negative_knowledge` 与 `novelty_archive`，按季度复跑 A/B/C 基准追踪长期演进曲线。
