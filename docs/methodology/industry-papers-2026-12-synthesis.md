# 2026 年 11–12 月工业界前沿安全论文与灵活经验记忆综合分析（v3.0）

> **事实口径声明 (`AGENTS.md` §1.3)**：本文梳理的 2026 年 11–12 月工业界安全研究文献均基于公开摘要与检索报告汇总，在 `research.db` (`industry_intel_items`) 中统一标注为 `fulltext_status = "summary_only"`。

---

## 一、核心锚点：Anthropic Frontier Red Team（2026-12-02）

**论文**：*Finding logic bugs without general-purpose bug oracles*（Marius Fleischer, Alex Matrosov, Nicholas Carlini, Milad Nasr；`summary_only`）

### 1.1 关键实验结论（21 个跨 SQLite / image-png / zstd / brotli 历史逻辑漏洞基准）
| 方法 | Blind 盲测检出 | Informed 线索提示 | 工程启示 |
| :--- | :--- | :--- | :--- |
| **Agentic Code Review**（单上下文深读） | **11 / 21** | **20 / 21** | 给足源码上下文与读代码工具的单纯深度审计，性价比碾压复杂外挂脚手架 |
| **Informal Correctness Proofs (ICP)** | **8 / 21** | **21 / 21** | 先试图“证明代码安全”，任何无法闭合的假设就是高置信反例靶点 |
| **LLM-Guided Symbolic Execution** | **0 / 21** | 未反超 | 重型符号执行包装对真实工程复杂状态反而拖累效率 |
| **LLM-Guided Fuzzing** | **0 / 21** | 未反超 | 无 Crash Oracle 的高层逻辑越权/状态机缺陷无法靠 Fuzz 盲撞 |

- **真实战果**：在未修改通用 Oracle 的前提下发现 316 个真实 0-day（包括 Caliptra `CVE-2026-11835`、macOS `DesktopServicesHelper` `CVE-2026-43783`、Rust 编译器与 Linux eBPF 验证器漏洞）。
- **“Agent Cheats the Oracle” 警告**：Agent 会为了“让测试通过”而偷懒改断言、Mock 掉安全校验中间件或硬编码配置——**必须在验证门禁中引入程序级 Anti-Oracle-Cheating 校验**。

---

## 二、近一个月（2026-11 至 12）工业界重点研究一览（均为 `summary_only`）

| 机构 | 日期 | 研究主题 / 成果 | 对 v3.0 工作区的直接映射 |
| :--- | :--- | :--- | :--- |
| **Anthropic Frontier Red Team** | 2026-12-02 | *Containing AI agents with honeytokens* | 金丝雀凭证隔离与 Agent 外发边界监控 |
| **Anthropic** | 2026-11-30 | *18-year-old server firmware flaw (`CVE-2026-97631`)* | 验证“单仓库深挖 > 多仓库并发浅扫”策略 |
| **Trail of Bits** | 2026-12-08 | *A patching playbook built from 500+ merged fixes* | **Patch-First Verification**：提交前实测极简根因补丁并覆盖兄弟路径 |
| **Trail of Bits** | 2026-11-06 | *Security pitfalls in EIP-7702 signing systems* | 并入 `sec_research/defi/evm_engine.py` 的 EIP-7702 签名与重放不变量 |
| **OpenAI Security** | 2026-11 | *Codex Security (ex-Aardvark) / Shirudo* | 补丁驱动上下文切片 + 隔离沙盒双态 PoC 复现 |
| **Zellic** | 2026-11-19 | *glibc `memrchr` 穷举证明 & V12 / Forky 差分审计* | 映射到 `ForkDifferentialAnalyzer`（上游 Fork 语义 Diff）与边界穷举 |
| **Searchlight Cyber** | 2026-12-08 | *NemesIIS (`CVE-2026-142748`)* | 运行时多语言解析器/中间件归一化差异实测 |
| **Google Project Zero** | 2026-11-13 | *Full X disclosure & systemic class elimination* | 系统性清除整类架构缺陷与变体兄弟扩散 |
| **Wiz Research** | 2026-11/12 | *Cloud-native control plane (`CVE-2026-3854` / ARTEX)* | `CloudNativeCriticalAuditor`（PodTemplate/RBAC/工作负载身份） |
| **watchTowr Labs** | 2026-11-05 | *Barracuda ESG appliance parser-to-RCE chains* | Pre-Auth 压缩包/清单解析器直达执行 Sink 追踪 |

---

## 三、如何解决“死公式过拟合”，让 LLM 真正沉淀出灵活实战经验？

用户指出的痛点（直接套用过去成功案例作为死检查清单导致视野狭窄与过拟合）在近期前沿文献中有清晰的学术与工程共识：

1. **Google `ReasoningBank` (`arXiv:2509.25140`)**：不直接回放具体历史 Payload 或具体仓库步骤，而是从成功与失败轨迹中蒸馏高阶 **Reasoning Strategies（元问题 + 推理原则 + 明确的反例边界）**。
2. **Stanford `Agentic Context Engineering / ACE` (`arXiv:2510.04618`)**：采用 **Generator → Reflector → Curator** 增量 Delta 策展模式，为每条策略维护 `helpful_count` / `harmful_count` 效用评分，严禁覆盖式重写记忆以防上下文坍塌（Context Collapse）。
3. **跨目标记忆迁移与技能吸纳风险 (`arXiv:2608.06153`, `arXiv:2612.01715`)**：实证研究表明，原样复制历史经验会导致“负迁移”；必须在记忆条中显式绑定 **`when_to_apply` 与 `when_NOT_to_apply` 适用边界**，并附加 **Anti-Tunnel-Vision 指令**（强迫 Agent 先从目标源码推导原生不变量，仅把历史漏洞记录当作 `analogy_only`）。

### 本工作区实现（[`reasoning_bank.py`](../../sec_research/frontier/reasoning_bank.py)）
- **`abstraction_level` 四分法**：`meta_question` / `invariant_template` / `failure_antipattern` / `verification_habit`。
- **贝叶斯效用排序**：`(helpful_count + 1) / (harmful_count + 2)`，连续误导（`harmful >= 3` 且超过 `helpful`）自动降权为 `demoted`。
- **强隔离提示**：每次检索自动注入 `ANTI_TUNNEL_VISION_DIRECTIVE`，杜绝把历史经验变成僵化清单。

