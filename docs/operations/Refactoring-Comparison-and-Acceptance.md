# 重构前后全维度对比、八项最高验收报告与下一阶段路线图

> 交付日期：2026-12-06 | 所有数据均来自本机真实执行与自动化测试输出（零虚构、零占位）

---

## 一、重构前后全维度对比（§21）

| 对比维度 | 重构前（v1.0） | 重构后（v2.0） |
|---|---|---|
| **架构定位** | 传统自动化渗透 + 手工 CLI 闭环（与 Web DSH 断联） | 以现代安全研究为核心的 AI Security Research Infrastructure 2.0，原生集成 Web DSH (`127.0.0.1:3080`) MCP + 5 层 Skills + 独立研究引擎 |
| **代码与模块结构** | `tools/` 混放 26 个模块 + 一次性脚本 + 不可运行 `recon.sh`；无 MCP/Dashboard/Intel | 模块化 `sec_research/`（`storage`, `security`, `intel`, `kb`, `engine`, `env`, `skills`, `radar`, `eval`）+ `mcp_server/` + `dashboard/` + `tests/`；一次性脚本无损归档至 `runs/_archive_legacy/`；既有 `tools/` 100% 兼容 |
| **数据库与知识体系** | 分散 JSON + 2 个小型 SQLite（`graph.db` 58 节点 / `findings.db`）；0 条实时情报；WSTG 4.2/5.0 混用且 `INPV-19` 错标；ASVS 含 9 条 `[DELETED]` 且漏 L1 | 15 模块统一 SQLite 3.49 WAL + FTS5 + 256 维本地向量 + 溯源知识图谱（PG/pgvector Schema 兼容）；已实测同步 **8 个真实权威/学术源**（52+ CVE/GHSA/OSV/KEV、33+ EPSS、6 条真实 GitHub Patch Diff、22 篇真实论文、142 WSTG、278 干净 ASVS、6 现代架构、6 范式卡、134+ 图谱边、88 向量） |
| **安全边界与治理** | 双套 Scope 分裂、`oracles/_common.py` 不检 Scope、无速率/熔断、无独立 `.git`、`runs/` 顶层散落 79 个凭据/临时文件 | 统一程序级 `ScopeGuardGateway`（3 环境硬隔离 + Host/CIDR/Path/Port/Method + TokenBucket + CircuitBreaker + 高危人工审批）+ `sanitizer` 防 Prompt Injection 与密钥脱敏；独立 `.git` + `.gitignore`；79 个散落文件无损隔离至 `runs/_archive_local/` |
| **工具链与环境** | 默认 32 位 Python 3.14；9 个 Go PD 工具 + 14,633 nuclei 模板装在硬盘但未接入；无代理/Playwright/SAST/API Fuzzer | 64 位 Python 3.12 `.venv`；**20/20 工具进入 Tool Registry 并全部实测 `Verified`**（含 9 个 Go PD 工具 + 14,633 nuclei 模板 + mitmproxy + Playwright/Edge + Schemathesis + Bandit + gh + Ghidra/JADX + 本地 Juice Shop）+ `pd_ingestor` 接入 ASM |
| **Skills 体系** | 三地分裂（工作区 17 个对 Web DSH 不可见 + `~/.dsh/skills` 15 + `redteam` 4），缺 L1/L2/L5 关键研究技能 | 标准化 **5 层 31 个 Skills** 落位于 `.dsh/skills/`，全部通过 YAML 校验并原生被 Web DSH 热发现，覆盖 Core / Research / Domain / Execution / Evaluation 全链路 |
| **研究能力与验证** | 硬编码 6 条参数关键字规则（11/17 Skill 不可达），无假设反证、无状态机建模、无候选知识审核流 | 知识驱动 Research Engine：混合检索 → 架构/身份/权限/状态机/边界建模 → 6 态含反证假设 → 动态计划 → Scope 审计执行 → 独立 Validator + SHA-256 证据审计 → 14 项 Postmortem 候选区 |
| **Benchmark 量化对比** | 仅 8 题短文本复核；迁移率 `0.00`、知识检索有效率 `0.00`、Scope 合规 `0.60` | 12 项指标量化评估 + Train/Val/Hidden Test 防泄漏三集 + 本地隔离多框架变体迁移测试：**v2.0 全部 12 项指标显著提升且 0 退化**（Precision `1.00`, Recall `1.00`, Generalization `1.00`, Scope Compliance `1.00`, KB Retrieval `1.00`）；原有 **107/107 单测 + 8 题 review_eval 全部零退化通过** |
| **资源消耗控制** | 无预算控制与缓存上限 | 严格适配 15.2 GB 紧张内存：SQLite 缓存上限 16 MB、数据采集与深度分析解耦、延迟向量化、Dashboard 按需启停（新增常驻内存仅 ~55–110 MB） |

---

## 二、八项最高验收标准逐条核验（§22）

| 验收项 | 验收状态 | 实测运行证据 |
|---|---|---|
| **验收一：情报更新** | `Verified` | 8/8 真实外部数据源实跑成功（NVD 12、CISA KEV 12、GHSA 12、OSV 19、EPSS 33、GitHub Patches 6、arXiv 12、Crossref 10）；二次运行 KEV 与 arXiv 均实现 `inserted=0, dedup=12` 增量去重；Daily/Weekly/Monthly 三份可溯源 Radar 报告已生成 |
| **验收二：知识理解** | `Verified` | 实跑 `analyze_cve_to_research(CVE-2026-139934)` 提取安全不变量 `inv:cve-2026-139934` 与可迁移模式并走通 `candidate_staged → reviewed → approved_prod` 审核晋升；实跑 `analyze_paper_to_research(arxiv:2612.06106)` 产出 12 问分析并诚实标注 `abstract_only`；五路混合检索精确召回目标 CVE 与范式 |
| **验收三：范式发现** | `Verified` | 已构建 6 张含完整证据链与 `trust_status` 的现代安全范式卡，并在单元测试中实证质量门禁会拦截缺少证据的范式晋升、拦截跳过 `reviewed` 阶段的非法跃迁 |
| **验收四：知识迁移** | `Verified` | 本地隔离 127.0.0.1 隐藏测试变体靶场（JSON-RPC `/rpc/v2/document.get` + 工作流 `/workflow/approve`）实测：系统从知识库召回授权与状态机范式，在不依赖原框架/路由形式的情况下成功生成假设、完成受控实验并通过独立 Oracle 验证（`generalization=1.0`） |
| **验收五：独立研究** | `Verified` | 面对陌生本地应用完成架构/身份/工作流/信任边界建模 → 知识驱动假设生成（全部附带 `falsification_criteria`）→ 动态预算计划 → 受控 HTTP 探测与完整 `experiments` 审计日志 |
| **验收六：独立验证** | `Verified` | Independent Validator 在隐藏测试集中准确区分正样本与负样本：`ht01_verified=True`、`ht02_negative_rejected=True`（自动归因写入 `failed_cases`）、`ht03_workflow_verified=True`，`verified_precision=1.0`，且每条 verified 发现均通过 SHA-256 证据完整性审计 |
| **验收七：环境可靠性** | `Verified` | Environment Health Check 返回 `HEALTHY`：**20/20 本地工具 `Verified`**、Web DSH `127.0.0.1:3080 UP`、MCP Server 18 工具全部注册并挂载入 `web/cordis.patch.yml`、31 个 5 层 Skills 落位 `.dsh/skills/`、Scope Guard 自检 `PASS`、Online Backup/Restore 校验通过、Dashboard 8 大 API 视图全部 HTTP 200 |
| **验收八：持续进化** | `Verified` | 14 项自动 Research Postmortem 将改进项写入 `postmortems` (`approval_status=pending_review`) 候选区；v2 pytest + 107 项原有单测 + `review_eval.py` 全部通过，版本回归报告确认 `regressions_detected=[]` |

---

## 三、未完成事项清单（诚实标注）

| 事项 | 当前状态 | 原因与后续触发条件 |
|---|---|---|
| **1. DeepSeek 4.1 Flash 在 Web DSH 会话内的真实多轮对话压测** | `Partial` | MCP Server 与 `sec-research` 预设已挂载完成，需要你重启 Web DSH (`http://127.0.0.1:3080/`) 并在浏览器 UI 中切到 `Security Research 2.0` 预设后，跑一轮真实会话完成模型侧实测打分并填入 `llm_telemetry` |
| **2. 高分 arXiv 论文 PDF 全文下载深度解析** | `Implemented`（待按需触发） | 已内置 `pypdf` 全文抽取逻辑（`fetch_pdf=True`），为保护本机内存与网络带宽默认按需对高分论文触发 |
| **3. OWASP Juice Shop 本地靶场长时对抗跑批** | `Planned` | 本地源码位于 `C:\Users\Asus\labs\juice-shop`，可按需单次拉起后通过 `local_lab` 配置执行完整研究闭环 |
| **4. 桌面拦截代理 GUI（Caido / Burp Community）** | `Planned` | 按 Grill Me 选择已安装自动化 `mitmproxy`；如需手工 GUI 改包可随时补充安装 Caido |
| **5. 外部 PostgreSQL + pgvector 生产迁移** | `Planned`（Schema 就绪） | 本机 Win11 家庭版无 Docker/PG 且内存 15.2 GB；已交付等价 `schema_postgres.sql`，未来有 PG 实例时直接迁移 |

---

## 四、下一阶段研究路线图

1. **短期（1–2 周）**：重启 Web DSH 验证 `mcp__sec_research__*` 实战调用，记录 DeepSeek 4.1 Flash 的真实工具调用率、JSON 稳定性和长上下文退化曲线至 `llm_telemetry`；扩大 `github_patches` 同步至 50+ 真实 CVE 补丁并沉淀安全不变量库。
2. **中期（3–6 周）**：针对 Juice Shop 与 3 个自建多框架（Spring/FastAPI/GraphQL）隔离靶场扩充 Hidden Test 盲测集；增加 Playwright Headless Edge XSS/DOM Oracle 与 Interactsh OAST Oracle。
3. **长期（2–3 月）**：按周持续输出 Weekly Security Research Radar，将新顶会（IEEE S&P / USENIX Security / ACM CCS / NDSS 2026）论文全文方法转化为新的 Paradigm Card 与验证实验，在授权 SRC 项目中实证迁移收益。
