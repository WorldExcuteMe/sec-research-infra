# 04 · Technical Debt（技术债务与缺陷清单）

> 审计日期：2026-12-06 | 按任务书第二十三部分标准分级：`P0`（阻断推进）/ `P1`（直接影响研究能力）/ `P2`（效率与可维护性）/ `P3`（长期能力扩展）

---

## P0 · 不解决就无法推进的基础问题

| ID | 问题 | 实测证据 | 影响 | 建议解法 |
|---|---|---|---|---|
| **TD-01** | **工作区无独立 `.git` 且根目录 `runs/` 存在明文凭据散落** | `git status` 穿透至 `C:\Users\Asus\.git`；`runs/` 顶层散落 75 个文件含 `cookie.txt`、`vimeo-app.env`、`pixiv-A.txt`、`secrets.mjs` | DSH 无法准确识别项目根；极易发生凭据误提交或误泄露 | 在工作区初始化 `.git` + 严格 `.gitignore`；将 `runs/` 散落凭据隔离至本地归档目录（不删除、不入库） |
| **TD-02** | **工作区与 Web DSH (`127.0.0.1:3080`) 完全断联** | 工作区无 `AGENTS.md`；`skills/` 不在 DSH 扫描路径（`.dsh/skills`）；无 MCP Server 接入 `~/.dsh/profiles/web/cordis.patch.yml` | Web DSH 中的 DeepSeek 4.1 Flash 无法自动发现本地 Skills、知识库、Scope Guard 与研究引擎 | 构建本地 `sec-research` MCP Server（stdio/HTTP），注册到 Web DSH；建立 `.dsh/skills/` 与 `AGENTS.md` |
| **TD-03** | **双套 Scope 系统分裂且执行层未强制拦截** | `tools/scope_guard.py`（主机级，在 `tools/scope.json` 6–7 个含路径项目上报错）与 `tools/scope_engine.py`（engagement 级，不强制限速/熔断）分离；`oracles/_common.py` 发包完全不校验 Scope | 存在越界主动发包、触碰禁止资产、超速触发封号的高危合规风险 | 合并为统一程序级 **Scope Guard Gateway**（支持 Host/CIDR/Path/Port/Method/Token-Bucket RPS/5xx 熔断/三环境硬隔离），所有网络执行器强制经过网关 |
| **TD-04** | **Python 默认运行时为 32 位 3.14，且本机无 Docker/WSL2/PostgreSQL、可用内存紧张** | `py -3` 指向 `Python314-32`（32-bit）；Windows 11 家庭版 `HypervisorPresent=False`；总内存 15.2 GB，实测剩余仅 0.7 GB；无 PostgreSQL/Docker | 直接照搬重型 PostgreSQL+Docker+本地大模型嵌入方案会导致 OOM 或安装失败；32 位 Python 3.14 缺现代扩展轮子 | 采用 64 位 Python 3.12（`py -3.12` 或 DSH 内置 Python 3.12.14）独立 `.venv`；主库采用高可靠轻量化 SQLite 3.53 (WAL + FTS5 + 混合向量索引) 并保持 PostgreSQL/pgvector Schema 兼容 |
| **TD-05** | **DSH Web Profile 安全治理冲突** | `web/cordis.patch.yml` 启用了 `dsh-purge`（`hooksDenyBypass: true`），且 `~/.dsh/prompt-inject.md` 含绕过指令；默认预设为 `redteam`（无范围硬锁） | 安全研究必须做到程序级强制边界与外部输入防 Prompt Injection，不能依赖 Prompt 软约束 | 建立独立 `sec-research` 预设/工作流，程序级 Scope Guard 与人工审批门禁与 Prompt 完全解耦；对所有外部采集文本实施不可信数据沙箱隔离 |

---

## P1 · 直接影响核心安全研究能力的问题

| ID | 问题 | 实测证据 | 影响 | 建议解法 |
|---|---|---|---|---|
| **TD-06** | **现代安全情报与学术研究上游完全缺失** | 无 CVE/NVD/OSV/GHSA/KEV/EPSS 采集器；无顶会/期刊/arXiv 论文流水线；无 Patch Diff 采集器；DSH `redteam/knowledge.db` 为 0 行 | Agent 无法学习最新 CVE 根因、补丁安全不变量与学术新范式 | Phase 2 构建统一 Connector Framework（断点/重试/去重/质量等级/增量同步） |
| **TD-07** | **知识库版本分裂、错误映射与无生命周期审核** | `wstg_seed.json`(4.2 `INPV`，`INPV-19` 错标 SSTI) vs `wstg_extra.json`(5.0 `INJT`，110 条空 stub)；`asvs_extra.json` 含 9 条 `[DELETED]` 且 `kb.asvs(2)` 误滤 L1；`graph_seed.json` 仅含 6/17 skills；无候选区/审核流 | 虚高“32/32 覆盖率”掩盖 SSTI 空白；错误或未经审核的模型推测会直接污染正式知识库 | Phase 3 建立 15 模块统一 Research Knowledge Base、混合检索（精确/SQL/FTS5/向量/图谱）与严格 13 步 Knowledge Lifecycle |
| **TD-08** | **假设引擎硬编码 6 规则，11/17 Skills 不可达** | `tools/hypothesis.py` 仅靠关键字匹配 6 类漏洞；无架构/身份/权限/状态机建模；无反证条件与 6 态生命周期 | 无法针对现代 API/多租户/OAuth/微服/业务逻辑生成高质量假设 | Phase 4 重构为知识驱动的 Research Engine（Application Analyst → Hypothesis Researcher → Planner → Controlled Executor → Independent Validator → Evidence Auditor） |
| **TD-09** | **Skills 三地重复冲突，且缺乏 L1/L2/L5 关键技能** | 工作区 17 + `~/.dsh/skills` 15 + `~/.dsh/redteam/skills` 4 = 36 个；`authz-bola`/`sqli` 与 `00-合规` 存在旧口径冲突；`graph_skills.py` 手写 YAML 解析器易崩 | Agent 技能触发混乱，核心研究技能（Paper/Patch/Paradigm/RCA/Eval）空白 | 重构为 5 层标准化 Skills 体系，使用标准 YAML front-matter，统一存放于工作区 `.dsh/skills/` 并同步图谱 |
| **TD-10** | **核心安全工具装在硬盘却未接入，缺代理与动态验证能力** | `C:\Users\Asus\go\bin\` 9 工具 + 15,012 nuclei 模板未入 PATH、未配入 DSH、未接 `asm_collect`；缺拦截代理（Burp/Caido/mitmproxy）、SAST（Semgrep）、API Fuzzer（Schemathesis）与浏览器/OAST/并发 Oracle | 历史 11 个真实目标 0 漏洞的直接工程原因（只读不写、无法改包、无法 OAST/浏览器验证） | Phase 5 统一 Tool Registry + PD JSON 接入 ASM + mitmproxy/Playwright(Edge)/Semgrep/Schemathesis + 扩展 Oracle 家族 |
| **TD-11** | **缺少真实安全研究 Benchmark 与 DeepSeek 4.1 Flash 实测基线** | `cases.json` 仅 8 题短文本复核；`深度作战手册.md` 基线表为空；无 Training/Val/Hidden Test 与知识迁移盲测 | 无法证明架构、Prompt、Skill、知识库更新是否真正提升研究能力或造成回归退化 | Phase 7 构建三集分离 Benchmark + 本地靶场/变体迁移测试 + 版本回归对比 + 失败案例归因库 |

---

## P2 · 效率与可维护性问题

| ID | 问题 | 实测证据 | 建议解法 |
|---|---|---|---|
| **TD-12** | **双套工作流与状态机并存（v3 防御复核 vs 8 件套闭环）** | `confirmed/excluded/insufficient/blocked` 与 `open/candidate/verified/rejected` 未映射 | 统一状态机：假设 6 态（`Proposed/Investigating/Supported/Rejected/Inconclusive/Verified`）与裁决/项目准入状态清晰映射 |
| **TD-13** | **通用 `tools/` 混杂一次性目标脚本与不可运行脚本** | `krisp_battery.py`、`pixiv_battery.py`、`mc_cert*.ps1`、`recon.sh`（依赖已损坏 WSL2）、硬编码端口路径的 `cdp_*.js` | 一次性脚本迁移归档至 `runs/_archive_scripts/`；`cdp_*.js` 重构为参数化浏览器工具/Oracle |
| **TD-14** | **文档严重漂移与自相矛盾** | `README.md` 称“Go/扫描器全缺”；`研究闭环-实现说明.md` 同页写“6 skills/31 checks”与“17 skills/32 checks”；`经验总表.md` 称 12 张证据卡实存 6 张；`侦察SOP.md` 写 `/mnt/c/` | 建立由代码/DB 自动生成的 Health/Coverage 摘要，统一文档单一事实源 |
| **TD-15** | **测试存在资源句柄告警与缺集成测试** | `test_oracles.py` 出现 2 处 `ResourceWarning`（`HTTPError` 未关闭）；缺端到端 MCP/Sync/KB/Radar 集成测试 | 修复句柄关闭，并在每个 Phase 增加独立单元测试 + 真实环境集成验收测试 |

---

## P3 · 长期研究能力扩展

| ID | 问题 | 建议解法 |
|---|---|---|
| **TD-16** | **缺少 Research Radar 与轻量管理 Dashboard** | Phase 6 实现每日/每周/每月可溯源趋势雷达；Phase 8 提供轻量本地 FastAPI + 静态 HTML Research Dashboard（8 视图，零重型前端构建负担） |
| **TD-17** | **缺少本地化多框架隔离靶场（变体迁移测试）** | 利用已有 `C:\Users\Asus\labs\juice-shop` + 新增多框架轻量隔离靶场（Python FastAPI / Node Express 授权与状态机变体）用于隐藏测试集 |
| **TD-18** | **缺少自动化备份、版本迁移与 Token/成本预算治理** | 建立 SQLite 在线备份脚本、Schema 迁移版本号与 LLM 调用 Token/成本/耗时/重试观测表 |
