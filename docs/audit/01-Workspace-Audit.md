# 01 · Workspace Audit（工作区全面只读审计报告）

> 审计日期：2026-12-06 | 审计模式：严格只读（未修改任何既有代码、配置或数据库）
> 审计范围：`c:\Users\Asus\CodeBuddy\网站漏洞研究` 及本地 Web DeepSeek Harness（`http://127.0.0.1:3080/`，`C:\Users\Asus\.dsh\`）

---

## 1. 顶层目录与资产盘点

| 路径 | 文件数 | 当前职责 | 实际状态（实测） | 处置标记 |
|---|---:|---|---|---|
| `README.md` | 1 | 工作台总入口与命令速查 | 内容部分漂移（仍声称“Go/扫描器全缺”，与 `02-环境` 矛盾） | `REFACTOR` |
| `00-合规/` | 1 | 授权检查清单与红线规则（`范围纪律与红线.md`） | 已在 v2 修订，口径清晰，但与 `skills/` 存在局部规则冲突 | `KEEP` / `IMPROVE` |
| `01-选项目/` | 2 | 项目筛选打分 + 业务逻辑向目标候选 | 完整文档，缺程序级可达性前置检查联动 | `KEEP` |
| `02-环境/` | 1 | Windows/WSL/Go 工具链实测记录 | 反映 2026-11 状态，缺 Python 32/64 位、DSH、DB、代理/浏览器盘点 | `IMPROVE` |
| `03-打法/` | 3 | 侦察 SOP、漏洞 ROI 优先级、16 关判据速查表 | `侦察SOP.md` 仍按已损坏的 WSL2 编写；`判据速查表.md` 价值高 | `KEEP` / `IMPROVE` |
| `04-报告/` | 4 | EN/CN 报告模板、常见 N/A 规避、`demo-20261205.md` | 模板可用，`report.py` 可生成 demo 报告 | `KEEP` |
| `05-计划/` | 4 | 30-60-90 天计划、四层研究体系、闭环实现说明、三层能力模型 | 存在严重文档漂移（混合 v3 防御复核与 8 件套闭环，6/17 skills 统计不一致） | `IMPROVE` |
| `06-方法论/` | 26 | 深度作战手册、经验总表、自我检讨、误报复盘、CVE 迁移法、RE 路线图、16 关靶场记录、8 题评估集 | 极高价值经验沉淀，但未结构化入库；`cases.json` 仅 8 题文本复核 | `KEEP` / `IMPROVE` |
| `knowledge/` | 861 | `wstg_seed.json`(32)、`wstg_extra.json`(110 stub)、`asvs_seed.json`(25)、`asvs_extra.json`(286)、`graph_seed.json`(58 节点)、`_src/{wstg,asvs}` | 存在 WSTG 4.2/5.0 版本分裂、ID 错标、ASVS 含 `[DELETED]` 且缺 L1、图谱过期 | `REFACTOR` |
| `skills/` | 17 | 17 个原子漏洞 `SKILL.md`（自定义 front-matter） | **对 Web DSH 完全不可见**（路径与 YAML 均不兼容 `dsh-skill-filesystem`） | `REFACTOR` |
| `oracles/` | 10 | `_common.py` + 5 类独立验证脚本（authz/bola/ssrf/xxe/xss）+ 2 个 demo | 协议清晰可单测，但 `_common.http()` **未接 Scope Guard 与限速器** | `IMPROVE` |
| `tools/` | 65 | 26 个 Python 模块、8 个测试文件（107 项单测）、8 个 Node/CDP 脚本、3 个 PS1、1 个 SH、`scope.json`、`SPEC.md` | 核心 8 件套设计干净、107 单测全过；混杂一次性目标脚本（`krisp_battery.py`/`pixiv_battery.py`/`mc_cert*.ps1`） | `KEEP` / `REFACTOR` |
| `runs/` | 940 | `_system/`（SQLite `graph.db` + `engagements/demo/`）、`_data/`、`_screen/`、`evidence-cards/`、`mcsrranked/`、10 个项目目录、**75 个散落顶层文件** | **严重凭据与脚本散落风险**：顶层存在 `cookie.txt`、`vimeo-app.env`、`pixiv-A.txt` 等明文文件名 | `REFACTOR`（隔离归档） |
| `.agent_versions/` | 38 | v1–v3 外部编辑快照（`version_index.json`） | 停留在 v3（2026-12-05 03:06），后续 8 件套未纳入快照 | `KEEP`（历史归档） |
| `repos_deriv/` | 0 | 空目录（已被 `windows-disk-cleaner` 清理） | 残留根目录 `clean-targets.*` 清理元数据 | `REMOVE`（清理残留） |

---

## 2. Git 仓库边界缺陷（P0 发现）

通过 `git status -sb` 实测确认：
- **工作区根目录 `c:\Users\Asus\CodeBuddy\网站漏洞研究` 自身没有 `.git` 目录**。
- Git 向上穿透至用户主目录 `C:\Users\Asus\.git`（`f400cb38 first commit`）。
- 直接后果：
  1. DSH 的 `@deepseek-ai/dsh-agent-instructions` 和 `@deepseek-ai/dsh-skill-filesystem` 均以 `.git` 作为 `projectRootMarkers` 默认值，导致 Web DSH 在本工作区启动时无法准确识别项目根边界。
  2. 工作区内任何 `git` 操作都可能误触主目录文件，且缺少工作区级 `.gitignore` 防护，极易发生 `runs/` 凭据泄露。

---

## 3. 核心代码模块逐一审计（`tools/` 与 `oracles/`）

### 3.1 核心研究闭环模块（107/107 单元测试通过）

| 模块 | 行数 | 依赖 | 实际状态 | 处置标记 | 关键审计结论 |
|---|---:|---|---|---|---|
| `tools/scope_guard.py` | 227 | stdlib | `Tested` | `REFACTOR` | 主机/CIDR 判定严谨（已修复路径规则静默降级），但与 `scope_engine.py` 双轨分裂，且 `tools/scope.json` 中 6–7 个真实项目含路径规则导致直接报错 |
| `tools/scope_engine.py` | 82 | stdlib | `Tested` | `REFACTOR` | 支持 host/path/method/rate 四维判定（deny 优先），但仅支持单 engagement 文件、无 CIDR、无端口限制、**不强制执行限速与熔断** |
| `tools/asm.py` | 101 | stdlib | `Tested` | `IMPROVE` | JSON 合并式 upsert 清晰，缺身份体系/权限矩阵/资源归属/状态机/架构组件/信任边界建模 |
| `tools/asm_collect.py` | 105 | stdlib | `Tested` | `IMPROVE` | 仅解析 `recon.py` 输出，不支持 ProjectDiscovery JSON（subfinder/httpx/katana/nuclei）、OpenAPI、HAR/CDP 流量 |
| `tools/hypothesis.py` | 95 | stdlib | `Tested` | `REFACTOR` | 硬编码 6 条启发式规则（bola/authz/ssrf/xxe/xss/smuggling），**仅触达 6/17 Skills**，无知识库/CVE/论文/范式驱动，无反证条件/6 态生命周期 |
| `tools/findings.py` | 114 | sqlite3 | `Tested` | `IMPROVE` | SQLite 状态机（open→candidate→verified/rejected）+ `transitions` 审计表设计优秀；缺独立归因字段、与 v3 `confirmed/excluded/insufficient/blocked` 体系未统一 |
| `tools/oracle.py` | 54 | stdlib | `Tested` | `IMPROVE` | 子进程隔离协议（`--ctx`/`--out`）+ 强制证据门禁设计优秀；缺 Scope 校验传递、执行日志落库、失败归因写入 |
| `tools/evidence.py` | 47 | stdlib | `Tested` | `KEEP` / `IMPROVE` | 内容寻址 SHA-256 + 篡改检测极佳；需补充身份上下文、状态变化、敏感头脱敏导出支持 |
| `tools/kb.py` | 83 | stdlib | `Tested` | `REPLACE`（升级兼容） | 仅加载静态 JSON；`asvs(level=2)` 漏掉 L1；`skill_wstg()` 用正则硬拆 `---`；无 CVE/论文/Patch/范式/全文与向量检索 |
| `tools/kb_import.py` | 114 | stdlib | `Tested` | `IMPROVE` | 可离线导入 WSTG/ASVS，但未过滤 ASVS `[DELETED]` 条目，且仅生成无判据 stub |
| `tools/graph.py` | 235 | sqlite3 | `Tested` | `REFACTOR` | 轻量图遍历/BFS 路径/gap 检测可用（58 节点/59 边）；需扩展支持 Paper/CVE/Patch/Invariant/Paradigm/Pattern/Method 节点及溯源边 |
| `tools/graph_skills.py` | 79 | stdlib | `Tested` | `REFACTOR` | 手写 YAML 解析器脆弱；仅扫描 `skills/`，忽略 DSH 原生 `.dsh/skills` 与 `~/.dsh/skills` |
| `tools/graph_sync.py` | 85 | stdlib | `Tested` | `IMPROVE` | 幂等回灌与 gap 自动闭合设计好；未同步失败案例、CVE/Patch、候选审批流 |
| `tools/review.py` | 180 | stdlib | `Tested` | `IMPROVE` | C1–C10 复盘 + `actions.json` 结构扎实；需升级至 14 项 Research Postmortem 并对接失败案例库与候选变更审核区 |
| `tools/report.py` | 94 | stdlib | `Tested` | `IMPROVE` | 强门禁（仅收 verified + 哈希校验）；需补齐前置条件、根因分析、影响评估、脱敏导出与 EN/CN 双模板 |
| `tools/taxonomy.py` | 59 | stdlib | `Tested` | `IMPROVE` | 单一分类映射表避免漂移；需扩展至现代 API/IAM/Cloud/Supply-Chain/AI-App 分类体系 |
| `tools/loop.py` | 172 | stdlib | `Tested` | `IMPROVE` | CLI 编排清晰，`demo` 可离线闭环；未暴露为 DSH MCP 工具，Agent 只能靠手工拼命令调用 |
| `tools/review_eval.py` | 119 | stdlib | `Tested` | `KEEP` / `IMPROVE` | 离线裁决盲测评分器严谨；当前仅 8 题，需扩展为多维 Security Research Benchmark |

### 3.2 侦察、协议、浏览器与一次性脚本

| 模块 | 行数 | 依赖 | 实际状态 | 处置标记 | 审计结论 |
|---|---:|---|---|---|---|
| `tools/recon.py` | 428 | stdlib | `Verified`（本地靶场） | `IMPROVE` | 纯标准库 Windows 原生可跑，含 catch-all 假阳性剔除；单线程效率低，未接入 Go PD 工具链 |
| `tools/recon.sh` | 117 | bash/WSL | `Blocked` | `REMOVE` / 归档 | 本机 WSL2 不可启动且无 `bash.exe`，不可运行 |
| `tools/screen.py` | 376 | stdlib | `Implemented` | `IMPROVE` | 公开赏金项目筛选打分，缺可达性/对象面/账号准入前置验证 |
| `tools/preflight.py` | 89 | stdlib | `Partial` | `REPLACE` | 仅检查 PATH 里的 Go 工具和外网出口（未查 `C:\Users\Asus\go\bin`、DB、MCP、DSH、模型、浏览器、Scope Guard） |
| `tools/h2raw.py` / `h2_smuggle.py` | 290 / 107 | `hpack`, `h2` | `Implemented` | `KEEP` | 协议级 HTTP/2 帧测试工具，唯一非标准库依赖；需纳入 Scope Guard 约束 |
| `tools/cdp_*.js` (7) / `ws_probe.js` | 47–93 | Node.js | `Partial` | `REFACTOR` | 面向无头 Edge 的 CDP/WS 探针，硬编码端口与输出路径（如 `runs/mcsrranked/page`），未封装为标准执行器/Oracle |
| `tools/apk_analyze.py` / `pull_apk.ps1` | 95 / 32 | stdlib / adb | `Partial` | `KEEP`（归入扩展工具） | 移动面静态提取脚本，需接入工具注册表 |
| `tools/krisp_battery.py` / `pixiv_battery.py` | 155 / 136 | stdlib | 一次性目标脚本 | `REMOVE`（移至 `runs/` 归档） | 针对特定历史项目的硬编码脚本，不应混在通用 `tools/` 根目录 |
| `tools/mc_cert.ps1` / `mc_cert_multimc.ps1` | 110 / 40 | PowerShell | 一次性目标脚本 | `REMOVE`（移至 `runs/` 归档） | 特定历史项目凭据提取脚本，与通用研究基础设施无关 |
| `oracles/_common.py` + 5 类 Oracle | 31–58 | stdlib | `Tested` | `IMPROVE` | 必须注入 Scope Guard + 令牌桶限速 + 熔断保护 |

---

## 4. 自动化测试基线实测结果

在工作区根目录实际运行：
1. `py -3 -B -m unittest discover -s tools/tests -v`：**107/107 PASS**（耗时 6.004s，含 `test_oracles.py` 2 处 `HTTPError` 未关闭句柄 `ResourceWarning`）。
2. `py -3 -B tools/review_eval.py`：**PASS**（8 题校验通过：`confirmed: 2, excluded: 2, insufficient: 2, blocked: 2`）。

**诚实性注记**：
- 上述 107 项测试仅覆盖现有 8 件套的单测与本地 mock HTTP，**不包含**：实时安全情报采集、学术论文分析、CVE-Patch-Invariant 提取、真实 Web DSH 工具调用、DeepSeek 4.1 Flash 模型实测、真实多角色应用研究或知识迁移盲测。
