# 研究闭环 · 实现说明（八件套）

> 目标：把"知识 → 假设 → 验证 → 证据 → 报告"做成一条**可执行、可审计、可回归**的流水线。
> 现状：8 个组件全部落地，83 个单元测试通过，`py tools/loop.py demo` 可离线跑通整条链路。

---

## 一、闭环

```
 ┌────────────┐   ┌────────────┐   ┌──────────────┐   ┌──────────┐
 │ Scope      │──▶│ ASM        │──▶│ Hypothesis   │──▶│ Skill    │
 │ Engine     │   │ 资产/端点   │   │ 假设+判据     │   │ 打法剧本  │
 └────────────┘   └────────────┘   └──────────────┘   └────┬─────┘
        ▲                                                   │
        │                                                   ▼
 ┌──────┴─────┐   ┌────────────┐   ┌──────────────┐   ┌──────────┐
 │ Evidence   │◀──│ Oracle     │◀──│ Finding DB   │◀──│ 执行     │
 │ 内容寻址    │   │ 独立验证    │   │ 三态状态机    │   │ 手工/工具 │
 └────────────┘   └────────────┘   └──────────────┘   └──────────┘
```

**一条铁律**：`verified` 只能由 Oracle 产出；Oracle 跑不通的一律 `rejected`。

---

## 二、八个组件

### 1. 知识库（WSTG / ASVS）

| 项 | 内容 |
|---|---|
| 文件 | `knowledge/wstg_seed.json`（11 域 / 31 检查项，带完整判据）、`knowledge/wstg_extra.json`（**110 条导入 stub**）、`knowledge/asvs_seed.json`（25 条）、`knowledge/asvs_extra.json`（**286 条 / 14 章，来自 ASVS 4.0.3 官方 JSON**） |
| 加载器 | `tools/kb.py`（种子优先，导入补全） |
| 导入器 | `tools/kb_import.py --wstg-dir`（扫 Markdown 抽编号）/ `--asvs-json`（解析嵌套 schema） |
| 契约 | 每条 WSTG 必须含 `preconditions / request / verdict / false_positive`，缺一即报错；**stub 不进 hypothesis 引擎** |
| 覆盖 | `kb.coverage(kb.skill_wstg())` → seeded 31 / with_skill 9 / gaps 22 / stubs 110 |

### 2. 结构化 Skill

| 项 | 内容 |
|---|---|
| 目录 | `skills/<id>/SKILL.md`，YAML front-matter |
| 字段 | `id / wstg / asvs / classes / oracle / when_to_use / inputs / kill_budget` + 步骤 / 判据 / 证据 / 误报 |
| 现有 | **17 个**：authz-bola、authz-bypass、ssrf、xxe、xss-context、smuggling-cache、csrf、recon-fingerprint、http-config、identity-enum、auth-session、path-traversal、sqli、command-injection、business-logic、client-dom、crypto-transport |
| 覆盖 | WSTG **32/32**（`kb.coverage(kb.skill_wstg())` → gaps 0） |
| 契约 | 一个 Skill 必须绑定 ≥1 个 WSTG 检查项；必须有判据与误报陷阱；`classes` 用于回灌图谱 |

### 3. Attack Surface Model（ASM）

| 项 | 内容 |
|---|---|
| 实现 | `tools/asm.py`；存储 `runs/_system/engagements/<eng>/asm.json` |
| 模型 | `asset`（host/scheme/tech/ports）+ `endpoint`（method/path/params/auth/status/content_type/reflected/cacheable/source） |
| 契约 | 端点键 `<HOST> <METHOD> <PATH>`；重复写入做**合并**，不覆盖已有非空值 |
| 导出 | `export_md()` → 攻击面表格 |

### 4. Hypothesis Engine

| 项 | 内容 |
|---|---|
| 实现 | `tools/hypothesis.py` |
| 规则 | 参数含 `id*` → BOLA；管理路径或 401/403 → 鉴权绕过；参数含 `url/callback…` → SSRF；XML → XXE；`reflected` → XSS；静态资源 + 反代指纹 → 走私/缓存 |
| 输出 | `{id, cls, skill, wstg, assumption, test_plan, verdict_rule, kill_budget, score}` |
| 评分 | `ROI[cls] × 暴露系数(1–4)`，只用于排序，不代表成立概率 |
| 纪律 | 没有 `verdict_rule` 的假设不生成 |

### 5. Finding Database

| 项 | 内容 |
|---|---|
| 实现 | `tools/findings.py`；SQLite `findings.db` |
| 状态机 | `open → candidate → verified / rejected`；`verified → rejected`（回归） |
| 硬约束 | candidate 必须有 verdict；verified 必须有 evidence_id；**没有 open→verified 直达** |
| 审计 | 每次迁移写 `transitions` 行（from/to/reason/evidence/时间） |

### 6. 独立验证（Oracle）

| 项 | 内容 |
|---|---|
| 实现 | `tools/oracle.py`；脚本放 `oracles/<cls>/<name>.py` |
| 契约 | `python oracle.py --ctx ctx.json --out out.json`，输出 `{ok, detail, request, response}` |
| 规则 | 只读 out.json（不信内存）；ok 必须带请求/响应，否则拒绝升级 |
| 示例 | `oracles/demo/verify_ok.py`（成立）、`verify_fail.py`（不成立） |

### 7. 证据归档

| 项 | 内容 |
|---|---|
| 实现 | `tools/evidence.py` |
| 存储 | `evidence/<ev_id>/{request.txt,response.txt,meta.json}`，`ev_id = sha256(req\\0res)[:16]` |
| 校验 | `verify()` 重算哈希；改一个字节即失效 |
| 用途 | 报告里每条 verified 都必须挂 ev_id |

### 8. Scope Engine

| 项 | 内容 |
|---|---|
| 实现 | `tools/scope_engine.py` |
| 规则 | `deny` 优先 → `allow`（host 通配 / path glob / methods / rate）→ 默认 deny |
| 命令 | `py tools/scope_engine.py <eng> https://host/path --method POST`，退出码 0=允许 / 2=拒绝 |
| 扩展 | 已有 `tools/scope_guard.py` 负责 H1/Bugcrowd 平台规则；本引擎负责**动作级**授权 |

---

## 三、命令

```powershell
# 离线跑通整条闭环（建 scope/ASM → 生成假设 → 候选 → Oracle → 证据 → 负样本）
py tools\loop.py demo

# 新开一个 engagement（生成 scope 模板，按授权范围手改）
py tools\loop.py new acme

# 从 ASM 生成假设（先按 run/asm.json 录入资产与端点）
py tools\loop.py hypothesize acme

# 假设 → candidate（必须给判据）
py tools\loop.py candidate acme --hyp <hyp_id> --verdict "200 且含他人邮箱"

# 独立验证（只接受 candidate）
py tools\loop.py verify acme 1 --oracle oracles\authz-bola\verify_cross_account.py

# 状态与证据完整性
py tools\loop.py status acme

# 单元测试
py -B -m unittest discover -s tools/tests
```

---

## 四、数据目录

```
runs/_system/engagements/<eng>/
├── scope.json         # 授权范围（deny 优先）
├── asm.json           # 资产/端点
├── hypotheses.json    # 假设（带判据与预算）
├── findings.db        # 三态库 + 审计
└── evidence/<ev_id>/  # request/response/meta（内容寻址）
```

---

## 五、验收（demo 实测）

| 项 | 结果 |
|---|---|
| 假设生成 | 6 条，按分数排序：bola 36 / xxe 28 / xss 24 / smuggling 20 / authz 16 / ssrf 14 |
| 正样本 | `oracle ok=True` → `verified`，证据 `0449c44bf1e1016a` |
| 负样本 | `ok=False` → `rejected`（带 reason） |
| 证据完整性 | 2/2 verified |
| 单元测试 | 83 通过（含状态机非法迁移、证据篡改、scope 四维判定） |

---

## 六、与"八件套"的对照

| 你的要求 | 落地物 | 状态 |
|---|---|---|
| 引入 WSTG、ASVS 知识库 | `knowledge/*.json` + `tools/kb.py` | ✅（种子集，全量导入待做） |
| 建立结构化 Skill | `skills/*/SKILL.md` × 6 | ✅ |
| 建立 Attack Surface Model | `tools/asm.py` | ✅ |
| 建立 Hypothesis Engine | `tools/hypothesis.py` | ✅ |
| 建立 Finding Database | `tools/findings.py`（SQLite 三态） | ✅ |
| 建立独立验证机制 | `tools/oracle.py` + `oracles/` | ✅ |
| 建立证据归档系统 | `tools/evidence.py`（内容寻址） | ✅ |
| 完成 Scope Engine | `tools/scope_engine.py` | ✅ |
| ASM 采集器 | `tools/asm_collect.py`（recon → ASM，带 scope 过滤） | ✅ |
| 漏洞知识图谱 | `tools/graph.py` + `knowledge/graph_seed.json`（58 节点 / 59 边） | ✅ |
| 自动化复盘 | `tools/review.py`（十项检查 + actions.json 回灌） | ✅ |

---

## 七、Security Knowledge Graph（不是向量库）

| 项 | 内容 |
|---|---|
| 实现 | `tools/graph.py`（SQLite `runs/_system/graph.db`）；种子 `knowledge/graph_seed.json` |
| 节点 | `concept` / `boundary` / `class` / `control` / `skill` / `oracle` / `lab` |
| 边 | `depends_on` / `exposes` / `guarded_by` / `is_a` / `instance_of` / `mitigated_by` / `covered_by` / `verified_with` / `verified_by` |
| 规模 | 58 节点 / 59 边（seed 实测） |
| 查询 | `explain`（出/入边 + 3 跳内可达的类/Skill/Oracle）、`path`（双向 BFS）、`stats` |

**跑通的例子**（`py tools\graph.py path concept:multi_tenancy oracle:bola`）：

```
concept:multi_tenancy → [depends_on] concept:object_ownership
                      → [instance_of] class:bola
                      → [verified_with] oracle:bola
```

即：Agent 一旦识别出"多租户"，可以沿图拿到「对象归属 → BOLA → authz-bola Skill → cross_account Oracle」这条完整链路，而不是去检索一篇 IDOR 教程。

`explain concept:multi_tenancy` 实测输出：关联漏洞类 `class:authz_bypass / class:bola`，可用 Skill `authz-bola / authz-bypass`，可用 Oracle `authz / bola`。

---

## 八、自动化复盘（Research Review）

| 项 | 内容 |
|---|---|
| 实现 | `tools/review.py`；输出 `review.json` / `review.md` / `actions.json` |
| 十项检查 | C1 目标理解 · C2 攻击面完整性 · C3 关键接口遗漏 · C4 假设数量 · C5 假设逻辑缺陷 · C6 测试区分度 · C7 无效工具调用 · C8 证据不足 · C9 攻击链遗漏 · C10 下一次改进 |
| 判定 | 能从数据算的自动判（pass/warn/fail），算不了的标 `needs_human` |
| 回灌 | `actions.json` 四类：`skill_updates` / `knowledge_gaps` / `regression_cases` / `benchmark_candidates` |
| 退出码 | 有 fail → 1（可直接接 CI） |

**dev 实测**（demo engagement）：C1–C8 全 pass，C9 warn（只覆盖 1 个漏洞类，提示按 `instance_of` 扩展同类假设），C10 needs_human；`actions.json` 产出 1 条回归用例 + 1 条 benchmark 候选。

**证据篡改会被抓**：单测里把 `response.txt` 改一个字节，C8 直接从 pass 变 fail、整体 verdict 变 fail。

---

## 九、下一步（未完成，按优先级）

1. **`kb_import.py`**：从 OWASP 官方仓库拉 WSTG/ASVS 全量 Markdown，解析成同一 JSON 结构（先把 ATHZ/INPV/BUSL/APIT/CLNT 五个域补全）。
2. **真实 Oracle**：✅ 已完成 5 个（authz/bola/ssrf/xxe/xss），协议统一为 `--ctx/--out`，见 [`oracles/README.md`](../oracles/README.md)；仍需补：浏览器类（接 `cdp_hit.js`）、走私类（接 Turbo Intruder 级连接）。
3. **ASM 采集器**：把 `tools/recon.py` 的输出（端点/参数/JS 接口）直接灌进 `asm.json`，而不是手工录。
4. **报告生成器**：从 `findings.db` 的 verified 记录 + ev_id 生成 `04-报告/` 模板（附原始请求与复现脚本）。
5. **Rate limiter**：Scope Engine 目前只返回 rate，尚未在执行层强制；下一步在 Oracle/采集器里加令牌桶。
