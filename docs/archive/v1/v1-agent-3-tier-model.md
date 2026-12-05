# Agent 能力三层模型（对齐到现有组件）

> 目标不是"能扫"，而是**能提出假设、能验证、能把经验迁移到下一个目标**。
> 本文把三层能力映射到已落地的模块，并标出真实差距。

---

## 一、三层定义与判定标准

| 层 | 你的定义 | 判定标准（能不能做到） | 典型失败 |
|---|---|---|---|
| **L1 Automated Pentester** | 自动化执行安全测试 | 给它一个域，能产出资产面 + 候选漏洞清单，且**误报可控** | 扫完一堆 "possible XSS"，没有一条能复现 |
| **L2 Intelligent Security Researcher** | 理解应用、提出假设、验证漏洞 | 能说清"我在验证什么假设、判据是什么、证据在哪"，**verified 才进报告** | 有流量、有截图，但说不清影响 |
| **L3 Autonomous VR System** | 持续积累经验、迁移知识、发现复杂漏洞 | 换一个目标时，**上一个目标的判据/图谱/回归集能直接复用**，且复盘会改 Skill | 每次从零开始，经验留在聊天记录里 |

**关键分界**：L2 与 L3 的差别不在"更聪明的模型"，而在**是否有外置的记忆与反馈闭环**（图谱 + 复盘 + 回归集）。

---

## 二、组件映射

### L1 · Automated Pentester

| 能力 | 组件 | 状态 |
|---|---|---|
| 动作级授权 | `tools/scope_engine.py`（host/path/method/rate，deny 优先） | ✅ |
| 资产面 | `tools/recon.py` → `tools/asm_collect.py` → `asm.json` | ✅（recon 已有，采集器已接） |
| 候选漏洞 | `nuclei`（模板）→ `findings.candidate` | ⚠️ 流水线未接 PD 全家桶，nuclei 未跑通 |
| 限速/熔断 | scope 返回 `rate`，执行层未强制 | ⚠️ 令牌桶未实现 |

### L2 · Intelligent Security Researcher

| 能力 | 组件 | 状态 |
|---|---|---|
| 结构化打法 | `skills/*/SKILL.md`（**17 个**，覆盖 WSTG **32/32** 检查项，每个带判据与误报陷阱） | ✅ |
| 假设生成 | `tools/hypothesis.py`（6 类规则 + ROI 排序 + 强制 `verdict_rule`） | ✅ |
| 独立验证 | `tools/oracle.py` + `oracles/`（5 个：authz/bola/ssrf/xxe/xss） | ✅ 5/17 类有自动 Oracle，其余走手工判据 |
| 证据 | `tools/evidence.py`（内容寻址 + 哈希校验） | ✅ |
| 复盘 | `tools/review.py`（C1–C10 + `actions.json`） | ✅ |

### L3 · Autonomous Vulnerability Research System

| 能力 | 组件 | 状态 |
|---|---|---|
| 知识迁移 | `tools/graph.py`（概念→类→Skill→Oracle→lab） | ✅ 60 节点/61 边；查询与路径通 |
| 经验累积 | `tools/graph_sync.py`（缺口 + verified 回灌，幂等，gap 自动闭合） | ✅ |
| 分类一致性 | `tools/taxonomy.py` | ✅ |
| 知识底座 | `kb.py` + `kb_import.py`（WSTG 31+110 stub / ASVS 286 条） | ✅ 数据层完成；判据补全 22 条缺口待写 |
| 交付 | `tools/report.py`（按目标分组、严重级、审计时间线、证据哈希） | ✅ |
| Benchmark | 未做（按你的要求先押后） | ⏸ |

---

## 三、真实目标 Runbook（L1→L2→L3 一次跑通）

```powershell
# 0) 授权：把目标写进 scope（deny 优先，rate 必填）
py tools\loop.py new acme
#   编辑 runs\_system\engagements\acme\scope.json

# 1) 侦察 → 攻击面
py tools\recon.py --program acme
py tools\loop.py collect acme runs\<date>-acme

# 2) 生成假设（自动按 ROI 排序，每条带判据与预算）
py tools\loop.py hypothesize acme

# 3) 取前 N 条转候选（判据必须写清）
py tools\loop.py candidate acme --hyp <id> --verdict "200 且含他人邮箱"

# 4) 独立验证（Oracle 跑不通 → rejected，不进报告）
py tools\loop.py verify acme 1 --oracle oracles\bola\cross_account.py

# 5) 报告（只收 verified，附原始请求/响应）
py tools\loop.py report acme

# 6) 复盘 + 回灌
py tools\loop.py review acme
py tools\loop.py sync acme
```

**熔断规则（写死）**

- 单目标并发 ≤ 3，`rate` 取 scope 值；
- 同一假设连续 3 次 Oracle 失败 → 标记 `rejected`，换方向；
- 目标出现 5xx 上升或连续超时 → 停 10 分钟，记录熔断原因；
- 任何越界请求由 Scope Engine 直接拒绝（退出码 2）。

---

## 四、当前差距（诚实清单）

| 差距 | 影响 | 下一步 |
|---|---|---|
| PD 全家桶未接入（subfinder/httpx/katana/nuclei） | L1 的"面"仍靠单线程 recon.py | 装工具 → 统一 JSON → `asm_collect` 接 |
| 浏览器类/走私类无 Oracle | P8/P10/P11/P12/P16 无法自动回归 | `cdp_hit.js` 包装成 oracle；走私走 Turbo Intruder |
| 限速未强制 | 真实目标上有被 WAF 封的风险 | 令牌桶放进 `_common.http` |
| 跨目标迁移未实测 | L3 只是"结构上成立" | 下一个真实目标用同一套图谱跑一遍，对比耗时/命中 |
| 图谱只有 11 个 lab、8 个类 | 覆盖不到 API/业务逻辑/WebSocket | 每打完一关回灌一次（`sync`） |

---

## 五、L3 的三条硬指标（用来判断"是否真的到 L3"）

1. **迁移**：新目标上，`graph.explain(<概念>)` 能直接给出可执行的 Skill + Oracle，且**首次命中耗时 ≤ 上个目标的 50%**；
2. **累积**：每次 `review` 至少产出 1 条 `skill_updates` 或 `knowledge_gaps`，并在下一轮被消费（`sync` 后图节点增加）；
3. **可复核**：报告里每条 verified 都能被第三方用 `evidence` 目录 + 原始请求独立复现。
