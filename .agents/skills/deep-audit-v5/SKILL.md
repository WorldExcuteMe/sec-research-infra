---
name: deep-audit-v5
description: Run the Lean V5 Dual-Track Anti-Satisficing deep audit workflow (Wave 0 -> Wave 1 -> Wave 2 -> Conditional Wave 3) on a repository, especially in agy --remote-agent 100GB Linux environments.
---

# Deep Audit V5 Runbook (Dual-Track Anti-Satisficing Engine)

目标：**预期价值最大化** $EV(v) = \text{Impact}(v) \times P(\text{Valid}) \times (1 - P(\text{Collision}))$。
同时保留深层 Critical (P1/P2) 与干净低撞车 P3；果断淘汰 N/A、Intended Behavior、重复与噪声 P4。

## 3 条通用形式化公理
1. **双通道探索**：
   - **Track A（深层 Critical）**：从 Terminal Authority Sinks 反向追踪 $k \ge 2$ 跳 Confused Deputy / Provenance Loss 链。
   - **Track B（未探索 Alpha）**：专攻测试盲区、非主线生命周期（`Restore`/`Sync`/`Import`/`Migrate`/`Merge`/`Batch`/`Assign`/`Callback`）与胶水/插件层。
2. **反例优先于检查清单（Adversarial Comment Reading）**：永不盲信防御性注释（`before`/`skip`/`exempt`/`otherwise`/`fallback`/`assume`）。在每个 guard 上测试三类形式化失效：
   - **Representation Differential (LangSec)**：被校验表示 `R1` != 被消费表示 `R2`（URL/Host/Path/Unicode/JSON/Type/`nil` vs `[]`）。
   - **Non-Monotonic State Laundering**：`Guard(Apply(S, Delta))` 在 `0->1`、`1->0`、混合集合 `A+B` 或 replay/restore 下从 `deny` 翻转为 `allow`。
   - **Provenance Loss (Confused Deputy)**：高权限消费端信任低权限生产端写入的状态。
3. **冷证伪与 EV 门禁**：优先实机/属性测试证伪 + 四通道碰撞核验（`git log --all`、GitHub Open+Closed Issues/PRs、CVE/GHSA、Vendor Tracker — 未直接查询必须标 `Unverified`）+ 最新 Final Release 分支确认（绝不单独报 SNAPSHOT-only WIP）。

## 远端 Linux (`agy --remote-agent`) 标准执行流

### 0. 环境分层引导（新 VM 首轮）
```bash
bash tools/bootstrap_remote.sh
# 按目标语言补栈；若容器无 DinD 权限（docker_usable: false），改用 native services
bash tools/bootstrap_remote.sh --stack go,python,services
```
查看 `backlog/env-capabilities.json` 确认可用工具链与 `recommended_service_mode`。

### 1. 建案并全量固定源码（100GB Linux 推荐 `--full`）
```bash
python3 verify/tools/case.py new <slug> --title "<target>"
python3 verify/tools/case.py pin <slug> https://github.com/<owner>/<repo> <commit> --full --name repo
```
*(若仅单模块快验改用 `--path <subdir>`，但注意浅克隆严禁跑 `git log -S`。)*

### 2. Wave 0：软性温度检查 + 三雷达 + 自适应切片 + 启用 Stop Gate
```bash
python3 tools/wave0_slice.py --case <slug> --repo <owner>/<repo> --activate
```
- `<25k` 有效 ProdLOC → **不强切**，自动进入 `full_repo_dual_lens` 双正交视角深挖。
- `>=25k` 有效 ProdLOC → 按信任边界切 `2k–5k LOC`，高风险标 `P0`（`inherit` 旗舰），外围标 `P1`（`flash`）。
- 温度检查只生成 `collision_exclusions.json` 排除已撞车模块，**不轻易弃仓**。

### 3. Wave 1 → Wave 2 → Conditional Wave 3（`run_workflow`）
使用 `run_workflow` 调用 `tools/audit_workflow.py`，传入：
```json
{
  "case_dir": "verify/cases/<slug>",
  "batch_size": 3,
  "p1_model": "flash",
  "max_seconds": 10800,
  "max_agents": 24,
  "run_wave2": true,
  "run_wave3": true
}
```
- 每批自动落盘断点到 `audit/ledger.json`、`audit/primitives.jsonl`、`audit/hardened_assumptions.md`，支持 3–4 小时断点续扫。
- 每个确认发现必须完成 **Shadowing Probe**（“假设这里已修补，紧邻下游还藏着什么更深的缺陷？”）。
- 每个存活候选通过 `python3 verify/tools/case.py run <slug> <label> -- ...` 跑通 **正向断言 + 负向对照 + 最小补丁回归**（能写属性/差分测试优先写：`hypothesis` / `proptest` / `go test -fuzz`）。

### 4. 收尾与脱敏封包
1. 检查 `verify/cases/<slug>/audit/metrics.json` 与 `ledger.json`。
2. 编写 `verify/cases/<slug>/report/report.md` 并执行 `python3 verify/tools/case.py seal <slug>`（内部自动调用 `tools/sanitize_check.py`）。
3. 将 `backlog/active-audit.json` 的 `"status"` 设为 `"completed"` 解除 Stop Hook 门禁。
