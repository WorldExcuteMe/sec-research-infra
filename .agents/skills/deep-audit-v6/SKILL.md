---
name: deep-audit-v6
description: Run the Lean V6 Swarm-Native 4C16G/Docker deep audit workflow (Phase -1 Ceiling Screen -> Phase 0 Prescan/Slice -> Phase 0.5 Invariants -> Phase 1 /swarm Slices -> Phase 1.5 EV Kill Gate -> Phase 2 Worktree/Sandbox/Fuzz Verification -> Conditional Wave 3 -> Dual Export & Seal).
---

# Deep Audit V6 Runbook (Swarm-Native · 4C16G/Docker Edition)

目标：**预期价值最大化** $EV(v) = \text{Impact}(v) \times P(\text{Valid}) \times (1 - P(\text{Collision}))$。
优先锁定高天花板攻击面（Unauth RCE / Auth Bypass / Cross-Tenant Takeover / Parser-Exec），同时保留干净低撞车 High/P3；用确定性 0-Token 预扫描与分层 EV Kill Gate 果断剪掉 Low/Info/越界噪声，把验证算力集中在 Top-K。

## 核心公理
1. **双通道探索**：
   - **Track A（本源深层 Critical）**：从 Terminal Authority Sinks 反向追踪 $k \ge 2$ 跳 Confused Deputy / Provenance Loss 链。
   - **Track B（新鲜 Diff 与盲区）**：专攻 `<= 14d` 新提交回归、测试盲区与非主线生命周期（`Restore`/`Sync`/`Import`/`Migrate`/`Merge`/`Batch`/`Assign`/`Callback`）。
2. **对抗性注释阅读（三类形式化失效）**：永不盲信防御性注释（`before`/`skip`/`exempt`/`otherwise`/`fallback`/`assume`）：
   - **Representation Differential (`R1 != R2`)**：校验表示与消费表示不一致（URL/Host/Path/Unicode/JSON/Type/`nil` vs `[]`）。
   - **Non-Monotonic State Laundering**：`0->1`、`1->0`、混合集合合并或 replay/restore 使权限/校验翻转。
   - **Provenance Loss**：高权限消费端信任低权限生产端写入的状态。
3. **Swarm 编排优先**：`/swarm` 是唯一默认多 Agent 编排方式。`tools/audit_workflow.py` 仅为旧版单 Agent `run_workflow` 回退方案，**严禁与 `/swarm` 混用**。

---

## 阶段流程

### Phase -1：Critical 天花板筛选（10 分钟漏斗）
```bash
python3 tools/screen.py --oss-only --platform bugcrowd --top 25
python3 tools/ceiling_screen.py --targets tools/radar_targets.json \
  --screen-json backlog/screen-scope-candidates.json \
  --out backlog/ceiling-shortlist.md --json-out backlog/ceiling-shortlist.json
```
优先选择 Tier S/A（网络无认证面、Auth/RBAC/多租户控制面、脚本/模板/包解压缩/部署引擎、原生解析/反序列化、高赏金上限）。低天花板仓库仅在时间充裕或有新鲜高危回归时进入。

### Phase 0：环境引导、全量固定与 0-Token 预扫描切片
```bash
bash tools/bootstrap_remote.sh
# 按目标栈按需安装（含 docker / semgrep / codeql 可选静态器）
bash tools/bootstrap_remote.sh --stack go,python,node,java,cpp,rust,services,docker,semgrep,codeql
```
查看 `backlog/env-capabilities.json` 确认 `docker_usable`、`recommended_service_mode` 以及 `semgrep`/`codeql` 是否就绪。

建案、全量拉取历史并激活 Stop Gate：
```bash
python3 verify/tools/case.py new <slug> --title "<target>"
python3 verify/tools/case.py pin <slug> https://github.com/<owner>/<repo> <commit> --full --name repo
python3 tools/wave0_slice.py --case <slug> --repo <owner>/<repo> --activate
```
*(浅克隆严禁跑 `git log -S`；若需跳过自动 prescan 可传 `--skip-prescan`；若需叠加 Semgrep/CodeQL，单独跑：)*
```bash
python3 tools/prescan.py --case <slug> --semgrep --codeql
```
Wave 0 产出位于 `verify/cases/<slug>/audit/`：
- `scope_policy.json`（自动解析 `SECURITY.md` 赏金链接与排除项）
- `prescan_hits.json`（`rules/ast-grep/` 命中，过滤测试/vendor）
- `surface_map.md`（入口 -> 鉴权/中间件 -> Terminal Sink 图谱）
- `wave0_radars.md` + `collision_exclusions.json`
- `manifest.json`（`<25k` ProdLOC 不强切，走 `full_repo_dual_lens`；`>=25k` 切 `2k–5k LOC`）

### Phase 0.5：紧凑不变量卡（`audit/invariant_pack.md`）
协调者快速通读 `scope_policy.json`、`surface_map.md` 与 `wave0_radars.md`，写入 **15–25 行** `verify/cases/<slug>/audit/invariant_pack.md`：
- 信任边界与身份/租户隔离不变量
- 权限变更、密钥/凭据流与终态 Authority Sink
- `scope_policy.json` 中的明确不收排除项（DoS / text injection / descriptive errors 等）
- `collision_exclusions.json` 中 `<30d` 已公开撞车模块（绕开重复劳动）

### Phase 1：并行 `/swarm` 切片与双视角审计
使用 `/swarm` 并行派发互不重叠的 slice/dual-lens worker（**切勿调用 `tools/audit_workflow.py`**）。
- 每名 worker 只读 `src/repo`、`invariant_pack.md`、`surface_map.md`、`prescan_hits.json` 中与自身切片相关的部分。
- 每名 worker 独立写入专属文件 `verify/cases/<slug>/audit/slices/<slice_id>.json`（绝不并发写同一份 `ledger.json`！）。
- 每个 slice JSON 建议包含：
  - `slice_id`, `summary`, `lens` (`auth/state` | `parser/exec` | `lifecycle` 等)
  - `disposition_ledger`（逐文件/函数处置结论，防空切片）
  - `candidates[]`（字段：`id`, `location`, `severity_guess`, `failure_class`, `hypothesis`, `shadowing_probe`, `escalates_chain`）
  - `primitives[]`（跨切片可串联原语）与 `hardened_assumptions[]`（已证伪/加固前提）

### Phase 1.5：确定性合并与 EV Kill Gate
所有 Phase 1 worker 完成后，由协调者执行：
```bash
python3 tools/ev_gate.py --case <slug> --max-ch2-queries 8
# 如需先预览：加 --dry-run
```
`ev_gate.py` 会：
1. 合并 `manifest.json` + `audit/slices/*.json` + `scope_policy.json`（保留既有 `ledger.json` 中已验证结论）
2. 跨切片去重为规范 `C-XX` ID（保留 `source_ids`）
3. 分层剪枝：
   - `Low`/`Info`（除非 `escalates_chain: true`）→ `cold_falsification_status: "dropped_low_ev"`
   - 命中 `scope_policy.json` 硬排除的非高危项 → `cold_falsification_status: "out_of_policy"`
   - 存活 Critical/High/范围内 Medium → 写入 `audit/wave2_queue.json`（附 Top-K 单批 Ch2 GitHub `search/issues` 查询计划）
4. 落盘合并后的 `audit/ledger.json`、`audit/primitives.jsonl`、`audit/hardened_assumptions.md`

### Phase 2：`wave2-chainer` 与 Top-K 独立冷证伪
按 `wave2_queue.json` 派发 `wave2-chainer`（跨切片 `primitives.jsonl` 串联 $k \ge 2$ 跳链）与 Top-K 独立验证 worker：
1. **零拷贝隔离工作树**（并行修改/补丁回归互不干扰）：
   ```bash
   python3 verify/tools/case.py worktree <slug> <cand_name> --source repo
   ```
2. **受限 Docker 真实服务沙箱**（按需 `clickhouse`/`postgres`/`kafka`/`compose`）：
   ```bash
   python3 tools/sandbox.py up postgres --name pg-<slug> --memory 4g --cpus 2
   python3 tools/sandbox.py exec pg-<slug> -- pg_isready -U postgres
   # 复现完毕必须清理
   python3 tools/sandbox.py down pg-<slug>
   ```
   强制绑定 `127.0.0.1`，默认 4GB/2CPU 上限，拒绝非回环端口映射。
3. **后台低优先级 Fuzz / 属性测试（10–15 分钟，2C `nice -n 10`）**：
   ```bash
   python3 tools/fuzz_runner.py run --case <slug> --label <lbl> --kind go-fuzz \
     --cwd src/repo --seconds 600 --cpus 2 --background -- go test -fuzz=FuzzTarget ./pkg/...
   python3 tools/fuzz_runner.py status --case <slug> --label <lbl>
   ```
   也支持 `--kind pytest`（`hypothesis`）或 `--kind cmd`。
4. **验证三件套与 Shadowing Probe**：
   使用 `python3 verify/tools/case.py run <slug> <label> -- ...` 实跑 **正向 PoC + 负向对照 + 最小补丁回归**；每个 `confirmed` 候选必须完成 Shadowing Probe（“假设这里已修补，紧邻下游还藏着什么更深缺陷？”）并置 `shadowing_probe_done: true`。
5. **单批四通道碰撞核验（仅 Top-K）**：
   - 通道 1：`git log --all`（全量历史）
   - 通道 2：按 `wave2_queue.json` 计划合并执行一次 GitHub Open+Closed Issues/PRs 查询
   - 通道 3：CVE / GHSA
   - 通道 4：Vendor Tracker / 安全公告
   未直接查询的通道必须显式标注 `Unverified`；同时核对最新 Final Release（不单独上报 SNAPSHOT-only WIP）。

### Conditional Wave 3：端到端链与真实环境复现
仅对高价值候选触发：多漏洞串联端到端 PoC、真实 Docker `compose`/多组件联动复现、或跨发现联合最小补丁回归验证。

### 收尾与双格式交付
1. 清理运行时资源：
   ```bash
   python3 tools/sandbox.py down --all
   python3 verify/tools/case.py worktree-clean <slug>
   ```
2. 汇总 `verify/cases/<slug>/audit/metrics.json`，核对 `audit/ledger.json`（确认无遗漏切片与未验证 Top-K 候选）。
3. 编写人类安全研究员风格的中文总览 `verify/cases/<slug>/report/report.md`（严禁出现内部分级标签、验证回执、内部切片/候选编号或自动化工作流术语）。
4. 对每个可提交漏洞导出独立英文 Submission Pack：
   ```bash
   python3 verify/tools/case.py export <slug> --finding <id> --dir submissions/<id>
   ```
   `export` 会先脱敏检查、生成 `MANIFEST.sha256`、打包 `.zip` + `.sha256` 并二次透扫 `.zip`。
5. 封包总览报告并确认脱敏门禁退出码为 `0`：
   ```bash
   python3 verify/tools/case.py seal <slug>
   python3 tools/sanitize_check.py verify/cases/<slug>/report/report.md
   ```
6. 将 `backlog/active-audit.json` 的 `"status"` 更新为 `"completed"`，解除 Stop Hook 门禁。

---

## 旧版回退说明
若当前环境无法使用 `/swarm`，仅在单 Agent 模式下允许以 `run_workflow` 调用 `tools/audit_workflow.py`（Legacy Fallback）。切勿在同一案例中同时混用 `/swarm` 与 `audit_workflow.py`。
