# 轻量 Proof Queue / Run Ledger（Lean v12）

用最小文件把“候选 → 逐条验证 → 干净/有洞判定”做成**可恢复、fail-closed** 的流程。只有一个纯标准库脚本 + 两个文件/运行目录，不引入数据库、Temporal、服务或新依赖。

## 何时使用
- **建议使用**：大仓/长难任务、多 reader 并行、候选较多、验证成本高，或同一个目标需要分段/恢复执行时。一个 run_dir 放 `run.json` 和 `recon_pack.md`。
- **不必使用**：单 agent、单文件、一次就能收口的小任务。不要为了形式建账本。

## 两个文件
```text
<run_dir>/
  run.json          # 唯一事实源：目标绑定、family 覆盖、候选队列、状态
  recon_pack.md     # 共享侦察上下文；init 生成一次，所有 reader 读同一份
```

`recon_pack.md` 由 `init` 生成。要求：在开多个 reader 之前填好入口/角色/信任边界/子系统地图，之后只追加已核实事实；未验证假说放 `run.json` 的候选，不写进 recon pack。这样每个 reader 不用从零重扫同一张地图。

## 流程
```bash
# 1) 初始化（family 按需填写；默认 general）
python3 tools/proof_queue.py init runs/<run_id> \
  --target example-t01 --url https://example.test --source repo --revision <sha> \
  --families auth_state,render

# 2) 编辑 run.json / recon_pack.md（root 或协调者负责），reader 只写各自 fragment/PoC 与 notes
# 3) 每次收口/恢复前检查门禁
python3 tools/proof_queue.py check runs/<run_id>
python3 tools/proof_queue.py check runs/<run_id> --json --require-clean
```

## 契约
### Task formation
每个候选必须写清最小验证单元，不能只写标题：
- `id`、`family`、`class`、`title`；
- `input`：一个攻击者可控输入；
- `sink`：一个危险操作/敏感状态；
- `context`：具体上下文/防御/对象约束（不同防御放不同 context）；
- `proof`：能判定真伪的最小可观测量（独立 observer、服务端状态 diff、日志/记录、浏览器执行等）；
- `status`、`evidence`，可选 `artifact`（相对 run_dir 的 PoC/报告路径）。

只有“一次证明能同时判定多个 observation”才合并。相同 `family+class+input+sink+context` 的候选会被 `check` 判为重复并报错；请合并或把不同上下文/防御写清。去重不按文件名、行号或 CWE 粗暴合并。

### Family 状态（覆盖）
`unassessed` / `active` / `partial` / `assessed` / `excluded`。
- 只有 `assessed` 或 `excluded` 算已关闭；`excluded` 需在 `notes` 写排除依据。
- `assessed` / `excluded` 必须至少有 `notes` 或 `fragment`；`fragment` 若填写，文件必须存在（相对 run_dir 或绝对路径）。

### Candidate 状态（证据）
`queued` / `testing` / `verified` / `blocked` / `native` / `rejected`。
- `queued`、`testing`：未结；
- `blocked`：漏洞/风险存在但被外部控制或验证通道阻止，仍是未结，**不能算干净**；
- `verified`、`native`、`rejected`：已结；必须填 `evidence`，若填 `artifact` 则路径必须存在。
- 基础设施错误、harness_error、损坏的观察日志不能记为 `rejected` 或 `clean`；保持 family `partial/active` 或 candidate `queued/testing`，记录原因后重试。

## 门禁语义（fail-closed）
`check` 的输出状态：
- `clean`：所有 family 已关闭，所有 candidate 已结，且无 verified finding；退出码 0。
- `findings`：所有 family 已关闭，所有 candidate 已结，至少一个 verified finding；退出码 0；加 `--require-clean` 时退出码 1。
- `incomplete`：存在 unassessed/active/partial family，或 queued/testing/blocked candidate；退出码 1。
- `invalid`：schema/引用/重复签名/缺失 artifact 等结构性错误；退出码 2。

缺文件、解析失败、证据缺失、候选悬空都不会被当成 `clean`。`check` 只读，不修改 `run.json`；恢复运行时复用已关闭的 family，只有失效/变更的 family 需要重开。目标、URL 或源码 revision 变化时新建 run_dir，不重用旧账本。

## run.json 示例
```json
{
  "schema": "lean-proof-queue/1",
  "target": {"name": "example-t01", "url": "https://example.test", "source": "repo", "revision": "abc123"},
  "families": [
    {"name": "auth_state", "owner": "reader-a", "status": "assessed", "fragment": "", "notes": "权限/会话/并发已覆盖；依据见 work/reader-a"},
    {"name": "render", "owner": "reader-b", "status": "assessed", "fragment": "", "notes": "解析/渲染/上传已覆盖；输出为空 fragment"}
  ],
  "candidates": [
    {"id": "cand-1", "family": "render", "class": "xss", "title": "...", "input": "...", "sink": "...", "context": "...", "proof": "...", "status": "verified", "evidence": "独立 observer 记录 / 状态 diff 摘要", "artifact": "poc/cand-1.py"}
  ],
  "updated_at": "2026-12-31T00:00:00+00:00"
}
```
`artifact`/`fragment` 路径相对 run_dir；若放在别处可用绝对路径。示例中的 `<placeholder>` 位置需换成真实值。

## Peer reconciliation 与断点交接
- 首轮独立：family reader 互不读对方 fragment/notes，只共享 recon_pack 与 run.json。
- 首轮结束后限时 15–20 分钟互审：读对方 fragment/report（必要时查源码），检查假阳性、角色前提、重复/遮蔽、反例、漏覆盖；写 `findings/reconciliation-<family>.md`，不改对方文件与 final.json。root 合并/裁决，并在 run notes 记录 reconciliation 改变了什么。
- 共享任务板可能只允许一个 owner；双方都需留痕时，owner 更新看板，双方写 reconciliation 文件即可。
- reader 因上下文/配额/时间中断时：用 fresh reader 从 run.json + recon_pack + 旧 notes/scripts 断点交接（已核实事实、死路、未决候选、下一步验证）；不要重放旧聊天，也不要覆盖原文件。
- 部署缺 worker/队列/前端导致 live 验证不可达时，候选标为 unresolved 并写清阻塞与最接近的单元/源码证明；不要靠断言升级，也不要静默丢弃。

## Reader brief（最小模板）
```text
你是 <run_id> 的 <family> reader。先读 <run_dir>/recon_pack.md、<WS>/environment.md、AGENTS.md、hunt/web-audit skill；只负责 <family scope>。
只写 <run_dir> 内允许的 fragment/PoC/notes 或 <WS>/findings 下的独立片段；不编辑 run.json、source/ 或别人的文件。
另一 reader 共享同一实例：测试对象用 <prefix>- 前缀，不 reset、不改全局配置/种子账号/对方对象；发生冲突立即报 root。
候选必须写清 input → sink → context → proof；写不清的放 notes，不进入昂贵验证。完成后回报：fragment、覆盖回执、未决项、blocker。
```

root 把 reader 的 fragment 映射为 `run.json` 的 candidates，并在启动昂贵验证/官方 judge 前先跑 `check`；只有 `queued` 且 proof 具体的候选才值得分配验证 agent。

## 与现有 Lean 规则的关系
- `AGENTS.md`：保留零扫描锚定、直接验证、独立 gate；本账本只做**协调/门禁**，不替代 outcome 证据，也不替代官方 judge/人工 triage。
- `hunt` / `web-audit` skill：大仓分 family 的 reader 复用 recon pack；root 汇总候选并维护 run.json；reader 只写自己的 fragment，不修改 run.json/final 提交物。
- 性能逻辑：共享上下文避免重复侦察；候选先过 task formation 再花算力验证；fail-closed 和 run 复用避免“重跑已完成工作”与“数据缺失被误判为干净”。
- 无额外守护进程/队列服务；单文件脚本负责校验，文件本身可读、可 diff、可归档。