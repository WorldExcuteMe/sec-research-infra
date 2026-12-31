# sec-research-infra (Lean V7 · Zero-Scanner · LLM-Driven)

轻量、无枷锁的 LLM 驱动安全研究工具箱：**零前置静态扫描防撞车 + 有界区块测绘防大仓偷懒 + 后置 4C16G/Docker 实证与变体横扫 + 冷血 Triager 门禁防 N/A**。

> 旧版重型框架（v3.1）保存在本地备份标签 `v3.1-heavy-infra-archive`（未推送远端）。

## 目录结构

```text
.
├── AGENTS.md                        # 核心纪律（零扫描锚定、防偷懒、防 N/A/撞车、脱敏）
├── .agents/skills/hunt/SKILL.md     # 按需加载的 V7 狩猎心法
├── tools/
│   ├── bootstrap_remote.sh          # 分层语言/服务/Docker 环境引导
│   ├── screen.py                    # H1/Bugcrowd 开源赏金目标筛选（纯标准库）
│   ├── ceiling_screen.py            # Critical 天花板快速评级（Tier S/A/B/C）
│   ├── radar_targets.json           # 活跃赏金目标仓配置（支持 per_repo）
│   ├── fresh_commit_radar.py        # 新鲜提交雷达与精简 diff 直出
│   ├── repo_map.py                  # 纯结构盲测绘 + SECURITY.md 提炼 + 有界区块切分
│   ├── proof_queue.py               # 轻量 run ledger/proof queue：目标绑定、family 覆盖、fail-closed 门禁
│   └── sanitize_check.py            # 提交前确定性脱敏门禁（支持 .zip 透扫）
├── verify/
│   ├── TRIAGE.md                    # 冷上下文「冷血 Triager」四问卡（SHIP/HOLD/DROP）
│   ├── PROOF_QUEUE.md              # 轻量 run ledger、共享 recon pack、task-formation 与 fail-closed 门禁
│   ├── INTAKE.md / REPORT.md / README.md / ENVIRONMENTS.md
│   ├── tools/case.py                # new / pin --full / worktree / worktree-clean / run / export / seal
│   └── cases/                       # 本地案例、源码、audit/、submissions/ 与报告（gitignored）
├── backlog/                         # 本地账本、雷达与运行时状态（gitignored）
└── runs/                            # 历史验证产物（gitignored）
```

## 快速开始

### 1. 环境初始化（按需安装语言与服务）
```bash
bash tools/bootstrap_remote.sh
bash tools/bootstrap_remote.sh --stack go,python,services,docker
```

### 2. 选靶与天井评级
```bash
python3 tools/screen.py --oss-only --platform bugcrowd --top 25
python3 tools/ceiling_screen.py --targets tools/radar_targets.json \
  --screen-json backlog/screen-scope-candidates.json \
  --out backlog/ceiling-shortlist.md --json-out backlog/ceiling-shortlist.json
# 或快筛 <=14d 新鲜提交：
python3 tools/fresh_commit_radar.py --days 14 --dump-diffs 10 \
  --out backlog/radar-latest.md --diffs-out backlog/radar-diffs-latest.md
```

### 3. LLM 驱动深挖（`/swarm`）
```bash
python3 verify/tools/case.py new <slug> --title "<target>"
python3 verify/tools/case.py pin <slug> https://github.com/<owner>/<repo> <commit> --full --name repo
python3 tools/repo_map.py --case <slug>
```
随后按 `.agents/skills/hunt/SKILL.md` 先写 3 行威胁模型边界卡，再由 `/swarm` 按有界区块（`3k–6k LOC`）自由深挖；**禁止**前置静态扫描器。

大仓/多 reader/验证成本高时，先建立一份共享上下文与最小候选账本（单文件、无守护进程、无数据库）：
```bash
python3 tools/proof_queue.py init runs/<run_id> --target <name> --families auth_state,render
# 填一次 runs/<run_id>/recon_pack.md；reader 复用，不各自重扫；root 维护 run.json 候选
python3 tools/proof_queue.py check runs/<run_id>
```
`check` 是 fail-closed 门禁：family 未关闭、候选 queued/testing/blocked、缺证据/重复 task signature 或无效队列都不会被当成 clean。完整契约见 [verify/PROOF_QUEUE.md](verify/PROOF_QUEUE.md)。单 agent 小任务可不建账本。

首轮 reader 保持独立；首轮收口前做 15–20 分钟 peer reconciliation（互查假阳性/重复/反例/漏覆盖，写 reconciliation 文件、不改对方文件）。reader 因上下文/配额/时间中断时，用共享 run 状态（run.json + recon_pack.md + notes）启动 fresh reader 断点交接；部署缺 worker 等导致无法 live 确认的候选记为 unresolved（阻止升级、不静默丢弃）。

### 4. 后置实证、冷血 Triager 与封包
```bash
# 仅在形成具体假设后隔离验证
python3 verify/tools/case.py worktree <slug> cand-01 --source repo
docker run --rm -p 127.0.0.1:15432:5432 --memory=4g --cpus=2 postgres:16-alpine

# 经独立冷上下文 Worker 按 verify/TRIAGE.md 裁决 SHIP 后导出与封包
python3 verify/tools/case.py worktree-clean <slug>
python3 verify/tools/case.py export <slug> --finding <id> --dir submissions/<id>
python3 verify/tools/case.py seal <slug>
python3 tools/sanitize_check.py verify/cases/<slug>/submissions/<zip>
```