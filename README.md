# sec-research-infra (Lean · Source-First · LLM-Driven)

一个轻量、可迭代的 LLM 驱动安全研究工具箱。三条工作主线：

1. **大仓深挖**：结构测绘 → 信任边界区块/家族分工 → 多 reader 覆盖台账 → 候选成对比较，避免漏掉隐蔽的跨文件漏洞。
2. **水洞过滤**：每个结论都要求真实资产影响、完整前提、可复现证据和独立冷验证；猜测、局部写入、连带夸大不提交。
3. **经验→通用资产**：真实报告与测试案例**脱敏**后提炼为通用的开放注意视角（`heuristics/`），不只加规则，也持续删除重复、过时与个案过拟合。

> 旧版重型框架保存在本地备份标签 `v3.1-heavy-infra-archive`（未推送远端）。

## 目录结构

```text
.
├── AGENTS.md                          # 精简核心规则：探索/证伪分工、三条主线、安全红线
├── .agents/skills/hunt/SKILL.md       # 通用探索、候选记录、自验证、多 reader 协作
├── .agents/skills/web-audit/SKILL.md  # Web/API 专项：角色、授权、CSRF、状态、渲染、SSRF、路径
├── heuristics/
│   ├── attention_priors.yaml          # 脱敏提炼的开放式注意视角（可选、非评分目标）
│   └── README.md                      # 来源、脱敏与维护规则
├── tools/
│   ├── repo_map.py                    # 纯结构盲测绘 + 有界区块切分
│   ├── proof_queue.py                 # 轻量 run ledger / proof queue（recon pack + fail-closed check）
│   ├── heuristics_lint.py             # 核心文档预算 + 启发资产脱敏/结构检查
│   ├── sanitize_check.py              # 提交前确定性脱敏门禁
│   ├── screen.py / ceiling_screen.py  # 开源赏金目标筛选 / 天花板评级
│   ├── fresh_commit_radar.py          # 新鲜提交雷达
│   └── bootstrap_remote.sh            # 语言/服务/Docker 环境引导
├── verify/
│   ├── TRIAGE.md                      # 独立冷 Verifier 检查表（BOUNTY_SHIP/CNA_PRIVATE_SHIP/HOLD/DROP）
│   ├── PROOF_QUEUE.md                 # proof queue 契约与 reader brief
│   ├── tools/case.py                  # case 工作区、pin、worktree、run、export、seal
│   └── cases/                         # 本地案例（gitignored）
├── backlog/                           # 本地账本与雷达（gitignored）
└── runs/                              # 历史验证/学习产物（gitignored）
```

## 快速开始

### 1. 环境（按需）
```bash
bash tools/bootstrap_remote.sh
bash tools/bootstrap_remote.sh --stack go,python,services,docker
```

### 2. 选靶（可选）
```bash
python3 tools/screen.py --oss-only --platform bugcrowd --top 25
python3 tools/ceiling_screen.py --targets tools/radar_targets.json \
  --screen-json backlog/screen-scope-candidates.json \
  --out backlog/ceiling-shortlist.md --json-out backlog/ceiling-shortlist.json
python3 tools/fresh_commit_radar.py --days 14 --dump-diffs 10 \
  --out backlog/radar-latest.md --diffs-out backlog/radar-diffs-latest.md
```

### 3. 源码深挖
```bash
python3 verify/tools/case.py new <slug> --title "<target>"
python3 verify/tools/case.py pin <slug> https://github.com/<owner>/<repo> <commit> --full --name repo
python3 tools/repo_map.py --case <slug>
```
读 `AGENTS.md` 与 `hunt` skill，先写三行边界卡（攻击者/输入、合法高权基线、显式防御/先例），再从源码进入。大仓按 `3k–6k LOC` 信任边界区块或 effect family 分工；多 reader 时在 `runs/<run_id>` 建共享账本：

```bash
python3 tools/proof_queue.py init runs/<run_id> --target <name> --families auth_state,render
# 填写 runs/<run_id>/recon_pack.md；reader 只写各自 fragment/PoC/notes
python3 tools/proof_queue.py check runs/<run_id>
```

首轮 reader 独立；首轮结束后做 15–20 分钟 peer reconciliation（互查假阳性、前提、重复/遮蔽、反例与漏覆盖）。reader 因上下文/配额中断时，用同一 run 状态启动 fresh reader 断点交接。`check` 是 fail-closed 门禁；详见 [verify/PROOF_QUEUE.md](verify/PROOF_QUEUE.md)。小任务可以不建账本。

### 4. 独立验证与交付
候选必须交给未参与挖掘的冷 Context reviewer，按 [verify/TRIAGE.md](verify/TRIAGE.md) 执行 claim 清理、前提与定级校准、证据、先例/重复与水洞过滤；然后才导出与封包：

```bash
python3 verify/tools/case.py worktree <slug> cand-01 --source repo
# 隔离环境正向 PoC + 负向对照 + 最小补丁/回归（能用则做）
python3 verify/tools/case.py worktree-clean <slug>
python3 verify/tools/case.py export <slug> --finding <id> --dir submissions/<id>
python3 verify/tools/case.py seal <slug>
python3 tools/sanitize_check.py verify/cases/<slug>/submissions/<zip>
```

### 5. 经验学习与持续减法
- 100+ 份历史报告及本地失败尝试的匿名化学习记录在 `runs/report-learning/`（gitignored）；最终资产是 `heuristics/attention_priors.yaml` 中的 15 条开放问题。
- 使用方式：每次审计最多取 2–3 条作可选视角，保留大部分自由推理；它不是检查清单、停止条件或评分目标。
- 修改规则或启发资产后运行：
```bash
python3 tools/heuristics_lint.py
```
检查核心文档大小预算、启发资产结构与标识泄漏；不通过不要提交。
