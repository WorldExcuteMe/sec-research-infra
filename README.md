# sec-research-infra (Lean V6 · Swarm-Native · 4C16G/Docker Edition)

Swarm-Native 安全研究工作区：**Critical 天花板漏斗 + 0-Token 静态预扫描 + `/swarm` 并行切片与 EV Kill Gate + 4C16G/Docker 隔离冷证伪 + 中英双格式交付**。

> 旧版重型框架（v3.1）已保存在本地备份标签 `v3.1-heavy-infra-archive`（未推送远端）。

## 目录结构

```text
.
├── AGENTS.md                        # 核心纪律（≤60 行，只管下限不封上限）
├── .agents/
│   ├── hooks.json                   # Stop Hook：防提前满足偷懒门禁
│   ├── hooks/anti_satisficing_stop.py
│   └── skills/deep-audit-v6/SKILL.md # 按需加载的 V6 Swarm-Native 深耕操作手册
├── rules/
│   └── ast-grep/                    # 跨语言确定性预扫描规则库（go/python/java/js_ts/csharp）
├── tools/
│   ├── bootstrap_remote.sh          # 分层环境引导（含 docker / semgrep / codeql 探测）
│   ├── ceiling_screen.py            # Critical 天花板快速评级（Tier S/A/B/C）
│   ├── screen.py                    # H1/Bugcrowd 开源赏金目标筛选（纯标准库）
│   ├── radar_targets.json           # 活跃赏金目标仓配置（支持每仓 per_repo）
│   ├── fresh_commit_radar.py        # v2：新鲜提交评分 + oss-scanner 避坑 + Diff 级直出
│   ├── wave0_slice.py               # Wave-0：SECURITY.md 解析 + prescan + 三雷达 + 自适应切片
│   ├── prescan.py                   # 0-Token ast-grep + 入口/鉴权/Sink 图谱（可选 --semgrep/--codeql）
│   ├── ev_gate.py                   # Wave 1→2 切片合并、C-XX 去重、EV Kill Gate 与 Ch2 查询规划
│   ├── sandbox.py                   # 受限 Docker 沙箱（127.0.0.1、4GB/2CPU、自动销毁）
│   ├── fuzz_runner.py               # 后台低优先级 Fuzz / 属性测试执行器（nice -n 10 / 2C）
│   ├── sanitize_check.py            # 提交前确定性脱敏门禁（支持 .zip 透扫）
│   └── audit_workflow.py            # 旧版单 Agent run_workflow 回退（严禁与 /swarm 混用）
├── verify/                          # 统一冷证伪、沙箱模板与封包工作台（Linux 优先）
│   ├── tools/case.py                # new / pin --full / worktree / worktree-clean / run / export / seal
│   ├── sandboxes/                   # Docker 沙箱模板说明与 compose 示例
│   └── cases/                       # 本地案例、源码、audit/、submissions/ 与报告（gitignored）
├── backlog/                         # 本地账本、天花板列表、雷达与运行时状态（gitignored）
└── runs/                            # 历史验证与报告产物（gitignored）
```

## 快速开始（Lean V6 · `4C16G/Docker`）

### 1. 初始化远端环境（Base <30s + 按需装栈）
```bash
bash tools/bootstrap_remote.sh
bash tools/bootstrap_remote.sh --stack go,python,services,docker,semgrep,codeql
```
生成 `backlog/env-capabilities.json`；若容器无嵌套 Docker 权限，会自动推荐使用原生本地服务（`--stack services`）。

### 2. Phase -1：筛选高天花板开源目标
```bash
python3 tools/screen.py --oss-only --platform bugcrowd --top 25
python3 tools/ceiling_screen.py --targets tools/radar_targets.json \
  --screen-json backlog/screen-scope-candidates.json \
  --out backlog/ceiling-shortlist.md --json-out backlog/ceiling-shortlist.json
```

### 3. 深耕一个仓库（Track A · `/swarm` 原生编排）
```bash
# Phase 0：建案、全量固定历史、解析 SECURITY.md + 预扫描 + 切片并启用 Stop Gate
python3 verify/tools/case.py new <slug> --title "<target>"
python3 verify/tools/case.py pin <slug> https://github.com/<owner>/<repo> <commit> --full --name repo
python3 tools/wave0_slice.py --case <slug> --repo <owner>/<repo> --activate
# 可选叠加静态分析：python3 tools/prescan.py --case <slug> --semgrep --codeql
```
随后按 `.agents/skills/deep-audit-v6/SKILL.md` 写入紧凑 `audit/invariant_pack.md`，用 `/swarm` 并行执行 Wave 1 切片并各自写入 `audit/slices/*.json`（**不要调用 `tools/audit_workflow.py`**）。

```bash
# Phase 1.5：合并切片 + EV Kill Gate + Top-K Ch2 查询计划
python3 tools/ev_gate.py --case <slug> --max-ch2-queries 8

# Phase 2：零拷贝 worktree + 受限 Docker 沙箱 + 后台低优先级 Fuzz
python3 verify/tools/case.py worktree <slug> cand-01 --source repo
python3 tools/sandbox.py up postgres --name pg-<slug> --memory 4g --cpus 2
python3 tools/fuzz_runner.py run --case <slug> --label fuzz-01 --kind go-fuzz \
  --cwd src/repo --seconds 600 --cpus 2 --background -- go test -fuzz=FuzzTarget ./pkg/...

# 收尾：清理沙箱/工作树 + 双格式导出 + 脱敏封包
python3 tools/sandbox.py down --all
python3 verify/tools/case.py worktree-clean <slug>
python3 verify/tools/case.py export <slug> --finding <id> --dir submissions/<id>
python3 verify/tools/case.py seal <slug>
```

### 4. 快筛新鲜提交（Track B）
```bash
python3 tools/fresh_commit_radar.py --days 14 --dump-diffs 10 \
  --out backlog/radar-latest.md --diffs-out backlog/radar-diffs-latest.md
```
