# sec-research-infra (Lean v4)

极简、以新鲜 diff 和不变量证明断裂为核心的安全研究工作区。

> 旧版重型框架（v3.1）已保存在本地备份标签 `v3.1-heavy-infra-archive`（未推送远端）。

## 目录结构

```text
.
├── AGENTS.md                 # ≤60 行核心研究纪律（工业界实战对齐）
├── backlog/
│   ├── README.md             # 说明（已追踪）
│   ├── TRACKER.md            # 本地存货与撞车账本（gitignored）
│   ├── radar-latest.md       # 最新雷达榜单（gitignored）
│   └── radar-diffs-latest.md # Top N 新鲜后端逻辑精简 diff 包（gitignored）
├── tools/
│   ├── radar_targets.json    # 活跃赏金目标仓配置
│   ├── fresh_commit_radar.py # v2：新鲜提交评分 + oss-scanner 避坑 + Diff 级直出
│   └── sanitize_check.py     # 提交前确定性脱敏门禁（纯标准库）
└── runs/                     # 本地验证与报告产物（gitignored）
```

## 快速开始

### 1. 跑新鲜提交雷达并导出后端精简 Diff
```bash
python tools/fresh_commit_radar.py \
  --days 14 \
  --dump-diffs 10 \
  --out backlog/radar-latest.md \
  --diffs-out backlog/radar-diffs-latest.md
```
常用参数：`--repo owner/repo`、`--platform Bugcrowd`、`--include-oss-scanner-diffs`、`--skip-oss-scanner`。

### 2. 提交前脱敏与术语门禁
```bash
python tools/sanitize_check.py runs/<target>/submission/
```
命中本机绝对路径、疑似凭据/Token/Cookie/私钥或内部流水线术语时返回退出码 `1`。

### 3. 推荐轻量 CLI 工具（Windows `winget`）
```powershell
winget install --exact BurntSushi.ripgrep.MSVC sharkdp.fd ast-grep.ast-grep jqlang.jq
```
