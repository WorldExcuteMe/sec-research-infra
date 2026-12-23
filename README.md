# sec-research-infra (Lean v4)

极简安全研究工作区：**双通道发现（本源架构深挖 Critical/High + 新鲜后端 Diff 快筛）** + 不变量证明断裂 + 最小单测闭环。

> 旧版重型框架（v3.1）已保存在本地备份标签 `v3.1-heavy-infra-archive`（未推送远端）。

## 目录结构

```text
.
├── AGENTS.md                 # 核心纪律（只管验证下限，不封探索上限）
├── backlog/
│   ├── README.md             # 说明（已追踪）
│   ├── TRACKER.md            # 本地存货与撞车账本（gitignored）
│   ├── radar-latest.md       # 最新雷达榜单（gitignored）
│   ├── radar-diffs-latest.md # Top N 新鲜后端逻辑精简 diff 包（gitignored）
│   └── screen-shortlist.*    # H1/Bugcrowd 项目筛选榜单（gitignored）
├── tools/
│   ├── screen.py             # H1/Bugcrowd 开源赏金目标筛选与打分（纯标准库）
│   ├── radar_targets.json    # 活跃赏金目标仓配置（支持每仓 per_repo 覆盖）
│   ├── fresh_commit_radar.py # v2：新鲜提交评分 + oss-scanner 避坑 + Diff 级直出
│   └── sanitize_check.py     # 提交前确定性脱敏门禁（纯标准库，支持 .zip 透扫）
└── runs/                     # 本地验证与报告产物（gitignored）
```

## 快速开始

### 1. 拓展开源赏金目标（通道 A：本源深挖选靶）
```bash
python tools/screen.py --oss-only --platform bugcrowd --top 25
```
复用 `runs/_data/` 缓存，需更新数据时加 `--refresh`。

### 2. 跑新鲜提交雷达并导出后端精简 Diff（通道 B：快筛）
```bash
python tools/fresh_commit_radar.py \
  --days 14 \
  --dump-diffs 10 \
  --out backlog/radar-latest.md \
  --diffs-out backlog/radar-diffs-latest.md
```
常用参数：`--repo owner/repo`、`--platform Bugcrowd`、`--include-oss-scanner-diffs`、`--skip-oss-scanner`。

### 3. 提交前脱敏与术语门禁
```bash
python tools/sanitize_check.py runs/<target>/submission/
```
命中本机绝对路径（含 JSON 转义与 Linux `/home/`）、疑似凭据/Token/Cookie/私钥或内部流水线术语时返回退出码 `1`；`.zip` 会只读透扫文本成员，其他压缩包会提示先解压再扫。

### 4. 推荐轻量 CLI 工具（Windows `winget`）
```powershell
winget install --exact BurntSushi.ripgrep.MSVC sharkdp.fd ast-grep.ast-grep jqlang.jq
```
