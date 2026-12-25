# sec-research-infra (Lean V5 · AGY Remote Linux Edition)

双通道反偷懒安全研究工作区：**本源架构深挖 Critical/High（自适应切片 + 多 Agent 强 Schema 编排 + Stop Hook 硬门禁）** + 新鲜后端 Diff 快筛 + 100GB 远端 Linux 单闭环冷证伪。

> 旧版重型框架（v3.1）已保存在本地备份标签 `v3.1-heavy-infra-archive`（未推送远端）。

## 目录结构

```text
.
├── AGENTS.md                        # 核心纪律（≤60 行，只管下限不封上限）
├── .agents/
│   ├── hooks.json                   # Stop Hook：防提前满足偷懒门禁
│   ├── hooks/anti_satisficing_stop.py
│   └── skills/deep-audit-v5/SKILL.md # 按需加载的 V5 深耕完整操作手册
├── tools/
│   ├── bootstrap_remote.sh          # 远端 Linux 分层环境引导 + Docker/原生服务探测
│   ├── wave0_slice.py               # Wave-0：软性温度检查 + 三雷达 + 自适应切片
│   ├── audit_workflow.py            # run_workflow 多切片编排（断点续扫 + Wave 2/3）
│   ├── screen.py                    # H1/Bugcrowd 开源赏金目标筛选（纯标准库）
│   ├── radar_targets.json           # 活跃赏金目标仓配置（支持每仓 per_repo）
│   ├── fresh_commit_radar.py        # v2：新鲜提交评分 + oss-scanner 避坑 + Diff 级直出
│   └── sanitize_check.py            # 提交前确定性脱敏门禁（支持 .zip 透扫）
├── verify/                          # 统一冷证伪、运行记录与封包工作台（Linux 优先）
│   ├── tools/case.py                # new / pin --full / run / seal
│   └── cases/                       # 本地案例、源码、audit/ 与报告（gitignored）
├── backlog/                         # 本地账本、雷达与运行时状态（大部分 gitignored）
└── runs/                            # 历史验证与报告产物（gitignored）
```

## 快速开始（`agy --remote-agent` 远端 Linux）

### 1. 初始化远端环境（Base <30s + 按需装栈）
```bash
bash tools/bootstrap_remote.sh
bash tools/bootstrap_remote.sh --stack go,python,services
```
生成 `backlog/env-capabilities.json`；若托管容器无嵌套 Docker 权限，会自动推荐使用原生本地服务（`--stack services`）。

### 2. 深耕一个仓库（Track A · 3–4 小时断点续扫）
```bash
python3 verify/tools/case.py new <slug> --title "<target>"
python3 verify/tools/case.py pin <slug> https://github.com/<owner>/<repo> <commit> --full --name repo
python3 tools/wave0_slice.py --case <slug> --repo <owner>/<repo> --activate
```
随后在 `agy` 中用 `run_workflow` 运行 `tools/audit_workflow.py`（传入 `Args={"case_dir": "verify/cases/<slug>"}`），完成后执行：
```bash
python3 verify/tools/case.py seal <slug>
```

### 3. 快筛新鲜提交（Track B）
```bash
python3 tools/fresh_commit_radar.py --days 14 --dump-diffs 10 \
  --out backlog/radar-latest.md --diffs-out backlog/radar-diffs-latest.md
```

### 4. 拓展开源赏金目标
```bash
python3 tools/screen.py --oss-only --platform bugcrowd --top 25
```
