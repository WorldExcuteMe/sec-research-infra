# Verification workbench

这个目录是验证与证据固化工作台。在 Lean V5 中，研究与验证已融合为**统一单闭环**：
Wave 0/1 直接复用 `verify/cases/<slug>/` 存放目标源码与审计清单（`audit/`），
Wave 2/3 直接调用 `verify/tools/case.py` 完成冷证伪、属性测试、最小补丁回归与脱敏封包；
收到外部报告时也从这里开始。目标不是替报告润色，而是用最少的工作得到一个可信的结论：
**证实、部分证实、证伪，或暂不能判断**。

## 怎么想

先只回答三个问题：

1. 原报告声称的可观察结果是什么？
2. 要让它成立，哪些条件必须同时成立？最容易断的是哪一个？
3. 最小、可在本机重跑的实验是什么？什么结果会直接推翻它？

工作顺序通常是：**pin → reproduce → isolate → patch → write**。

- `pin`：锁定仓库、commit、发行包、运行时和必要的配置。
- `reproduce`：先跑负向基线，再跑被指称的触发条件。
- `isolate`：一次只动一个变量，保存真实输出、退出码和必要哈希。
- `patch`：证实后做最小修改并重跑；证伪或不稳就直说。
- `write`：只写实际观察到的东西。报告可以否定原报告。

## 我自己的工作纪律

- **代码阅读只是线索，不是证实。** 结论必须落到一个可重跑的命令、一个
  观察值或一个失败。没有条件复现时，写成 `inconclusive`，不要补故事。
- **先证伪。** 先测会使问题不成立的前提：默认关闭、权限要求、已有校验、
  版本差异。失败也写进 `notes.md`，它是判断的一部分。
- **成对对照。** 至少一个正例和一个负例；每条仍成立的候选按根 `AGENTS.md` §2
  做最小补丁回归，无法安全构造时写明原因。Mock 的成功只证明 mock 之前的那一层。
- **本地边界。** 只在 `127.0.0.1`、本地容器、本地单测或明确授权的范围内
  测试；不接真实用户数据、不做生产写操作。用 `example-sentinel-token` 这类
  显示为 placeholder 的假值，不用真凭据。
- **不要过拟合原报告。** 原报告的“四个操作”“操作员信任边界”等概括也可能
  错。按源码和实际注册结果修正它，并在报告的修正一节写明。
- **是人类报告，不是流水线。** 不写内部评分标签、流程名或自造框架术语。
  少用形容，给出命令、关键片段、实际输出和边界。
- **原始材料与发布材料分开。** `runs/`、`work/`、`src/` 可以带本机路径、
  canary 和大日志；`report/` 是唯一准备给外部看的目录。

## 案例布局

所有工作放在 `verify/cases/<slug>/`（已 gitignore）。不要复用旧的
`runs/` 记录作模板；那些是重框架时代的产物。

```text
verify/cases/<slug>/
├── claim.md          # 原样的候选报告/交接单
├── notes.md          # 我的判断、尝试与未决问题（不是包装稿）
├── target.lock.json  # 源码 commit、包版本、运行时
├── audit/            # V5 深耕审计清单、雷达、不变量包、原语与度量
├── src/              # 固定 checkout（只读）
├── work/             # venv、数据库、临时配置、构建
├── poc/              # 值得留下的最小复现脚本 / 属性测试
├── runs/             # 原始 stdout/stderr 和命令记录
└── report/           # 只放准备发布的 report.md 与已脱敏附件
```

## 快速开始

从仓库根目录运行（Linux 远端优先使用 `python3`；Windows 本地可替换为 `py -3.12`）：

```bash
python3 verify/tools/case.py new 2026.12-short-name --source path/to/report.md
# 100GB 远端 Linux 推荐 --full 拉全量历史与 tags（支持 git log -S 与最新 Final release 核对）
python3 verify/tools/case.py pin 2026.12-short-name https://github.com/owner/repo <commit> --full --name repo
# 小包/仅验证单模块时可改用稀疏浅克隆：--path src/package
python3 verify/tools/case.py run 2026.12-short-name negative -- python3 poc/proof.py --negative
python3 verify/tools/case.py run 2026.12-short-name positive -- python3 poc/proof.py --positive
python3 verify/tools/case.py seal 2026.12-short-name
```

`run` 保存完整 argv、开始时间、退出码、标准输出/错误和哈希；它原样打印
输出并返回相同退出码。它默认在案例根目录下执行，所以 `poc\proof.py` 写相对路径。
`seal` 只打包 `report/`，先运行 `tools/sanitize_check.py`，遇到本机路径、凭据、
旧框架术语或未扫描的附件会拒绝封包（二进制附件需先人工检查，再用
`--ack-attachments` 显式确认）。

详见：

- `INTAKE.md` — 研究交接的最小字段（需要时补问，不猜）。
- `REPORT.md` — 最终报告的骨架；按内容取舍，不写空章节。
- `ENVIRONMENTS.md` — 常见本地验证环境的最小做法。
- `tools/README.md` — `case.py` 的子命令和工件语义。
