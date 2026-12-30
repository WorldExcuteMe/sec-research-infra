# case.py

一个小型、只用标准库的验证工作台脚手架。从仓库根目录运行
`python3 verify/tools/case.py --help`（Windows 本地可用 `py -3.12`）。

## new

```bash
python3 verify/tools/case.py new <slug> [--source <report.md>] [--title <title>]
```

在 `verify/cases/<slug>/` 建 `claim.md`、`notes.md`、`target.lock.json` 和
`src/`、`work/`、`poc/`、`runs/`、`report/`。`--source` 会原样复制原始报告
到 `claim.md`；不会改写它。

## pin

```bash
python3 verify/tools/case.py pin <slug> <repo-url> <commit> [--name <repo>] [--full | --path <path> ...]
```

默认做稀疏、blobless 的浅 fetch；在 100GB 远端 Linux 深耕时传 **`--full`**
拉取完整提交历史、blobs 与 tags（支持 `git log --all`、`git log -S` 与最新 Final release 核对，
不可与 `--path` 同时使用）。精确 checkout 目标 commit 并写入 `target.lock.json`
的 `sources`（含 `full_clone` 字段）。不运行构建，也不改源码。拉取或 checkout
失败会删掉未完成的 `src/<name>`，可原地重试。

## run

```bash
python3 verify/tools/case.py run [--cwd <rel>] [--timeout <s>] [--force] <slug> <label> -- <command> [args...]
```

在案例根目录（或 `--cwd` 的相对目录）运行命令，保存：

- `runs/<label>.stdout` / `runs/<label>.stderr`：原始字节；
- `runs/<label>.json`：argv、cwd、UTC 时间、耗时、退出码、超时、输出哈希；
  还记录 runner Python/platform、`target.lock.json` 哈希，以及已 pin 源码的
  HEAD、dirty 状态哈希、diff 哈希在运行前后的值。

它不记录环境变量（避免把凭据写入工件），也不改变子进程的退出码。默认
拒绝覆盖同名 label；确需重跑用 `--force`。

选项写在 `<slug>` 之前；`<label>` 之后的全部内容都作为命令传给子进程。
`--timeout` 是 Python 的直接子进程超时（退出 124），不负责清理孙进程，
也不是沙箱边界。

## seal

```bash
python3 verify/tools/case.py seal [--ack-attachments] <slug>
```

要求 `report/report.md` 存在。只处理 `report/`；拒绝软链接、`.git`/`node_modules`
等扫描器会跳过的目录，以及 zip/tar 等嵌套包。先运行 `tools/sanitize_check.py`，
有发现或任何 `WARN:` 就退出 1，不写最终 zip；每次 seal 开始先删除旧的 zip
与 `.sha256`，失败时不会留下看似本次成功的旧包。

`sanitize_check.py` 只扫描文本。图片、PDF 和视频不会被它检查；这些文件存在时
`seal` 会拒绝，除非你已经逐张裁掉用户名、token、地址栏、主机名和本机路径，
然后使用 `--ack-attachments` 明确确认。通过后写 `report/SHA256SUMS.txt`、
`<slug>.zip` 和 `<slug>.zip.sha256`（案例目录）。`runs/`、`src/`、`work/`、
`notes.md` 永远不会被自动打进 zip。

## prior_art_check.py

```bash
python3 verify/tools/prior_art_check.py <slug> \
  --query unique_function_name \
  --query UniqueClassName \
  --query unique_file.cpp
```

复核前的公开先例检查（要求已安装并登录 `gh`）。对每个标识符默认生成带引号的 GitHub 精确查询
（`--query 'raw:<GitHub 查询>'` 可传原始语法），经已登录的 `gh api
search/code` 搜索 GitHub 全站，按仓库/路径归类为：

- `writeup_candidate`：第三方仓库中看起来像审计报告、writeup、PoC 的路径
  （markdown/HTML/文本、`Bug-Bounties`/`audit`/`findings`/`poc` 等目录）；
- `other_source`：其他非 fork 仓库的源码命中，可能是下游集成或分析；
- `target_repo` / `fork`：目标仓库自身和 fork（通常只是复制的源码）。

输出默认写到案例的 `runs/public-prior-art-<UTC>/`：`summary.md` 供人工阅读，
`results.json` 保存归类后的命中，`raw/query-NN.json` 保存 GitHub 原始响应。
`--target-repo owner/repo` 未指定时从 `target.lock.json` 推导；可用
`--queries-file` 批量提供关键词，`--per-page` 调整抓取数量。

**限制：** GitHub code search 需要认证且有速率/索引范围限制；结果不是穷尽性
检索。必须再查 issue/PR、CVE/GHSA、Vendor Tracker 与最新 release，并逐份
阅读候选。工具只负责发现候选，不能自行判断是否同源重复，更不能把缺少命中
当作新颖性的证明。

## wsl-exec.sh

```powershell
wsl.exe bash /mnt/c/<repo>/verify/tools/wsl-exec.sh /mnt/c/<repo>/<script>.sh
```

在 WSL2 里执行一个脚本文件：先剥掉 CRLF 的 CR，避免 `$@`、引号等被 `\r` 污染；
已设置的 `HTTP_PROXY` 等代理变量原样透传。脚本本身请用 LF 写好（用 `write` 工具新建即为 LF）。
配合 `ENVIRONMENTS.md` 的沙箱降级顺序使用：整条验证改到 WSL 执行时，
结果日志拷回案例 `runs/` 并注明环境。

## setup-wsl-verify.sh

验证专用 WSL 发行版 `Ubuntu-Verify` 的工具链一键安装（幂等，可反复跑）：

```powershell
# 首次导入（官方 rootfs 非交互导入，root 用户）:
curl.exe -L -x http://127.0.0.1:7890 https://cloud-images.ubuntu.com/wsl/releases/24.04/current/ubuntu-noble-wsl-amd64-wsl.rootfs.tar.gz -o $env:TEMP\opencode\ubuntu-noble-wsl.tar.gz
wsl --import Ubuntu-Verify $env:LOCALAPPDATA\WSL\Ubuntu-Verify $env:TEMP\opencode\ubuntu-noble-wsl.tar.gz --version 2
# 装工具链（base=系统包, rust=rustup+rustfmt/clippy, runtime=Go+Node）:
wsl.exe -d Ubuntu-Verify bash /mnt/c/<repo>/verify/tools/wsl-exec.sh /mnt/c/<repo>/verify/tools/setup-wsl-verify.sh all
```

代理自动探测（host 回环优先、网关 IP 兜底）；发行版被注销后重跑上面两步即可恢复。
