# 环境配方（按最小需要选择）

不要为了显得完整而装一整套平台。先选能直接决定声明真假的**最小**环境；
其余环境只写未测。

## 源码固定

```bash
# 100GB 远端 Linux 深耕推荐全量克隆（支持 git log --all / git log -S / Final release 核对）
python3 verify/tools/case.py pin <slug> https://github.com/owner/repo <commit> --full --name repo
# 仅单模块快验时可用稀疏浅克隆（注意：blobless 浅克隆严禁跑 git log -S）
python3 verify/tools/case.py pin <slug> https://github.com/owner/repo <commit> --path src/pkg --name repo
git -C verify/cases/<slug>/src/repo rev-parse HEAD
```

*(Windows 本地可将 `python3` 替换为 `py -3.12`。)*

用 commit，不用浮动的 main。记录到 `target.lock.json`。`work/` 里的下载、wheel、
临时数据库都可删；`src/` 的 commit 不能悄悄改。

## 远端 Linux 环境（agy `--remote-agent`）

- 动手前先看 `backlog/env-capabilities.json`（由 `bash tools/bootstrap_remote.sh` 生成）。
- 需要语言工具链或本地服务时按需安装：`bash tools/bootstrap_remote.sh --stack go,rust,node,java,cpp,python,services,docker`。
- **Docker 优先、原生降级**：托管容器/microVM 未必开放嵌套 Docker daemon（`docker_usable: false`）。此时不要死磕 DinD，直接用原生运行时和本地进程（如临时目录 `initdb`/`postgres`、`redis-server --port <ephemeral>`、`sqlite3`）绑定 `127.0.0.1` 完成真实链路验证。

## 本地 Python 程序

- 单独 venv 或锁定的 lockfile；记录 Python 版本和真正影响行为的包版本。
- 优先直接导入未修改的源码，通过真实入口执行；不要绕过参数校验/调度层。
- 网络替身放在 `127.0.0.1` 的临时端口；自签 TLS 能证明证书校验分支，
  但不能证明真实 MITM。
- 如果需要替换一个内部组件，说明“替换前经过哪一层”，以及替换后还剩下
  什么没有被证明。例如 recording transport 只能证明有没有发出调用，
  不能证明 AWS IAM 真的允许。

## 本地服务 / 浏览器

- 小型服务优先用系统已有的 runtime，或官方 Docker image；固定 image
  digest，不要 `latest`。
- 浏览器验证用本地 build 或本地服务，保存实际页面/网络结果；不要拿
  生产站点做输入。
- 数据库用临时目录/内存实例，结束后删除；不要复用真实数据。

## 最小复现脚本与属性测试

- 放 `poc/`，从固定输入生成输出，断言失败的退出码必须非零。
- 用 `verify/tools/case.py run <slug> <label> -- ...` 保存输出和退出码。
- 对解析差分（LangSec）、状态机非单调翻转等不变量，优先在 100GB 远端 Linux 上写轻量**可执行属性/差分探针**（如 Python `hypothesis`、Rust `proptest`、`go test -fuzz`），直接拿反例而非停留在纸面推理。
- 如果同一脚本要测多种情况，在 JSON 或 stdout 中逐项写 `true/false`，
  不用含糊的“看起来成功”。
- 不要留真实 API key、会话 Cookie、Authorization、私钥；需要时用
  `example-sentinel-token` 这种含 `example` 的本地假值，并在报告里写它是伪造的。
  `tools/sanitize_check.py` 的 placeholder 判定会识别 `example`。

## 记录

- `target.lock.json`：repo、commit、包版本、Python/OS、关键依赖；
- `notes.md`：想法、否定结果、失败堆栈、尚未解决的问题；
- `runs/`：原始输出与命令记录，保留本地；
- 报告只引用已验证的内容，不引用猜测；原始绝对路径不要进报告。
