# 05 · Environment Audit（本地软硬件与工具链实测盘点报告）

> 审计日期：2026-12-06 | 所有数据均来自本机命令实测（零假设、零推测）

---

## 1. 硬件与操作系统实测

| 维度 | 实测结果 | 对架构设计的硬约束 |
|---|---|---|
| **操作系统** | Microsoft Windows 11 家庭版 中文版（64 位，Build `10.0.26200`） | 无内置 Hyper-V；`02-环境` 实测 WSL2 无法启动（`HypervisorPresent=False`） |
| **CPU** | AMD Ryzen 9 7940HX（16 核 / 32 线程，AMD64） | 并发 I/O、静态分析、本地 SQLite/FTS5/向量检索算力充裕 |
| **内存 (RAM)** | **总计 15.2 GB，审计时刻仅剩 0.7 GB 可用** | **极关键约束**：严禁常驻重型 Docker/ES/Neo4j/本地大模型集群；所有后台服务必须轻量、按需延迟向量化与分批处理 |
| **GPU** | NVIDIA GeForce RTX 4060 Laptop GPU（**8,188 MiB 总显存 / 6,651 MiB 可用**）+ AMD Radeon 610M 核显 | 若需本地轻量嵌入模型，可按需短时使用或优先轻量 CPU/API 嵌入，避免常驻占满系统内存 |
| **磁盘** | `C:` 总容量 926.3 GB，**剩余 142.6 GB** | 空间充足，但需对原始论文 PDF/代码快照设置配额与增量存储 |

---

## 2. 运行时与基础依赖实测

| 组件 | 状态 | 实测版本与路径 | 风险 / 备注 |
|---|---|---|---|
| **Python (默认 `py -3`)** | `Verified`（**有架构隐患**） | `3.14.7` **32-bit** (`C:\Users\Asus\AppData\Local\Programs\Python\Python314-32\python.exe`)，SQLite `3.50.4` | **32 位限制**（内存上限 ~2GB 且缺主流 64 位扩展轮子）；已装 `hpack`/`h2`/`requests`/`pymupdf`/`pypdf`/`numpy`/`frida`/`ruff`/`uv` |
| **Python (`py -3.12`)** | `Verified` | `3.12` **64-bit** (`C:\Users\Asus\AppData\Local\Programs\Python\Python312-64\python.exe`) | 适合构建项目 64 位 `.venv` |
| **DSH 内置 Python** | `Verified` | `3.12.14` **64-bit** (`C:\Users\Asus\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe`)，SQLite `3.53.1` + **FTS5 OK** | 与 Web DSH 运行时完全同源，推荐作为 MCP/后端首选基准 |
| **Miniconda3** | `Verified` | `Python 3.14.7` 64-bit (`C:\Users\Asus\miniconda3\python.exe`) | 备选环境 |
| **Node.js / pnpm** | `Verified` | Node `v24.21.0` (`C:\Users\Asus\bin\node.cmd`)；npm (`dsh-tools`)；pnpm (`.codex\workbuddy\bin`) | 满足 Web DSH 与 CDP/Playwright 脚本需求 |
| **Java** | `Verified` | Java `25.0.1 LTS` 64-bit | 满足 Ghidra / JADX / Apktool / Burp(如后续安装) 需求 |
| **Go** | `Verified`（**未入 PATH**） | `go1.27.4 windows/amd64` (`C:\Users\Asus\go-sdk\go\bin\go.exe`) | 不在默认 PATH 中，工具调用器需显式注册路径 |
| **Rust / Cargo** | `Planned` (缺失) | 未安装 | 非当前刚需 |
| **Docker** | `Blocked` (缺失) | 未安装（且 Win11 家庭版 `HypervisorPresent=False`） | 不可作为默认强依赖 |
| **Git / GitHub CLI** | `Verified` | `git.exe` (`AppData\Local\dsh-tools\mingit\cmd`)；`gh.exe` (`Program Files\GitHub CLI\`) | **`gh` 已登录账号 `WorldExcuteMe`（scopes: `repo, read:org, gist, workflow`）**，可直接用于 GHSA/Patch Diff 采集 |
| **包管理器** | `Verified` | `winget` 可用；`choco`/`scoop` 未装 | 可用于按需安装原生 Windows 工具 |

---

## 3. 数据库与网络服务实测

| 组件 | 状态 | 实测结果 | 备注 |
|---|---|---|---|
| **PostgreSQL** | `Planned` (未安装) | `C:\Program Files\PostgreSQL` 不存在；`psql`/`pg_ctl`/`initdb` 缺失；`127.0.0.1:5432` 未监听 | 需在 Grill Me 决策：原生轻量化 SQLite 3.53 (WAL+FTS5+向量) + PG Schema 兼容，或通过 winget 安装本地 PostgreSQL |
| **SQLite + FTS5** | `Verified` | Python 3.12.14 内置 SQLite `3.53.1`，实测 `CREATE VIRTUAL TABLE ... USING fts5` 通过 | 零常驻进程开销、零内存负担、天然单文件备份 |
| **Web DSH 服务** | `Verified` | `127.0.0.1:3080` TCP 监听正常 | 正在运行，可实时验证集成效果 |
| **本地 HTTP 代理** | `Verified` | `127.0.0.1:7890` TCP 监听正常（环境变量 `HTTP_PROXY`/`HTTPS_PROXY` 已配置） | 经代理实测 `api.osv.dev`、`export.arxiv.org`、`services.nvd.nist.gov`（HTTP 200）全部连通 |

---

## 4. 安全工具链实测盘点

### 4.1 攻击面发现与漏洞扫描（ProjectDiscovery / Go 工具链）

| 工具 | 路径 | 实测版本 / 状态 | DSH / 流水线接入状态 |
|---|---|---|---|
| `subfinder` | `C:\Users\Asus\go\bin\subfinder.exe` | `v2.17.0` (`Verified`) | **未接入**（未入 PATH、DSH `config.json` 为空） |
| `dnsx` | `C:\Users\Asus\go\bin\dnsx.exe` | 可运行 (`Verified`) | **未接入** |
| `httpx` | `C:\Users\Asus\go\bin\httpx.exe` | 可运行 (`Verified`) | **未接入** |
| `katana` | `C:\Users\Asus\go\bin\katana.exe` | 可运行 (`Verified`) | **未接入** |
| `nuclei` | `C:\Users\Asus\go\bin\nuclei.exe` | `v3.11.1` (`Verified`，已知 go1.27 sonic 无害降级告警) + **15,012 条模板**（`C:\Users\Asus\nuclei-templates`） | **未接入** |
| `naabu` | `C:\Users\Asus\go\bin\naabu.exe` | 可运行 (`Verified`) | **未接入** |
| `ffuf` | `C:\Users\Asus\go\bin\ffuf.exe` | `2.1.0-dev` (`Verified`) | **未接入** |
| `interactsh-client` | `C:\Users\Asus\go\bin\interactsh-client.exe` | 可运行 (`Verified`) | **未接入** |
| `anew` | `C:\Users\Asus\go\bin\anew.exe` | 可运行 (`Verified`) | **未接入** |

### 4.2 Web 代理、浏览器、代码安全与本地靶场

| 类别 | 工具 | 实测状态 | 路径 / 备注 |
|---|---|---|---|
| **浏览器** | Microsoft Edge | `Verified` | `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`（Chrome/Firefox 未安装） |
| **浏览器自动化** | Playwright | `Planned` (缺失) | 需在 64 位 Python `.venv` 安装并复用本机 Edge（避免重复下载 Chromium 占空间） |
| **拦截代理** | Burp Suite / Caido / mitmproxy | `Planned` (均缺失) | 当前实战最大短板；`mitmproxy` 可直接自动化集成到研究引擎与流量捕获 |
| **代码安全 (SAST/API)** | Semgrep / CodeQL / Schemathesis | `Planned` (均缺失) | 建议优先安装 `semgrep`、`schemathesis` 及 Git Patch Diff 分析器 |
| **逆向工具 (已存硬盘)** | Ghidra `12.2` / JADX / Apktool / `jadx-headless-mcp` | `Verified`（硬盘存在） | 位于 `C:\Users\Asus\Tools\` 及 `REA_JADX_MCP_JAR`（未入 PATH） |
| **本地靶场** | OWASP Juice Shop | `Partial`（已克隆） | `C:\Users\Asus\labs\juice-shop`（Node.js 源码在本地，可作为 Training/Validation 本地靶场） |

---

## 5. 环境核心结论

1. **资源现实**：16 核 32 线程强 CPU + RTX 4060 8GB + 142GB 磁盘，但 **15.2 GB 总内存（剩余仅 0.7 GB）且无 Hyper-V/Docker/WSL2**。架构必须走 **Windows 原生、轻量常驻、延迟分析、低内存占用** 路线。
2. **现成红利**：Web DSH (`127.0.0.1:3080`)、64 位 Python 3.12.14 (SQLite 3.53.1 FTS5)、Node 24、Go 1.27 + 9 个 PD 工具 + 15,012 nuclei 模板、`gh` 已认证账号、`127.0.0.1:7890` 外网代理、Juice Shop 本地仓库 **全部就绪**，只需打通管道与治理边界即可立刻产生战力。
