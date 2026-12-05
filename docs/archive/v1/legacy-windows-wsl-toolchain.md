# 环境与工具链（本机实测结论，2026-11）

## 0. 实测结果 —— 这决定你走哪条路

### 已装好（本次完成，可直接用）

| 组件 | 版本 / 路径 | 说明 |
|---|---|---|
| **Go** | go1.27.4 → `C:\Users\Asus\go-sdk\go\bin` | 从阿里云镜像下载（go.dev 被墙），GOPATH=`C:\Users\Asus\go` |
| **subfinder** | v2.17.0 → `C:\Users\Asus\go\bin\subfinder.exe` | 被动子域枚举 |
| **dnsx** | v1.2.x → `go\bin\dnsx.exe` | 解析/批量查询 |
| **httpx** | v1.7.x → `go\bin\httpx.exe` | 探活/指纹/标题 |
| **nuclei** | v3.x（231MB）→ `go\bin\nuclei.exe` | 精确模板打 Nday（模板另行下载） |
| **katana** | v1.2.x → `go\bin\katana.exe` | 爬虫 + JS 提取 |
| **naabu** | v2.4.x → `go\bin\naabu.exe` | 端口（仅 scope 允许时用） |
| **ffuf** | 2.1.0-dev → `go\bin\ffuf.exe` | 目录/参数爆破（小字典+限速） |
| **interactsh-client** | v1.2.x → `go\bin\interactsh-client.exe` | 带外验证（SSRF/盲打） |
| **anew** | v0.1.1 → `go\bin\anew.exe` | 去重管道 |
| **Python** | 3.14.7（`py -3`） | `tools/*.py` 的主执行器 |

> 装工具的关键环境变量（每次新开终端要带上，建议写进系统 PATH）：
> ```powershell
> $env:Path = "C:\Users\Asus\go\bin;C:\Users\Asus\go-sdk\go\bin;$env:Path"
> $env:GOPROXY = 'https://goproxy.cn,direct'   # proxy.golang.org 在本机不可达
> ```

### 仍然缺（不影响现在开工）

| 组件 | 状态 | 影响 |
|---|---|---|
| **WSL2** | ⚠️ 已注册 Ubuntu，**起不来**（`HypervisorPresent=False`，`HCS_E_HYPERV_NOT_INSTALLED`） | 只能用 Windows 原生链路；`tools/recon.sh` 暂时跑不了 |
| Git Bash | ❌ 无 `bash.exe`（mingit 只有 git.exe） | 同上 |
| Burp / Caido | ❌ 未装 | 逻辑洞、越权、改包必需，**这是当前最大短板** |
| FOFA_KEY / VPS | ❌ 未配 | 打 H1/Bugcrowd 不需要 FOFA（用 crt.sh/公开源足够）；VPS 用于 SSRF 带外 |
| nmap / masscan / fscan / gogo / suo5 / frp / chisel | ❌ 未装 | 这些是**内网/隧道**阶段用的，H1 场景基本用不上 |

> **结论：主流程走 Windows 原生（Python + Go 工具），不要指望 WSL。**
> 想用 WSL 就得先开虚拟化（第 2 节），但那是**可选项**，不影响现在开工。

---

## 1. 现在就能跑起来（零安装，先验证流程）

```powershell
cd C:\Users\Asus\CodeBuddy\网站漏洞研究

# 1) 范围闸门
py -3 tools\scope_guard.py list
py -3 tools\scope_guard.py check https://api.example.com/v1/users

# 2) 侦察流水线（纯标准库，无需任何工具）
py -3 tools\recon.py --program "LOCAL FIXTURE" --hosts runs\_hosts.txt

# 3) 只看会做什么，不发请求
py -3 tools\recon.py --program "LOCAL FIXTURE" --domain fixture.local --dry-run
```
> 已用本机 `127.0.0.1:8765` 靶场实测通过：探活 / 标题 / 指纹 / JS 提取 / 密钥正则 / 出界拒绝，全部正常。

---

## 2. 想用 WSL（可选，需要管理员 + 重启）

```powershell
# 管理员 PowerShell
dism.exe /online /enable-feature /featurename:Microsoft-Windows-Subsystem-Linux /all /norestart
dism.exe /online /enable-feature /featurename:VirtualMachinePlatform /all /norestart
# 重启后
wsl --set-default-version 2
wsl -d Ubuntu -- bash -lc "uname -a"
```
> 重启后如果还是起不来，检查 BIOS 里 `SVM Mode / VT-x` 是否开启（ROG 主板在 `Advanced → CPU Configuration`）。
> WSL 通了之后可以改用 `tools/recon.sh`（bash 版，产物一致）。

---

## 3. Go 工具链（已装完，下面是复现/升级用的命令）

本机 `go.dev` **不可达**（302 → dl.google.com 超时），走阿里云镜像装的 Go；`proxy.golang.org` 也不可达，模块走 `goproxy.cn`。

```powershell
# 1) Go 本体（已装到 C:\Users\Asus\go-sdk）
curl.exe -fL -o $env:TEMP\go.zip "https://mirrors.aliyun.com/golang/go1.27.4.windows-amd64.zip"
Expand-Archive $env:TEMP\go.zip -DestinationPath C:\Users\Asus\go-sdk -Force
$env:Path = "C:\Users\Asus\go-sdk\go\bin;$env:Path"

# 2) 模块代理 + 工具
$env:GOPROXY = 'https://goproxy.cn,direct'
$env:GOSUMDB = 'sum.golang.google.cn'
$env:GOBIN   = 'C:\Users\Asus\go\bin'

go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install github.com/projectdiscovery/katana/cmd/katana@latest
go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
go install github.com/ffuf/ffuf/v2@latest
go install github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest
go install github.com/tomnomnom/anew@latest

# 3) nuclei 模板（首次必做，~1 万条）
nuclei -update-templates -silent
```

**永久生效**（一次性，写入用户环境变量）：
```powershell
setx PATH "$env:PATH;C:\Users\Asus\go\bin;C:\Users\Asus\go-sdk\go\bin"
setx GOPROXY "https://goproxy.cn,direct"
```

**已知无害告警**：`nuclei` 启动时提示 `sonic/ast only supports go1.17~1.26`——因为本机 Go 是 1.27.4，会自动 fallback 到 `encoding/json`，功能不受影响。

验证：
```powershell
subfinder -version      # v2.17.0
ffuf -V                 # 2.1.0-dev
httpx -version; nuclei -version
```

**用哪一层做什么**：

| 环节 | 用什么 | 备注 |
|---|---|---|
| 子域被动枚举 | `tools/recon.py`（crt.sh + HackerTarget）或 `subfinder` | 前者零配置，后者覆盖更全 |
| 探活/指纹 | `recon.py` 或 `httpx -sc -title -td -server -cdn` | `-rl 20 -c 10` 起 |
| 爬虫/接口 | `recon.py`（同 host 浅爬 + JS 提取）或 `katana -jc -d 3` | JS 提取是主力 |
| 精确漏洞模板 | `nuclei -t <单模板> -rl 20` | **只在允许自动化的项目用** |
| 目录/参数 | `ffuf -w 小字典 -rate 20` | 别上大字典，容易判滥用 |
| 带外验证 | `interactsh-client` | SSRF / 盲打必备 |

---

## 4. 每个项目的固定前置（30 秒）

```powershell
cd C:\Users\Asus\CodeBuddy\网站漏洞研究
py -3 tools\scope_guard.py check https://target.example.com    # 必须 IN 才继续
mkdir runs\<program> -Force
```
把 scope 页面截图存 `runs\<program>\scope-YYYYMMDD.png`（项目方改 scope 时这是唯一凭据）。

---

## 5. Burp Suite / Caido（手工打逻辑洞的核心）

1. 装 **Caido**（轻、免费版够用）或 **Burp Community**
2. 浏览器用**独立 profile**（Firefox `about:profiles` 新建 `h1`），只装 FoxyProxy
3. 必做设置：
   - `Match and Replace`：删掉 `Accept-Encoding: gzip, deflate, br`（避免乱码）
   - `Scope`：按项目明确授权的资产和路径配置。Scope 是工具的范围设置，网络隔离由独立的网络策略负责。
   - 插件：`Autorize`（自动重放测越权）、`Param Miner`（隐藏参数）、`Turbo Intruder`（限速并发）、`JWT Editor`
4. **限速**：Resource Pool `max concurrent = 5`、`throttle 200ms`；Turbo Intruder `rate=10`
5. 找到疑点先 `Copy as curl` 存 `runs\<program>\evidence\`，再动手改，避免复现时找不到原始包

---

## 6. 字典（放 `wordlists\`）

```powershell
mkdir wordlists -Force; cd wordlists
$base='https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content'
curl.exe -LO "$base/api/api-endpoints.txt"
curl.exe -LO "$base/raft-small-words.txt"
curl.exe -LO "$base/common.txt"
```
> H1/Bugcrowd 场景优先 `api-endpoints.txt` + 手工翻 JS；`raft-large` 这类大字典请求量太大，容易触发滥用判定。

---

## 7. 尚缺、需要你决定的三件事

| 缺什么 | 影响 | 怎么补 |
|---|---|---|
| **Go + 扫描器**（第 3 节） | 只能用 `recon.py` 的轻量探活，做不了 nuclei/katana 的深挖 | 跑第 3 节命令，10 分钟 |
| **Burp/Caido** | 逻辑洞、越权、改包几乎做不了 | 装 Caido，10 分钟 |
| **VPS + interactsh** | SSRF / 盲 XSS / 盲注只能靠公共 DNSLog（有数据留存顾虑） | 有 VPS 就用；没有先用 interactsh 公共节点 |

> 这三项补齐之前，你可以先做：**项目筛选（01）、报告模板（04）、计划（05）、scope 录入与流程演练**。
