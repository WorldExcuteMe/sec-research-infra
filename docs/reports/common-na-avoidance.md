# 常见 N/A 与规避（保住 signal / accuracy）

> 一个 N/A 抵掉两个 Low 的收益。新手期最贵的不是没找到洞，是**交了不该交的单**。
> 下表是 H1/Bugcrowd 三判的高频 N/A 原因，以及"提前自我否决"的方法。

## 一、按原因分类

| N/A 原因 | 三判留言典型措辞 | 提前规避 |
|---|---|---|
| **Out of scope** | "The asset is not in scope" | 提交前把 scope 原文粘进报告；`*.x.com` 不含裸域，`x.com` 不含 `*.x.com` |
| **Not a security issue / best practice** | "This is a best practice recommendation" | 缺 HSTS/CSP/X-Frame/SPF、版本号泄露、自动补全泄露邮箱 → 不交 |
| **Duplicate** | "This was reported previously" | 提交前搜 Hacktivity 同类公开报告；搜 `endpoint + keyword`；越权类先看有没有已公开的同类 |
| **Informative / no impact** | "We are aware / no security impact" | 只交能说清**业务影响**的；"理论上可遍历"不算 |
| **Requires unlikely user interaction** | "Requires the victim to paste code" | 自 XSS、需受害者粘贴、需受害者安装 → 不交 |
| **Known / accepted risk** | "This is a known limitation" | 先读项目 policy 的 "Out of scope" 与 "Known issues" 段 |
| **Not exploitable as described** | "We could not reproduce" | 报告必须给**完整可重放请求**；用两个账号；给时间戳；给两次复现 |
| **Automated scanner output** | "Please provide manual verification" | 扫器结果只作线索，**必须手工复现**并给请求 |
| **Excessive / abusive testing** | "Your testing caused..." | 限速 `-rl 20 -c 10`；不做压测；并发测试只打自己账号 |
| **Third-party / supply chain** | "This asset is managed by a third party" | scope 里的 `*.thirdparty.com` 一律不碰 |

## 二、"看起来像洞、其实不是"的清单（直接放弃）

- 缺少安全响应头（CSP / HSTS / X-Frame-Options / X-Content-Type-Options）
- Cookie 缺 `Secure` / `HttpOnly`（除非能证明被利用）
- `Server` / `X-Powered-By` 版本号
- 目录列表但无敏感文件
- 登录页用户名枚举（除非项目明确收）
- 登出 CSRF
- 无速率限制（除非能证明暴力破解成功，且项目收这类）
- 邮件 SPF/DMARC 配置建议
- 点击劫持（不涉及资金/权限操作）
- 开放重定向（未串成 token 窃取）
- 自 XSS
- SSL/TLS 配置建议（弱套件、TLS 1.0）
- `robots.txt` 里有敏感路径（路径本身不可访问）
- 内部 IP 泄露在响应头（无进一步利用）
- 前端注释里的 TODO / 内网地址（无凭证）

## 三、"可能被判 N/A，但值得争取"的情况

| 情况 | 争取方法 |
|---|---|
| 信息泄露被判 Informative | 证明泄露内容**可直接用于下一步**：key 能用、路径可访问、拓扑可定位 |
| 越权被判 "requires knowing the id" | 证明 id **可预测**（自增 / UUIDv1 / 时间戳）或**可从其他接口获得** |
| SSRF 只回 DNS 被判 Low | 补一条"能读到内网响应内容"的证据（仅在项目允许时） |
| 逻辑洞被判 "intended behavior" | 引用产品文档/定价页，证明行为与官方声明矛盾 |
| 子域接管被判 "no impact" | 在子域上托管**你自己的**证明页，截图，说明 cookie 作用域/邮件域影响 |

## 四、与 triager 沟通的三条规矩

1. **只谈事实**：原始请求、响应、时间、账号。不写"我觉得"、"这明显是"。
2. **不刷评论**：一次补充说明 + 一次申诉足够。反复顶帖会被降权。
3. **接受降级但记录理由**：被判 Informative 的，把理由抄进 `runs/<program>/lessons.md`，下次同类直接跳过。

## 五、每次提交前的 60 秒自我三判

1. **如果我是 triager，第一眼能不能看懂"打了什么、拿到什么"？** 看不懂 → 重写 Summary。
2. **这个影响，产品方能说"这是我们设计如此"吗？** 能 → 找更强的证据或放弃。
3. **这条会不会已经是 dup？** 搜过 Hacktivity 和 Google `site:hackerone.com "endpoint"` 了吗？
