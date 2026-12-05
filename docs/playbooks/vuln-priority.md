# 漏洞类型优先级（小项目 ROI 排序）

> 排序依据：**在小项目里的命中率 × 被 triager 判 valid 的概率 × 拿分档位**。
> 前 5 类覆盖了新手期 80% 的有效单。注入类排后面不是不重要，是**竞争大、手工成本高**。

---

## T0：BOLA / IDOR（对象级越权）—— 新手第一得分点

**为什么高**：小项目几乎都有，自动化扫不到，triager 一眼就能复现。

**打法**：
1. 注册**两个账号** A、B（同一项目，同角色）
2. 用 A 登录，把每个带 id 的请求抓下来：`GET /api/v1/users/1001`、`/orders/8823`、`/files/5512`
3. **只改 id 为 B 的对象 id**，其余 header/cookie 完全不动
4. 若返回 200 且是 B 的数据 → 确认；若 403/404 → 试 `?user_id=`、`X-User-Id`、`tenant` 等旁路参数

**有效判据**：返回体中含**属于另一个账号**的字段（邮箱、订单号、文件名），且无法用"公开数据"解释。
**必做**：截 1 条就停，报告写明 `Stopped after 1 record; no enumeration performed.`

**变体（命中率同样高）**：
- `PUT/PATCH/DELETE` 改别人的对象（**只在测试账号间做，不删真实数据**）
- 用 A 的 token 访问 B 的导出/下载接口
- GraphQL：`query { user(id: "other-id") { email } }`
- 路径穿越式：`/api/v1/users/me/../other-user`

---

## T0：认证与授权绕过

- **未授权访问**：把 `Cookie`/`Authorization` 整个删掉，重放所有 API。返回 200 就是未授权（很多内部接口只靠前端拦）
- **JWT**：`alg:none`、弱密钥（`hashcat -m 16500`）、`kid` 注入、claim 篡改（`role:user → admin`）后是否被服务端接受
- **密码重置逻辑**：token 可预测/可复用/不绑用户、`Host` 头注入改重置链接域名、验证码回显在响应里
- **OAuth/OIDC**：`redirect_uri` 宽松匹配（`https://app.com.evil.com`）、`state` 缺失、`response_mode=fragment` 泄露
- **记住我 / 长期 token**：登出后是否失效（不失效 = Medium 起步）

---

## T1：业务逻辑（小项目最容易被忽略的金矿）

| 场景 | 测法 | 典型档位 |
|---|---|---|
| 优惠券/兑换码 | 重复使用、并发兑换（Turbo Intruder 单包 20 并发）、大小写/空格变体 | Medium |
| 价格/数量 | 传负数、`0`、小数、超大数、改 `price` 字段、currency 混淆 | High |
| 试用/订阅 | 改 `plan` 参数、绕过 paywall 直接调 API、过期后 token 仍有效 | Medium |
| 邀请/推荐 | 自己邀请自己、无限领奖励、改 `inviter_id` | Low–Medium |
| 密码/邮箱变更 | 改邮箱不验证旧邮箱、验证码可爆破（试 5 次就停） | Medium |
| 审批/工单流 | 跳过审批直接改状态、把别人的申请改到自己名下 | Medium–High |
| 限流缺失 | 只证明"20 次未拦截"，**不放大**，不做 DoS | Low（常判 N/A，慎交） |

**判 valid 的关键**：能说清"**业务/资金影响**"。只说"可以重复提交"通常判 Informative。

---

## T1：信息泄露（最容易拿的第一个 valid）

- `/actuator/env`、`/actuator/heapdump`、`/actuator/mappings`（Spring Boot）
- `/.git/config`、`/.svn/entries`、`/.DS_Store`、`/backup.zip`、`/db.sql`
- Swagger/OpenAPI 暴露**内部**接口（含 admin 路径）
- 前端 JS 里的硬编码：`AKIA...`、`sk_live_...`、`AIza...`、内网地址、`Authorization: Bearer ...`
  ```bash
  grep -ohE '(AKIA[0-9A-Z]{16}|sk_live_[0-9a-zA-Z]{24}|AIza[0-9A-Za-z_\-]{35}|ghp_[0-9a-zA-Z]{36})' js/all.js
  ```
- 错误页堆栈泄露（`/api/v1/users/abc` → 500 + Java stacktrace）
- 源码泄露：`/static/js/app.js.map` 能还原源码

**注意**：**"泄露了 key" 不等于 valid**。必须证明这个 key **能用**（且只用它做一次无害调用，如 `sts get-caller-identity`），或者证明泄露内容含**内部系统拓扑**。否则常判 Informative。

---

## T2：SSRF / 盲打类

- 参数：`url=`、`image=`、`webhook=`、`callback=`、`proxy=`、`next=`、`pdf=`、`import=`
- 先用 **interactsh** 拿回连（证明"能出网"），再考虑内网
- **禁止**：扫内网段、打云元数据（多数项目明确禁止，写了就是 N/A + 警告）
- 有效档位取决于能否读回内容：仅 DNS 回连 = Low；能读内网 HTTP 响应 = High

---

## T2：文件上传 / 路径穿越

- 上传：双扩展名、`Content-Type` 混淆、`.htaccess`、SVG 带脚本（存 XSS）、zip 解压穿越
- 下载：`?file=../../../../etc/passwd`、`?path=`、`?name=`（先试 `....//`、URL 二次编码）
- **上传的马必须只回显随机串，测完立即删**

---

## T3：注入类（竞争大，但值得留到最后扫一遍）

- **SQLi**：优先手工 `'`、`' and 1=1--`、`' and 1=2--` 对比；确认后才上 `sqlmap --level 2 --risk 1 --batch --random-agent`，**永远不加 `--dump`**
- **XSS**：先测存储型（工单/评论/昵称/文件名），`<img src=x onerror=alert(1)>`；反射型在 2024 年后大量被判 Low/Informative，除非能打 admin 或 bypass CSP
- **命令注入**：`;id`、`|id`、`$(id)`、`%0aid`；无回显走 interactsh
- **XXE**：`Content-Type: application/xml` 的接口，外部实体读 `/etc/hostname`

---

## T3：客户端与配置（低成本补单）

- **CORS**：`Origin: https://evil.com` + `Access-Control-Allow-Credentials: true` + 反射 Origin → 有效（需 PoC HTML）
- **CSRF**：只在**有敏感操作**且**无 SameSite** 时才算；单纯"没 token"多数判 Informative
- **子域接管**：`CNAME` 指向已释放的 SaaS（`*.s3.amazonaws.com`、`herokuapp.com`、`github.io`）
  - **证明方式**：在目标子域上托管**你自己的**页面并截图；**不要**放任何针对真实用户的内容
- **开放重定向**：需串成 OAuth token 窃取才有档位，单独一个 302 通常 Informative
- **点击劫持**：只有涉及资金/权限操作时才交

---

## 不建议交（大概率 N/A，白掉 accuracy）

| 类型 | 原因 |
|---|---|
| 缺少 `X-Frame-Options` / `CSP` / `HSTS` | 最佳实践，不是漏洞 |
| 版本号泄露（`Server: nginx/1.18`） | 无实际影响 |
| 邮件 SPF/DKIM 配置建议 | 多数项目不接 |
| 自 XSS（只能打自己） | 无影响 |
| 登出 CSRF | 低影响，多数不接 |
| 用户名枚举（响应差异） | 视项目，先看政策 |
| 目录列表（无敏感文件） | Informative |
| 无速率限制 | 需证明实际危害 |
| 自动扫描器输出的"疑似" | 未验证 = N/A |
