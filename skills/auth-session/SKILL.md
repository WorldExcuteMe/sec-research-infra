---
id: auth-session
wstg: [WSTG-ATHN-01, WSTG-ATHN-07, WSTG-SESS-02, WSTG-SESS-06]
asvs: [V2.10.1, V3.2.1, V3.3.1]
classes: [session]
oracle: []
when_to_use: 有登录、找回密码、会话 cookie
inputs: [login_url, reset_url, cookie_name]
kill_budget: 20 请求
---

# 认证与会话

## 步骤

1. 传输：登录是否在 http 明文提交；能否降级。
2. 找回：token 是否可复用、是否绑用户、是否可枚举、Host 头能否改链接域名。
3. Cookie：`HttpOnly`/`Secure`/`SameSite`；值是否可预测（时间戳、自增）。
4. 登出：登出后旧 Cookie 重放，是否仍有效。

## 判据

- 找回 token 可复用或换账号可用 → 成立。
- 登出后旧会话仍能访问受保护接口 → 成立。
- Cookie 缺 `HttpOnly` 且页面存在 XSS → 可升级为账号接管。

## 证据

登出前后同一请求的对照响应；找回 token 的两次使用记录。

## 误报陷阱

- 服务端延迟失效（<30s）不算。
- `SameSite=None` 但有 CSRF token 保护，不能单独立案。
