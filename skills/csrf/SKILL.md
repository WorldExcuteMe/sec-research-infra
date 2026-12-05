---
id: csrf
wstg: [WSTG-SESS-05]
asvs: [V3.3.1, V4.1.1]
classes: [csrf]
oracle: []
when_to_use: 有改邮箱/改密/转账/加白名单等状态变更接口
inputs: [endpoint, csrf_field, cookie_names]
kill_budget: 12 请求
---

# CSRF（token 绑在哪一层 / SameSite）

## 步骤

1. 基线：正常提交一次，记录 `csrf` 字段与全部 cookie。
2. **换 cookie 复用 token**：改 `csrfKey` 等非会话 cookie，旧 token 是否仍通过。
3. **换会话复用 token**：新会话 + 旧 (cookie, token) 对。
4. 删 token / 空 token / 重复 token，看是否降级放行。
5. 跨站投递：表单 + `<img>` 触发，确认 `SameSite` 是否阻断；需要时用 `Set-Cookie` 注入点改写 cookie。

## 判据

- 成立：跨站请求在受害者会话下改变了状态（邮箱/密码/权限/金额）。
- 不成立：token 与会话强绑定且不可复用；SameSite 阻断且无注入点。

## 证据

跨站页 HTML、受害者侧请求（含 cookie）、变更前后状态对照。

## 误报陷阱

- 只验证"表单没有 token"，未验证服务端是否真的接受。
- 302 到登录页 ≠ 成功。
