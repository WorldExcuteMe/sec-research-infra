---
id: xss-context
wstg: [WSTG-INPV-01, WSTG-CLNT-01]
asvs: [V5.3.1]
classes: [xss, dom_clobbering]
oracle: [oracle:xss]
when_to_use: 参数被反射或写入 DOM，且页面有/无 CSP、有/无前端框架
inputs: [param, reflection_context]
kill_budget: 15 请求
---

# XSS（上下文优先）

## 步骤

1. **判上下文**（不要先发 payload）：
   - HTML：`<h1>…</h1>`
   - 属性：`value="…"`（看引号是否实体化）
   - JS 字符串：`var x='…'`
   - JS URL：`href="javascript:…"`
   - 模板：`{{…}}` + `ng-app`
2. **判过滤粒度**：发 `<img src=x onerror=alert(1)>`、`<a href=javascript:alert(1)>`，看报错是 `Tag is not allowed` 还是 `Attribute is not allowed`。
3. **按粒度选家族**：
   - 标签白名单 → 换标签（svg/animate/text/form）
   - 属性黑名单 → 把属性降级成字符串值：`<animate attributeName=href values=javascript:alert(1)>`
   - 引号实体化 → 走框架表达式或 `cid:` 协议
   - 空格过滤 → `/**/`；括号过滤 → 箭头函数
   - CSP 严格 → 看有没有 `ng-csp`（框架表达式不受 `script-src` 约束）
4. **触发**：能自动执行的就不要依赖点击；需要点击的必须带 "Click" 文案。

## 判据

- 成立：在真实浏览器上下文执行 `alert(document.cookie)`（或等价可观察副作用）。
- 不成立：仅字符串回显、被 CSP/净化器拦截且无绕过。

## 证据

反射原文、CSP 头、执行截图或 dialog 事件记录。

## 误报陷阱

- 服务端回显未转义 ≠ 可利用（先看 CSP）。
- 评论异步渲染：响应里搜不到 payload 是正常的。
