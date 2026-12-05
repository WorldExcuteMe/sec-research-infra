---
id: client-dom
wstg: [WSTG-CLNT-04, WSTG-CLNT-10]
asvs: [V5.3.1]
classes: [client_side]
oracle: []
when_to_use: 页面有 innerHTML 拼接、postMessage、WebSocket
inputs: [page_url, ws_url]
kill_budget: 20 请求
---

# 客户端 HTML 注入与 WebSocket

## 步骤

1. 定位 sink：`innerHTML`、`insertAdjacentHTML`、`document.write`、`$.html()`。
2. 注入探针：`<img src=x onerror=alert(1)>`、`<svg onload=alert(1)>`。
3. WebSocket：握手是否校验 `Origin`；消息是否直接进入 DOM/命令；跨站能否建立连接。
4. 用 `cdp_hit.js` 在真实浏览器确认执行（服务端回显不算）。

## 判据

- HTML 注入：sink 执行了探针（dialog 事件）。
- WebSocket：无 Origin 校验且消息可注入（或可越权订阅他人频道）。

## 证据

浏览器 dialog 记录 + DOM 快照；WebSocket 用 `websocat` 或脚本记录握手与消息。

## 误报陷阱

- DOMPurify 生效后仍回显原文。
- 只做了文本节点插入（`textContent`）。
