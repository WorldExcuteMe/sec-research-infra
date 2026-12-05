---
id: smuggling-cache
wstg: [WSTG-CONF-02]
asvs: [V1.4.1]
classes: [smuggling_cache]
oracle: []
when_to_use: h2/反代 + 后端 h1.1；或前端缓存静态资源；经典 CL.TE/TE.CL 探测
inputs: [target, static_asset, host_header]
kill_budget: 40 请求
---

# 请求走私与缓存投毒

## 步骤

1. **确认解析差异**：CL.TE 用 `Content-Length: N` + `Transfer-Encoding: chunked`，观察超时/错位。
2. **h2 降级**：头名 CRLF（值注入通常被 `RST_STREAM`）；用 `h2raw.py` 手搓帧。
3. **读回隧道响应**：`HEAD` + 外层资源 `Content-Length` 小于隧道响应长度。
4. **缓存投毒**：
   - 走私一个「响应是 302 且 Location 指向自己主机」的请求；
   - **同连接管道化**目标静态资源 GET（如 `/resources/js/tracking.js`）；
   - 反复投毒并轮询该资源，直到返回 302。
5. **0.CL**：`Content-Length : N`（冒号前空格）+ 早响应 gadget；投递需要 Turbo Intruder 级连接控制。

## 判据

- desync 成立：拿到本应属于下一个请求的响应（如 JS 文件）。
- 缓存成立：新连接请求静态资源返回我们的 302。

## 证据

原始字节流（含畸形头）、两次响应、缓存命中记录。

## 误报陷阱

- 只看到超时不等于可利用（可能是死锁）。
- 302 被前一个请求吃掉：必须同连接管道化。
- 高频投毒会打满前端连接池，必须有并发上限。
