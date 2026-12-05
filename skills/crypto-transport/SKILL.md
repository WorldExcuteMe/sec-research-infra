---
id: crypto-transport
wstg: [WSTG-CRYP-01, WSTG-CRYP-03]
asvs: [V9.1.1, V8.2.1]
classes: [crypto]
oracle: []
when_to_use: 目标有 TLS/敏感字段/本地存储
inputs: [host]
kill_budget: 15 请求
---

# 传输与存储加密

## 步骤

1. TLS：`openssl s_client -connect host:443 -tls1_0`，看是否接受 TLS1.0/弱套件；证书是否过期/自签。
2. 明文：登录/支付接口是否在 http 可达；是否存在 http→https 的 301 但内容已泄露。
3. 存储：localStorage/sessionStorage 是否存 token/身份证/手机号；JWT 是否放敏感字段。
4. 缓存：敏感响应是否带 `Cache-Control: no-store`。

## 判据

- 成立：弱协议可协商，或敏感数据明文传输/明文落盘且可被同源脚本读取。
- 不成立：仅扫描器报告“支持 TLS1.2”，无实际影响。

## 证据

`openssl` 输出片段、请求/响应头、localStorage 截图（脱敏）。

## 误报陷阱

- 测试环境自签证书不算漏洞。
- HSTS 缺失但全站 301，影响有限。
