# Oracles（独立验证脚本）

> 协议：`python oracle.py --ctx ctx.json --out out.json`
> 输出：`{"ok": bool, "detail": str, "request": str, "response": str}`
> 纪律：**只有 candidate 能进入验证**；`ok=true` 必须自带 request/response，否则 `tools/oracle.py` 拒绝升级为 verified。

## 目录

| Oracle | 类 | 输入（ctx 关键字段） | 判据 | 对应靶场 |
|---|---|---|---|---|
| `authz/bypass_headers.py` | authz | `url` `admin_path` `markers` | 基线 401/403，某个变体 200 且含标志 | P4 URL 头覆盖 / P5 方法级 / P7 Referer |
| `bola/cross_account.py` | bola | `url_own` `url_other` `cookie_own` `cookie_other` `marker` | A 读 B 的对象 200 且含 B 专属字段 | 通用 BOLA/IDOR |
| `ssrf/whitelist_bypass.py` | ssrf | `url` `param` `payload` `marker` | 内网资源 200 且含标志 | P15 白名单 SSRF |
| `xxe/local_dtd.py` | xxe | `url` `marker` `dtd_path` `entity` | 响应含 `root:x:0:0` 等文件标志 | P13 本地 DTD |
| `xss/filter_probe.py` | xss | `url`（支持 `{payload}`） | tag/attr 被拦、animate 向量原样放行 | P9 SVG 动画 |
| `demo/verify_ok.py` / `verify_fail.py` | demo | — | 闭环自测（永远成立 / 永远不成立） | — |

**未覆盖**（需要浏览器或专用连接控制，暂用脚本而非 Oracle）：
- P8/P10/P11/P12：需真实浏览器执行 → `tools/cdp_hit.js` + `cdp_eval.js`；
- P16 / 0.CL：需 Turbo Intruder 级连接控制 → `runs/_data/m17_*.py`；
- P14 Shellshock：需内网扫描 + 自提交链路 → `runs/_data/m15_selfsubmit.py`。

## 用法

```powershell
# 1) 写 ctx（finding 可留空，runner 会自动注入）
@'
{"finding": {}, "ctx": {
  "url": "https://TARGET/product/stock",
  "param": "stockApi",
  "payload": "http://localhost:80%2523@stock.weliketoshop.net/admin",
  "marker": "Admin panel",
  "proxy": "http://127.0.0.1:7890"
}}
'@ | Set-Content $env:TEMP\ctx.json -Encoding utf8

# 2) 直接跑（独立调试）
py oracles\ssrf\whitelist_bypass.py --ctx $env:TEMP\ctx.json --out $env:TEMP\out.json

# 3) 走闭环（推荐：自动落证据 + 状态迁移）
py tools\loop.py verify <engagement> <finding_id> --oracle oracles\ssrf\whitelist_bypass.py
```

## 编码纪律

- SSRF 的 `%2523` 必须走裸 body：`tools/oracle.py` 与 `ssrf/whitelist_bypass.py` 都不做二次编码；
- XXE 的 XML 原样 POST，`Content-Type` 默认 `application/xml`；
- 需要代理时在 ctx 里给 `proxy`，Oracle 内部统一走 `_common.http`。

## 测试

```powershell
py -B -m unittest tools.tests.test_oracles -v
```

本地 HTTP 服务模拟了 5 类行为（头覆盖、XXE 报错回显、`%2523` 白名单、跨账号读、标签过滤），
正负样本各一组，确保 Oracle 不会"永远返回 true"。

## 已知限制

- 旧靶场实例已过期（实测 504），**没有对真实目标复跑**；本轮验证以离线单测为准。
- `xss/filter_probe.py` 只证明"服务端放行了可执行向量"，不证明浏览器真的执行 —— 后者必须接 CDP。
- `authz/bypass_headers.py` 默认只试 4 个变体，方法级/状态位绕过需要另配 ctx 或扩展变体表。
