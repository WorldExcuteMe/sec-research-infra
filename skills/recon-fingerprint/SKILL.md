---
id: recon-fingerprint
wstg: [WSTG-INFO-01, WSTG-INFO-02, WSTG-INFO-05]
asvs: [V14.1.1]
classes: [info_leak]
oracle: []
when_to_use: 拿到新域名，尚未建立资产清单
inputs: [domain]
kill_budget: 30 请求
---

# 侦察与指纹（先建面，不碰漏洞）

## 步骤

1. 被动：`subfinder -d DOMAIN -all`、`crt.sh`、备案/搜索引擎 `site:DOMAIN`。
2. 探活：`dnsx` → `httpx -sc -title -tech-detect`。
3. 指纹：读 `Server`/`X-Powered-By`/默认页/`/actuator`、`/swagger`、`/.git/config`。
4. JS 提取：`katana -jc` + 正则 `(api|v[0-9])/[a-zA-Z0-9_/?=&-]+`。
5. 把结果灌进 ASM（`tools/asm_collect.py`），过 Scope。

## 判据

- 成立：发现**未在公开清单里**的资产/接口（内部系统、测试环境、调试端点）。
- 不成立：只拿到 CDN 统一页与已知资产。

## 证据

`surface.md` + 每个新资产的原始响应（状态、title、关键头）。

## 误报陷阱

- 通配 DNS / 泛解析（任意子域都 200）。
- CDN 把 404 也返回 200；用随机路径做基线比对。
