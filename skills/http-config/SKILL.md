---
id: http-config
wstg: [WSTG-CONF-06, WSTG-CONF-09, WSTG-ERRH-01]
asvs: [V14.1.1, V7.1.1]
classes: [misconfig]
oracle: []
when_to_use: 已有存活 Web 资产，准备做配置面排查
inputs: [base_url]
kill_budget: 25 请求
---

# HTTP 方法 / 备份文件 / 错误处理

## 步骤

1. `OPTIONS /` 看 `Allow`；对声明的 `PUT/DELETE` 实际发一次无危害请求验证。
2. 备份与敏感文件：`/backup.zip`、`/app.bak`、`/.git/config`、`/.svn/entries`、`/.DS_Store`、`/db.sql`。
3. 触发错误：畸形参数、错误类型、超长输入；看是否回显堆栈/路径/SQL。
4. 对比随机路径基线，剔除 catch-all。

## 判据

- 方法：`PUT/DELETE` 真实生效（能读回写入内容）。
- 备份：返回文件内容且非占位。
- 错误：响应含堆栈、绝对路径、SQL 片段、内部主机名。

## 证据

原始请求 + 响应片段（截断敏感内容），标注是否可匿名访问。

## 误报陷阱

- WAF 对所有路径返回 200 空体。
- `Allow` 声明了但实际 405。
