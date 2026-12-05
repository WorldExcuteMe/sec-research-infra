---
id: path-traversal
wstg: [WSTG-ATHZ-01]
asvs: [V12.3.1]
classes: [path_traversal]
oracle: []
when_to_use: 存在 file/path/name/template/download 参数
inputs: [endpoint, param]
kill_budget: 15 请求
---

# 目录穿越与路径型鉴权绕过

## 步骤

1. 基线：正常文件名 → 200。
2. 穿越：`../../etc/passwd`、`..%2f..%2f`、`%2e%2e%2f`、`....//`、`..\`、UTF-8 超长编码。
3. 前缀校验绕过：`/files/allowed/../../admin`、`//admin`、`/./admin`、`/files/..;/admin`。
4. 读回内容判别：响应含 `root:x:0:0` 或目标文件特征。

## 判据

- 成立：读到目标文件内容，或访问到被前缀校验保护的资源。
- 不成立：归一化后 403/404，且无内容泄露。

## 证据

原始请求 + 响应片段（文件头几行）；只读一个文件即停。

## 误报陷阱

- 应用把参数当展示文本，不参与路径拼接。
- 返回的是错误页里回显的参数本身。
