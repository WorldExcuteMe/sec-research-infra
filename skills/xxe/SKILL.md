---
id: xxe
wstg: [WSTG-INPV-11]
asvs: [V5.5.1]
classes: [xxe]
oracle: [oracle:xxe]
when_to_use: 接口接受 XML/SOAP/SVG/DOCX，或 Content-Type 可改为 application/xml
inputs: [endpoint, file_path]
kill_budget: 10 请求
---

# XXE（含盲打与本地 DTD 复用）

## 步骤

1. 基线：合法 XML 看响应与报错格式。
2. 经典读文件：
   ```xml
   <!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><x>&e;</x>
   ```
3. 无回显 → 报错回显：把内容拼进 `file:///nonexistent/<内容>` 触发异常。
4. 外部 DTD 被禁 → 复用本地 DTD：
   ```xml
   <!ENTITY % local_dtd SYSTEM "file:///usr/share/yelp/dtd/docbookx.dtd">
   <!ENTITY % ISOamso ' ... %file; %eval; %error; '>
   %local_dtd;
   ```
5. 全禁 → OAST（参数实体 + 外部 DTD 托管）或 XInclude。

## 判据

- 成立：响应/报错含文件内容，或 OAST 命中带出数据。
- 不成立：解析器禁用外部实体且无任何带外信号。

## 证据

原始 XML 请求、响应片段（含 `root:x:0:0` 之类）、或带外记录。

## 误报陷阱

- 报错回显的是回显参数本身，不是文件内容。
- 目标把 XML 当字符串存储，不解析。

## 本地 DTD 清单

`/usr/share/yelp/dtd/docbookx.dtd`(ISOamso)、`/usr/share/xml/fontconfig/fonts.dtd`、中间件 jar 内 `.dtd`。
