# tools/ SPEC

工程约束：零依赖（Python 标准库）、纯函数优先、可单测、无注释噪声、失败要显式。

## 模块

### scope_guard.py

| 函数 | 契约 |
|---|---|
| `normalize(target) -> (kind, value)` | 接受 URL / host[:port] / IPv4 / IPv6，返回 `("ip", "1.2.3.4")` 或 `("host", "a.example.com")`；空输入返回 `(None, None)` |
| `rule_host(rule) -> (kind, value)` | 规则支持通配 `*.x.com`、CIDR、单 IP，以及主机级 URL（无路径、`/` 或 `/*`）。不支持的路径规则返回 `(None, None)` |
| `match_one(kind, value, rule) -> bool` | `*.x.com` **不匹配**裸域 `x.com`；CIDR 用 `ipaddress` 判定 |
| `scope_config_error(prog) -> str \| None` | 检查项目的允许和排除规则，报告首条不支持的路径规则及其位置 |
| `evaluate(prog, target) -> dict` | 项目含不支持的路径规则时返回 `status="error"`；合法配置中 `out_of_scope` 优先，冲突保留 `conflict_rule`，未命中默认拒绝 |
| `find_programs(data, only) -> list` | `only` 为 None 返回全部；否则按 name/handle 子串匹配（不区分大小写） |
| CLI `check` | 退出码 0=in，2=out，1=用法/配置错误 |
| CLI `filter` | 无效项目的配置错误写入 stderr；没有有效项目时退出码为 1，否则只输出有效项目中的 in-scope 项 |
| CLI `list` | 打印项目、in/out、限速、policy |

本次范围检查器修复的验收条件：

| 初始状态 | 操作 | 预期 |
|---|---|---|
| 允许或排除列表含具体路径 | 解析规则、检查该项目 | 解析不降级成主机规则，项目返回配置错误 |
| 选中的项目含具体路径规则 | CLI `check` / `filter` | 报告错误。没有其他有效项目提供匹配时，检查不得通过；无有效项目时过滤不输出条目 |
| 配置只使用主机级规则，或同时选中其他无效项目 | 检查有效项目 | 按有效项目自身的允许、排除和 CIDR 规则判定 |

### recon.py

| 函数 | 契约 |
|---|---|
| `fetch(url, follow=False)` | 不跟随 3xx（默认）；返回 `(status, headers, body, final_url)`；异常返回 `(None, {}, "", url)` |
| `probe(host, port)` | 先 https 后 http（非标准端口反序）；返回 dict 或 None |
| `fingerprint(headers, body, url)` | 返回去重后的技术标签列表 |
| `crawl(seed, max_pages)` | 同 host 链接 + JS URL；不跨域 |
| `mine_js(urls, cap)` | 返回 `(paths, apis, secrets)` |
| 端点探测 | 随机路径基线；`200` / `401` / `403+JSON` 才算命中；其余丢弃 |
| 范围 | 选定项目有配置错误时，在进入网络步骤前退出（退出码 1）；所有目标必须过 `scope_guard.evaluate`，出界整体退出（退出码 2） |

### screen.py

| 函数 | 契约 |
|---|---|
| `score(platform, program)` | 返回含 `score` 的 dict；热门品牌 `-45`；缺失字段按 0 处理不抛异常 |
| `norm_type(raw)` | H1 大写 / Bugcrowd 小写统一到 `WILDCARD/API/WEB/CIDR/MOBILE/CODE/HARDWARE/IP/OTHER` |
| 输出 | `shortlist.md` / `shortlist.json` / `scope-candidates.json` 三件套幂等覆盖 |

### review_eval.py

`py -3 -B tools/review_eval.py` 校验 `06-方法论/评估/` 中的题面和参考裁决。传入 `--answers <JSON 文件>` 才评分。输入仅含脱敏记录、自有代码证据和标注为合成的材料。评分器只读取文件和输出 JSON。

| 初始状态 | 操作 | 预期 |
|---|---|---|
| 题面与参考裁决能一一对应，关键证据 ID 存在 | 运行案例校验 | 输出各裁决的样本数，退出 0 |
| 提交包含全部案例，裁决正确且引用了关键证据 | 评分 | 输出通过数和各题结果，退出 0 |
| 漏答、裁决错误、缺少关键证据或引用未知证据 | 评分 | 输出每题问题，退出 2，另计错误确认数 |
| 文件损坏、重复键、未知案例或提交结构错误 | 校验或评分 | 错误写入 stderr，退出 1 |

题面与答案按案例 ID 索引。题面包含 `origin`、`question` 和 `evidence`，证据按编号索引。参考裁决包含 `verdict`、`decisive_evidence`、`reason`、`source`，待补证据的裁决还需要 `next_evidence`。提交包含 `verdict`、`evidence` 和 `reason`，`insufficient` / `blocked` 还必须说明 `next_evidence`。题面和参考裁决分开交付给答题者与复核者。

自动评分只核对裁决、证据编号和字段完整性。论证是否准确、拟补证据是否真正能改变判定由人工复核。案例入口和对照规则见[现行手册](../06-方法论/深度作战手册.md)。

### h2raw.py

手搓 HTTP/2 帧 + 直接 HPACK 编码的客户端，用于请求走私 / 请求隧道。**唯一第三方依赖 `hpack`**（标准库无 HPACK，hyper-h2 会拒绝 `transfer-encoding` 等头部，无法用于本类测试）。

| 函数 | 契约 |
|---|---|
| `esc(text) -> bytes` | CLI 文本转原始字节，支持 `\r` `\n` `\t` `\\` `\xNN` |
| `open_tls(host, port, proxy)` | 支持 HTTP CONNECT 代理；ALPN 必须协商到 `h2`，否则抛异常；CONNECT 响应里多余的字节不丢 |
| `H2.send(sid, headers, body, end_stream)` | 头名/头值按字节原样编码，允许 CRLF、重复伪头、乱序伪头；body 按 DATA 帧分片 |
| `H2.pump(seconds, until_streams)` | 按 stream 收集 `status` / `headers` / `body` / `rst`，处理 CONTINUATION、SETTINGS ACK、PING ACK、WINDOW_UPDATE、GOAWAY；到时限或 stream 结束即返回 |
| CLI | `--header 'name: value'` 按第一个冒号分段（CRLF 落在值里）；`--rawname 'NAME'` 把整串当**头名**（CRLF 留在名字里，头名注入必须用它）；`--seq 'GET /;;GET /admin'` 在同一连接上追加 stream，用于验证后端连接是否复用 |

判读约定：`rst=1` 是前端主动 `PROTOCOL_ERROR`（说明该通路被校验），`400 {"error":...}` 多为应用层拒绝，两者含义不同，不能合并统计。

### 研究闭环模块（kb / scope_engine / asm / hypothesis / findings / oracle / evidence / loop）

| 模块 | 契约 |
|---|---|
| `kb.py` | WSTG 每条必须含 `preconditions/request/verdict/false_positive`，缺字段直接 `SystemExit`；`asvs(level)` 返回带 `chapter` 的要求 |
| `scope_engine.py` | 判定顺序 `deny → allow(host通配/path glob/methods) → default`；`*.x.com` 不匹配裸域；CLI 退出码 0=允许 2=拒绝 |
| `asm.py` | 端点键 `<HOST> <METHOD> <PATH>`；重复写入合并 params/tech/ports，不覆盖已有非空值；`save/load` 用 JSON |
| `hypothesis.py` | 每条假设必须带 `skill`、`wstg`、`verdict_rule`、`kill_budget`；`score = ROI[cls] × 暴露系数(1–4)`；输出按 score 降序稳定排序 |
| `findings.py` | 状态机 `open→candidate→verified/rejected`、`verified→rejected`；candidate 需 verdict、verified 需 evidence_id、rejected 需 reason；每次迁移写 `transitions` |
| `oracle.py` | 只允许 candidate 进入；子进程协议 `--ctx/--out`；只读 out.json；`ok=true` 必须带 request+response，否则拒绝升级 |
| `evidence.py` | `ev_id = sha256(request + "\\0" + response)[:16]`；落盘用 bytes，校验重算哈希 |
| `loop.py` | 子命令 `demo/new/hypothesize/candidate/verify/status/collect/review`；`demo` 离线跑通正负两条路径 |
| `asm_collect.py` | 解析 `http/live.tsv`、`urls/{links,paths-from-js,api-hints,interesting}`；**每个主机先过 Scope**，deny 计数；主 host 取端点最多者 |
| `graph.py` | 节点 `concept/boundary/class/control/skill/oracle/lab`；`traverse` 默认双向；`find_path` 双向 BFS；`explain` 分组出/入边 |
| `review.py` | 十项检查 C1–C10，能算的自动判、算不了的 `needs_human`；输出 `review.json/md` + `actions.json`；有 fail 退出码 1 |
| `taxonomy.py` | `cls → class:<canon>`、`cls → concept:<id>`；review/graph/report 共用，禁止各自维护别名表 |
| `graph_sync.py` | 读 `actions.json`：缺口建 class 节点（`gap=true`）并连概念；verified 建 `finding:<eng>:<id>`，连 `instance_of` 与 `evidenced_by` |
| `kb_import.py` | 扫描本地 WSTG Markdown 抽 `WSTG-XXX-NN` 与标题，写 `wstg_extra.json`（stub），幂等合并；stub 不进 hypothesis |
| `report.py` | 只收 verified；逐条校验 evidence 哈希，失败即 `SystemExit`；输出 Markdown（请求/响应代码块 + 复现步骤） |

## 测试

```
py -3 -m unittest discover -s tools/tests -v
```

覆盖要求：
- `scope_guard`：normalize / 通配与裸域 / out 优先 / 冲突 / CIDR / filter 端到端
- `review_eval`：参考裁决与题面一致、正确评分、错误确认、遗漏、无效引用和输入校验。
- `recon`：`fetch` 不跟随跳转、`fingerprint` 去重、`mine_js` 提取
- 断言只依赖返回值，不依赖网络（网络用例标记 `skipUnless(os.getenv("NET"))`）

## 代码风格

- 不写解释性注释；命名即文档
- 魔法值提为模块常量（`TIMEOUT`、`MAX_BYTES`、`INTERESTING_PATHS`）
- 失败显式：返回 `None` 或抛异常，不静默吞掉关键错误
- 单函数 ≤ 40 行；纯函数与 I/O 分离
