# 项目筛选与打分（先选战场，再谈技术）

**现行入口**见[研究工作流与 Agent Profile](../06-方法论/深度作战手册.md)。开工看授权、准入和证据是否齐备。下文的目录筛选经验、评分、时间和平台指标作为历史参考，使用前按具体项目核实。

## 0. 一个残酷事实

热门项目的现实：Google/Meta/Apple 这类项目里，一个"中小型 IDOR"在公网上被扫到的概率接近 100%，你交上去大概率是 **Duplicate**。Duplicate 不给钱、不给 reputation，只消耗你的时间。
**新手期的唯一目标是：用最低竞争度换"有效单数量"，把 signal / accuracy 拉正。** 有了 5–10 个 valid，再去碰中大项目，你的报告才会被认真看。

---

## 1. HackerOne 筛选手法（Directory 页）

进入 `hackerone.com/directory/programs`，按下面顺序加筛选：

1. **Program type**：`Public`（私有项目要靠邀请，前期不用想）
2. **Offers bounties**：
   - 第一周先勾 **`VDP only`**（只给 thanks/points，不给钱）→ 竞争最低、三判最快、专门用来练报告质量
   - 之后勾 **`Offers bounties` + bounty 档位选最低档**（如 `$50–$500`）→ 拿钱少但人少
3. **Response efficiency**：选 `Fast` / 平均首响 < 2 天
4. **Asset type**：优先 **`Wildcard`（`*.x.com`）** 和 **`API`**；`URL` 型也行但往往只有单页，攻击面小
5. **排序**：按 **`Newest`** 排（新上线项目 = 还没被人翻完 = 你最大的机会）
6. **看 Hacktivity 反查**：项目页 → `Hacktivity` 标签 →
   - 最近 30 天有 **> 15 条公开报告** → 竞争激烈，降权
   - 大量公开报告是 `Duplicate` / `Informative` → 说明这个项目"水单多、真洞少"，降权
   - 最近 30 天只有 1–5 条，且都是 Low/Medium → **优先**

**必须看的项目页字段**：`Scope`（in/out 两个表）、`Policy`（是否禁自动化、是否禁社工）、`Safe harbor`（有无）、`Last updated`（最近改过 scope 的说明有人在打）、`Average bounty`、`Reports resolved`。

---

## 2. Bugcrowd 筛选手法

`bugcrowd.com/engagements` → `Public`：

1. **Reward type**：
   - `Points only` / `VDP` → 首选练手（有 leaderboard，写对就给分）
   - `Monetary` 但 **`Reward range` 最低**（$50–$250）
2. **Scope 类型**：`URL` / `API` / `Wildcard`，避开 `Hardware` / `Mobile app only`（前期门槛高）
3. **`Targets` 表要看清 `Category`**：有 `API` 类目标的项目 → 越权机会最多
4. **看 `Changelog`**：最近新增 scope 的项目 = 刚扩面 = 新资产没人测
5. **看 `Program stats`**：`Submissions` 高但 `Valid` 低 → 水单多；`Avg. payout` 低 + `Submissions` 少 → 好机会

> Bugcrowd 的 **VDP 项目**是全网性价比最高的新手场：不图钱、只图 `P1-P5` 正确率，而且 triager 通常 24–48h 内给结论，学得最快。

---

## 3. 国内 SRC / 众测（中文报告零门槛，三判当天）

- **教育行业 SRC**（edu 类）：资产明确、范围清晰、适合练"子域 + 未授权 + 信息泄露"三件套
- **补天 / 漏洞盒子 / 火线**：中小厂商众测，有测试窗口和资产清单，**中文报告，当天审核**
- **厂商自建 SRC**（中型 SaaS/ERP/OA/医疗信息化/物流）：很多只做内部收单，竞争极小
- **CNVD**：适合交通用型产品漏洞（同一产品影响多家），一份报告多份认可

国内注意：项目通常**要求先注册账号并实名**；测试窗口外不许打；政府/关基单位不接境外平台。

---

## 4. 候选项目旧版打分表（历史参考）

| 维度 | 权重 | 打分要点 |
|---|---|---|
| **竞争度** | 30 | 近 30 天公开报告 ≤5 条=30；6–15=15；>15=0；新项目（<90 天）=+10 加成 |
| **范围可枚举性** | 20 | 有 wildcard 或 >10 个 URL=20；只有 1 个站点=8；有 API 文档/开放 Swagger=+5 |
| **越权机会** | 20 | 有登录态 + 多租户/多角色 + API=20；纯静态/纯展示=2 |
| **响应效率** | 15 | 内部安全团队 triage、首响 <48h=15；外包/首响 >7 天=5 |
| **政策清晰度** | 10 | scope 明确 + safe harbor + 允许多数测试=10；政策模糊/常改=3 |
| **回报** | 5 | 有钱=5；纯 VDP=3（新手期这不是重点） |

**一票否决项**（出现任一直接放弃）：
- scope 里写着 `No automated scanning` 且资产是单个大站（没法手工翻完）
- 项目近 90 天 `Reports resolved = 0`（三判瘫痪，交了没反馈）
- 政策含"仅接受 RCE/严重漏洞"（新手期拿不到）
- 明确排除 API / 排除测试账号 → 你连登录态都进不去

---

## 5. 首批候选池（按这个画像去筛，不要按公司名气）

**画像 A：新上线的小额付费项目（首选）**
上线 < 90 天、scope 5–20 个子域 + 一个 API、bounty $50–$500、有测试账号。特点：还没被扫过，越权/逻辑洞大量存在。

**画像 B：Bugcrowd / H1 纯 VDP**
只给 points。特点：零 dup 压力，最适合把"报告写法"练到能一次过。

**画像 C：中型 B2B SaaS 的 wildcard**
HR / 工单 / CRM / BI / 邮件营销 / CI-CD 周边 / 支付聚合。特点：多租户模型天然多 IDOR/BOLA，`/api/v1/{tenant_id}/...` 满地都是。

**画像 D：国内中小厂商众测**
有测试窗口 + 资产清单。特点：中文、当天审、可批量交。

**反例（新手期别碰）**：Google / Meta / Microsoft / Apple / Amazon / Uber / Shopify / GitHub / X / Snap / Dropbox / Verizon / AT&T 及其子公司；以及任何"近 30 天公开报告 > 20 条"的项目——你的时间会变成别人的 dup 统计。

---

## 6. Reputation 经济学（决定你后续能不能接到私有项目）

- **H1**：`Reputation` ↑ = 有效报告 + 严重度；`Signal` = 有效/总提交；`Impact` = 严重度加权。**Signal < 0.5 会被判"水单猎人"，私有邀请基本无望。**
- **Bugcrowd**：`Points` + `Accuracy`（valid/submitted）+ `Priority`（P1 最高）。**Accuracy < 50% 会掉优先级。**
- 所以新手期**宁可少交，不可乱交**：一个 N/A 抵掉两个 Low 的收益。交之前自问："这条如果我是 triager，会给 valid 吗？"
- 目标节奏：**前 4 周 3–5 个 valid（Low/Medium 都算）**，第 8 周开始冲 Medium/High。

---

## 7. 每周选项目动作（30 分钟）

1. 打开 H1 Directory，按第 1 节筛选，把 `Newest` 前 20 个记下来
2. 每个看 scope + Hacktivity，用第 4 节打分，≥70 的进 `tools/scope.json`
3. 只留 **2 个主攻 + 1 个备选**（同时打三个以上必然每个都做不深）
4. 把 scope 原文截图存 `runs/<program>/scope-<date>.png`（项目方改 scope 时这是唯一凭据）
