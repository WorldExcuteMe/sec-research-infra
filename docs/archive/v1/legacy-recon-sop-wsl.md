# 侦察 SOP（被动 → 主动 → 接口 → 攻击面清单）

> 原则：**侦察阶段不发攻击性请求**。被动收集占 70%，主动探测占 30%，全程 `-rl 20 -c 10` 起。
> 每个项目 3–5 天侦察，产出**一张攻击面表**，之后所有测试都从这张表走。

## 阶段 0：范围落库（必做，5 分钟）

```bash
cd /mnt/c/Users/Asus/CodeBuddy/网站漏洞研究
# 把项目 in-scope 写进 tools/scope.json，然后：
python3 tools/scope_guard.py list
python3 tools/scope_guard.py check https://app.example.com
```
把 scope 页面截图存 `runs/<program>/scope-YYYYMMDD.png`。

## 阶段 1：被动子域收集（不发包给目标）

```bash
P=example                       # 项目短名
mkdir -p runs/$P/{subs,http,urls,js}
cd runs/$P

# 1.1 多源被动枚举（subfinder 走免费源）
subfinder -d example.com -all -silent | anew subs/passive.txt | wc -l

# 1.2 证书透明（不依赖任何 key）
curl -s "https://crt.sh/?q=%25.example.com&output=json" \
  | jq -r '.[].name_value' | sed 's/\*\.//g' | sort -u | anew subs/crtsh.txt

# 1.3 历史 URL（Wayback / CommonCrawl）—— 找已下线但仍可访问的接口
cat subs/passive.txt | waybackurls | anew urls/wayback.txt | wc -l

# 1.4 合并去重
sort -u subs/passive.txt subs/crtsh.txt > subs/all.txt
```

**范围过滤**：`scope.json` 里写 `exclude`（如 `status.`, `blog.`, `support.`, `*.thirdparty.com`），后续所有步骤只从 `subs/all.txt` 里取**通过 scope_guard** 的项。

## 阶段 2：存活与指纹（主动，第一批包）

```bash
# 2.1 解析（先剔掉不存在的，减少无谓请求）
dnsx -l subs/all.txt -a -resp -silent -o subs/resolved.txt

# 2.2 存活 + 技术指纹 + 标题 + 状态码 + CDN 标记
httpx -l subs/all.txt -silent -sc -title -td -server -cdn -ip \
  -rl 25 -c 10 -o http/live.txt

# 2.3 只看"非 CDN + 非 403"的（这些才是真资产）
grep -viE 'cloudflare|akamai|fastly|cloudfront|incapsula' http/live.txt > http/direct.txt

# 2.4 找后台/管理面（小项目高发）
grep -iE 'admin|manage|console|dashboard|internal|staging|dev|test|uat|beta|api' http/live.txt
```

**看什么**：
- `[403]` 的接口别丢，经常是"路径对了但需要正确 header/method"
- `[401]` = 认证入口，重点
- `staging/dev/test/uat` 前缀 = 弱口令与调试开关高发
- `Server: nginx` + `X-Powered-By: PHP/7.x` 这类老栈 = Nday 候选

## 阶段 3：端口（可选，只在 scope 允许时）

```bash
# 只扫 web 常用端口，别全端口扫（H1 项目容易判滥用）
naabu -l http/direct.txt -top-ports 100 -rate 200 -silent -o ports/top100.txt
nmap -sV -Pn -p 80,443,8080,8443,8888,9000,3000,5000,7001,8000,8081,9200,6379,27017 \
  -iL <(awk '{print $1}' ports/top100.txt) --max-rate 100 -oA ports/nmap-web
```
发现 `9200(ES) / 6379(Redis) / 27017(Mongo) / 2375(Docker) / 8080(tomcat)` 在 scope 内 → 直接是高价值单。

## 阶段 4：接口提取（这一步决定你能不能找到越权）

```bash
# 4.1 爬虫（限制深度与速率）
katana -list http/direct.txt -d 3 -jc -kf all -rl 20 -c 5 -silent -o urls/katana.txt

# 4.2 从 JS 里抠接口（最高价值，扫器扫不到）
cat urls/katana.txt | grep -E '\.js(\?|$)' | sort -u > urls/js.txt
while read u; do
  curl -s --max-time 10 "$u" >> js/all.js
done < urls/js.txt

# 4.3 提路径与参数
grep -oE '"/[a-zA-Z0-9_\-/{}.$:]+"' js/all.js | tr -d '"' | sort -u > urls/paths-from-js.txt
grep -oE '(https?:)?//[a-zA-Z0-9.\-]+/[a-zA-Z0-9_\-/{}.:]+' js/all.js | sort -u > urls/hosts-from-js.txt
grep -oE '\b(api|v[0-9]|rest|graphql|internal|admin)[a-zA-Z0-9_/\-]*' js/all.js | sort -u > urls/api-hints.txt
```

**重点看**：`/api/v1/...`、`/graphql`、`/internal/`、`/admin/`、`?userId=`、`?tenantId=`、`?orgId=`、`?accountId=`、`?fileId=`、`?orderId=` —— 这些参数就是越权测试的入口。

## 阶段 5：Swagger / 文档 / 调试端点（小项目最肥的一块）

```bash
for p in swagger-ui.html swagger/index.html v2/api-docs v3/api-docs openapi.json \
         api-docs swagger.json .well-known/openid-configuration actuator actuator/env \
         actuator/health graphql playground .git/config .env server-status phpinfo.php; do
  for h in $(awk '{print $1}' http/direct.txt | head -50); do
    code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 6 "https://$h/$p")
    [ "$code" = "200" ] && echo "$h/$p -> $code"
  done
done | tee urls/interesting.txt
```
> `actuator/env`、`.git/config`、`.env` 命中就是高分单（配置泄露），但**只读一个字段证明**，别 dump。

## 阶段 6：攻击面清单（唯一交付物）

在 `runs/<program>/surface.md` 里按这个表格逐行填，**每个资产一行**，之后测试就按这张表推进：

| # | 资产 | 类型 | 栈/指纹 | 有登录态? | 角色数 | 可疑接口 | 优先测什么 | 状态 |
|---|---|---|---|---|---|---|---|---|
| 1 | app.example.com | SPA+API | React /api/v1 | 是 | 2 (user/admin) | `/api/v1/users/{id}` | BOLA、IDOR | 未测 |
| 2 | api.example.com | REST | Spring Boot, actuator 开放 | 是 | - | `/actuator/env` | 配置泄露 | 未测 |
| 3 | staging.example.com | 后台 | PHP 7.2 | 是 | - | `/admin/login` | 默认口令、弱口令 | 未测 |

**这张表没有 20 行以上，说明侦察没做完，别开始测漏洞。**

## 阶段 7：每天收尾（15 分钟）

1. 新增资产追加进 `surface.md`
2. 测过的资产标状态（未测 / 测试中 / 有发现 / 排除 + 原因）
3. 有发现的立刻写**原始请求**到 `runs/<program>/evidence/`（Burp 右键 `Copy as curl` 存文件）
4. 当天不写报告，第二天早上状态清醒时写（报告质量差一半是熬夜写的）
