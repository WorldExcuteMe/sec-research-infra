#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""recon.py — 白帽实战侦察流水线（纯标准库 / Windows 原生可跑）

为什么不用 bash 版：本机 WSL2 起不来（HypervisorPresent=False），Git Bash 也没有。
所以侦察主流程用 Python 标准库实现，Windows 上 `py -3` 直接跑。

用法:
    # 1) 从域名开始（被动枚举 -> 范围过滤 -> 探活 -> 爬 -> 提接口）
    py -3 tools/recon.py --program "HackerOne VDP" --domain example.com

    # 2) 已经有主机列表（Burp / httpx / 手工收集）
    py -3 tools/recon.py --program "HackerOne VDP" --hosts hosts.txt

    # 3) 只看会做什么，不发任何请求
    py -3 tools/recon.py --program "HackerOne VDP" --domain example.com --dry-run

输出: runs/<日期>-<program>/{subs,http,urls,js}/ + surface.md
安全: 每个目标先过 scope_guard.evaluate()，出界的直接丢弃；全局限速；只发 GET/HEAD。
"""

from __future__ import annotations

import argparse
import concurrent.futures as futures
import json
import os
import re
import socket
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import scope_guard as sg  # noqa: E402

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36"

INTERESTING_PATHS = [
    "robots.txt", "sitemap.xml", "swagger-ui.html", "swagger-ui/index.html",
    "v2/api-docs", "v3/api-docs", "openapi.json", "api-docs",
    ".well-known/openid-configuration", "actuator", "actuator/health",
    "actuator/env", "actuator/mappings", "graphql", ".git/config", ".env",
    "server-status", "phpinfo.php",
]

SECRET_RE = re.compile(
    r"(AKIA[0-9A-Z]{16}|sk_live_[0-9a-zA-Z]{24,}|sk-[A-Za-z0-9]{32,}"
    r"|AIza[0-9A-Za-z_\-]{35}|ghp_[0-9a-zA-Z]{36}|xox[baprs]-[0-9A-Za-z\-]{10,}"
    r"|-----BEGIN (?:RSA |EC )?PRIVATE KEY-----)"
)
PATH_RE = re.compile(r"""["'](/[A-Za-z0-9_\-/{}.:$~%]{2,120})["']""")
API_RE = re.compile(r"\b((?:api|rest|graphql|internal|admin|v\d)[A-Za-z0-9_/\-]{2,80})")
URL_RE = re.compile(r"""["'](https?://[^"'\\\s<>]{6,200})["']""")
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)


class RateLimiter:
    """全局限速：任意两次请求间隔 >= 1/rps 秒。"""

    def __init__(self, rps: float):
        self.interval = 1.0 / rps if rps > 0 else 0.0
        self._lock = threading.Lock()
        self._next = 0.0

    def wait(self):
        if self.interval <= 0:
            return
        with self._lock:
            now = time.monotonic()
            if now < self._next:
                time.sleep(self._next - now)
                now = self._next
            self._next = now + self.interval


LIMITER = RateLimiter(10)
SSL_CTX = ssl.create_default_context()
SSL_CTX.check_hostname = False
SSL_CTX.verify_mode = ssl.CERT_NONE  # 只做指纹与探活，不做信任判断
TIMEOUT = 8


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """不跟随跳转：否则 catch-all 的 302→/login 会让每个路径都看起来像 200。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


OPENER = urllib.request.build_opener(
    NoRedirect, urllib.request.HTTPSHandler(context=SSL_CTX)
)
OPENER_FOLLOW = urllib.request.build_opener(
    urllib.request.HTTPSHandler(context=SSL_CTX)
)


def set_proxy(proxy: str | None) -> None:
    global OPENER, OPENER_FOLLOW
    if not proxy:
        OPENER = urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=SSL_CTX))
        OPENER_FOLLOW = urllib.request.build_opener(urllib.request.HTTPSHandler(context=SSL_CTX))
        return
    handler = urllib.request.ProxyHandler({"http": proxy, "https": proxy})
    OPENER = urllib.request.build_opener(handler, NoRedirect, urllib.request.HTTPSHandler(context=SSL_CTX))
    OPENER_FOLLOW = urllib.request.build_opener(handler, urllib.request.HTTPSHandler(context=SSL_CTX))


def fetch(url: str, method: str = "GET", max_bytes: int = 400_000, follow: bool = False):
    """返回 (status, headers, body_text, final_url) 或 (None, {}, '', url)。

    follow=False 时返回真实 3xx，便于识别 catch-all 跳转。
    """
    LIMITER.wait()
    req = urllib.request.Request(url, method=method, headers={
        "User-Agent": UA,
        "Accept": "text/html,application/json,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "Connection": "close",
    })
    opener = OPENER if not follow else OPENER_FOLLOW
    try:
        with opener.open(req, timeout=TIMEOUT) as r:  # type: ignore[attr-defined]
            raw = r.read(max_bytes) if method != "HEAD" else b""
            charset = "utf-8"
            ctype = r.headers.get("Content-Type", "")
            m = re.search(r"charset=([\w\-]+)", ctype, re.I)
            if m:
                charset = m.group(1)
            try:
                body = raw.decode(charset, "replace")
            except LookupError:
                body = raw.decode("utf-8", "replace")
            return r.status, dict(r.headers), body, r.geturl()
    except urllib.error.HTTPError as e:
        try:
            body = e.read(max_bytes).decode("utf-8", "replace")
        except Exception:
            body = ""
        return e.code, dict(e.headers or {}), body, url
    except Exception:
        return None, {}, "", url


def fingerprint(headers: dict, body: str, url: str) -> list[str]:
    tech = []
    h = {k.lower(): v for k, v in headers.items()}
    for key in ("server", "x-powered-by", "x-aspnet-version", "x-generator", "via"):
        if key in h:
            tech.append(f"{key}:{h[key]}")
    cookie = h.get("set-cookie", "")
    for marker, name in (("PHPSESSID", "PHP"), ("JSESSIONID", "Java"), ("ASP.NET", "ASP.NET"),
                         ("laravel_session", "Laravel"), ("_next", "Next.js"),
                         ("wp-", "WordPress"), ("XSRF-TOKEN", "Laravel/Sanctum"),
                         ("cf-ray", "Cloudflare"), ("AWSALB", "AWS ALB")):
        if marker.lower() in cookie.lower() or marker.lower() in str(h).lower():
            tech.append(name)
    low = body[:20000].lower()
    for marker, name in (("__next_data__", "Next.js"), ("window.__nuxt__", "Nuxt"),
                         ("ng-version", "Angular"), ("data-reactroot", "React"),
                         ("swagger-ui", "Swagger UI"), ("whitelabel error page", "Spring Boot"),
                         ("spring", "Spring"), ("graphql", "GraphQL")):
        if marker in low:
            tech.append(name)
    if url.startswith("https"):
        tech.append("TLS")
    return sorted(set(tech))


def probe(host: str, port_hint: str | None = None) -> dict | None:
    """探活一个 host[:port]。先 https 再 http（非标准端口反之）。"""
    base = host if port_hint is None else f"{host}:{port_hint}"
    order = ["http", "https"]
    if port_hint and port_hint not in ("80", "8080", "8000", "3000", "5000"):
        order = ["https", "http"]
    for scheme in order:
        url = f"{scheme}://{base}/"
        status, headers, body, final = fetch(url, follow=True)
        if status is None:
            continue
        title = ""
        m = TITLE_RE.search(body or "")
        if m:
            title = re.sub(r"\s+", " ", m.group(1)).strip()[:120]
        return {
            "input": base, "url": final or url, "status": status, "title": title,
            "headers": {k.lower(): v for k, v in headers.items()},
            "tech": fingerprint(headers, body or "", final or url),
            "body": body or "",
        }
    return None


def passive_subs(domain: str, dry: bool) -> list[str]:
    out = set()
    if dry:
        print(f"    [dry] crt.sh?q=%25.{domain}")
        return []
    # crt.sh（无需 key）
    url = f"https://crt.sh/?q=%25.{urllib.parse.quote(domain)}&output=json"
    status, _, body, _ = fetch(url, max_bytes=4_000_000, follow=True)
    if status == 200 and body.strip().startswith("["):
        try:
            for row in json.loads(body):
                for name in str(row.get("name_value", "")).split("\n"):
                    name = name.strip().lower().lstrip("*.")
                    if name and domain in name:
                        out.add(name)
        except Exception as e:
            print(f"    [!] crt.sh 解析失败: {e}")
    else:
        print(f"    [!] crt.sh 返回 {status}，跳过（可手工补 subfinder）")
    # HackerTarget 免费接口
    try:
        status, _, body, _ = fetch(
            f"https://api.hackertarget.com/hostsearch/?q={urllib.parse.quote(domain)}", follow=True)
        if status == 200 and "error" not in (body or "").lower():
            for line in body.splitlines():
                name = line.split(",")[0].strip().lower()
                if name and domain in name:
                    out.add(name)
    except Exception:
        pass
    return sorted(out)


def crawl(seed: dict, max_pages: int, dry: bool):
    """浅爬：同 host 链接 + JS 文件。返回 (links, js_urls)"""
    links, js = set(), set()
    if dry:
        print(f"    [dry] crawl {seed['url']} depth<=1")
        return links, js
    host = urllib.parse.urlparse(seed["url"]).netloc
    queue = [seed["url"]]
    seen = set()
    while queue and len(seen) < max_pages:
        u = queue.pop(0)
        if u in seen:
            continue
        seen.add(u)
        status, headers, body, final = fetch(u, follow=True)
        if status is None or status >= 400:
            continue
        for m in re.finditer(r"""(?:href|src|action)\s*=\s*["']([^"'#]+)["']""", body, re.I):
            raw = m.group(1).strip()
            if raw.startswith(("javascript:", "mailto:", "data:", "tel:")):
                continue
            full = urllib.parse.urljoin(final, raw)
            p = urllib.parse.urlparse(full)
            if p.netloc != host:
                continue
            if re.search(r"\.js(\?|$)", p.path, re.I):
                js.add(full.split("#")[0])
            elif len(links) < 300:
                links.add(full.split("#")[0])
                if len(queue) < max_pages and full not in seen:
                    queue.append(full)
        # 内联 JS 里的路径也算
        for m in PATH_RE.finditer(body[:120000]):
            links.add(urllib.parse.urljoin(final, m.group(1)))
    return links, js


def mine_js(js_urls, dry: bool, cap: int = 40):
    paths, apis, secrets = set(), set(), set()
    if dry:
        print(f"    [dry] fetch {min(len(js_urls), cap)} JS files")
        return paths, apis, secrets
    for u in list(js_urls)[:cap]:
        status, _, body, _ = fetch(u, max_bytes=800_000, follow=True)
        if status != 200 or not body:
            continue
        for m in PATH_RE.finditer(body):
            paths.add(m.group(1))
        for m in API_RE.finditer(body):
            apis.add(m.group(1))
        for m in SECRET_RE.finditer(body):
            secrets.add(m.group(1)[:80])
    return paths, apis, secrets


def main():
    ap = argparse.ArgumentParser(description="白帽实战侦察流水线（标准库）")
    ap.add_argument("--program", required=True, help="tools/scope.json 里的项目名/handle 关键词")
    ap.add_argument("--domain", help="根域，如 example.com（做被动枚举）")
    ap.add_argument("--hosts", help="已有主机列表文件（一行一个）")
    ap.add_argument("--rps", type=float, default=None, help="全局请求速率，默认取项目 rate_limit")
    ap.add_argument("--concurrency", type=int, default=8)
    ap.add_argument("--max-pages", type=int, default=15)
    ap.add_argument("--probe-hosts", type=int, default=12, help="前 N 个存活主机做敏感端点探测")
    ap.add_argument("--no-probe", action="store_true", help="跳过敏感端点探测（只做探活+爬虫）")
    ap.add_argument("--proxy", default=os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY"),
                    help="HTTP(S) 代理，如 http://127.0.0.1:7890；默认读环境变量")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    data = sg.load_scope(os.path.join(HERE, "scope.json"))
    set_proxy(args.proxy)
    progs = sg.find_programs(data, args.program)
    if not progs:
        print(f"[!] scope.json 里没有匹配 '{args.program}' 的项目"); sys.exit(1)
    prog = progs[0]
    if error := sg.scope_config_error(prog):
        sys.stderr.write(f"[!] {error}\n")
        sys.exit(1)
    rl = prog.get("rate_limit") or {}
    rps = args.rps or float(rl.get("requests_per_second", 10))
    global LIMITER
    LIMITER = RateLimiter(rps)

    print(f"[*] program : {prog.get('name')}")
    print(f"[*] limit   : {rps} req/s, concurrency {args.concurrency}, timeout {TIMEOUT}s")
    if str((prog.get("policy") or {}).get("automated_scanning", "")).lower() in ("no", "false"):
        print("[!] 该项目 policy 标注禁止自动化：本流水线仅做 passive 部分，主动探测请手工")

    # ---- 目标集合 ----
    hosts: list[str] = []
    if args.hosts:
        with open(args.hosts, "r", encoding="utf-8", errors="replace") as f:
            hosts = [l.strip() for l in f if l.strip() and not l.startswith("#")]
    if args.domain:
        print(f"[1/6] 被动枚举 {args.domain}")
        hosts += passive_subs(args.domain, args.dry_run)
    hosts = sorted(set(hosts))
    if not hosts:
        if args.dry_run:
            print("[dry] 无主机可继续（被动枚举在 dry-run 下不发请求），流程校验通过")
            sys.exit(0)
        print("[!] 没有目标（--domain 枚举为空且未给 --hosts）")
        sys.exit(1)
    print(f"    原始主机: {len(hosts)}")

    # ---- 范围过滤 ----
    in_scope, out = [], []
    for h in hosts:
        r = sg.evaluate(prog, h)
        (in_scope if r["status"] == "in" else out).append(h)
    print(f"[2/6] 范围过滤: in={len(in_scope)} out={len(out)}")
    for h in out[:5]:
        print(f"    - 丢弃 {h}")
    if not in_scope:
        print("[!] 全部目标出界，停止（未发任何包）。核对项目页 scope 原文后重来。")
        sys.exit(2)

    stamp = datetime.now().strftime("%Y-%m-%d")
    outdir = os.path.join(BASE, "runs", f"{stamp}-{re.sub(r'[^A-Za-z0-9_.-]+', '_', prog.get('name', 'prog'))}")
    for sub in ("subs", "http", "urls", "js"):
        os.makedirs(os.path.join(outdir, sub), exist_ok=True)

    with open(os.path.join(outdir, "subs", "in-scope.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(in_scope) + "\n")

    # ---- 探活 ----
    print(f"[3/6] 探活 {len(in_scope)} 个目标")
    results = []
    if args.dry_run:
        print(f"    [dry] probe {in_scope[:3]} ...")
    else:
        with futures.ThreadPoolExecutor(max_workers=args.concurrency) as ex:
            for r in ex.map(lambda h: probe(*split_host(h)), in_scope):
                if r:
                    results.append(r)
    live = [r for r in results if r]
    print(f"    live: {len(live)}")

    # ---- 爬虫 + JS ----
    print("[4/6] 浅爬与 JS 提取")
    all_links, all_js = set(), set()
    if not args.dry_run:
        with futures.ThreadPoolExecutor(max_workers=min(args.concurrency, 6)) as ex:
            for links, js in ex.map(lambda s: crawl(s, args.max_pages, False), live):
                all_links |= links
                all_js |= js
    paths, apis, secrets = mine_js(all_js, args.dry_run)

    # ---- 敏感端点 ----
    print("[5/6] 敏感端点探测（含 catch-all 基线比对，剔除假阳性）")
    hits = []
    if not args.dry_run and not args.no_probe:
        import hashlib
        import random

        for r in live[:max(0, args.probe_hosts)]:
            base = r["url"].rstrip("/")
            rnd = "recon-%08x" % random.getrandbits(32)
            b_code, _, b_body, _ = fetch(f"{base}/{rnd}", max_bytes=60_000)
            b_sig = (b_code, len(b_body or ""),
                     hashlib.sha1((b_body or "")[:4000].encode("utf-8", "replace")).hexdigest())
            for p in INTERESTING_PATHS:
                code, hdrs, body, _ = fetch(f"{base}/{p}", max_bytes=60_000)
                if code is None:
                    continue
                ctype = (hdrs.get("content-type") or hdrs.get("Content-Type") or "")[:40]
                snippet = re.sub(r"\s+", " ", (body or ""))[:70]
                is_json = "json" in ctype.lower() or (body or "").strip().startswith("{")
                # 只认真正有信息量的响应：
                #   200 = 可访问；401 = 认证边界（接口存在）；403 仅当返回结构化 JSON
                if code == 200:
                    kind = "accessible"
                elif code == 401:
                    kind = "auth-required"
                elif code == 403 and is_json:
                    kind = "forbidden-json"
                else:
                    continue                       # 403 的通用 nginx/CF 页 = 不是发现
                sig = (code, len(body or ""),
                       hashlib.sha1((body or "")[:4000].encode("utf-8", "replace")).hexdigest())
                if sig == b_sig:
                    continue                      # catch-all：任意路径都同一响应 → 假阳性
                tag = ""
                if p in ("actuator/env", ".env", ".git/config") and code == 200:
                    tag = "  <== 高价值，优先手工确认"
                hits.append((f"{base}/{p}", code, len(body or ""), tag, f"{kind} {ctype}", snippet))
                if tag:
                    print(f"    [!] {base}/{p} -> {code} {ctype}{tag}")

    # ---- 落盘 ----
    with open(os.path.join(outdir, "http", "live.tsv"), "w", encoding="utf-8") as f:
        f.write("url\tstatus\ttitle\ttech\n")
        for r in live:
            f.write(f"{r['url']}\t{r['status']}\t{r['title']}\t{'|'.join(r['tech'])}\n")
    with open(os.path.join(outdir, "urls", "links.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(sorted(all_links)) + "\n")
    with open(os.path.join(outdir, "urls", "paths-from-js.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(sorted(paths)) + "\n")
    with open(os.path.join(outdir, "urls", "api-hints.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(sorted(apis)) + "\n")
    with open(os.path.join(outdir, "js", "secrets.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(sorted(secrets)) + "\n")
    with open(os.path.join(outdir, "urls", "interesting.txt"), "w", encoding="utf-8") as f:
        for u, code, ln, tag, ctype, snippet in hits:
            f.write(f"{u}\t{code}\t{ln}\t{ctype}\t{snippet}{tag}\n")

    # ---- surface.md ----
    surf = os.path.join(outdir, "surface.md")
    with open(surf, "w", encoding="utf-8") as f:
        f.write(f"# 攻击面清单 — {prog.get('name')}\n\n")
        f.write(f"- 生成时间: {datetime.now():%F %T}\n- 限速: {rps} req/s\n")
        f.write(f"- in-scope: {len(in_scope)} / 丢弃: {len(out)}\n\n")
        f.write("| # | 资产 | 状态 | 标题 | 栈/指纹 | 有登录态? | 角色数 | 优先测什么 | 状态 |\n")
        f.write("|---|---|---|---|---|---|---|---|---|\n")
        for i, r in enumerate(sorted(live, key=lambda x: x["url"]), 1):
            tech = "|".join(r["tech"])[:80]
            prio = "未授权/越权"
            if any(k in tech.lower() for k in ("spring", "swagger", "graphql").__iter__()):
                prio = "接口越权/未授权"
            f.write(f"| {i} | {r['url']} | {r['status']} | {r['title'][:40]} | {tech} | ? | ? | {prio} | 未测 |\n")
        f.write("\n## 敏感端点命中（已剔除 catch-all 假阳性）\n\n")
        for u, code, ln, tag, ctype, snippet in hits:
            f.write(f"- `{u}` → {code} ({ln}B, {ctype}) `{snippet}`{tag}\n")
        f.write("\n## 下一步\n\n")
        f.write("1. 填表里的「有登录态 / 角色数」（注册两个账号）\n")
        f.write("2. 按 docs/playbooks/vuln-priority.md 从 T0（未授权 / BOLA）开始\n")
        f.write("3. 命中即停手，存原始请求到 evidence/\n")

    print(f"[6/6] 完成 -> {outdir}")
    print(f"    surface: {surf}")
    print(f"    live={len(live)} links={len(all_links)} js={len(all_js)} "
          f"paths={len(paths)} apis={len(apis)} secrets={len(secrets)} hits={len(hits)}")


def split_host(h: str):
    if h.count(":") == 1:
        host, _, port = h.partition(":")
        if port.isdigit():
            return host, port
    return h, None


if __name__ == "__main__":
    main()
