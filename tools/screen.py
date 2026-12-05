#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""screen.py — 公开项目筛选与打分（HackerOne + Bugcrowd）

数据源（都经过实测可达）：
  * HackerOne  : gcore.jsdelivr.net 镜像的 arkadiyt/bounty-targets-data
                 （含 offers_bounties / response_efficiency / 完整 in+out scope / max_severity）
  * Bugcrowd   : 同上 bugcrowd_data.json（含 max_payout / safe_harbor / scope）
  * 在线补充   : bugcrowd.com/engagements.json（分页，拿最新上线项目）

用法:
    py -3 tools/screen.py                      # 打分并输出 shortlist
    py -3 tools/screen.py --top 40             # 只看前 40
    py -3 tools/screen.py --min-score 60       # 过滤
    py -3 tools/screen.py --emit-scope 8       # 生成 8 个可直接并入 scope.json 的条目
    py -3 tools/screen.py --refresh            # 重新下载数据

输出: runs/_screen/shortlist.md / shortlist.json / scope-candidates.json
"""

from __future__ import annotations

import argparse
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.request

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(HERE)
DATA = os.path.join(BASE, "runs", "_data")
OUT = os.path.join(BASE, "runs", "_screen")
MIRROR = "https://gcore.jsdelivr.net/gh/arkadiyt/bounty-targets-data@main/data"

# 新手期不必去当分母的品牌（命中名字/handle 直接重罚，不绝对排除——用户要"火力全开"，
# 但这类项目里一个 Medium 的竞争度是普通项目的 50 倍以上）
HOT = {
    "google", "alphabet", "meta", "facebook", "instagram", "whatsapp", "microsoft", "apple",
    "amazon", "aws", "uber", "lyft", "airbnb", "shopify", "github", "gitlab", "twitter", "x.com",
    "snap", "snapchat", "dropbox", "yahoo", "verizon", "at&t", "t-mobile", "vodafone",
    "tiktok", "bytedance", "stripe", "paypal", "coinbase", "binance", "kraken", "okx",
    "salesforce", "adobe", "oracle", "ibm", "cisco", "vmware", "sap", "atlassian", "zoom",
    "slack", "discord", "reddit", "twitch", "spotify", "netflix", "doordash", "instacart",
    "yelp", "ebay", "alibaba", "tencent", "baidu", "jd.com", "meituan", "pinduoduo",
    "cloudflare", "akamai", "fastly", "digitalocean", "linode", "heroku", "mongodb",
    "elastic", "docker", "hashicorp", "jetbrains", "automattic", "wordpress", "mozilla",
    "yahoo!", "revolut", "wise", "monzo", "nubank", "robinhood", "etoro", "bitpanda",
    # 由首轮打分暴露出来的大品牌（公开报告量大、dup 概率高）
    "crypto.com", "cryptocom", "twilio", "vercel", "databricks", "kayak", "creditkarma",
    "crowdstrike", "newegg", "remitly", "semrush", "basecamp", "bitmex",
    "fanduel", "gocardless", "8x8", "braze", "binance", "bybit", "okcoin",
    "mercado", "rappi", "stone", "pagseguro", "cielo",
}

BRAND_WEIGHT = -45

SCOPE_SWEET = (3, 60)      # 资产数量甜区：太少没东西打，太多人挤
SCOPE_TOLERABLE = (60, 150)


def http_get(url: str, timeout: int = 600) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0", "Accept-Encoding": "gzip"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        raw = r.read()
        if r.headers.get("Content-Encoding") == "gzip":
            import gzip
            raw = gzip.decompress(raw)
        return raw


def ensure_data(refresh: bool):
    os.makedirs(DATA, exist_ok=True)
    files = {"hackerone_data.json": 0, "bugcrowd_data.json": 0}
    for name in files:
        path = os.path.join(DATA, name)
        fresh = os.path.exists(path) and (time.time() - os.path.getmtime(path) < 86400)
        if refresh or not fresh:
            print(f"[*] 下载 {name} …")
            try:
                data = http_get(f"{MIRROR}/{name}")
                with open(path, "wb") as f:
                    f.write(data)
                print(f"    {len(data)/1048576:.1f} MB")
            except Exception as e:
                print(f"    [!] 下载失败: {e}（用本地缓存）")
    h1 = json.load(open(os.path.join(DATA, "hackerone_data.json"), encoding="utf-8"))
    bc = json.load(open(os.path.join(DATA, "bugcrowd_data.json"), encoding="utf-8"))
    return h1, bc


TYPE_MAP = {
    # HackerOne
    "WILDCARD": "WILDCARD", "API": "API", "URL": "WEB", "CIDR": "CIDR",
    "GOOGLE_PLAY_APP_ID": "MOBILE", "APPLE_STORE_APP_ID": "MOBILE", "OTHER_APK": "MOBILE", "IOS": "MOBILE",
    "SOURCE_CODE": "CODE", "DOWNLOADABLE_EXECUTABLES": "CODE", "SMART_CONTRACT": "CODE",
    "HARDWARE": "HARDWARE", "IP_ADDRESS": "IP", "OTHER": "OTHER",
    # Bugcrowd（小写）
    "website": "WEB", "api": "API", "network": "CIDR", "ios": "MOBILE", "android": "MOBILE",
    "hardware": "HARDWARE", "ip_address": "IP", "iot": "HARDWARE", "other": "OTHER",
    "collection": "OTHER",
}


def norm_type(raw: str) -> str:
    raw = (raw or "").strip()
    return TYPE_MAP.get(raw) or TYPE_MAP.get(raw.upper()) or TYPE_MAP.get(raw.lower()) or "OTHER"


def norm_targets(entry):
    """统一成 [{asset, type, bounty, severity}]"""
    out = []
    for t in entry.get("in_scope") or []:
        out.append({
            "asset": (t.get("asset_identifier") or t.get("target") or t.get("uri") or "").strip(),
            "type": norm_type(t.get("asset_type") or t.get("type")),
            "bounty": bool(t.get("eligible_for_bounty", True)),
            "severity": (t.get("max_severity") or "").lower(),
        })
    return out


def norm_out(entry):
    out = []
    for t in entry.get("out_of_scope") or []:
        v = (t.get("asset_identifier") or t.get("target") or t.get("uri") or "").strip()
        if v:
            out.append(v)
    return out


def is_hot(name: str, handle: str) -> bool:
    blob = f"{name} {handle}".lower()
    return any(k in blob for k in HOT)


BLOCK_MARKERS = (
    "not available in your country", "not available in your region",
    "attention required! | cloudflare", "just a moment", "access denied",
    "blocked - ", "request blocked", "web application firewall",
)


def primary_host(prog: dict) -> str | None:
    for rule in prog.get("in_scope") or []:
        r = (rule or "").strip()
        r = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://", "", r)
        r = r.split("/", 1)[0].split("*", 1)[-1].lstrip(".") if r.startswith("*") else r.split("/", 1)[0]
        if re.match(r"^[a-z0-9][a-z0-9.\-]+\.[a-z]{2,}$", r or ""):
            return r
    return None


def probe_reachable(host: str, proxy: str | None, timeout: int = 12) -> dict:
    handlers = []
    if proxy:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    handlers.append(urllib.request.HTTPSHandler(context=ctx))
    op = urllib.request.build_opener(*handlers)
    last = {"host": host, "status": None, "verdict": "unreachable", "note": ""}
    for scheme in ("https", "http"):
        try:
            req = urllib.request.Request(f"{scheme}://{host}/", headers={"user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/124.0"})
            with op.open(req, timeout=timeout) as r:
                body = r.read(4000).decode("utf-8", "replace").lower()
                st = r.status
        except urllib.error.HTTPError as e:
            try:
                body = e.read(4000).decode("utf-8", "replace").lower()
            except Exception:
                body = ""
            st = e.code
        except Exception as e:
            last = {"host": host, "status": None, "verdict": "unreachable", "note": str(e)[:50]}
            continue
        if st == 451:
            return {"host": host, "status": st, "verdict": "geo-blocked", "note": scheme}
        if st == 403 and any(m in body for m in BLOCK_MARKERS):
            return {"host": host, "status": st, "verdict": "waf-blocked", "note": scheme}
        if st in (200, 201, 204, 301, 302, 303, 307, 308, 401, 404, 400, 426):
            return {"host": host, "status": st, "verdict": "reachable", "note": scheme}
        last = {"host": host, "status": st, "verdict": "unknown", "note": scheme}
    return last


def score(platform: str, p: dict) -> dict:
    ins = norm_targets(p.get("targets") or {})
    outs = norm_out((p.get("targets") or {}))
    n = len(ins)
    wildcards = [t["asset"] for t in ins if t["type"] == "WILDCARD"]
    cidrs = [t["asset"] for t in ins if t["type"] == "CIDR"]
    apis = [t["asset"] for t in ins if t["type"] == "API"]
    webs = [t["asset"] for t in ins if t["type"] == "WEB"]
    mobile = [t["asset"] for t in ins if t["type"] == "MOBILE"]
    sev = "critical" if any(t["severity"] == "critical" for t in ins) else (
        "high" if any(t["severity"] == "high" for t in ins) else "unknown")

    name = (p.get("name") or "").strip()
    handle = (p.get("handle") or p.get("url", "").rstrip("/").split("/")[-1] or "").strip()

    s = 0.0
    reasons = []

    # 1) 是否有钱
    if platform == "hackerone":
        paid = bool(p.get("offers_bounties"))
        payout = 0
    else:
        paid = (p.get("max_payout") or 0) > 0
        payout = p.get("max_payout") or 0
    if paid:
        s += 18
        reasons.append("有赏金")
    else:
        s += 4
        reasons.append("仅 VDP")

    # 2) 严重级上限
    if sev == "critical":
        s += 12
        reasons.append("目标允许 critical")
    elif sev == "high":
        s += 8

    # 3) 通配符 / CIDR（资产面可扩展）
    if wildcards:
        s += 16
        reasons.append(f"{len(wildcards)} 个通配符")
    elif cidrs:
        s += 8
        reasons.append(f"{len(cidrs)} 个 CIDR")

    # 4) API / Web 目标（越权高发）
    if apis:
        s += 14
        reasons.append(f"{len(apis)} 个 API 目标")
    if webs:
        s += 6
        reasons.append(f"{len(webs)} 个 Web 目标")

    # 5) 规模甜区
    if SCOPE_SWEET[0] <= n <= SCOPE_SWEET[1]:
        s += 12
        reasons.append(f"资产 {n} 个（甜区）")
    elif SCOPE_TOLERABLE[0] < n <= SCOPE_TOLERABLE[1]:
        s += 6
        reasons.append(f"资产 {n} 个（偏大）")
    elif n < SCOPE_SWEET[0]:
        s += 4
        reasons.append(f"资产仅 {n} 个")
    else:
        reasons.append(f"资产 {n} 个（过大，竞争激烈）")

    # 6) 响应效率（H1: 百分比 + 首响天数；BC: safe harbor）
    if platform == "hackerone":
        eff = p.get("response_efficiency_percentage")
        first = p.get("average_time_to_first_program_response")
        if isinstance(eff, (int, float)) and eff >= 90:
            s += 12
            reasons.append(f"响应效率 {eff:.0f}%")
        elif isinstance(eff, (int, float)) and eff >= 70:
            s += 7
            reasons.append(f"响应效率 {eff:.0f}%")
        if isinstance(first, (int, float)) and first <= 2.0:
            s += 3
            reasons.append(f"首响 {first:g} 天")
    else:
        if (p.get("safe_harbor") or "").lower().startswith("full"):
            s += 8
            reasons.append("full safe harbor")

    # 7) 排除项复杂度（out of scope 越多越容易踩雷）
    if len(outs) <= 10:
        s += 4
    elif len(outs) > 60:
        s -= 6
        reasons.append(f"排除项 {len(outs)} 条（易踩雷）")

    # 8) 移动端/源码类单独加权（新手期成本高）
    if not apis and not wildcards and mobile:
        s -= 10
        reasons.append("仅移动端")

    # 9) 热门品牌重罚
    if is_hot(name, handle):
        s += BRAND_WEIGHT
        reasons.append("热门品牌（-45）")

    return {
        "platform": platform,
        "handle": handle,
        "name": name,
        "url": p.get("url", ""),
        "score": round(s, 1),
        "paid": paid,
        "payout": payout,
        "severity": sev,
        "n_in": n,
        "n_out": len(outs),
        "wildcards": len(wildcards),
        "apis": len(apis),
        "mobile": len(mobile),
        "resp_eff": p.get("response_efficiency_percentage"),
        "resp_first": p.get("average_time_to_first_program_response"),
        "managed": p.get("managed_program", p.get("managed_by_bugcrowd")),
        "reasons": reasons,
        "in_scope": [t["asset"] for t in ins],
        "out_scope": outs,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--top", type=int, default=40)
    ap.add_argument("--min-score", type=float, default=0)
    ap.add_argument("--emit-scope", type=int, default=8)
    ap.add_argument("--refresh", action="store_true")
    ap.add_argument("--include-hot", action="store_true", help="保留热门品牌（默认它们已被扣分排序靠后）")
    ap.add_argument("--reachable", action="store_true", help="对前 N 名做可达性探测（地区封锁/WAF 会标出）")
    ap.add_argument("--probe-top", type=int, default=40, help="--reachable 时探测前多少名")
    ap.add_argument("--proxy", default=os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY"))
    args = ap.parse_args()

    os.makedirs(OUT, exist_ok=True)
    h1, bc = ensure_data(args.refresh)
    print(f"[*] HackerOne {len(h1)} 个公开项目 / Bugcrowd {len(bc)} 个")

    rows = []
    for p in h1:
        if (p.get("submission_state") or "open").lower() not in ("open", "public_mode"):
            continue
        rows.append(score("hackerone", p))
    for p in bc:
        rows.append(score("bugcrowd", p))

    rows.sort(key=lambda r: r["score"], reverse=True)
    if not args.include_hot:
        pass  # 热门品牌已在 score 里扣分，不硬剔除
    rows = [r for r in rows if r["score"] >= args.min_score]

    if args.reachable:
        probe_rows = rows[:args.probe_top]
        print(f"[*] 可达性探测 {len(probe_rows)} 个（proxy={args.proxy or 'none'}）…")
        for r in probe_rows:
            host = primary_host({"in_scope": r["in_scope"]})
            r["probe_host"] = host
            if not host:
                r["reach"] = "no-host"
                continue
            res = probe_reachable(host, args.proxy)
            r["reach"] = res["verdict"]
            r["reach_status"] = res["status"]
            print(f"    {res['verdict']:12} {host:44} {res['status']}")
            time.sleep(0.2)
        rows = probe_rows

    # ---- 落盘 ----
    with open(os.path.join(OUT, "shortlist.json"), "w", encoding="utf-8") as f:
        json.dump(rows, f, ensure_ascii=False, indent=1)

    lines = ["# 公开项目打分榜（HackerOne + Bugcrowd）", "",
             f"- 生成时间: {time.strftime('%F %T')}",
             f"- 候选总数: {len(rows)}（H1 {len(h1)} + BC {len(bc)}）",
             "- 打分口径: 赏金 18 / critical 12 / 通配符 16 / API 12 / 规模甜区 12 / 响应效率 12 / "
             "排除项 4 / 热门品牌 -45", ""]
    lines.append("| # | 分 | 平台 | 项目 | handle | 赏金 | 资产(in/out) | 通配 | API | 上限 | 响应 | 可达 |")
    lines.append("|---|---|---|---|---|---|---|---|---|---|---|---|")
    for i, r in enumerate(rows[:args.top], 1):
        eff = f"{r['resp_eff']:.0f}%" if isinstance(r["resp_eff"], (int, float)) else (
            (r["resp_first"] or "-")[:12])
        pay = f"${r['payout']}" if r["payout"] else ("YES" if r["paid"] else "VDP")
        lines.append(f"| {i} | {r['score']:.0f} | {r['platform']} | {r['name'][:34]} | `{r['handle']}` | "
                     f"{pay} | {r['n_in']}/{r['n_out']} | {r['wildcards']} | {r['apis']} | {r['severity']} | {eff} | "
                     f"{r.get('reach', '')} |")
    lines.append("")
    lines.append("## 前 15 名的范围与理由")
    lines.append("")
    for r in rows[:15]:
        lines.append(f"### {r['name']}  `{r['handle']}`  ({r['score']:.0f}分, {r['platform']})")
        lines.append(f"- {r['url']}")
        lines.append(f"- 理由: {' / '.join(r['reasons'])}")
        lines.append(f"- in-scope({r['n_in']}): " + ", ".join(r["in_scope"][:8]) + (" …" if r["n_in"] > 8 else ""))
        if r["out_scope"]:
            lines.append(f"- out-of-scope({r['n_out']}): " + ", ".join(r["out_scope"][:6]) + (" …" if r["n_out"] > 6 else ""))
        lines.append("")

    with open(os.path.join(OUT, "shortlist.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines))

    # ---- 生成可直接并入 tools/scope.json 的条目 ----
    cands = []
    for r in rows[:args.emit_scope]:
        cands.append({
            "name": f"{r['name']} ({r['platform']})",
            "platform": r["platform"],
            "handle": r["handle"],
            "url": r["url"],
            "opened": time.strftime("%F"),
            "in_scope": [s for s in r["in_scope"] if s],
            "out_of_scope": [s for s in r["out_scope"] if s],
            "policy": {
                "automated_scanning": "limited",
                "dos": False, "social_engineering": False, "physical": False,
                "cloud_metadata": False, "test_accounts_required": True,
            },
            "rate_limit": {"concurrency": 5, "requests_per_second": 8},
            "notes": f"自动生成，score={r['score']}；开工前必须人工核对项目页原文并截图",
        })
    with open(os.path.join(OUT, "scope-candidates.json"), "w", encoding="utf-8") as f:
        json.dump(cands, f, ensure_ascii=False, indent=2)

    # ---- 屏幕输出 ----
    print(f"\n[✓] 写入 {OUT}\\shortlist.md / shortlist.json / scope-candidates.json")
    print(f"{'#':>3} {'分':>5}  {'平台':<10} {'项目':<30} {'handle':<20} {'资产':>7} {'上限':<9} {'可达'}")
    for i, r in enumerate(rows[:min(args.top, 30)], 1):
        print(f"{i:>3} {r['score']:>5.0f}  {r['platform']:<10} {r['name'][:28]:<30} {r['handle'][:18]:<20} "
              f"{r['n_in']:>3}/{r['n_out']:<3} {r['severity']:<9} {r.get('reach','')}")


if __name__ == "__main__":
    main()
