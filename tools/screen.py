#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""screen.py — 公开赏金项目筛选与打分（HackerOne + Bugcrowd，纯标准库）

数据源（复用 runs/_data/ 本地缓存，仅缺失或显式 --refresh 时重新下载）：
  * HackerOne  : gcore.jsdelivr.net 镜像的 arkadiyt/bounty-targets-data
  * Bugcrowd   : 同上 bugcrowd_data.json

用法:
    python tools/screen.py --oss-only --top 25
    python tools/screen.py --oss-only --platform bugcrowd --top 20
    python tools/screen.py --refresh --oss-only --top 30

输出: backlog/screen-shortlist.md / backlog/screen-shortlist.json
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
OUT = os.path.join(BASE, "backlog")
MIRROR = "https://gcore.jsdelivr.net/gh/arkadiyt/bounty-targets-data@main/data"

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
    "crypto.com", "cryptocom", "twilio", "vercel", "databricks", "kayak", "creditkarma",
    "crowdstrike", "newegg", "remitly", "semrush", "basecamp", "bitmex",
    "fanduel", "gocardless", "8x8", "braze", "bybit", "okcoin",
    "mercado", "rappi", "stone", "pagseguro", "cielo",
}

BRAND_WEIGHT = -45
SCOPE_SWEET = (3, 60)
SCOPE_TOLERABLE = (60, 150)


def http_get(url: str, timeout: int = 120) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0", "Accept-Encoding": "gzip"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        raw = r.read()
        if r.headers.get("Content-Encoding") == "gzip":
            import gzip
            raw = gzip.decompress(raw)
        return raw


def ensure_data(refresh: bool):
    os.makedirs(DATA, exist_ok=True)
    for name in ("hackerone_data.json", "bugcrowd_data.json"):
        path = os.path.join(DATA, name)
        exists = os.path.exists(path)
        if refresh or not exists:
            print(f"[*] 下载 {name} …")
            try:
                data = http_get(f"{MIRROR}/{name}")
                with open(path, "wb") as f:
                    f.write(data)
                print(f"    {len(data)/1048576:.1f} MB")
            except Exception as e:
                print(f"    [!] 下载失败: {e}（尝试用本地缓存）")
        else:
            age_days = (time.time() - os.path.getmtime(path)) / 86400.0
            if age_days > 7:
                print(f"[!] 使用本地缓存 {name}（已 {age_days:.0f} 天未更新，可加 --refresh 刷新）")
    h1 = json.load(open(os.path.join(DATA, "hackerone_data.json"), encoding="utf-8"))
    bc = json.load(open(os.path.join(DATA, "bugcrowd_data.json"), encoding="utf-8"))
    return h1, bc


TYPE_MAP = {
    "WILDCARD": "WILDCARD", "API": "API", "URL": "WEB", "CIDR": "CIDR",
    "GOOGLE_PLAY_APP_ID": "MOBILE", "APPLE_STORE_APP_ID": "MOBILE", "OTHER_APK": "MOBILE", "IOS": "MOBILE",
    "SOURCE_CODE": "CODE", "DOWNLOADABLE_EXECUTABLES": "CODE", "SMART_CONTRACT": "CODE",
    "HARDWARE": "HARDWARE", "IP_ADDRESS": "IP", "OTHER": "OTHER",
    "website": "WEB", "api": "API", "network": "CIDR", "ios": "MOBILE", "android": "MOBILE",
    "hardware": "HARDWARE", "ip_address": "IP", "iot": "HARDWARE", "other": "OTHER",
    "collection": "OTHER",
}


def norm_type(raw: str) -> str:
    raw = (raw or "").strip()
    return TYPE_MAP.get(raw) or TYPE_MAP.get(raw.upper()) or TYPE_MAP.get(raw.lower()) or "OTHER"


def norm_targets(entry: dict) -> list[dict]:
    out = []
    for t in entry.get("in_scope") or []:
        out.append({
            "asset": (t.get("asset_identifier") or t.get("target") or t.get("uri") or "").strip(),
            "type": norm_type(t.get("asset_type") or t.get("type")),
            "bounty": bool(t.get("eligible_for_bounty", True)),
            "severity": (t.get("max_severity") or "").lower(),
        })
    return out


def norm_out(entry: dict) -> list[str]:
    out = []
    for t in entry.get("out_of_scope") or []:
        v = (t.get("asset_identifier") or t.get("target") or t.get("uri") or "").strip()
        if v:
            out.append(v)
    return out


def is_hot(name: str, handle: str) -> bool:
    blob = f"{name} {handle}".lower()
    return any(k in blob for k in HOT)


def is_code_asset(t: dict) -> bool:
    asset_low = t["asset"].lower()
    return t["type"] == "CODE" or "github.com/" in asset_low or "gitlab.com/" in asset_low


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
            req = urllib.request.Request(
                f"{scheme}://{host}/",
                headers={"user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/124.0"},
            )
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
    outs = norm_out(p.get("targets") or {})
    n = len(ins)
    wildcards = [t["asset"] for t in ins if t["type"] == "WILDCARD"]
    cidrs = [t["asset"] for t in ins if t["type"] == "CIDR"]
    apis = [t["asset"] for t in ins if t["type"] == "API"]
    webs = [t["asset"] for t in ins if t["type"] == "WEB"]
    codes = [t["asset"] for t in ins if is_code_asset(t)]
    mobile = [t["asset"] for t in ins if t["type"] == "MOBILE"]
    sev = "critical" if any(t["severity"] == "critical" for t in ins) else (
        "high" if any(t["severity"] == "high" for t in ins) else "unknown"
    )

    name = (p.get("name") or "").strip()
    handle = (p.get("handle") or p.get("url", "").rstrip("/").split("/")[-1] or "").strip()

    s = 0.0
    reasons = []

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

    if sev == "critical":
        s += 12
        reasons.append("目标允许 critical")
    elif sev == "high":
        s += 8

    if codes:
        s += 10
        reasons.append(f"{len(codes)} 个开源/代码资产")

    if wildcards:
        s += 16
        reasons.append(f"{len(wildcards)} 个通配符")
    elif cidrs:
        s += 8
        reasons.append(f"{len(cidrs)} 个 CIDR")

    if apis:
        s += 14
        reasons.append(f"{len(apis)} 个 API 目标")
    if webs:
        s += 6
        reasons.append(f"{len(webs)} 个 Web 目标")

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

    if len(outs) <= 10:
        s += 4
    elif len(outs) > 60:
        s -= 6
        reasons.append(f"排除项 {len(outs)} 条（易踩雷）")

    if not apis and not wildcards and not codes and mobile:
        s -= 10
        reasons.append("仅移动端")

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
        "codes": len(codes),
        "mobile": len(mobile),
        "resp_eff": p.get("response_efficiency_percentage"),
        "resp_first": p.get("average_time_to_first_program_response"),
        "managed": p.get("managed_program", p.get("managed_by_bugcrowd")),
        "reasons": reasons,
        "in_scope": [t["asset"] for t in ins],
        "code_assets": codes,
        "out_scope": outs,
    }


def main():
    ap = argparse.ArgumentParser(description="Filter & score HackerOne / Bugcrowd public programs (stdlib only).")
    ap.add_argument("--top", type=int, default=40)
    ap.add_argument("--min-score", type=float, default=0)
    ap.add_argument("--platform", type=str, default=None, help="Filter by platform: hackerone or bugcrowd.")
    ap.add_argument("--oss-only", action="store_true", help="Keep only programs with code / GitHub / GitLab assets.")
    ap.add_argument("--emit-scope", type=int, default=0, help="Optional: emit top N entries to backlog/screen-scope-candidates.json.")
    ap.add_argument("--refresh", action="store_true", help="Force re-download of arkadiyt/bounty-targets-data mirror.")
    ap.add_argument("--reachable", action="store_true", help="Probe primary host reachability for top N.")
    ap.add_argument("--probe-top", type=int, default=40)
    ap.add_argument("--proxy", default=os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY"))
    args = ap.parse_args()

    os.makedirs(OUT, exist_ok=True)
    h1, bc = ensure_data(args.refresh)
    print(f"[*] HackerOne {len(h1)} 个公开项目 / Bugcrowd {len(bc)} 个")

    plat_filter = args.platform.strip().lower() if args.platform else None
    rows = []
    if plat_filter in (None, "hackerone"):
        for p in h1:
            if (p.get("submission_state") or "open").lower() not in ("open", "public_mode"):
                continue
            rows.append(score("hackerone", p))
    if plat_filter in (None, "bugcrowd"):
        for p in bc:
            rows.append(score("bugcrowd", p))

    if args.oss_only:
        rows = [r for r in rows if r["codes"] > 0]

    rows.sort(key=lambda r: r["score"], reverse=True)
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

    json_path = os.path.join(OUT, "screen-shortlist.json")
    md_path = os.path.join(OUT, "screen-shortlist.md")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(rows, f, ensure_ascii=False, indent=1)

    filters = []
    if plat_filter:
        filters.append(f"platform={plat_filter}")
    if args.oss_only:
        filters.append("oss-only")
    filter_desc = ", ".join(filters) if filters else "none"

    lines = [
        "# 公开项目打分榜（HackerOne + Bugcrowd）",
        "",
        f"- 生成时间: {time.strftime('%F %T')}",
        f"- 过滤条件: `{filter_desc}`",
        f"- 命中总数: {len(rows)}",
        "- 打分口径: 赏金 18 / critical 12 / 开源代码资产 10 / 通配符 16 / API 14 / 规模甜区 12 / 响应效率 12 / 排除项 4 / 热门品牌 -45",
        "",
        "| # | 分 | 平台 | 项目 | handle | 赏金 | 资产(in/out) | 代码 | 通配 | API | 上限 | 响应 | 可达 |",
        "|---|---|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for i, r in enumerate(rows[:args.top], 1):
        eff = f"{r['resp_eff']:.0f}%" if isinstance(r["resp_eff"], (int, float)) else (
            (r["resp_first"] or "-")[:12]
        )
        pay = f"${r['payout']}" if r["payout"] else ("YES" if r["paid"] else "VDP")
        lines.append(
            f"| {i} | {r['score']:.0f} | {r['platform']} | {r['name'][:34]} | `{r['handle']}` | "
            f"{pay} | {r['n_in']}/{r['n_out']} | {r['codes']} | {r['wildcards']} | {r['apis']} | "
            f"{r['severity']} | {eff} | {r.get('reach', '')} |"
        )
    lines.append("")
    lines.append("## 前 15 名的范围与理由")
    lines.append("")
    for r in rows[:15]:
        lines.append(f"### {r['name']}  `{r['handle']}`  ({r['score']:.0f}分, {r['platform']})")
        lines.append(f"- {r['url']}")
        lines.append(f"- 理由: {' / '.join(r['reasons'])}")
        if r["code_assets"]:
            lines.append(f"- 代码资产({len(r['code_assets'])}): " + ", ".join(r["code_assets"][:6]) + (" …" if len(r["code_assets"]) > 6 else ""))
        lines.append(f"- in-scope({r['n_in']}): " + ", ".join(r["in_scope"][:8]) + (" …" if r["n_in"] > 8 else ""))
        if r["out_scope"]:
            lines.append(f"- out-of-scope({r['n_out']}): " + ", ".join(r["out_scope"][:6]) + (" …" if r["n_out"] > 6 else ""))
        lines.append("")

    with open(md_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))

    if args.emit_scope > 0:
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
                "notes": f"自动生成，score={r['score']}；开工前必须人工核对项目页原文",
            })
        scope_path = os.path.join(OUT, "screen-scope-candidates.json")
        with open(scope_path, "w", encoding="utf-8") as f:
            json.dump(cands, f, ensure_ascii=False, indent=2)

    print(f"\n[✓] 写入 {md_path} / {json_path}（命中 {len(rows)}）")
    print(f"{'#':>3} {'分':>5}  {'平台':<10} {'项目':<30} {'handle':<20} {'代码':>4} {'资产':>7} {'上限':<9}")
    for i, r in enumerate(rows[:min(args.top, 30)], 1):
        print(
            f"{i:>3} {r['score']:>5.0f}  {r['platform']:<10} {r['name'][:28]:<30} "
            f"{r['handle'][:18]:<20} {r['codes']:>4} {r['n_in']:>3}/{r['n_out']:<3} {r['severity']:<9}"
        )


if __name__ == "__main__":
    main()
