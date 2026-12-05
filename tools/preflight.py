#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import os
import shutil
import ssl
import subprocess
import sys
import urllib.request

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(HERE)
TOOLS = ["subfinder", "dnsx", "httpx", "nuclei", "katana", "naabu", "ffuf", "interactsh-client", "anew"]
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE


def opener(proxy: str | None):
    handlers = []
    if proxy:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    handlers.append(urllib.request.HTTPSHandler(context=CTX))
    return urllib.request.build_opener(*handlers)


def exit_info(proxy: str | None) -> dict:
    url = "http://ip-api.com/json/?fields=status,country,countryCode,isp,query"
    try:
        with opener(proxy).open(urllib.request.Request(url, headers={"user-agent": "preflight"}), timeout=12) as r:
            return json.loads(r.read().decode("utf-8", "replace"))
    except Exception as e:
        return {"status": "fail", "error": str(e)[:60]}


def find_proxy() -> str | None:
    for p in ("http://127.0.0.1:7890", "http://127.0.0.1:7891", "http://127.0.0.1:10809", "socks5h://127.0.0.1:1080"):
        try:
            with opener(p).open("http://ip-api.com/json/?fields=status", timeout=5) as r:
                if b"success" in r.read():
                    return p
        except Exception:
            continue
    return None


def tools_report() -> list[tuple[str, str, str]]:
    rows = []
    for t in TOOLS:
        path = shutil.which(t)
        ver = ""
        if path:
            try:
                out = subprocess.run([path, "-version"], capture_output=True, text=True, timeout=20)
                ver = (out.stdout or out.stderr).strip().splitlines()[0][:60]
            except Exception:
                ver = "?"
        rows.append((t, path or "MISSING", ver))
    return rows


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--proxy", default=os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY"))
    args = ap.parse_args()

    direct = exit_info(None)
    print("== egress ==")
    print(f"  direct : {direct.get('countryCode', '?')} {direct.get('query', '')} {direct.get('isp', '')}")

    proxy = args.proxy or find_proxy()
    if proxy:
        via = exit_info(proxy)
        print(f"  proxy  : {proxy} -> {via.get('countryCode', '?')} {via.get('query', '')} {via.get('isp', '')}")
        if via.get("status") != "success":
            print(f"  [!] proxy unusable: {via.get('error')}")
    else:
        print("  proxy  : none detected  [!] geo-gated targets will look blocked")

    print("\n== tools ==")
    for name, path, ver in tools_report():
        print(f"  {name:20} {('OK ' + ver) if path != 'MISSING' else 'MISSING'}")

    tdir = os.path.join(os.path.expanduser("~"), "nuclei-templates")
    n = sum(1 for _, _, fs in os.walk(tdir) for f in fs if f.endswith(".yaml"))
    print(f"\n== nuclei-templates ==\n  {n} yaml  ({tdir})")

    sp = os.path.join(HERE, "scope.json")
    try:
        data = json.load(open(sp, encoding="utf-8"))
        print(f"\n== scope ==\n  {len(data.get('programs') or [])} programs  ({sp})")
    except Exception as e:
        print(f"\n[!] scope.json unreadable: {e}")
        return 1

    print("\n== verdict ==")
    print("  proxy ready" if proxy else "  NO PROXY: pass --proxy or fix egress before picking geo-gated targets")
    return 0


if __name__ == "__main__":
    sys.exit(main())
