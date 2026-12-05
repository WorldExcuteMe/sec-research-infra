#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import zipfile

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

PRINTABLE = re.compile(rb"[\x20-\x7e]{6,}")
URL_RE = re.compile(r"https?://[A-Za-z0-9._\-]+(?::\d+)?")
HOST_RE = re.compile(r"\b([a-z0-9-]+\.)+(worldcoin\.org|toolsforhumanity\.com|world\.org|worldcoin\.dev|worldcoin-distributors\.com)\b")
HDR_RE = re.compile(r"\bx-[a-z0-9-]{3,40}\b")
PATH_RE = re.compile(r"/(?:api|v\d|public|internal)/[A-Za-z0-9_\-/{}.:]{2,80}")
KEY_RES = {
    "google_api": re.compile(r"AIza[0-9A-Za-z_\-]{35}"),
    "firebase": re.compile(r"[a-z0-9-]+\.firebaseio\.com|[a-z0-9-]+\.firebaseapp\.com"),
    "aws": re.compile(r"AKIA[0-9A-Z]{16}"),
    "pem": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY"),
    "jwt": re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\."),
    "sentry": re.compile(r"https://[0-9a-f]{32}@[a-z0-9.\-]+/\d+"),
}


def strings_of(data: bytes, min_len: int = 6):
    for m in PRINTABLE.finditer(data):
        s = m.group().decode("ascii", "ignore")
        if len(s) >= min_len:
            yield s


def scan_apk(path: str) -> dict:
    out = {"file": os.path.basename(path), "hosts": set(), "urls": set(), "headers": set(),
           "paths": set(), "keys": {}, "entries": 0}
    with zipfile.ZipFile(path) as z:
        out["entries"] = len(z.namelist())
        for name in z.namelist():
            if not (name.endswith(".dex") or name.endswith(".so") or name.endswith(".xml")
                    or name.endswith(".json") or name.endswith(".properties")):
                continue
            try:
                data = z.read(name)
            except Exception:
                continue
            for s in strings_of(data):
                for h in HOST_RE.findall(s):
                    out["hosts"].add("".join(h) if isinstance(h, tuple) else h)
                out["urls"].update(URL_RE.findall(s)[:3])
                out["headers"].update(HDR_RE.findall(s)[:3])
                out["paths"].update(PATH_RE.findall(s)[:3])
                for k, rx in KEY_RES.items():
                    for m in rx.findall(s)[:1]:
                        out["keys"].setdefault(k, set()).add(m)
    for k in ("hosts", "urls", "headers", "paths"):
        out[k] = sorted(out[k])[:400]
    for k, v in out["keys"].items():
        out["keys"][k] = sorted(v)[:20]
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("apk", nargs="+", help="APK 文件（可多个，含 split）")
    ap.add_argument("--out", default=None)
    args = ap.parse_args()

    merged = {"hosts": set(), "urls": set(), "headers": set(), "paths": set(), "keys": {}}
    for p in args.apk:
        r = scan_apk(p)
        print(f"[*] {os.path.basename(p)}  entries={r['entries']}  hosts={len(r['hosts'])} paths={len(r['paths'])}")
        for k in ("hosts", "urls", "headers", "paths"):
            merged[k].update(r[k])
        for k, v in r["keys"].items():
            merged["keys"].setdefault(k, set()).update(v)

    print(f"\n== hosts ({len(merged['hosts'])}) ==")
    for h in sorted(merged["hosts"]):
        print("  ", h)
    print(f"\n== custom headers ({len(merged['headers'])}) ==")
    for h in sorted(merged["headers"]):
        print("  ", h)
    print(f"\n== api paths ({len(merged['paths'])}) ==")
    for p in sorted(merged["paths"])[:80]:
        print("  ", p)
    print("\n== keys ==")
    for k, v in merged["keys"].items():
        vals = sorted(v)
        print(f"  {k}: {len(vals)}  {vals[:3]}")
    if not merged["keys"]:
        print("  none")

    out = {k: (sorted(v) if isinstance(v, set) else {kk: sorted(vv) for kk, vv in v.items()})
           for k, v in merged.items()}
    dest = args.out or "runs\\_data\\apk-summary.json"
    os.makedirs(os.path.dirname(dest) or ".", exist_ok=True)
    json.dump(out, open(dest, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print(f"\n[saved] {dest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
