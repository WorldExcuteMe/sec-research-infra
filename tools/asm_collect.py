"""ASM 采集器：把 tools/recon.py 的输出灌进 Attack Surface Model。

输入目录结构（recon.py 产物）：
  http/live.tsv             url, status, title, tech
  urls/links.txt
  urls/paths-from-js.txt
  urls/api-hints.txt
  urls/interesting.txt      url, code, len, ctype, snippet

规则：
- 每个 host 建 asset（tech/port）；
- 每个 URL 建 endpoint（GET，带 query 参数）；
- JS 里提取的路径挂到主 host（出现次数最多的 host）；
- **先过 Scope Engine**：deny 的主机/路径直接丢弃并计数。
"""
from __future__ import annotations

import sys
from collections import Counter
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import asm
import scope_engine

ROOT = Path(__file__).resolve().parent.parent


def _read(path: Path) -> list[str]:
    if not path.exists():
        return []
    return [ln.strip() for ln in path.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]


def collect(engagement: str, recon_dir: str, save: bool = True) -> dict:
    base = Path(recon_dir)
    if not base.exists():
        raise SystemExit(f"recon 目录不存在: {base}")
    scope = scope_engine.ScopeEngine.load(engagement)
    surface = asm.Surface(engagement)

    allowed = denied = 0

    def add(url: str, status: int | None, tech: list[str], source: str) -> None:
        nonlocal allowed, denied
        if "://" not in url:
            return
        parts = urlsplit(url)
        host = parts.hostname or ""
        if not host:
            return
        dec = scope.check(url, "GET")
        if not dec.allowed:
            denied += 1
            return
        allowed += 1
        surface.add_asset(host, scheme=parts.scheme, tech=tech,
                          ports=[parts.port] if parts.port else [])
        params = sorted(parse_qs(parts.query).keys())
        surface.add_endpoint(host, "GET", parts.path or "/", params=params,
                             status=status, source=source)

    live = {}
    for line in _read(base / "http" / "live.tsv"):
        cols = line.split("\t")
        if len(cols) < 2 or cols[0] == "url":
            continue
        url, status = cols[0], cols[1]
        tech = cols[3] if len(cols) > 3 else ""
        try:
            st = int(status)
        except ValueError:
            st = None
        techs = [t for t in tech.split("|") if t]
        live[url] = (st, techs)
        add(url, st, techs, "recon:live")

    for line in _read(base / "urls" / "interesting.txt"):
        cols = line.split("\t")
        if not cols or not cols[0].startswith("http"):
            continue
        try:
            st = int(cols[1])
        except (IndexError, ValueError):
            st = None
        add(cols[0], st, [], "recon:interesting")

    for line in _read(base / "urls" / "links.txt"):
        add(line, None, [], "recon:links")

    hosts = Counter(ep["host"] for ep in surface.query())
    primary = hosts.most_common(1)[0][0] if hosts else None

    js_paths = _read(base / "urls" / "paths-from-js.txt") + _read(base / "urls" / "api-hints.txt")
    for p in js_paths:
        if not p.startswith("/") or primary is None:
            continue
        dec = scope.check(f"https://{primary}{p}", "GET")
        if not dec.allowed:
            denied += 1
            continue
        surface.add_endpoint(primary, "GET", p.split("?")[0], source="recon:js")

    stats = surface.stats() | {"allowed": allowed, "denied": denied,
                               "primary_host": primary}
    if save:
        path = surface.save()
        stats["asm"] = str(path)
        (Path(path).parent / "surface.md").write_text(surface.export_md(), encoding="utf-8")
    return stats


def main(argv: list[str] | None = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="recon 输出 → ASM")
    ap.add_argument("engagement")
    ap.add_argument("recon_dir")
    args = ap.parse_args(argv)
    stats = collect(args.engagement, args.recon_dir)
    for k, v in stats.items():
        print(f"{k}: {v}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
