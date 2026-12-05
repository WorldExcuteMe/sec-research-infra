"""Scope Engine：主机 / 路径 / 方法 / 速率四维授权判定。

规则文件（runs/_system/engagements/<name>/scope.json）：
{
  "engagement": "demo",
  "default": "deny",
  "allow": [
    {"host": "*.example.com", "path": "/api/*", "methods": ["GET","POST"], "rate": 5}
  ],
  "deny": [{"host": "admin.example.com", "reason": "敏感系统"}],
  "max_rps": 5
}

判定顺序：deny 优先 → allow 匹配 → 默认 default。
"""
from __future__ import annotations

import fnmatch
import json
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent
ENGAGEMENTS = ROOT / "runs" / "_system" / "engagements"


@dataclass
class Decision:
    allowed: bool
    reason: str
    rate: float | None = None
    rule: str | None = None

    def as_dict(self) -> dict:
        return {"allowed": self.allowed, "reason": self.reason,
                "rate": self.rate, "rule": self.rule}


def _host_match(pattern: str, host: str) -> bool:
    pattern = pattern.lower().strip()
    host = host.lower().strip()
    if pattern.startswith("*."):
        suffix = pattern[1:]  # ".example.com"
        return host.endswith(suffix) and host != suffix.lstrip(".")
    return fnmatch.fnmatch(host, pattern)


def _path_match(pattern: str, path: str) -> bool:
    if pattern in ("", "/*", "*"):
        return True
    return fnmatch.fnmatch(path or "/", pattern)


class ScopeEngine:
    def __init__(self, spec: dict):
        self.spec = spec
        self.engagement = spec.get("engagement", "unnamed")
        self.default = spec.get("default", "deny")

    @classmethod
    def load(cls, engagement: str) -> "ScopeEngine":
        path = ENGAGEMENTS / engagement / "scope.json"
        if not path.exists():
            raise SystemExit(f"没有 scope: {path}")
        return cls(json.loads(path.read_text(encoding="utf-8")))

    def check(self, url: str, method: str = "GET") -> Decision:
        parts = urlsplit(url if "://" in url else f"https://{url}")
        host, path = parts.hostname or "", parts.path or "/"
        method = method.upper()

        for rule in self.spec.get("deny", []):
            if _host_match(rule.get("host", "*"), host) and _path_match(rule.get("path", "*"), path):
                return Decision(False, rule.get("reason", "命中 deny 规则"), rule=rule.get("host"))

        for rule in self.spec.get("allow", []):
            if not _host_match(rule.get("host", ""), host):
                continue
            if not _path_match(rule.get("path", "*"), path):
                continue
            methods = [m.upper() for m in rule.get("methods", ["GET"])]
            if method not in methods:
                return Decision(False, f"方法 {method} 不在允许列表 {methods}", rule=rule.get("host"))
            rate = rule.get("rate", self.spec.get("max_rps"))
            return Decision(True, "allow 规则命中", rate=rate, rule=rule.get("host"))

        return Decision(self.default == "allow", f"未命中规则，默认 {self.default}")


def main(argv: list[str] | None = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="Scope Engine")
    ap.add_argument("engagement")
    ap.add_argument("url")
    ap.add_argument("--method", default="GET")
    args = ap.parse_args(argv)
    dec = ScopeEngine.load(args.engagement).check(args.url, args.method)
    print(json.dumps(dec.as_dict(), ensure_ascii=False))
    return 0 if dec.allowed else 2


if __name__ == "__main__":
    raise SystemExit(main())
