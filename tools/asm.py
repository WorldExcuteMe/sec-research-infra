"""Attack Surface Model：资产 / 端点 / 参数 / 认证状态 的结构化模型。

存储：runs/_system/engagements/<name>/asm.json
键约定：endpoint key = "<HOST> <METHOD> <PATH>"，重复写入做字段合并（不覆盖已有非空值）。
"""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ENGAGEMENTS = ROOT / "runs" / "_system" / "engagements"


class Surface:
    def __init__(self, engagement: str):
        self.engagement = engagement
        self.assets: dict[str, dict] = {}
        self.endpoints: dict[str, dict] = {}

    # ---------- 写入 ----------
    def add_asset(self, host: str, scheme: str = "https", tech: list[str] | None = None,
                  ports: list[int] | None = None, notes: str = "") -> dict:
        a = self.assets.setdefault(host, {"host": host, "scheme": scheme,
                                          "tech": [], "ports": [], "notes": ""})
        if tech:
            a["tech"] = sorted(set(a["tech"]) | set(tech))
        if ports:
            a["ports"] = sorted(set(a["ports"]) | set(ports))
        if notes:
            a["notes"] = (a["notes"] + "\n" + notes).strip()
        return a

    def add_endpoint(self, host: str, method: str, path: str, params: list[str] | None = None,
                     auth: str = "unknown", status: int | None = None, source: str = "manual",
                     content_type: str = "", reflected: bool = False,
                     cacheable: bool = False) -> dict:
        key = f"{host} {method.upper()} {path}"
        ep = self.endpoints.setdefault(key, {
            "host": host, "method": method.upper(), "path": path,
            "params": [], "auth": auth, "status": None, "source": source,
            "content_type": content_type, "reflected": reflected,
            "cacheable": cacheable, "notes": "",
        })
        if params:
            ep["params"] = sorted(set(ep["params"]) | set(params))
        if status is not None:
            ep["status"] = status
        if content_type:
            ep["content_type"] = content_type
        if reflected:
            ep["reflected"] = True
        if cacheable:
            ep["cacheable"] = True
        if auth != "unknown":
            ep["auth"] = auth
        self.add_asset(host)
        return ep

    # ---------- 读取 ----------
    def query(self, host: str | None = None, method: str | None = None,
              path_contains: str | None = None) -> list[dict]:
        out = []
        for ep in self.endpoints.values():
            if host and ep["host"] != host:
                continue
            if method and ep["method"] != method.upper():
                continue
            if path_contains and path_contains not in ep["path"]:
                continue
            out.append(ep)
        return sorted(out, key=lambda e: (e["host"], e["path"], e["method"]))

    def stats(self) -> dict:
        return {"assets": len(self.assets), "endpoints": len(self.endpoints),
                "params": sum(len(e["params"]) for e in self.endpoints.values())}

    # ---------- 持久化 ----------
    def to_dict(self) -> dict:
        return {"engagement": self.engagement, "assets": self.assets,
                "endpoints": self.endpoints}

    @classmethod
    def from_dict(cls, data: dict) -> "Surface":
        s = cls(data.get("engagement", "unnamed"))
        s.assets = data.get("assets", {})
        s.endpoints = data.get("endpoints", {})
        return s

    def path(self) -> Path:
        return ENGAGEMENTS / self.engagement / "asm.json"

    def save(self) -> Path:
        p = self.path()
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(self.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8")
        return p

    @classmethod
    def load(cls, engagement: str) -> "Surface":
        p = ENGAGEMENTS / engagement / "asm.json"
        if not p.exists():
            raise SystemExit(f"没有 ASM: {p}")
        return cls.from_dict(json.loads(p.read_text(encoding="utf-8")))

    # ---------- 导出 ----------
    def export_md(self) -> str:
        lines = [f"# Attack Surface · {self.engagement}", "",
                 f"资产 {len(self.assets)} / 端点 {len(self.endpoints)}", "",
                 "| 主机 | 方法 | 路径 | 参数 | 认证 | 状态 | 来源 |",
                 "|---|---|---|---|---|---|---|"]
        for ep in self.query():
            lines.append(f"| {ep['host']} | {ep['method']} | {ep['path']} | "
                         f"{', '.join(ep['params']) or '-'} | {ep['auth']} | "
                         f"{ep['status'] if ep['status'] is not None else '-'} | {ep['source']} |")
        return "\n".join(lines) + "\n"
