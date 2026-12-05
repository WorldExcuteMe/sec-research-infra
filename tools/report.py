"""报告生成器：只收录 verified，附证据与复现步骤。

用法：
  py tools/report.py <engagement> [--out-dir docs/reports]

规则：
- 没有 verified → 直接报错退出（不生成空报告）；
- 每条 finding 必须挂 evidence_id 且哈希校验通过，否则拒绝写进报告；
- 输出 Markdown，请求/响应原文放代码块，可直接贴给 triager 复现。
"""
from __future__ import annotations

import sys
import time
from pathlib import Path

import evidence
import findings
import taxonomy

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUT = ROOT / "docs" / "reports"

SEVERITY = {"bola": "high", "authz": "high", "ssrf": "high", "xxe": "high",
            "smuggling": "high", "smuggling_cache": "high",
            "xss": "medium", "csrf": "medium", "dom_clobbering": "medium"}


def _severity(f: dict) -> str:
    return f.get("severity") or SEVERITY.get(taxonomy.canon(f.get("cls") or ""), "medium")


def _render_finding(f: dict, ev: dict) -> str:
    lines = [f"## {f['id']}. {f['title']}", "",
             "| 项 | 值 |", "|---|---|",
             f"| 类型 | {taxonomy.label(f.get('cls') or '')} |",
             f"| 严重级 | {_severity(f)} |",
             f"| 目标 | `{f.get('target') or '-'}` |",
             f"| 端点 | `{f.get('endpoint') or '-'}` |",
             f"| 判据 | {f.get('verdict') or '-'} |",
             f"| 证据 ID | `{f.get('evidence_id')}` |",
             f"| 时间 | {f.get('updated') or '-'} |",
             "", "### 复现", "", "```http", ev["request"].strip(), "```", "",
             "### 响应", "", "```http", ev["response"].strip()[:4000], "```", ""]
    if ev.get("note"):
        lines += ["### 说明", "", ev["note"], ""]
    hist = f.get("_history") or []
    if hist:
        lines += ["### 状态变更", "", "| 从 | 到 | 原因 | 时间 |", "|---|---|---|---|"]
        lines += [f"| {h['from_status'] or '-'} | {h['to_status']} | "
                  f"{(h.get('reason') or '-')[:60]} | {h['at']} |" for h in hist]
        lines.append("")
    return "\n".join(lines)


def build(eng: str, out_dir: str | Path | None = None) -> Path:
    verified = findings.list_findings(eng, status="verified")
    if not verified:
        raise SystemExit(f"{eng}: 没有 verified 记录，拒绝生成报告")

    groups: dict[str, list[tuple[dict, dict]]] = {}
    for f in verified:
        ev_id = f.get("evidence_id")
        if not ev_id or not evidence.verify(eng, ev_id):
            raise SystemExit(f"finding {f['id']} 证据缺失或被篡改（{ev_id}），拒绝写进报告")
        f["_history"] = findings.history(eng, f["id"])
        groups.setdefault(f.get("target") or "-", []).append((f, evidence.load(eng, ev_id)))

    rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    per_target = []
    for target, items in sorted(groups.items()):
        top = max((_severity(f) for f, _ in items), key=lambda s: rank.get(s, 0))
        per_target.append(f"| `{target}` | {len(items)} | {top} |")

    md = [f"# 安全研究报告 · {eng}", "",
          f"- 生成时间：{time.strftime('%Y-%m-%d %H:%M')}",
          f"- 已验证漏洞：{len(verified)} 条（全部附原始请求与证据哈希）", "",
          "| 目标 | 条数 | 最高严重级 |", "|---|---|---|", *per_target, "",
          "| # | 类型 | 严重级 | 端点 | 标题 |", "|---|---|---|---|---|"]
    for f in verified:
        md.append(f"| {f['id']} | {taxonomy.label(f.get('cls') or '')} | {_severity(f)} | "
                  f"`{f.get('endpoint') or '-'}` | {f.get('title')} |")
    md += ["", "---", ""]

    for target, items in sorted(groups.items()):
        md += [f"# 目标 `{target}`", ""]
        for f, ev in items:
            md.append(_render_finding(f, ev))

    md += ["## 修复建议（按类型）", "",
           "- **访问控制**：对象级授权在数据访问处强制校验（不要只在前端/网关）。",
           "- **XSS**：按输出上下文编码；CSP 与净化器只作纵深，不作唯一防线。",
           "- **XXE**：禁用外部实体与参数实体；DTD 白名单不能替代关闭解析器特性。",
           "- **SSRF**：白名单 + 解析后校验 IP；禁止跟随重定向到内网。",
           "- **请求走私/缓存**：前后端长度解析一致；缓存键包含全部影响响应的输入。", ""]

    out = Path(out_dir or DEFAULT_OUT)
    out.mkdir(parents=True, exist_ok=True)
    path = out / f"{eng}-{time.strftime('%Y%m%d')}.md"
    path.write_text("\n".join(md), encoding="utf-8")
    return path


def main(argv: list[str] | None = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="Markdown 报告生成")
    ap.add_argument("engagement")
    ap.add_argument("--out-dir", default=None)
    args = ap.parse_args(argv)
    path = build(args.engagement, args.out_dir)
    print(path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
