"""Hypothesis Engine：从 ASM + Skill + WSTG 生成"可验证假设"。

输入：Surface（端点/参数/认证状态）、skills 索引（id → wstg 列表）
输出：hypotheses（含 assumption / test_plan / verdict_rule / kill_budget / score）

纪律：
- 每条假设必须绑定一个 Skill 与至少一个 WSTG 检查项；
- 没有判据（verdict_rule）的假设不生成；
- 评分 = 类型 ROI × 暴露系数，只用于排序，不代表成立概率。
"""
from __future__ import annotations

import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKILLS = ROOT / "skills"

ROI = {"bola": 9, "authz": 8, "ssrf": 7, "xxe": 7, "xss": 6, "smuggling": 5}
KILL = {"bola": 12, "authz": 20, "ssrf": 30, "xxe": 10, "xss": 15, "smuggling": 40}
ID_HINTS = ("id", "uid", "uuid", "user_id", "userid", "account", "order", "file", "doc",
            "tenant", "org", "project", "invoice", "message", "ticket")
URL_HINTS = ("url", "uri", "callback", "webhook", "next", "redirect", "image", "avatar",
             "feed", "proxy", "target", "host", "domain", "link")
ADMIN_HINTS = ("admin", "manage", "console", "role", "permission", "internal", "staff")


def _hyp_id(*parts: str) -> str:
    return hashlib.sha1("|".join(parts).encode()).hexdigest()[:12]


def _exposure(ep: dict) -> int:
    score = 1
    if ep.get("auth") == "none":
        score += 2
    if ep.get("status") == 200:
        score += 1
    if len(ep.get("params", [])) >= 2:
        score += 1
    return min(score, 4)


def _mk(surface, ep, cls, skill, wstg, assumption, plan, verdict):
    return {
        "id": _hyp_id(surface.engagement, ep["host"], ep["method"], ep["path"], cls),
        "engagement": surface.engagement,
        "target": ep["host"],
        "endpoint": f'{ep["method"]} {ep["path"]}',
        "cls": cls,
        "skill": skill,
        "wstg": wstg,
        "assumption": assumption,
        "test_plan": plan,
        "verdict_rule": verdict,
        "kill_budget": KILL[cls],
        "score": ROI[cls] * _exposure(ep),
        "status": "open",
    }


def rules(surface, ep: dict) -> list[dict]:
    out = []
    params = [p.lower() for p in ep.get("params", [])]
    path = ep["path"].lower()
    joined = " ".join(params)

    if any(any(h in p for h in ID_HINTS) for p in params):
        out.append(_mk(surface, ep, "bola", "authz-bola", ["WSTG-ATHZ-04"],
                       "同角色账号 A 的对象 id 换成 B 后仍返回 B 的数据",
                       "两个同角色账号；A 的 token 请求 B 的对象 id；只取 1 条即停",
                       "200 且响应含 B 的专属字段（邮箱/订单号/文件名）"))

    if any(h in path for h in ADMIN_HINTS) or ep.get("status") in (401, 403):
        out.append(_mk(surface, ep, "authz", "authz-bypass", ["WSTG-ATHZ-02", "WSTG-ATHZ-03"],
                       "鉴权判定取的是客户端可控输入（路径/方法/状态位/来源头）",
                       "四方向：X-Original-URL → 换 verb → 补状态位 → 补 Referer",
                       "401/403 变 2xx/3xx 且业务副作用真实发生"))

    if any(any(h in p for h in URL_HINTS) for p in params):
        out.append(_mk(surface, ep, "ssrf", "ssrf", ["WSTG-INPV-19"],
                       "服务端会用该参数发起请求，且过滤可绕过",
                       "外带探针 → 内网地址 → 白名单 @/# 双重编码 → 盲打回连业务系统",
                       "返回内网内容 / 外带命中 / 内网侧产生可观察副作用"))

    if "xml" in (ep.get("content_type") or "").lower() or path.endswith((".xml", "/soap")):
        out.append(_mk(surface, ep, "xxe", "xxe", ["WSTG-INPV-11"],
                       "XML 解析器启用了外部实体",
                       "经典读文件 → 报错回显 → 本地 DTD 复用 → OAST",
                       "响应或报错含文件内容 / 带外命中带出数据"))

    if ep.get("reflected"):
        out.append(_mk(surface, ep, "xss", "xss-context", ["WSTG-INPV-01", "WSTG-CLNT-01"],
                       "参数回显且按上下文可执行",
                       "先判上下文 → 再判过滤粒度（标签/属性/协议/字符）→ 选 payload 家族",
                       "真实浏览器执行 alert(document.cookie) 或等价副作用"))

    tech = " ".join(surface.assets.get(ep["host"], {}).get("tech", [])).lower()
    static_ext = (".js", ".css", ".svg", ".png", ".jpg", ".ico", ".woff", ".woff2")
    cacheable = ep.get("cacheable") or path.endswith(static_ext)
    if cacheable and any(t in tech for t in ("nginx", "cloudfront", "akamai", "varnish", "haproxy")):
        out.append(_mk(surface, ep, "smuggling", "smuggling-cache", ["WSTG-CONF-02"],
                       "前端与后端的长度解析不一致，且响应会被缓存",
                       "CL.TE 探测 → 走私 302 → 同连接管道化静态资源 → 轮询缓存",
                       "静态资源返回我们的 302 / 缓存命中"))
    return out


def generate(surface) -> list[dict]:
    seen, out = set(), []
    for ep in surface.query():
        for h in rules(surface, ep):
            if h["id"] in seen:
                continue
            seen.add(h["id"])
            out.append(h)
    return sorted(out, key=lambda h: (-h["score"], h["cls"], h["endpoint"]))
