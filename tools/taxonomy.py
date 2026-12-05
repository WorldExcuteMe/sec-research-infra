"""统一分类法：finding 的 cls ↔ 图谱节点 id ↔ 概念节点。

所有模块共用这一张表，避免 review 输出 "authz"、图谱里却是 "class:authz_bypass" 的对不上。
"""
from __future__ import annotations

ALIAS = {
    "authz": "authz_bypass",
    "smuggling": "smuggling_cache",
    "dom": "dom_clobbering",
}

CONCEPT = {
    "bola": "object_ownership",
    "authz_bypass": "authorization",
    "csrf": "client_runtime",
    "xss": "client_runtime",
    "dom_clobbering": "client_runtime",
    "xxe": "xml_parser",
    "ssrf": "url_fetcher",
    "smuggling_cache": "request_parser",
    # 本轮补齐的类
    "info_leak": "api_endpoint",
    "misconfig": "boundary",
    "identity": "role",
    "session": "client_runtime",
    "path_traversal": "api_endpoint",
    "sqli": "business_state",
    "command_injection": "request_parser",
    "business_logic": "business_state",
    "client_side": "client_runtime",
    "crypto": "boundary",
}

LABEL = {
    "bola": "BOLA/IDOR",
    "authz_bypass": "访问控制绕过",
    "csrf": "CSRF",
    "xss": "XSS",
    "dom_clobbering": "DOM Clobbering",
    "xxe": "XXE",
    "ssrf": "SSRF",
    "smuggling_cache": "走私/缓存投毒",
    "info_leak": "信息泄露/侦察",
    "misconfig": "配置与错误处理",
    "identity": "身份与账号枚举",
    "session": "认证与会话",
    "path_traversal": "目录穿越/路径鉴权",
    "sqli": "SQL 注入",
    "command_injection": "命令注入",
    "business_logic": "业务逻辑",
    "client_side": "客户端注入/WebSocket",
    "crypto": "传输与存储加密",
}


def canon(cls: str) -> str:
    return ALIAS.get(cls, cls)


def class_node(cls: str) -> str:
    return f"class:{canon(cls)}"


def concept_node(cls: str) -> str | None:
    c = CONCEPT.get(canon(cls))
    return f"concept:{c}" if c else None


def label(cls: str) -> str:
    return LABEL.get(canon(cls), cls)
