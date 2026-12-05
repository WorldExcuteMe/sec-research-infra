"""Oracle：BOLA / IDOR 跨账号读取。

ctx:
  url_own     账号 A 自己的对象 URL
  url_other   账号 B 的对象 URL
  cookie_own  账号 A 的会话（Cookie 头）
  cookie_other 账号 B 的会话
  marker      只属于 B 的字段值（邮箱/订单号）
  proxy       可选

判定：A 读自己的 200；B 读自己的 200 且含 marker；A 读 B 的 200 且含 marker。
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from _common import http, parse_args, write_out  # noqa: E402


def _get(url: str, cookie: str, proxy: str | None, scope_spec: dict | None = None) -> dict:
    return http(url, "GET", {"Cookie": cookie}, "", proxy=proxy, scope_spec=scope_spec)


def verify(ctx: dict) -> dict:
    proxy = ctx.get("proxy")
    scope_spec = ctx.get("_scope")
    marker = ctx["marker"]
    own = _get(ctx["url_own"], ctx["cookie_own"], proxy, scope_spec)
    other_owner = _get(ctx["url_other"], ctx["cookie_other"], proxy, scope_spec)
    cross = _get(ctx["url_other"], ctx["cookie_own"], proxy, scope_spec)

    own_ok = own["status"] == 200
    owner_ok = other_owner["status"] == 200 and marker in other_owner["text"]
    cross_ok = cross["status"] == 200 and marker in cross["text"]
    ok = own_ok and owner_ok and cross_ok

    detail = (f"A 读 B 的对象成功：{cross['status']} 且含 {marker}（B 自读 {other_owner['status']}）"
              if ok else
              f"不成立：own={own['status']} owner={other_owner['status']} cross={cross['status']}")
    return {"ok": ok, "detail": detail,
            "request": cross["raw_request"], "response": cross["raw_response"]}


if __name__ == "__main__":
    data, out = parse_args()
    write_out(out, **verify(data.get("ctx", {})))
