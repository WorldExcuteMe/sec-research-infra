"""Demo oracle：永远返回成立，用于验证闭环（不联网）。"""
from __future__ import annotations

import argparse
import json


def verify(ctx: dict) -> dict:
    finding = ctx.get("finding", {})
    req = (f"{finding.get('endpoint', 'GET /')} HTTP/1.1\n"
           f"Host: {finding.get('target', 'demo.test')}\n"
           f"Cookie: session=A\n\n")
    res = ("HTTP/1.1 200 OK\nContent-Type: application/json\n\n"
           '{"id":1002,"email":"victim@demo.test","owner":"user-b"}')
    return {"ok": True, "detail": "跨账号字段 victim@demo.test 出现，判据成立",
            "request": req, "response": res}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ctx", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    ctx = json.loads(open(args.ctx, encoding="utf-8").read())
    json.dump(verify(ctx), open(args.out, "w", encoding="utf-8"), ensure_ascii=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
