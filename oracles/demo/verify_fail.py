"""Demo oracle：永远返回不成立，用于验证 rejected 路径与审计。"""
from __future__ import annotations

import argparse
import json


def verify(ctx: dict) -> dict:
    return {"ok": False, "detail": "响应为 403 且无跨账号字段，判据不成立",
            "request": "GET /v1/users/1002 HTTP/1.1\nHost: demo.test\n\n",
            "response": "HTTP/1.1 403 Forbidden\n\nForbidden"}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ctx", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    json.loads(open(args.ctx, encoding="utf-8").read())
    json.dump(verify({}), open(args.out, "w", encoding="utf-8"), ensure_ascii=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
