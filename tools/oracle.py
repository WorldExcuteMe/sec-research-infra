"""独立验证机制（Oracle）。

约定：
- 只有 candidate 可以进入验证；
- Oracle 是**独立可执行脚本**，签名：`python oracle.py --ctx ctx.json --out out.json`
  输出 JSON：{"ok": bool, "detail": str, "request": str, "response": str}
- runner 不信任脚本的内存结果，只读 out.json；
- ok=True → 记录证据 → findings 迁移到 verified；ok=False → rejected（必须带 detail）。
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

import evidence
import findings

ROOT = Path(__file__).resolve().parent.parent


def run(engagement: str, finding_id: int, oracle_path: str,
        ctx: dict | None = None, timeout: int = 120) -> dict:
    finding = findings.get(engagement, finding_id)
    if finding["status"] != "candidate":
        raise SystemExit(f"finding {finding_id} 状态是 {finding['status']}，只有 candidate 可验证")

    oracle = Path(oracle_path)
    if not oracle.exists():
        raise SystemExit(f"oracle 不存在: {oracle}")

    payload = {"finding": finding, "ctx": ctx or {}}
    with tempfile.TemporaryDirectory() as tmp:
        ctx_path = Path(tmp) / "ctx.json"
        out_path = Path(tmp) / "out.json"
        ctx_path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
        proc = subprocess.run([sys.executable, str(oracle), "--ctx", str(ctx_path),
                               "--out", str(out_path)],
                              capture_output=True, text=True, timeout=timeout)
        if not out_path.exists():
            detail = (proc.stderr or proc.stdout or "").strip()[:400]
            result = {"ok": False, "detail": f"oracle 未产出结果: {detail}",
                      "request": "", "response": ""}
        else:
            result = json.loads(out_path.read_text(encoding="utf-8"))

    ok = bool(result.get("ok"))
    request = result.get("request", "")
    response = result.get("response", "")
    detail = result.get("detail", "")

    ev = evidence.record(engagement, request, response, note=detail[:300]) if (request or response) else None
    if ok:
        if not ev:
            raise SystemExit("oracle 返回 ok 但没有提供 request/response，拒绝升级为 verified")
        updated = findings.transition(engagement, finding_id, "verified",
                                      reason=detail or "oracle ok", evidence_id=ev["ev_id"],
                                      verdict=detail or findings.get(engagement, finding_id)["verdict"])
    else:
        updated = findings.transition(engagement, finding_id, "rejected",
                                      reason=detail or "oracle 判定不成立")
    return {"ok": ok, "detail": detail, "evidence": ev, "finding": updated}
