"""证据归档：内容寻址存储（ev_id = sha256(request + \\0 + response)[:16]）。

目录：runs/_system/engagements/<eng>/evidence/<ev_id>/
  request.txt  response.txt  meta.json
校验：verify() 重算哈希；任何字节改动都会导致不匹配。
"""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ENGAGEMENTS = ROOT / "runs" / "_system" / "engagements"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def ev_id_for(request: str | bytes, response: str | bytes) -> str:
    req = request.encode() if isinstance(request, str) else request
    res = response.encode() if isinstance(response, str) else response
    return _sha(req + b"\x00" + res)[:16]


def record(engagement: str, request: str, response: str, note: str = "") -> dict:
    ev_id = ev_id_for(request, response)
    base = ENGAGEMENTS / engagement / "evidence" / ev_id
    base.mkdir(parents=True, exist_ok=True)
    (base / "request.txt").write_bytes(request.encode("utf-8"))
    (base / "response.txt").write_bytes(response.encode("utf-8"))
    meta = {
        "ev_id": ev_id,
        "sha256": _sha((request + "\x00" + response).encode()),
        "request_sha256": _sha(request.encode()),
        "response_sha256": _sha(response.encode()),
        "note": note,
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    (base / "meta.json").write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
    return meta


def load(engagement: str, ev_id: str) -> dict:
    base = ENGAGEMENTS / engagement / "evidence" / ev_id
    meta = json.loads((base / "meta.json").read_text(encoding="utf-8"))
    meta["request"] = (base / "request.txt").read_bytes().decode("utf-8")
    meta["response"] = (base / "response.txt").read_bytes().decode("utf-8")
    return meta


def verify(engagement: str, ev_id: str) -> bool:
    try:
        m = load(engagement, ev_id)
    except FileNotFoundError:
        return False
    return (ev_id_for(m["request"], m["response"]) == ev_id
            and _sha((m["request"] + "\x00" + m["response"]).encode()) == m["sha256"])
