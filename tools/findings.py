"""Finding Database：SQLite 三态状态机。

状态：open → candidate → verified / rejected；verified → rejected（回归）。
硬约束：
- candidate 必须有 verdict；verified 必须有 evidence_id；
- 任何状态变更写 transitions 审计行；
- 不存在 open → verified 的直达路径。
"""
from __future__ import annotations

import json
import sqlite3
import time
from contextlib import closing
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ENGAGEMENTS = ROOT / "runs" / "_system" / "engagements"

SCHEMA = """
CREATE TABLE IF NOT EXISTS findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  engagement TEXT NOT NULL,
  target TEXT,
  endpoint TEXT,
  cls TEXT,
  hypothesis_id TEXT,
  title TEXT,
  status TEXT NOT NULL DEFAULT 'open',
  severity TEXT,
  verdict TEXT,
  evidence_id TEXT,
  notes TEXT,
  created TEXT,
  updated TEXT
);
CREATE TABLE IF NOT EXISTS transitions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  finding_id INTEGER NOT NULL,
  from_status TEXT,
  to_status TEXT NOT NULL,
  reason TEXT,
  evidence_id TEXT,
  at TEXT
);
"""

ALLOWED = {
    "open": {"candidate", "rejected"},
    "candidate": {"verified", "rejected"},
    "verified": {"rejected"},
    "rejected": set(),
}


def _db(engagement: str) -> sqlite3.Connection:
    base = ENGAGEMENTS / engagement
    base.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(base / "findings.db")
    conn.executescript(SCHEMA)
    conn.row_factory = sqlite3.Row
    return conn


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def add(engagement: str, title: str, cls: str = "", target: str = "", endpoint: str = "",
        hypothesis_id: str = "", severity: str = "", notes: str = "") -> int:
    with closing(_db(engagement)) as conn, conn:
        cur = conn.execute(
            "INSERT INTO findings (engagement,target,endpoint,cls,hypothesis_id,title,status,severity,notes,created,updated)"
            " VALUES (?,?,?,?,?,?,'open',?,?,?,?)",
            (engagement, target, endpoint, cls, hypothesis_id, title, severity, notes, _now(), _now()))
        fid = int(cur.lastrowid)
        conn.execute("INSERT INTO transitions (finding_id,from_status,to_status,reason,at)"
                     " VALUES (?,?,?,?,?)", (fid, None, "open", "created", _now()))
        return fid


def transition(engagement: str, finding_id: int, to_status: str, reason: str = "",
               evidence_id: str | None = None, verdict: str | None = None) -> dict:
    with closing(_db(engagement)) as conn, conn:
        row = conn.execute("SELECT * FROM findings WHERE id=?", (finding_id,)).fetchone()
        if not row:
            raise SystemExit(f"finding {finding_id} 不存在")
        cur_status = row["status"]
        if to_status not in ALLOWED.get(cur_status, set()):
            raise SystemExit(f"非法状态迁移: {cur_status} → {to_status}")
        if to_status == "candidate" and not (verdict or row["verdict"]):
            raise SystemExit("candidate 状态必须有 verdict（判据）")
        if to_status == "verified" and not (evidence_id or row["evidence_id"]):
            raise SystemExit("verified 状态必须有 evidence_id（证据）")
        if to_status == "rejected" and not reason:
            raise SystemExit("rejected 必须写 reason")

        conn.execute("UPDATE findings SET status=?, verdict=COALESCE(?,verdict),"
                     " evidence_id=COALESCE(?,evidence_id), updated=? WHERE id=?",
                     (to_status, verdict, evidence_id, _now(), finding_id))
        conn.execute("INSERT INTO transitions (finding_id,from_status,to_status,reason,evidence_id,at)"
                     " VALUES (?,?,?,?,?,?)",
                     (finding_id, cur_status, to_status, reason, evidence_id, _now()))
        return dict(conn.execute("SELECT * FROM findings WHERE id=?", (finding_id,)).fetchone())


def list_findings(engagement: str, status: str | None = None) -> list[dict]:
    with closing(_db(engagement)) as conn, conn:
        q = "SELECT * FROM findings"
        args: tuple = ()
        if status:
            q += " WHERE status=?"
            args = (status,)
        q += " ORDER BY id"
        return [dict(r) for r in conn.execute(q, args).fetchall()]


def get(engagement: str, finding_id: int) -> dict:
    with closing(_db(engagement)) as conn, conn:
        row = conn.execute("SELECT * FROM findings WHERE id=?", (finding_id,)).fetchone()
    if not row:
        raise SystemExit(f"finding {finding_id} 不存在")
    return dict(row)


def history(engagement: str, finding_id: int) -> list[dict]:
    with closing(_db(engagement)) as conn, conn:
        rows = conn.execute("SELECT * FROM transitions WHERE finding_id=? ORDER BY id",
                            (finding_id,)).fetchall()
    return [dict(r) for r in rows]


def stats(engagement: str) -> dict:
    with closing(_db(engagement)) as conn, conn:
        rows = conn.execute("SELECT status, COUNT(*) c FROM findings GROUP BY status").fetchall()
    return {r["status"]: r["c"] for r in rows}
