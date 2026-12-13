"""SQLite 3 WAL + FTS5 database manager, migrations, and consistent backup/restore."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from sec_research.config import BACKUPS_DIR, DB_PATH, MIGRATIONS_DIR, ensure_layout


def utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def sha256_text(text: str | bytes) -> str:
    data = text.encode("utf-8") if isinstance(text, str) else text
    return hashlib.sha256(data).hexdigest()


class ResearchDB:
    """Thread-safe lightweight SQLite WAL + FTS5 manager with low RAM footprint."""

    def __init__(self, db_path: Path | str | None = None):
        ensure_layout()
        self.path = Path(db_path or DB_PATH)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.migrate()

    def connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA cache_size=-16000;")  # Cap cache at ~16 MB for 15.2 GB RAM host
        return conn

    @contextmanager
    def tx(self) -> Iterator[sqlite3.Connection]:
        conn = self.connect()
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def migrate(self) -> list[str]:
        applied: list[str] = []
        with self.tx() as conn:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS schema_migrations (version TEXT PRIMARY KEY, applied_at TEXT NOT NULL)"
            )
            done = {r["version"] for r in conn.execute("SELECT version FROM schema_migrations").fetchall()}
            for sql_file in sorted(MIGRATIONS_DIR.glob("*.sql")):
                ver = sql_file.stem
                if ver in done:
                    continue
                conn.executescript(sql_file.read_text(encoding="utf-8"))
                conn.execute(
                    "INSERT INTO schema_migrations(version, applied_at) VALUES(?, ?)",
                    (ver, utc_now()),
                )
                applied.append(ver)
        return applied

    def upsert_fts(self, conn: sqlite3.Connection, doc_id: str, doc_type: str, title: str, body: str, tags: str = "") -> None:
        conn.execute("DELETE FROM kb_fts WHERE doc_id=? AND doc_type=?", (doc_id, doc_type))
        conn.execute(
            "INSERT INTO kb_fts(doc_id, doc_type, title, body, tags) VALUES(?, ?, ?, ?, ?)",
            (doc_id, doc_type, title or "", body or "", tags or ""),
        )

    def add_relation(
        self,
        conn: sqlite3.Connection,
        src_id: str,
        src_type: str,
        dst_id: str,
        dst_type: str,
        rel: str,
        source_ref: str = "system",
        evidence: str = "",
        confidence: float = 1.0,
        props: dict | None = None,
    ) -> None:
        conn.execute(
            """INSERT INTO knowledge_relations(src_id, src_type, dst_id, dst_type, rel, source_ref, evidence, confidence, props_json, created_at)
               VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(src_id, dst_id, rel) DO UPDATE SET
                 source_ref=excluded.source_ref, evidence=excluded.evidence,
                 confidence=excluded.confidence, props_json=excluded.props_json""",
            (
                src_id,
                src_type,
                dst_id,
                dst_type,
                rel,
                source_ref,
                evidence,
                confidence,
                json.dumps(props or {}, ensure_ascii=False),
                utc_now(),
            ),
        )

    def record_revision(
        self,
        conn: sqlite3.Connection,
        entity_type: str,
        entity_id: str,
        version: int,
        action: str,
        actor: str,
        from_state: str | None,
        to_state: str,
        reason: str,
        snapshot: dict,
    ) -> None:
        conn.execute(
            """INSERT INTO knowledge_revisions(entity_type, entity_id, version, action, actor, from_state, to_state, reason, snapshot_json, created_at)
               VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                entity_type,
                entity_id,
                version,
                action,
                actor,
                from_state,
                to_state,
                reason,
                json.dumps(snapshot, ensure_ascii=False),
                utc_now(),
            ),
        )

    def stats(self) -> dict:
        tables = [
            "data_sources", "sync_runs", "raw_documents", "vulnerabilities",
            "vuln_source_records", "patches", "papers", "security_paradigms",
            "security_invariants", "vulnerability_patterns", "architectures",
            "research_methods", "wstg_checks", "asvs_requirements",
            "knowledge_relations", "embeddings", "projects", "hypotheses",
            "experiments", "findings", "evidence_records", "failed_cases",
            "postmortems", "benchmark_runs", "data_conflicts", "llm_telemetry",
            "seam_fingerprints", "disclosures", "pipeline_runs",
            "reasoning_strategies", "audit_target_ledger", "icp_proof_sheets", "industry_intel_items",
        ]
        out: dict[str, int] = {}
        with self.tx() as conn:
            for t in tables:
                out[t] = int(conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0])
        return out

    def backup(self, label: str | None = None) -> dict:
        """Online consistent SQLite backup with SHA-256 checksum."""
        BACKUPS_DIR.mkdir(parents=True, exist_ok=True)
        stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
        name = f"research-{label or stamp}.db"
        dest = BACKUPS_DIR / name
        src_conn = self.connect()
        dst_conn = sqlite3.connect(dest)
        try:
            src_conn.backup(dst_conn)
        finally:
            dst_conn.close()
            src_conn.close()
        digest = sha256_text(dest.read_bytes())
        meta = {"backup_path": str(dest), "sha256": digest, "bytes": dest.stat().st_size, "created_at": utc_now()}
        dest.with_suffix(".db.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
        return meta

    def restore(self, backup_path: Path | str) -> dict:
        """Restore DB from a verified backup file."""
        src = Path(backup_path)
        if not src.exists():
            raise FileNotFoundError(f"Backup not found: {src}")
        meta_path = src.with_suffix(".db.json")
        if meta_path.exists():
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            if sha256_text(src.read_bytes()) != meta.get("sha256"):
                raise ValueError("Backup checksum mismatch; refusing to restore corrupted archive")
        src_conn = sqlite3.connect(src)
        dst_conn = self.connect()
        try:
            src_conn.backup(dst_conn)
        finally:
            dst_conn.close()
            src_conn.close()
        return {"restored_from": str(src), "target": str(self.path), "restored_at": utc_now()}
