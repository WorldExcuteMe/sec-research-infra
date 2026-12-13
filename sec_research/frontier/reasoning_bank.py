"""Flexible Experiential Memory Engine (ReasoningBank + ACE Delta Curation, v3.0).

Solves LLM "dead-formula overfitting" by synthesizing:
- ReasoningBank (arXiv:2509.25140): stores transferable reasoning strategies & preventative
  anti-patterns with explicit `when_to_apply` / `when_NOT_to_apply` boundaries instead of raw payload lists.
- Agentic Context Engineering / ACE (arXiv:2510.04618): Generator -> Reflector -> Curator incremental
  delta updates (`helpful_count` / `harmful_count`), avoiding destructive context collapse.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from sec_research.config import WORKSPACE_ROOT
from sec_research.storage.db import ResearchDB, utc_now

DEFAULT_REASONING_SEED = WORKSPACE_ROOT / "knowledge" / "reasoning_bank_seed.json"

VALID_ABSTRACTION_LEVELS = (
    "meta_question",
    "invariant_template",
    "failure_antipattern",
    "verification_habit",
)

ANTI_TUNNEL_VISION_DIRECTIVE = (
    "ANALYTICAL DISCIPLINE (Anti-Dead-Formula Rule): Treat retrieved ReasoningBank strategies as "
    "transferable analytical questions and proof obligations — NEVER as rigid payload checklists. "
    "Treat historical vulnerability records strictly as analogies (analogy_only). Derive target-specific "
    "invariants from actual target code first, and verify `when_NOT_to_apply` before pursuing any lead."
)


def _tokenize(text: str) -> set[str]:
    return {t for t in re.findall(r"[A-Za-z0-9_]{2,}", (text or "").lower())}


class ReasoningBank:
    """Manages transferable security reasoning strategies with Bayesian ACE utility curation."""

    def __init__(self, db: ResearchDB | None = None):
        self.db = db or ResearchDB()

    def seed_from_json(self, path: Path | str | None = None) -> dict[str, Any]:
        seed_path = Path(path) if path else DEFAULT_REASONING_SEED
        if not seed_path.exists():
            return {"inserted": 0, "updated": 0, "total_in_db": self.stats()["total"]}
        items = json.loads(seed_path.read_text(encoding="utf-8"))
        inserted = 0
        updated = 0
        now = utc_now()
        with self.db.tx() as conn:
            for it in items:
                sid = it["strategy_id"]
                level = it.get("abstraction_level", "meta_question")
                if level not in VALID_ABSTRACTION_LEVELS:
                    level = "meta_question"
                exists = conn.execute(
                    "SELECT strategy_id FROM reasoning_strategies WHERE strategy_id = ?", (sid,)
                ).fetchone()
                if exists:
                    conn.execute(
                        """UPDATE reasoning_strategies
                           SET domain=?, abstraction_level=?, title=?, principle=?,
                               when_to_apply=?, when_NOT_to_apply=?, proof_obligation=?,
                               source_refs_json=?, updated_at=?
                           WHERE strategy_id=?""",
                        (
                            it["domain"],
                            level,
                            it["title"],
                            it["principle"],
                            it["when_to_apply"],
                            it["when_NOT_to_apply"],
                            it.get("proof_obligation", ""),
                            json.dumps(it.get("source_refs", []), ensure_ascii=False),
                            now,
                            sid,
                        ),
                    )
                    updated += 1
                else:
                    conn.execute(
                        """INSERT INTO reasoning_strategies(
                             strategy_id, domain, abstraction_level, title, principle,
                             when_to_apply, when_NOT_to_apply, proof_obligation,
                             helpful_count, harmful_count, status, source_refs_json, created_at, updated_at
                           ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?)""",
                        (
                            sid,
                            it["domain"],
                            level,
                            it["title"],
                            it["principle"],
                            it["when_to_apply"],
                            it["when_NOT_to_apply"],
                            it.get("proof_obligation", ""),
                            int(it.get("helpful_count", 1)),
                            int(it.get("harmful_count", 0)),
                            json.dumps(it.get("source_refs", []), ensure_ascii=False),
                            now,
                            now,
                        ),
                    )
                    inserted += 1
                self.db.upsert_fts(
                    conn,
                    sid,
                    "reasoning_strategy",
                    it["title"],
                    f"{it['principle']} {it['when_to_apply']} {it['when_NOT_to_apply']} {it.get('proof_obligation', '')}",
                    f"{it['domain']} {level}",
                )
        return {"inserted": inserted, "updated": updated, "total_in_db": self.stats()["total"]}

    def stats(self) -> dict[str, Any]:
        with self.db.tx() as conn:
            total = int(conn.execute("SELECT COUNT(*) FROM reasoning_strategies").fetchone()[0])
            by_status = {
                r["status"]: int(r["cnt"])
                for r in conn.execute(
                    "SELECT status, COUNT(*) AS cnt FROM reasoning_strategies GROUP BY status"
                ).fetchall()
            }
            by_level = {
                r["abstraction_level"]: int(r["cnt"])
                for r in conn.execute(
                    "SELECT abstraction_level, COUNT(*) AS cnt FROM reasoning_strategies GROUP BY abstraction_level"
                ).fetchall()
            }
        return {"total": total, "by_status": by_status, "by_abstraction_level": by_level}

    def query_strategies(
        self,
        *,
        domain: str = "",
        query: str = "",
        abstraction_level: str | None = None,
        limit: int = 6,
        include_demoted: bool = False,
    ) -> dict[str, Any]:
        if self.stats()["total"] == 0 and DEFAULT_REASONING_SEED.exists():
            self.seed_from_json()

        q_tokens = _tokenize(f"{domain} {query}")
        with self.db.tx() as conn:
            sql = "SELECT * FROM reasoning_strategies WHERE 1=1"
            params: list[Any] = []
            if not include_demoted:
                sql += " AND status = 'active'"
            if abstraction_level and abstraction_level in VALID_ABSTRACTION_LEVELS:
                sql += " AND abstraction_level = ?"
                params.append(abstraction_level)
            rows = conn.execute(sql, tuple(params)).fetchall()

        scored: list[tuple[float, dict[str, Any]]] = []
        dom_low = (domain or "").strip().lower()
        for r in rows:
            item = dict(r)
            item["source_refs"] = json.loads(item.pop("source_refs_json", "[]") or "[]")
            utility = (item["helpful_count"] + 1.0) / (item["harmful_count"] + 2.0)
            text_blob = (
                f"{item['domain']} {item['title']} {item['principle']} "
                f"{item['when_to_apply']} {item['proof_obligation']}"
            )
            doc_tokens = _tokenize(text_blob)
            overlap = len(q_tokens & doc_tokens) if q_tokens else 1
            domain_boost = 1.6 if (dom_low and dom_low in item["domain"].lower()) else 1.0
            score = round((1.0 + overlap) * utility * domain_boost, 4)
            item["utility_score"] = round(utility, 4)
            item["relevance_score"] = score
            scored.append((score, item))

        scored.sort(key=lambda x: (-x[0], -x[1]["helpful_count"], x[1]["strategy_id"]))
        selected = [it for _, it in scored[: max(1, limit)]]
        return {
            "anti_tunnel_vision_directive": ANTI_TUNNEL_VISION_DIRECTIVE,
            "query": {"domain": domain, "query": query, "abstraction_level": abstraction_level},
            "count": len(selected),
            "strategies": selected,
        }

    def distill_experience(
        self,
        *,
        domain: str,
        outcome: str,
        title: str,
        principle: str,
        when_to_apply: str,
        when_not_to_apply: str,
        abstraction_level: str = "meta_question",
        proof_obligation: str = "",
        source_refs: list[str] | None = None,
    ) -> dict[str, Any]:
        """ACE Generator -> Reflector -> Curator delta update without rewriting unrelated memory."""
        if abstraction_level not in VALID_ABSTRACTION_LEVELS:
            raise ValueError(f"Invalid abstraction_level: {abstraction_level}")
        norm_outcome = (outcome or "success").strip().lower()
        is_positive = norm_outcome in ("success", "verified", "confirmed", "helpful", "insight")
        slug = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")[:48]
        digest = hashlib.sha1(f"{domain}:{title}".encode("utf-8")).hexdigest()[:8]
        sid = f"rb:{slug}-{digest}"
        now = utc_now()
        refs = source_refs or []

        with self.db.tx() as conn:
            existing = conn.execute(
                "SELECT * FROM reasoning_strategies WHERE strategy_id = ? OR lower(title) = lower(?)",
                (sid, title.strip()),
            ).fetchone()
            if existing:
                action = "ace_delta_reinforced"
                target_id = existing["strategy_id"]
                helpful = int(existing["helpful_count"]) + (1 if is_positive else 0)
                harmful = int(existing["harmful_count"]) + (0 if is_positive else 1)
                merged_refs = sorted(set(json.loads(existing["source_refs_json"] or "[]") + refs))
                conn.execute(
                    """UPDATE reasoning_strategies
                       SET helpful_count=?, harmful_count=?, source_refs_json=?, updated_at=?
                       WHERE strategy_id=?""",
                    (helpful, harmful, json.dumps(merged_refs, ensure_ascii=False), now, target_id),
                )
            else:
                action = "ace_delta_inserted"
                target_id = sid
                helpful = 1 if is_positive else 0
                harmful = 0 if is_positive else 1
                conn.execute(
                    """INSERT INTO reasoning_strategies(
                         strategy_id, domain, abstraction_level, title, principle,
                         when_to_apply, when_NOT_to_apply, proof_obligation,
                         helpful_count, harmful_count, status, source_refs_json, created_at, updated_at
                       ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?)""",
                    (
                        target_id,
                        domain.strip(),
                        abstraction_level,
                        title.strip(),
                        principle.strip(),
                        when_to_apply.strip(),
                        when_not_to_apply.strip(),
                        proof_obligation.strip(),
                        helpful,
                        harmful,
                        json.dumps(refs, ensure_ascii=False),
                        now,
                        now,
                    ),
                )
            self.db.upsert_fts(
                conn,
                target_id,
                "reasoning_strategy",
                title.strip(),
                f"{principle} {when_to_apply} {when_not_to_apply} {proof_obligation}",
                f"{domain} {abstraction_level}",
            )

        return {
            "action": action,
            "strategy_id": target_id,
            "abstraction_level": abstraction_level,
            "helpful_count": helpful,
            "harmful_count": harmful,
        }

    def record_feedback(self, strategy_id: str, *, helpful: bool, note: str = "") -> dict[str, Any]:
        """Update ACE helpful/harmful utility counters; auto-demote persistently harmful strategies."""
        now = utc_now()
        with self.db.tx() as conn:
            row = conn.execute(
                "SELECT * FROM reasoning_strategies WHERE strategy_id = ?", (strategy_id,)
            ).fetchone()
            if not row:
                raise KeyError(f"Unknown strategy_id: {strategy_id}")
            h_plus = int(row["helpful_count"]) + (1 if helpful else 0)
            h_minus = int(row["harmful_count"]) + (0 if helpful else 1)
            new_status = row["status"]
            if h_minus >= 3 and h_minus > h_plus:
                new_status = "demoted"
            elif h_plus >= h_minus + 2 and row["status"] == "demoted":
                new_status = "active"
            conn.execute(
                """UPDATE reasoning_strategies
                   SET helpful_count=?, harmful_count=?, status=?, updated_at=?
                   WHERE strategy_id=?""",
                (h_plus, h_minus, new_status, now, strategy_id),
            )
        return {
            "strategy_id": strategy_id,
            "helpful_count": h_plus,
            "harmful_count": h_minus,
            "status": new_status,
            "note": note,
        }

