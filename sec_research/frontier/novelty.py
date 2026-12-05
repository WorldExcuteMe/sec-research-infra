"""Novelty Search & Quality-Diversity Archive (§7).

Shifts from reward-only convergence to Quality-Diversity (QD) search:
- 10-dimensional Research Descriptor
- Multi-dimensional structural deduplication (assumption + architecture + root_cause + method)
- Dual-objective budget allocation (40% Mature / 40% Adjacent / 20% High-Novelty)
- Niche-preserving QD Archive
"""
from __future__ import annotations

import hashlib
import json

from sec_research.frontier.negative_kb import NegativeKnowledgeEngine
from sec_research.storage.db import ResearchDB, utc_now

DESCRIPTOR_KEYS = (
    "architecture",
    "security_boundary",
    "vulnerability_mechanism",
    "identity_model",
    "state_model",
    "interaction_scope",
    "research_method",
    "threat_model",
    "evidence_type",
    "validation_strategy",
)


def normalize_descriptor(desc: dict) -> dict:
    return {k: str(desc.get(k) or "unspecified").strip().lower() for k in DESCRIPTOR_KEYS}


def descriptor_distance(d1: dict, d2: dict) -> float:
    """Normalized Hamming/structural distance in [0.0, 1.0] across 10 research dimensions."""
    a, b = normalize_descriptor(d1), normalize_descriptor(d2)
    diff = sum(1 for k in DESCRIPTOR_KEYS if a[k] != b[k])
    return round(diff / len(DESCRIPTOR_KEYS), 3)


def niche_key_for(desc: dict) -> str:
    n = normalize_descriptor(desc)
    return f"{n['architecture']}|{n['security_boundary']}|{n['vulnerability_mechanism']}|{n['research_method']}"


class NoveltySearchEngine:
    def __init__(self, db: ResearchDB | None = None):
        self.db = db or ResearchDB()
        self.neg_kb = NegativeKnowledgeEngine(self.db)

    def evaluate_and_archive(
        self,
        *,
        title: str,
        exploration_bucket: str,
        descriptor: dict,
        core_assumption: str,
        root_cause: str,
        research_method: str,
        quality_score: float,
        hyp_id: str | None = None,
        gap_id: str | None = None,
        outcome_status: str = "proposed",
    ) -> dict:
        if exploration_bucket not in ("mature", "adjacent", "high_novelty"):
            raise ValueError(f"Invalid exploration_bucket: {exploration_bucket}")

        norm_desc = normalize_descriptor(descriptor)
        niche = niche_key_for(norm_desc)

        with self.db.tx() as conn:
            existing = [dict(r) for r in conn.execute("SELECT * FROM novelty_archive").fetchall()]

        # Structural distance vs existing archive (k-nearest novelty score, NOT text-only)
        distances = []
        duplicate_of = None
        for row in existing:
            prev_desc = json.loads(row["descriptor_json"] or "{}")
            dist = descriptor_distance(norm_desc, prev_desc)
            same_assumption = (row["core_assumption"].strip().lower() == core_assumption.strip().lower())
            same_rc = (row["root_cause"].strip().lower() == root_cause.strip().lower())
            distances.append(dist)
            if dist <= 0.15 and same_assumption and same_rc and duplicate_of is None:
                duplicate_of = row["archive_id"]

        if not distances:
            novelty_score = 0.85 if exploration_bucket == "high_novelty" else (0.65 if exploration_bucket == "adjacent" else 0.40)
        else:
            distances.sort()
            k_nn = distances[: min(5, len(distances))]
            novelty_score = round(sum(k_nn) / len(k_nn), 3)

        # Apply negative knowledge suppression check
        neg_check = self.neg_kb.evaluate_suppression(f"{title} {core_assumption} {root_cause}", norm_desc["architecture"])
        effective_novelty = round(max(0.0, novelty_score - neg_check["priority_penalty"]), 3)
        is_dup = 1 if (duplicate_of or neg_check["suppressed"]) else 0

        aid = "nov:" + hashlib.sha1(f"{niche}|{title}|{core_assumption[:60]}".encode()).hexdigest()[:12]
        now = utc_now()
        with self.db.tx() as conn:
            conn.execute(
                """INSERT INTO novelty_archive(
                     archive_id, hyp_id, gap_id, title, exploration_bucket, niche_key, descriptor_json,
                     core_assumption, root_cause, research_method, novelty_score, quality_score,
                     is_duplicate, duplicate_of, outcome_status, created_at, updated_at
                   ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(archive_id) DO UPDATE SET
                     novelty_score=excluded.novelty_score, quality_score=excluded.quality_score,
                     outcome_status=excluded.outcome_status, updated_at=excluded.updated_at""",
                (
                    aid, hyp_id, gap_id, title, exploration_bucket, niche,
                    json.dumps(norm_desc, ensure_ascii=False), core_assumption, root_cause,
                    research_method, effective_novelty, round(quality_score, 3),
                    is_dup, duplicate_of, "duplicate" if is_dup else outcome_status, now, now,
                ),
            )
        return {
            "archive_id": aid,
            "niche_key": niche,
            "exploration_bucket": exploration_bucket,
            "novelty_score": effective_novelty,
            "quality_score": round(quality_score, 3),
            "is_duplicate": bool(is_dup),
            "duplicate_of": duplicate_of,
            "negative_kb_check": neg_check,
        }

    def select_qd_portfolio(self, total_budget: int = 10, ratios: tuple[float, float, float] = (0.4, 0.4, 0.2)) -> dict:
        """Select a Quality-Diversity portfolio obeying 40% mature / 40% adjacent / 20% high_novelty across distinct niches."""
        with self.db.tx() as conn:
            rows = [dict(r) for r in conn.execute(
                "SELECT * FROM novelty_archive WHERE is_duplicate=0 AND outcome_status NOT IN ('duplicate','falsified') ORDER BY (quality_score + novelty_score) DESC"
            ).fetchall()]

        # Keep best elite per niche first (QD invariant)
        elites_by_niche: dict[str, dict] = {}
        for r in rows:
            nk = r["niche_key"]
            if nk not in elites_by_niche:
                elites_by_niche[nk] = r

        buckets = {"mature": [], "adjacent": [], "high_novelty": []}
        for r in elites_by_niche.values():
            buckets[r["exploration_bucket"]].append(r)

        quotas = {
            "mature": max(1, round(total_budget * ratios[0])),
            "adjacent": max(1, round(total_budget * ratios[1])),
            "high_novelty": max(1, total_budget - max(1, round(total_budget * ratios[0])) - max(1, round(total_budget * ratios[1]))),
        }

        selected: list[dict] = []
        used_ids = set()
        for bname in ("mature", "adjacent", "high_novelty"):
            for item in buckets[bname][: quotas[bname]]:
                selected.append(item)
                used_ids.add(item["archive_id"])

        # Backfill remaining slots from other niches if any bucket was sparse
        if len(selected) < total_budget:
            for item in elites_by_niche.values():
                if item["archive_id"] not in used_ids:
                    selected.append(item)
                    used_ids.add(item["archive_id"])
                    if len(selected) >= total_budget:
                        break

        unique_niches = len({s["niche_key"] for s in selected})
        return {
            "total_budget": total_budget,
            "quotas": quotas,
            "selected_count": len(selected),
            "unique_niches": unique_niches,
            "diversity_ratio": round(unique_niches / max(1, len(selected)), 3),
            "portfolio": selected,
        }
