"""First-Class Industry Security Research Intelligence Connector (v3.0).

Tracks frontline industrial security labs (Anthropic Frontier Red Team, Trail of Bits,
Google Project Zero, Zellic, Wiz Research, Searchlight Cyber, watchTowr Labs, OpenAI Security).
All web/feed-summarized entries strictly carry `fulltext_status='summary_only'` unless a verified
fulltext copy is explicitly ingested, obeying AGENTS.md §1.3 fact-separation discipline.
"""
from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import httpx

from sec_research.config import WORKSPACE_ROOT, get_proxy_url
from sec_research.storage.db import ResearchDB, utc_now

DEFAULT_INDUSTRY_SEED = WORKSPACE_ROOT / "knowledge" / "industry_intel_seed.json"

INDUSTRY_SOURCES: dict[str, dict[str, str]] = {
    "anthropic_red": {
        "org": "Anthropic Frontier Red Team",
        "home_url": "https://red.anthropic.com/",
        "feed_url": "https://red.anthropic.com/rss.xml",
    },
    "trail_of_bits": {
        "org": "Trail of Bits",
        "home_url": "https://blog.trailofbits.com/",
        "feed_url": "https://blog.trailofbits.com/feed/",
    },
    "project_zero": {
        "org": "Google Project Zero",
        "home_url": "https://projectzero.google/",
        "feed_url": "https://googleprojectzero.blogspot.com/feeds/posts/default?alt=rss",
    },
    "zellic": {
        "org": "Zellic",
        "home_url": "https://www.zellic.io/blog/",
        "feed_url": "https://www.zellic.io/blog/rss.xml",
    },
    "wiz": {
        "org": "Wiz Research",
        "home_url": "https://www.wiz.io/blog",
        "feed_url": "https://www.wiz.io/feed/rss.xml",
    },
    "searchlight": {
        "org": "Searchlight Cyber",
        "home_url": "https://slcyber.io/research-center/",
        "feed_url": "https://slcyber.io/feed/",
    },
    "watchtowr": {
        "org": "watchTowr Labs",
        "home_url": "https://labs.watchtowr.com/",
        "feed_url": "https://labs.watchtowr.com/rss/",
    },
    "openai_security": {
        "org": "OpenAI Security",
        "home_url": "https://openai.com/security/",
        "feed_url": "",
    },
}


class IndustryIntelConnector:
    """Ingests and queries frontier industrial security research items safely."""

    def __init__(self, db: ResearchDB | None = None):
        self.db = db or ResearchDB()

    def seed_from_json(self, path: Path | str | None = None) -> dict[str, Any]:
        seed_path = Path(path) if path else DEFAULT_INDUSTRY_SEED
        if not seed_path.exists():
            return {"inserted": 0, "updated": 0, "total_in_db": self.count()}
        items = json.loads(seed_path.read_text(encoding="utf-8"))
        inserted = 0
        updated = 0
        now = utc_now()
        with self.db.tx() as conn:
            for it in items:
                ft = it.get("fulltext_status", "summary_only")
                if ft not in ("summary_only", "fulltext"):
                    ft = "summary_only"
                exists = conn.execute(
                    "SELECT item_id FROM industry_intel_items WHERE item_id = ? OR url = ?",
                    (it["item_id"], it["url"]),
                ).fetchone()
                if exists:
                    conn.execute(
                        """UPDATE industry_intel_items
                           SET org=?, title=?, published_at=?, fulltext_status=?,
                               domains_json=?, summary=?, takeaways_json=?
                           WHERE item_id=?""",
                        (
                            it["org"],
                            it["title"],
                            it.get("published_at", ""),
                            ft,
                            json.dumps(it.get("domains", []), ensure_ascii=False),
                            it.get("summary", ""),
                            json.dumps(it.get("takeaways", []), ensure_ascii=False),
                            exists["item_id"],
                        ),
                    )
                    updated += 1
                    item_id = exists["item_id"]
                else:
                    item_id = it["item_id"]
                    conn.execute(
                        """INSERT INTO industry_intel_items(
                             item_id, org, title, url, published_at, fulltext_status,
                             domains_json, summary, takeaways_json, imported_to_reasoning_bank, ingested_at
                           ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)""",
                        (
                            item_id,
                            it["org"],
                            it["title"],
                            it["url"],
                            it.get("published_at", ""),
                            ft,
                            json.dumps(it.get("domains", []), ensure_ascii=False),
                            it.get("summary", ""),
                            json.dumps(it.get("takeaways", []), ensure_ascii=False),
                            now,
                        ),
                    )
                    inserted += 1
                self.db.upsert_fts(
                    conn,
                    item_id,
                    "industry_intel",
                    it["title"],
                    f"{it.get('summary', '')} {' '.join(it.get('takeaways', []))}",
                    f"{it['org']} {ft} {' '.join(it.get('domains', []))}",
                )
        return {"inserted": inserted, "updated": updated, "total_in_db": self.count()}

    def count(self) -> int:
        with self.db.tx() as conn:
            return int(conn.execute("SELECT COUNT(*) FROM industry_intel_items").fetchone()[0])

    def sync_feeds(
        self,
        *,
        sources: list[str] | None = None,
        online: bool = False,
        timeout: float = 12.0,
    ) -> dict[str, Any]:
        seed_res = self.seed_from_json()
        if not online:
            return {
                "mode": "offline_seed",
                "seed": seed_res,
                "sources_registered": list(INDUSTRY_SOURCES.keys()),
                "fetched_online": 0,
            }

        targets = sources or [k for k, v in INDUSTRY_SOURCES.items() if v.get("feed_url")]
        proxy = get_proxy_url()
        fetched = 0
        errors: dict[str, str] = {}
        now = utc_now()
        client_kwargs: dict[str, Any] = {"timeout": timeout, "follow_redirects": True}
        if proxy:
            client_kwargs["proxy"] = proxy

        with httpx.Client(**client_kwargs) as client:
            for src_key in targets:
                meta = INDUSTRY_SOURCES.get(src_key)
                if not meta or not meta.get("feed_url"):
                    continue
                try:
                    resp = client.get(meta["feed_url"], headers={"User-Agent": "sec-research-infra/3.0"})
                    resp.raise_for_status()
                    root = ET.fromstring(resp.text)
                    entries = root.findall(".//item") or root.findall(".//{http://www.w3.org/2005/Atom}entry")
                    with self.db.tx() as conn:
                        for entry in entries[:10]:
                            title_el = entry.find("title") or entry.find("{http://www.w3.org/2005/Atom}title")
                            link_el = entry.find("link") or entry.find("{http://www.w3.org/2005/Atom}link")
                            desc_el = entry.find("description") or entry.find("{http://www.w3.org/2005/Atom}summary")
                            pub_el = entry.find("pubDate") or entry.find("{http://www.w3.org/2005/Atom}updated")
                            title = (title_el.text or "").strip() if title_el is not None else ""
                            link = ""
                            if link_el is not None:
                                link = (link_el.text or link_el.attrib.get("href", "")).strip()
                            if not title or not link:
                                continue
                            summary = ((desc_el.text or "").strip() if desc_el is not None else "")[:600]
                            pub = (pub_el.text or "").strip() if pub_el is not None else ""
                            item_id = f"ind:{src_key}:{abs(hash(link)) % 10**10}"
                            conn.execute(
                                """INSERT INTO industry_intel_items(
                                     item_id, org, title, url, published_at, fulltext_status,
                                     domains_json, summary, takeaways_json, imported_to_reasoning_bank, ingested_at
                                   ) VALUES(?, ?, ?, ?, ?, 'summary_only', '[]', ?, '[]', 0, ?)
                                   ON CONFLICT(url) DO UPDATE SET
                                     title=excluded.title, summary=excluded.summary""",
                                (item_id, meta["org"], title, link, pub, summary, now),
                            )
                            self.db.upsert_fts(conn, item_id, "industry_intel", title, summary, f"{meta['org']} summary_only")
                            fetched += 1
                except Exception as exc:  # noqa: BLE001
                    errors[src_key] = str(exc)[:180]

        return {
            "mode": "online_rss_sync",
            "seed": seed_res,
            "fetched_online": fetched,
            "errors": errors,
            "total_in_db": self.count(),
        }

    def query_items(self, *, org: str = "", query: str = "", limit: int = 20) -> list[dict[str, Any]]:
        if self.count() == 0 and DEFAULT_INDUSTRY_SEED.exists():
            self.seed_from_json()

        clauses: list[str] = []
        params: list[Any] = []
        if org:
            clauses.append("lower(org) LIKE ?")
            params.append(f"%{org.strip().lower()}%")
        if query:
            like = f"%{query.strip().lower()}%"
            clauses.append("(lower(title) LIKE ? OR lower(summary) LIKE ? OR lower(takeaways_json) LIKE ?)")
            params.extend([like, like, like])

        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        with self.db.tx() as conn:
            rows = conn.execute(
                f"SELECT * FROM industry_intel_items{where} ORDER BY published_at DESC, item_id ASC LIMIT ?",
                (*params, max(1, limit)),
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            d["domains"] = json.loads(d.pop("domains_json", "[]") or "[]")
            d["takeaways"] = json.loads(d.pop("takeaways_json", "[]") or "[]")
            out.append(d)
        return out

