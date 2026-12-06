"""Five-way Hybrid Search & Knowledge Graph Retrieval.

Combines:
1. Exact ID lookup (CVE/GHSA/OSV/CWE/WSTG/arXiv/Paradigm/Patch/Invariant)
2. Structured SQL filters
3. SQLite FTS5 BM25 full-text search
4. Lightweight 256-dim local vector similarity (delayed batch vectorization, low RAM, numpy cosine)
5. Knowledge Graph traversal & path explanation
6. Reciprocal Rank Fusion (RRF) with provenance & trust badges
"""
from __future__ import annotations

import hashlib
import json
import re
from collections import deque

import numpy as np

from sec_research.storage.db import ResearchDB, sha256_text, utc_now

VEC_DIM = 256
MODEL_NAME = "local-hashing-ngram-256"
TOKEN_RE = re.compile(r"[a-z0-9_.\-:/]+|[\u4e00-\u9fff]{1,2}")

BILINGUAL_SYNONYMS: dict[str, str] = {
    "越权": "authorization bola idor bfla access control ownership privilege",
    "鉴权": "authorization authentication access control token jwt oauth",
    "多租户": "multi-tenant tenant isolation cross-tenant workspace",
    "请求走私": "smuggling desync cache poisoning http/2 framing",
    "缓存投毒": "cache poisoning cache deception smuggling unkeyed header",
    "路径穿越": "path traversal directory traversal zip slip canonicalization symlink",
    "注入": "injection sqli ssti command injection prompt injection",
    "提示词注入": "prompt injection jailbreak llm agent mcp indirect injection",
    "大模型": "llm agent prompt injection jailbreak mcp ai security",
    "补丁": "patch diff commit fix security invariant constraint",
    "沉默修复": "silent fix commit without cve patch",
    "供应链": "supply chain dependency confusion ci/cd package hijack",
    "竞态": "race condition toctou concurrency atomic state machine",
    "反序列化": "deserialization pickle gadget prototype pollution",
    "云安全": "cloud security kubernetes ssrf metadata multi-tenant iam",
    "bola": "idor object ownership authorization 越权",
    "ssrf": "server-side request forgery redirect metadata 内网探测",
    "smuggling": "desync cache poisoning 请求走私",
}


def expand_security_query(text: str) -> str:
    """Expand bilingual security concepts so Chinese queries recall English papers/CVEs and vice versa."""
    low = (text or "").lower()
    extras = [exp for key, exp in BILINGUAL_SYNONYMS.items() if key in low]
    return f"{text} {' '.join(extras)}".strip() if extras else (text or "")
EXACT_ID_RE = re.compile(r"^(CVE-\d{4}-\d{4,7}|GHSA-[a-z0-9-]+|OSV-[A-Za-z0-9-]+|CWE-\d+|WSTG-[A-Z]{4}-\d{2}|arxiv:[^\s]+|paradigm:[^\s]+|patch:[^\s]+|inv:[^\s]+|pat:[^\s]+)$", re.IGNORECASE)


def compute_embedding(text: str, dim: int = VEC_DIM) -> list[float]:
    """Deterministic lightweight semantic-lexical embedding (zero GPU / zero daemon RAM)."""
    vec = np.zeros(dim, dtype=np.float32)
    tokens = TOKEN_RE.findall(expand_security_query(text).lower())
    if not tokens:
        return vec.tolist()
    # Add unigrams + bigrams + character 3-grams for cross-form/framework matching
    feats: list[str] = list(tokens)
    feats.extend(f"{tokens[i]}_{tokens[i+1]}" for i in range(len(tokens) - 1))
    for tok in tokens:
        if len(tok) >= 4:
            for i in range(len(tok) - 2):
                feats.append(f"#{tok[i:i+3]}")
    for feat in feats:
        h = hashlib.blake2b(feat.encode("utf-8"), digest_size=8).digest()
        idx = int.from_bytes(h[:4], "little") % dim
        sign = 1.0 if (h[4] & 1) == 0 else -1.0
        vec[idx] += sign
    norm = float(np.linalg.norm(vec))
    if norm > 0:
        vec /= norm
    return [round(float(x), 5) for x in vec]


class HybridKnowledgeSearch:
    def __init__(self, db: ResearchDB | None = None):
        self.db = db or ResearchDB()

    def build_embeddings(self, limit: int = 500) -> dict:
        """Delayed batch vectorization across vulnerabilities, papers, paradigms, patterns, invariants, patches."""
        indexed = 0
        skipped = 0
        now = utc_now()
        with self.db.tx() as conn:
            sources = [
                ("vulnerability", "SELECT vuln_id AS id, title || ' ' || summary || ' ' || component AS txt FROM vulnerabilities LIMIT ?"),
                ("paper", "SELECT paper_id AS id, title || ' ' || abstract || ' ' || methodology || ' ' || vuln_class AS txt FROM papers LIMIT ?"),
                ("paradigm", "SELECT paradigm_id AS id, name || ' ' || description || ' ' || security_invariant || ' ' || root_cause AS txt FROM security_paradigms LIMIT ?"),
                ("pattern", "SELECT pattern_id AS id, name || ' ' || root_cause || ' ' || security_boundary AS txt FROM vulnerability_patterns LIMIT ?"),
                ("invariant", "SELECT invariant_id AS id, name || ' ' || statement || ' ' || violation_pattern AS txt FROM security_invariants LIMIT ?"),
                ("patch", "SELECT patch_id AS id, repo_full_name || ' ' || commit_message || ' ' || added_constraints_json AS txt FROM patches LIMIT ?"),
            ]
            for dtype, sql in sources:
                for row in conn.execute(sql, (limit,)).fetchall():
                    doc_id = row["id"]
                    txt = row["txt"] or ""
                    thash = sha256_text(txt)[:16]
                    prev = conn.execute(
                        "SELECT text_hash FROM embeddings WHERE doc_id=? AND doc_type=? AND model_name=?",
                        (doc_id, dtype, MODEL_NAME),
                    ).fetchone()
                    if prev and prev["text_hash"] == thash:
                        skipped += 1
                        continue
                    vec = compute_embedding(txt)
                    conn.execute(
                        """INSERT INTO embeddings(doc_id, doc_type, model_name, dim, vec_json, text_hash, updated_at)
                           VALUES(?, ?, ?, ?, ?, ?, ?)
                           ON CONFLICT(doc_id, doc_type, model_name) DO UPDATE SET
                             vec_json=excluded.vec_json, text_hash=excluded.text_hash, updated_at=excluded.updated_at""",
                        (doc_id, dtype, MODEL_NAME, VEC_DIM, json.dumps(vec), thash, now),
                    )
                    indexed += 1
        return {"indexed": indexed, "skipped_unchanged": skipped, "model": MODEL_NAME, "dim": VEC_DIM}

    def exact_lookup(self, identifier: str) -> dict | None:
        key = identifier.strip()
        ku = key.upper()
        with self.db.tx() as conn:
            row = conn.execute(
                "SELECT * FROM vulnerabilities WHERE vuln_id=? OR cve_id=? OR ghsa_id=? OR osv_id=?",
                (ku, ku, key, key),
            ).fetchone()
            if row:
                return {"doc_type": "vulnerability", "doc_id": row["vuln_id"], "record": dict(row)}
            row = conn.execute("SELECT * FROM papers WHERE paper_id=? OR arxiv_id=? OR doi=?", (key, key.replace("arxiv:", ""), key)).fetchone()
            if row:
                return {"doc_type": "paper", "doc_id": row["paper_id"], "record": dict(row)}
            row = conn.execute("SELECT * FROM security_paradigms WHERE paradigm_id=?", (key,)).fetchone()
            if row:
                return {"doc_type": "paradigm", "doc_id": row["paradigm_id"], "record": dict(row)}
            row = conn.execute("SELECT * FROM patches WHERE patch_id=?", (key,)).fetchone()
            if row:
                return {"doc_type": "patch", "doc_id": row["patch_id"], "record": dict(row)}
            row = conn.execute("SELECT * FROM security_invariants WHERE invariant_id=?", (key,)).fetchone()
            if row:
                return {"doc_type": "invariant", "doc_id": row["invariant_id"], "record": dict(row)}
            row = conn.execute("SELECT * FROM vulnerability_patterns WHERE pattern_id=?", (key,)).fetchone()
            if row:
                return {"doc_type": "pattern", "doc_id": row["pattern_id"], "record": dict(row)}
            row = conn.execute("SELECT * FROM wstg_checks WHERE check_id=?", (ku,)).fetchone()
            if row:
                return {"doc_type": "wstg", "doc_id": row["check_id"], "record": dict(row)}
        return None

    def fts_search(self, query: str, doc_types: list[str] | None = None, limit: int = 15) -> list[dict]:
        expanded = expand_security_query(query)
        seen_t: set[str] = set()
        toks: list[str] = []
        for t in re.findall(r"[A-Za-z0-9_]+|[\u4e00-\u9fff]+", expanded):
            tl = t.lower()
            if len(t) >= 2 and tl not in seen_t:
                seen_t.add(tl)
                toks.append(t)
        if not toks:
            return []
        fts_q = " OR ".join(f'"{t}"' for t in toks[:16])
        sql = "SELECT doc_id, doc_type, title, snippet(kb_fts, 3, '[', ']', '...', 18) AS snippet, bm25(kb_fts) AS rank FROM kb_fts WHERE kb_fts MATCH ?"
        args: list = [fts_q]
        if doc_types:
            placeholders = ",".join("?" for _ in doc_types)
            sql += f" AND doc_type IN ({placeholders})"
            args.extend(doc_types)
        sql += " ORDER BY rank LIMIT ?"
        args.append(limit)
        with self.db.tx() as conn:
            return [dict(r) for r in conn.execute(sql, args).fetchall()]

    def vector_search(self, query: str, doc_types: list[str] | None = None, limit: int = 15) -> list[dict]:
        qvec = np.array(compute_embedding(query), dtype=np.float32)
        if float(np.linalg.norm(qvec)) == 0.0:
            return []
        sql = "SELECT doc_id, doc_type, vec_json FROM embeddings WHERE model_name=?"
        args: list = [MODEL_NAME]
        if doc_types:
            placeholders = ",".join("?" for _ in doc_types)
            sql += f" AND doc_type IN ({placeholders})"
            args.extend(doc_types)
        scored: list[tuple[float, str, str]] = []
        with self.db.tx() as conn:
            for r in conn.execute(sql, args).fetchall():
                v = np.array(json.loads(r["vec_json"]), dtype=np.float32)
                sim = float(np.dot(qvec, v))
                if sim > 0.05:
                    scored.append((sim, r["doc_id"], r["doc_type"]))
        scored.sort(key=lambda x: x[0], reverse=True)
        return [{"doc_id": did, "doc_type": dt, "similarity": round(sim, 4)} for sim, did, dt in scored[:limit]]

    def graph_neighbors(self, node_id: str, depth: int = 2) -> list[dict]:
        seen = {node_id: 0}
        q = deque([(node_id, 0)])
        out = []
        with self.db.tx() as conn:
            while q:
                cur, d = q.popleft()
                if d >= depth:
                    continue
                rows = conn.execute(
                    "SELECT src_id, src_type, dst_id, dst_type, rel, source_ref, evidence, confidence FROM knowledge_relations WHERE src_id=? OR dst_id=?",
                    (cur, cur),
                ).fetchall()
                for r in rows:
                    nxt = r["dst_id"] if r["src_id"] == cur else r["src_id"]
                    nxt_type = r["dst_type"] if r["src_id"] == cur else r["src_type"]
                    direction = "out" if r["src_id"] == cur else "in"
                    if nxt in seen:
                        continue
                    seen[nxt] = d + 1
                    out.append({
                        "node_id": nxt, "node_type": nxt_type, "rel": r["rel"], "dir": direction,
                        "from": cur, "depth": d + 1, "source_ref": r["source_ref"], "evidence": r["evidence"],
                    })
                    q.append((nxt, d + 1))
        return out

    def hybrid_query(
        self,
        query: str,
        doc_types: list[str] | None = None,
        limit: int = 10,
        include_candidates: bool = True,
    ) -> dict:
        """Route exact IDs directly; otherwise fuse FTS5 + Vector + Graph 1-hop via RRF."""
        q = (query or "").strip()
        if not q:
            return {"mode": "empty", "results": []}

        # 1. Exact ID shortcut
        if EXACT_ID_RE.match(q):
            exact = self.exact_lookup(q)
            if exact:
                exact["relations"] = self.graph_neighbors(exact["doc_id"], depth=2)
                return {"mode": "exact", "query": q, "results": [exact]}

        # 2. FTS5 + Vector fusion (Reciprocal Rank Fusion)
        fts_hits = self.fts_search(q, doc_types=doc_types, limit=limit * 2)
        vec_hits = self.vector_search(q, doc_types=doc_types, limit=limit * 2)

        scores: dict[tuple[str, str], float] = {}
        meta: dict[tuple[str, str], dict] = {}
        k = 60.0
        for rank, h in enumerate(fts_hits, start=1):
            key = (h["doc_type"], h["doc_id"])
            scores[key] = scores.get(key, 0.0) + 1.0 / (k + rank)
            meta[key] = {"doc_type": h["doc_type"], "doc_id": h["doc_id"], "title": h["title"], "snippet": h["snippet"], "matched_by": ["fts5"]}
        for rank, h in enumerate(vec_hits, start=1):
            key = (h["doc_type"], h["doc_id"])
            scores[key] = scores.get(key, 0.0) + 1.0 / (k + rank)
            entry = meta.setdefault(key, {"doc_type": h["doc_type"], "doc_id": h["doc_id"], "matched_by": []})
            if "vector" not in entry["matched_by"]:
                entry["matched_by"].append("vector")
            entry["vector_similarity"] = h["similarity"]

        ranked = sorted(scores.items(), key=lambda kv: kv[1], reverse=True)[:limit]
        results = []
        for (dtype, did), rrf_score in ranked:
            item = dict(meta[(dtype, did)])
            item["rrf_score"] = round(rrf_score, 5)
            detail = self.exact_lookup(did)
            if detail:
                rec = detail["record"]
                lstate = rec.get("lifecycle_state", "approved_prod")
                if not include_candidates and lstate not in ("approved_prod", "validated"):
                    continue
                item["lifecycle_state"] = lstate
                item["trust_status"] = rec.get("trust_status") or rec.get("quality_tier") or "Unknown"
                item["fulltext_status"] = rec.get("fulltext_status")
                item["title"] = item.get("title") or rec.get("title") or rec.get("name") or did
            item["relations"] = self.graph_neighbors(did, depth=1)[:6]
            results.append(item)

        return {"mode": "hybrid_rrf", "query": q, "total_candidates": len(scores), "results": results}
