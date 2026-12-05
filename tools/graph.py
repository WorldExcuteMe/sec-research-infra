"""Security Knowledge Graph：概念 → 机制 → 漏洞类 → Skill → Oracle → lab 的连通图。

节点：concept / boundary / class / control / skill / oracle / lab / finding
边：depends_on / exposes / guarded_by / is_a / instance_of / mitigated_by /
    covered_by / verified_with / verified_by

用法：
  py tools/graph.py seed
  py tools/graph.py show class:bola
  py tools/graph.py explain concept:multi_tenancy
  py tools/graph.py path concept:multi_tenancy oracle:bola
  py tools/graph.py stats
"""
from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from collections import deque
from contextlib import closing
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DB = ROOT / "runs" / "_system" / "graph.db"
SEED = ROOT / "knowledge" / "graph_seed.json"

SCHEMA = """
CREATE TABLE IF NOT EXISTS nodes (
  id TEXT PRIMARY KEY, kind TEXT NOT NULL, label TEXT NOT NULL, props TEXT DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS edges (
  src TEXT NOT NULL, dst TEXT NOT NULL, rel TEXT NOT NULL, props TEXT DEFAULT '{}',
  PRIMARY KEY (src, dst, rel)
);
CREATE INDEX IF NOT EXISTS idx_edges_dst ON edges(dst);
CREATE INDEX IF NOT EXISTS idx_nodes_kind ON nodes(kind);
"""


class Graph:
    def __init__(self, path: Path | None = None):
        self.path = Path(path or DB)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.path)) as conn, conn:
            conn.executescript(SCHEMA)

    # ---------- 写入 ----------
    def add_node(self, node_id: str, kind: str, label: str, **props) -> None:
        with closing(sqlite3.connect(self.path)) as conn, conn:
            conn.execute("INSERT INTO nodes(id,kind,label,props) VALUES(?,?,?,?) "
                         "ON CONFLICT(id) DO UPDATE SET kind=excluded.kind,"
                         " label=excluded.label, props=excluded.props",
                         (node_id, kind, label, json.dumps(props, ensure_ascii=False)))

    def add_edge(self, src: str, dst: str, rel: str, **props) -> None:
        with closing(sqlite3.connect(self.path)) as conn, conn:
            conn.execute("INSERT OR REPLACE INTO edges(src,dst,rel,props) VALUES(?,?,?,?)",
                         (src, dst, rel, json.dumps(props, ensure_ascii=False)))

    def seed(self, path: Path | None = None) -> dict:
        data = json.loads(Path(path or SEED).read_text(encoding="utf-8"))
        for n in data["nodes"]:
            self.add_node(n["id"], n["kind"], n["label"], **n.get("props", {}))
        for e in data["edges"]:
            self.add_edge(e["src"], e["dst"], e["rel"], **e.get("props", {}))
        return {"nodes": len(data["nodes"]), "edges": len(data["edges"])}

    # ---------- 读取 ----------
    def node(self, node_id: str) -> dict:
        with closing(sqlite3.connect(self.path)) as conn, conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute("SELECT * FROM nodes WHERE id=?", (node_id,)).fetchone()
        if not row:
            raise KeyError(node_id)
        d = dict(row)
        d["props"] = json.loads(d["props"] or "{}")
        return d

    def out_edges(self, node_id: str, rel: str | None = None) -> list[dict]:
        q = "SELECT * FROM edges WHERE src=?"
        args: list = [node_id]
        if rel:
            q += " AND rel=?"
            args.append(rel)
        with closing(sqlite3.connect(self.path)) as conn, conn:
            conn.row_factory = sqlite3.Row
            return [dict(r) for r in conn.execute(q, args).fetchall()]

    def in_edges(self, node_id: str, rel: str | None = None) -> list[dict]:
        q = "SELECT * FROM edges WHERE dst=?"
        args: list = [node_id]
        if rel:
            q += " AND rel=?"
            args.append(rel)
        with closing(sqlite3.connect(self.path)) as conn, conn:
            conn.row_factory = sqlite3.Row
            return [dict(r) for r in conn.execute(q, args).fetchall()]

    def neighbors(self, node_id: str, rel: str | None = None,
                  direction: str = "out") -> list[dict]:
        edges = self.out_edges(node_id, rel) if direction == "out" else self.in_edges(node_id, rel)
        out = []
        for e in edges:
            other = e["dst"] if direction == "out" else e["src"]
            try:
                n = self.node(other)
            except KeyError:
                continue
            out.append({"node": n, "rel": e["rel"],
                        "dir": "out" if direction == "out" else "in"})
        return out

    def _adjacent(self, node_id: str, rels: set[str] | None, both: bool) -> list[dict]:
        edges = [dict(e, _dir="out") for e in self.out_edges(node_id)]
        if both:
            edges += [dict(e, _dir="in") for e in self.in_edges(node_id)]
        out = []
        for e in edges:
            if rels and e["rel"] not in rels:
                continue
            other = e["dst"] if e["_dir"] == "out" else e["src"]
            out.append({"other": other, "rel": e["rel"], "dir": e["_dir"]})
        return out

    def traverse(self, node_id: str, depth: int = 2,
                 rels: set[str] | None = None, both: bool = True) -> list[dict]:
        seen = {node_id: 0}
        q = deque([(node_id, 0)])
        out = []
        while q:
            cur, d = q.popleft()
            if d >= depth:
                continue
            for e in self._adjacent(cur, rels, both):
                nxt = e["other"]
                if nxt in seen:
                    continue
                seen[nxt] = d + 1
                try:
                    n = self.node(nxt)
                except KeyError:
                    continue
                out.append({"node": n, "rel": e["rel"], "dir": e["dir"],
                            "depth": d + 1, "from": cur})
                q.append((nxt, d + 1))
        return out

    def find_path(self, src: str, dst: str) -> list[dict] | None:
        prev: dict[str, tuple[str, str] | None] = {src: None}
        q = deque([src])
        while q:
            cur = q.popleft()
            if cur == dst:
                chain = []
                while prev[cur]:
                    p, rel = prev[cur]  # type: ignore[misc]
                    chain.append({"from": p, "rel": rel, "to": cur})
                    cur = p
                return list(reversed(chain))
            for e in self._adjacent(cur, None, both=True):
                nxt = e["other"]
                if nxt not in prev:
                    prev[nxt] = (cur, e["rel"])
                    q.append(nxt)
        return None

    def explain(self, node_id: str) -> dict:
        node = self.node(node_id)
        grouped: dict[str, list[dict]] = {}
        for n in self.neighbors(node_id):
            grouped.setdefault(n["node"]["kind"], []).append(
                {"id": n["node"]["id"], "label": n["node"]["label"], "rel": n["rel"]})
        incoming: dict[str, list[dict]] = {}
        for n in self.neighbors(node_id, direction="in"):
            incoming.setdefault(n["node"]["kind"], []).append(
                {"id": n["node"]["id"], "label": n["node"]["label"], "rel": n["rel"]})
        return {"node": node, "out": grouped, "in": incoming}

    def flagged_gaps(self) -> list[dict]:
        """props.gap=true 的类节点（含已补上 Skill 但未清标记的）。"""
        with closing(sqlite3.connect(self.path)) as conn, conn:
            rows = conn.execute("SELECT id,label,props FROM nodes WHERE kind='class'").fetchall()
        out = []
        for nid, label, props in rows:
            p = json.loads(props or "{}")
            if p.get("gap"):
                out.append({"id": nid, "label": label, "props": p})
        return out

    def gaps(self) -> list[dict]:
        """没有 covered_by（无 Skill）的漏洞类 —— 能力缺口清单。"""
        with closing(sqlite3.connect(self.path)) as conn, conn:
            rows = conn.execute("SELECT id,label FROM nodes WHERE kind='class'").fetchall()
        out = []
        for nid, label in rows:
            if not self.out_edges(nid, "covered_by"):
                out.append({"id": nid, "label": label,
                            "props": self.node(nid).get("props", {})})
        return out

    def stats(self) -> dict:
        with closing(sqlite3.connect(self.path)) as conn, conn:
            nodes = dict(conn.execute("SELECT kind, COUNT(*) FROM nodes GROUP BY kind").fetchall())
            edges = dict(conn.execute("SELECT rel, COUNT(*) FROM edges GROUP BY rel").fetchall())
        return {"nodes": nodes, "edges": edges,
                "total_nodes": sum(nodes.values()), "total_edges": sum(edges.values())}


def _print_explain(ex: dict) -> None:
    n = ex["node"]
    print(f"{n['id']}  [{n['kind']}]  {n['label']}")
    for kind in ("concept", "boundary", "class", "control", "skill", "oracle", "lab"):
        items = ex["out"].get(kind)
        if items:
            print(f"  出边 → {kind}: " + ", ".join(f"{i['id']}({i['rel']})" for i in items))
    for kind, items in ex["in"].items():
        print(f"  入边 ← {kind}: " + ", ".join(f"{i['id']}({i['rel']})" for i in items))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Security Knowledge Graph")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("seed")
    sp = sub.add_parser("show"); sp.add_argument("node")
    sp = sub.add_parser("explain"); sp.add_argument("node")
    sp = sub.add_parser("path"); sp.add_argument("src"); sp.add_argument("dst")
    sub.add_parser("stats")
    sub.add_parser("gaps")
    args = ap.parse_args(argv)

    g = Graph()
    if args.cmd == "seed":
        print("seeded:", g.seed())
    elif args.cmd == "show":
        _print_explain(g.explain(args.node))
    elif args.cmd == "explain":
        ex = g.explain(args.node)
        _print_explain(ex)
        reach = g.traverse(args.node, depth=3)
        classes = sorted({r["node"]["id"] for r in reach if r["node"]["kind"] == "class"})
        skills = sorted({r["node"]["id"] for r in reach if r["node"]["kind"] == "skill"})
        oracles = sorted({r["node"]["id"] for r in reach if r["node"]["kind"] == "oracle"})
        print(f"\n  关联漏洞类: {classes or '-'}")
        print(f"  可用 Skill: {skills or '-'}")
        print(f"  可用 Oracle: {oracles or '-'}")
    elif args.cmd == "path":
        p = g.find_path(args.src, args.dst)
        if not p:
            print("无路径"); return 1
        print(" → ".join([p[0]["from"]] + [f"[{x['rel']}] {x['to']}" for x in p]))
    elif args.cmd == "stats":
        print(json.dumps(g.stats(), ensure_ascii=False, indent=2))
    elif args.cmd == "gaps":
        gaps = g.gaps()
        print(f"缺口 {len(gaps)} 个")
        for x in gaps:
            print(f"  {x['id']:<28} {x['label']}  gap={x['props'].get('gap', False)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
