"""把 skills/*/SKILL.md 的 front-matter 同步进知识图谱。

用法：
  py tools/graph_skills.py

做的事：
- 每个 Skill 建 `skill:<id>` 节点；
- front-matter 的 `classes:` → 建 `class:<cls>`（若缺）并连 `covered_by`；
- front-matter 的 `oracle:` → 连 `verified_with`；
- 已经有 `covered_by` 的类，若 props.gap=true 则清掉标记。
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

import graph
import taxonomy

ROOT = Path(__file__).resolve().parent.parent
SKILLS = ROOT / "skills"


def parse_front_matter(text: str) -> dict:
    if not text.startswith("---"):
        return {}
    body = text.split("---", 2)[1]
    out: dict = {}
    for line in body.splitlines():
        if ":" not in line:
            continue
        k, _, v = line.partition(":")
        k, v = k.strip(), v.strip()
        if v.startswith("[") and v.endswith("]"):
            out[k] = [x.strip() for x in v[1:-1].split(",") if x.strip()]
        else:
            out[k] = v
    return out


def sync() -> dict:
    g = graph.Graph()
    created_nodes, created_edges = [], []
    for path in sorted(SKILLS.glob("*/SKILL.md")):
        fm = parse_front_matter(path.read_text(encoding="utf-8"))
        sid = f"skill:{fm.get('id', path.parent.name)}"
        g.add_node(sid, "skill", str(path.relative_to(ROOT)).replace("\\", "/"),
                   wstg=fm.get("wstg", []))
        created_nodes.append(sid)
        for cls in fm.get("classes", []):
            cid = taxonomy.class_node(cls)
            try:
                g.node(cid)
            except KeyError:
                g.add_node(cid, "class", taxonomy.label(cls))
                created_nodes.append(cid)
                concept = taxonomy.concept_node(cls)
                if concept:
                    try:
                        g.node(concept)
                    except KeyError:
                        g.add_node(concept, "concept", concept.split(":", 1)[1])
                        created_nodes.append(concept)
                    g.add_edge(cid, concept, "instance_of")
                    created_edges.append(f"{cid} -[instance_of]-> {concept}")
            g.add_edge(cid, sid, "covered_by")
            created_edges.append(f"{cid} -[covered_by]-> {sid}")
        for oid in fm.get("oracle", []):
            g.add_edge(sid, oid, "verified_with")
            created_edges.append(f"{sid} -[verified_with]-> {oid}")

    resolved = []
    for gap_node in g.flagged_gaps():
        if g.out_edges(gap_node["id"], "covered_by"):
            props = dict(gap_node["props"])
            props["gap"] = False
            g.add_node(gap_node["id"], "class", gap_node["label"], **props)
            resolved.append(gap_node["id"])

    return {"skills": len(list(SKILLS.glob("*/SKILL.md"))),
            "created_nodes": created_nodes, "created_edges": created_edges,
            "resolved_gaps": resolved, "graph": g.stats()}


def main(argv: list[str] | None = None) -> int:
    out = sync()
    print(f"skills={out['skills']} 边={len(out['created_edges'])} 缺口闭合={out['resolved_gaps']}")
    print("graph:", out["graph"]["total_nodes"], "nodes /", out["graph"]["total_edges"], "edges")
    return 0


if __name__ == "__main__":
    sys.exit(main())
