"""把复盘结果与已验证发现回灌到知识图谱。

用法：
  py tools/graph_sync.py <engagement>

做的事：
1. knowledge_gaps → 建缺失的 class 节点（props.gap=true）并连到概念节点；
2. regression_cases（verified）→ 建 finding 节点，连 class（instance_of）与 evidence（evidenced_by），
   让图谱积累"真实打出来过"的经验，而不是只有教科书概念。
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import graph
import findings
import taxonomy


def sync(eng: str) -> dict:
    base = Path(findings.ENGAGEMENTS) / eng
    actions_path = base / "actions.json"
    if not actions_path.exists():
        raise SystemExit(f"缺少 actions.json，先跑 review：py tools\\review.py {eng}")
    actions = json.loads(actions_path.read_text(encoding="utf-8"))
    g = graph.Graph()
    created_nodes, created_edges = [], []
    resolved: list[str] = []

    for gap in actions.get("knowledge_gaps", []):
        nid = taxonomy.class_node(gap)
        has_skill = bool(g.out_edges(nid, "covered_by"))
        try:
            existing = g.node(nid)
            props = dict(existing.get("props", {}))
        except KeyError:
            props = {}
        if has_skill and props.get("gap"):
            resolved.append(nid)
        if props.get("gap") != (not has_skill) or "source" not in props:
            props.update({"gap": not has_skill, "source": eng})
            g.add_node(nid, "class", taxonomy.label(gap), **props)
            created_nodes.append(nid)
        cid = taxonomy.concept_node(gap)
        if cid:
            try:
                g.node(cid)
            except KeyError:
                g.add_node(cid, "concept", cid.split(":", 1)[1])
                created_nodes.append(cid)
            g.add_edge(nid, cid, "instance_of")
            created_edges.append(f"{nid} -[instance_of]-> {cid}")

    for case in actions.get("regression_cases", []):
        rid = f"finding:{eng}:{case['finding_id']}"
        g.add_node(rid, "finding", f"{case.get('endpoint', '')} ({case.get('cls', '')})",
                   engagement=eng, endpoint=case.get("endpoint"), cls=case.get("cls"))
        cid = taxonomy.class_node(case.get("cls", ""))
        g.add_edge(rid, cid, "instance_of")
        created_edges.append(f"{rid} -[instance_of]-> {cid}")
        if case.get("evidence_id"):
            eid = f"evidence:{case['evidence_id']}"
            g.add_node(eid, "evidence", case["evidence_id"], engagement=eng)
            g.add_edge(rid, eid, "evidenced_by")
            created_edges.append(f"{rid} -[evidenced_by]-> {eid}")
        created_nodes.append(rid)

    # 缺口闭合：上一次标记过 gap、这次已补上 Skill 的类
    for gap_node in g.flagged_gaps():
        if g.out_edges(gap_node["id"], "covered_by"):
            props = dict(gap_node["props"])
            props["gap"] = False
            g.add_node(gap_node["id"], "class", gap_node["label"], **props)
            if gap_node["id"] not in resolved:
                resolved.append(gap_node["id"])

    return {"created_nodes": created_nodes, "created_edges": created_edges,
            "resolved_gaps": resolved, "graph": g.stats()}


def main(argv: list[str] | None = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="复盘结果 → 知识图谱")
    ap.add_argument("engagement")
    args = ap.parse_args(argv)
    out = sync(args.engagement)
    print(f"新增节点 {len(out['created_nodes'])} / 新增边 {len(out['created_edges'])}")
    for e in out["created_edges"]:
        print("  +", e)
    if out.get("resolved_gaps"):
        print("缺口闭合:", ", ".join(out["resolved_gaps"]))
    print("graph:", out["graph"]["total_nodes"], "nodes /", out["graph"]["total_edges"], "edges")
    return 0


if __name__ == "__main__":
    sys.exit(main())
