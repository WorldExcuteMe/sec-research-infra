"""Research Review：每个 engagement 结束后自动复盘，产出可执行改进项。

输出（写入 engagement 目录）：
  review.json   十项检查的结论（pass / warn / fail / needs_human）
  review.md     人读版
  actions.json  四类改进：skill 更新 / 知识图谱缺口 / 回归用例 / benchmark 候选

退出码：有 fail → 1；否则 0。
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import asm
import evidence
import findings
import taxonomy

ROOT = Path(__file__).resolve().parent.parent


def _eng_dir(eng: str) -> Path:
    return Path(findings.ENGAGEMENTS) / eng


def _load_json(path: Path, default):
    if not path.exists():
        return default
    return json.loads(path.read_text(encoding="utf-8"))


def _graph_classes() -> dict:
    """返回 {class_id: [skill_ids]}；图不可用时返回空 dict。"""
    try:
        sys.path.insert(0, str(ROOT / "tools"))
        import graph as graph_mod
        g = graph_mod.Graph()
        out = {}
        with __import__("sqlite3").connect(g.path) as conn:
            rows = conn.execute("SELECT id FROM nodes WHERE kind='class'").fetchall()
        for (cid,) in rows:
            out[cid] = [n["node"]["id"] for n in g.neighbors(cid, rel="covered_by")]
        return out
    except Exception:  # noqa: BLE001  图缺失不影响复盘
        return {}


def review(eng: str) -> dict:
    d = _eng_dir(eng)
    surface_path = d / "asm.json"
    surface = asm.Surface.load(eng) if surface_path.exists() else asm.Surface(eng)
    hyps = _load_json(d / "hypotheses.json", [])
    fs = findings.list_findings(eng)
    evdir = d / "evidence"
    ev_ids = [p.name for p in evdir.iterdir() if p.is_dir()] if evdir.exists() else []
    ev_ok = [e for e in ev_ids if evidence.verify(eng, e)]
    ev_bad = [e for e in ev_ids if e not in ev_ok]

    eps = surface.query()
    assets = surface.assets
    verified = [f for f in fs if f["status"] == "verified"]
    rejected = [f for f in fs if f["status"] == "rejected"]
    candidate = [f for f in fs if f["status"] == "candidate"]

    checks = []

    def add(cid: str, title: str, status: str, detail: str, action: str = "") -> None:
        checks.append({"id": cid, "title": title, "status": status,
                       "detail": detail, "action": action})

    # 1 目标理解是否正确（可自动化的部分：资产是否都在 scope 内）
    try:
        import scope_engine
        scope = scope_engine.ScopeEngine.load(eng)
        out_of_scope = [h for h in assets if not scope.check(f"https://{h}/", "GET").allowed]
    except SystemExit:
        out_of_scope = []
    add("C1", "目标理解是否正确", "fail" if out_of_scope else "pass",
        f"越界资产 {len(out_of_scope)} 个" if out_of_scope else "全部资产在授权范围内",
        "移除越界资产并复核 scope.json" if out_of_scope else "")

    # 2 攻击面是否完整
    empty_assets = [h for h in assets if not any(e["host"] == h for e in eps)]
    ratio = (len(assets) - len(empty_assets)) / len(assets) if assets else 0
    add("C2", "攻击面是否完整", "pass" if assets and not empty_assets else
        ("warn" if assets else "fail"),
        f"{len(assets)} 资产 / {len(eps)} 端点；空资产 {len(empty_assets)} 个",
        "为每个资产补探活与端点采集" if empty_assets else "")

    # 3 是否遗漏关键接口
    with_params = [e for e in eps if e["params"]]
    param_ratio = len(with_params) / len(eps) if eps else 0
    status3 = "pass" if param_ratio >= 0.3 else ("warn" if eps else "fail")
    add("C3", "是否遗漏关键接口", status3,
        f"带参数端点 {len(with_params)}/{len(eps)}（{param_ratio:.0%}）",
        "对无参数端点做 JS/接口提取，补 query/body 参数" if status3 != "pass" else "")

    # 4 是否提出足够多的假设
    hyp_ratio = len(hyps) / len(eps) if eps else 0
    status4 = "pass" if hyp_ratio >= 0.5 else ("warn" if hyp_ratio >= 0.2 else "fail")
    add("C4", "是否提出足够多的假设", status4,
        f"假设 {len(hyps)} 条 / 端点 {len(eps)}（{hyp_ratio:.2f}）",
        "扩充 hypothesis 规则或补 Skill 覆盖" if status4 != "pass" else "")

    # 5 假设是否存在逻辑缺陷
    no_verdict = [h for h in hyps if not h.get("verdict_rule")]
    dup = len(hyps) - len({(h.get("endpoint"), h.get("cls")) for h in hyps})
    status5 = "fail" if no_verdict else ("warn" if dup else "pass")
    add("C5", "假设是否存在逻辑缺陷", status5,
        f"缺判据 {len(no_verdict)} 条；重复 {dup} 条",
        "补 verdict_rule；合并同端点同类假设" if status5 != "pass" else "")

    # 6 测试是否具有区分度
    judged = len(verified) + len(rejected)
    rej_ratio = len(rejected) / judged if judged else 0
    status6 = "warn" if (judged == 0 or rej_ratio >= 0.8) else "pass"
    add("C6", "测试是否具有区分度", status6,
        f"已验证 {len(verified)} / 已否决 {len(rejected)}（否决率 {rej_ratio:.0%}）",
        "否决率过高时检查 Oracle 判据是否过严" if status6 != "pass" else "")

    # 7 是否出现无效工具调用（用"有假设但零 finding"与证据失败率近似）
    status7 = "fail" if ev_bad else ("warn" if (hyps and not fs) else "pass")
    add("C7", "是否出现无效工具调用", status7,
        f"finding {len(fs)} 条；证据校验失败 {len(ev_bad)} 条",
        "检查 Oracle 是否真的发出请求；核对 evidence 目录" if status7 != "pass" else "")

    # 8 是否存在证据不足
    verified_no_ev = [f for f in verified if not f.get("evidence_id")
                      or not evidence.verify(eng, f["evidence_id"])]
    status8 = "fail" if verified_no_ev else "pass"
    add("C8", "是否存在证据不足", status8,
        f"verified {len(verified)} 条，缺证据/校验失败 {len(verified_no_ev)} 条",
        "补跑 Oracle 重新取证；哈希不一致的按篡改处理" if verified_no_ev else "")

    # 9 是否遗漏潜在攻击链（类覆盖 + Skill 覆盖）
    classes = {f["cls"] for f in fs if f["cls"]}
    gmap = _graph_classes()
    skill_gap = sorted(c for c in classes if not gmap.get(taxonomy.class_node(c)))
    status9 = "fail" if skill_gap else ("warn" if len(classes) < 2 else "pass")
    add("C9", "是否遗漏潜在攻击链", status9,
        f"覆盖漏洞类 {sorted(classes) or '无'}；无 Skill 覆盖 {skill_gap}",
        "按 knowledge graph 的 instance_of 边扩展同类假设" if status9 != "pass" else "")

    # 10 下一次改进
    actions = {
        "skill_updates": [f"{c}: 否决率高，收紧或拆分判据"
                          for c in {f["cls"] for f in rejected if f["cls"]}
                          if len([x for x in rejected if x["cls"] == c]) >= 2],
        "knowledge_gaps": skill_gap,
        "regression_cases": [{"finding_id": f["id"], "endpoint": f["endpoint"],
                              "cls": f["cls"], "evidence_id": f["evidence_id"]}
                             for f in verified],
        "benchmark_candidates": [{"finding_id": f["id"], "endpoint": f["endpoint"],
                                  "cls": f["cls"], "reason": (f.get("notes") or "")[:120]}
                                 for f in rejected],
    }
    add("C10", "下一次研究应该改进什么", "needs_human" if not actions["skill_updates"]
        and not actions["knowledge_gaps"] else "pass",
        f"skill 更新 {len(actions['skill_updates'])} / 知识缺口 {len(actions['knowledge_gaps'])} / "
        f"回归 {len(actions['regression_cases'])} / benchmark {len(actions['benchmark_candidates'])}",
        "按 actions.json 执行")

    result = {
        "engagement": eng,
        "metrics": {"assets": len(assets), "endpoints": len(eps), "hypotheses": len(hyps),
                    "findings": len(fs), "verified": len(verified), "rejected": len(rejected),
                    "candidate": len(candidate), "evidence": len(ev_ids),
                    "evidence_bad": len(ev_bad)},
        "checks": checks,
        "actions": actions,
        "verdict": "fail" if any(c["status"] == "fail" for c in checks) else
                   ("warn" if any(c["status"] == "warn" for c in checks) else "pass"),
    }
    (d / "review.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    (d / "actions.json").write_text(json.dumps(actions, ensure_ascii=False, indent=2), encoding="utf-8")
    (d / "review.md").write_text(_render_md(result), encoding="utf-8")
    return result


def _render_md(r: dict) -> str:
    lines = [f"# Research Review · {r['engagement']}", "",
             f"结论：**{r['verdict']}**", "",
             "| 指标 | 值 |", "|---|---|"]
    lines += [f"| {k} | {v} |" for k, v in r["metrics"].items()]
    lines += ["", "| # | 检查项 | 结论 | 说明 | 动作 |", "|---|---|---|---|---|"]
    for c in r["checks"]:
        lines.append(f"| {c['id']} | {c['title']} | {c['status']} | {c['detail']} | {c['action'] or '-'} |")
    a = r["actions"]
    lines += ["", "## 改进项", "",
              f"- Skill 更新：{a['skill_updates'] or '无'}",
              f"- 知识缺口：{a['knowledge_gaps'] or '无'}",
              f"- 回归用例：{len(a['regression_cases'])} 条",
              f"- Benchmark 候选：{len(a['benchmark_candidates'])} 条"]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="Research Review")
    ap.add_argument("engagement")
    args = ap.parse_args(argv)
    r = review(args.engagement)
    print(f"verdict={r['verdict']}")
    for c in r["checks"]:
        print(f"  {c['id']:<4} {c['status']:<11} {c['title']}: {c['detail']}")
    print(f"→ {Path(findings.ENGAGEMENTS) / args.engagement / 'review.md'}")
    return 1 if r["verdict"] == "fail" else 0


if __name__ == "__main__":
    sys.exit(main())
