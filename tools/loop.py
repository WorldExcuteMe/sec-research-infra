"""研究闭环 CLI：scope → ASM → hypothesis → finding → oracle → evidence。

用法：
  py tools/loop.py demo                         # 离线跑通整条闭环
  py tools/loop.py new <eng>                    # 建 engagement + scope 模板
  py tools/loop.py hypothesize <eng>            # 从 ASM 生成假设
  py tools/loop.py candidate <eng> --hyp ID     # 假设 → candidate（必须给判据）
  py tools/loop.py verify <eng> <finding_id> --oracle <path>
  py tools/loop.py status <eng>                 # 计数 + 证据校验
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import asm
import asm_collect
import evidence
import findings
import graph_sync
import hypothesis
import oracle
import report as report_mod
import review as review_mod
import scope_engine

ROOT = Path(__file__).resolve().parent.parent
ENG = ROOT / "runs" / "_system" / "engagements"


def _eng_dir(eng: str) -> Path:
    p = ENG / eng
    p.mkdir(parents=True, exist_ok=True)
    return p


def cmd_new(eng: str) -> None:
    d = _eng_dir(eng)
    scope = d / "scope.json"
    if not scope.exists():
        scope.write_text(json.dumps({
            "engagement": eng, "default": "deny", "max_rps": 3,
            "allow": [{"host": "*.example.com", "path": "/*",
                       "methods": ["GET", "POST"], "rate": 3}],
            "deny": [],
        }, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"created {d} (scope.json 请按授权范围手工修改)")


def cmd_hypothesize(eng: str) -> None:
    surface = asm.Surface.load(eng)
    hs = hypothesis.generate(surface)
    out = _eng_dir(eng) / "hypotheses.json"
    out.write_text(json.dumps(hs, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"{len(hs)} 条假设 → {out}")
    for h in hs[:10]:
        print(f"  [{h['score']:>2}] {h['cls']:<10} {h['endpoint']}  skill={h['skill']}")


def cmd_candidate(eng: str, hyp_id: str, title: str, verdict: str) -> None:
    hs = json.loads((_eng_dir(eng) / "hypotheses.json").read_text(encoding="utf-8"))
    h = next((x for x in hs if x["id"] == hyp_id), None)
    if not h:
        raise SystemExit(f"假设 {hyp_id} 不存在")
    fid = findings.add(eng, title=title or h["assumption"], cls=h["cls"], target=h["target"],
                       endpoint=h["endpoint"], hypothesis_id=h["id"], severity="medium")
    findings.transition(eng, fid, "candidate", reason="假设转候选", verdict=verdict or h["verdict_rule"])
    print(f"finding #{fid} → candidate（判据：{verdict or h['verdict_rule']}）")


def cmd_verify(eng: str, finding_id: int, oracle_path: str) -> None:
    res = oracle.run(eng, finding_id, oracle_path)
    ev = res["evidence"]["ev_id"] if res["evidence"] else "-"
    print(f"oracle ok={res['ok']} evidence={ev} status={res['finding']['status']}")
    print(f"  detail: {res['detail']}")


def cmd_status(eng: str) -> None:
    st = findings.stats(eng)
    print(f"engagement={eng} findings={st or '{}'}")
    evdir = ENG / eng / "evidence"
    if evdir.exists():
        total = ok = 0
        for d in evdir.iterdir():
            if d.is_dir():
                total += 1
                ok += 1 if evidence.verify(eng, d.name) else 0
        print(f"evidence={total} verified={ok}")
    hy = ENG / eng / "hypotheses.json"
    if hy.exists():
        print(f"hypotheses={len(json.loads(hy.read_text(encoding='utf-8')))}")


def cmd_demo() -> None:
    eng = "demo"
    d = _eng_dir(eng)
    (d / "scope.json").write_text(json.dumps({
        "engagement": eng, "default": "deny", "max_rps": 5,
        "allow": [{"host": "*.demo.test", "path": "/*", "methods": ["GET", "POST"], "rate": 5}],
        "deny": [{"host": "admin.demo.test", "reason": "示例：敏感系统不在范围"}],
    }, ensure_ascii=False, indent=2), encoding="utf-8")

    surface = asm.Surface(eng)
    surface.add_asset("api.demo.test", tech=["nginx", "python"])
    surface.add_endpoint("api.demo.test", "GET", "/v1/users/1001", params=["id"], auth="none", status=200)
    surface.add_endpoint("api.demo.test", "POST", "/admin/roles", params=["username", "action"],
                         auth="user", status=401)
    surface.add_endpoint("api.demo.test", "GET", "/fetch", params=["url"], auth="user", status=200)
    surface.add_endpoint("api.demo.test", "POST", "/soap", params=["body"],
                         auth="none", status=200, content_type="application/xml")
    surface.add_endpoint("api.demo.test", "GET", "/search", params=["q"], auth="none",
                         status=200, reflected=True)
    surface.add_endpoint("api.demo.test", "GET", "/static/app.js", auth="none",
                         status=200, cacheable=True)
    surface.save()

    scope = scope_engine.ScopeEngine.load(eng)
    for ep in surface.query():
        dec = scope.check(f'https://{ep["host"]}{ep["path"]}', ep["method"])
        if not dec.allowed:
            print(f"  scope 拒绝: {ep['method']} {ep['path']} ({dec.reason})")
    print("scope: 全部端点通过授权判定")

    hs = hypothesis.generate(surface)
    (d / "hypotheses.json").write_text(json.dumps(hs, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"hypotheses: {len(hs)}")
    for h in hs:
        print(f"  [{h['score']:>2}] {h['cls']:<10} {h['endpoint']}")

    top = hs[0]
    fid = findings.add(eng, title=top["assumption"], cls=top["cls"], target=top["target"],
                       endpoint=top["endpoint"], hypothesis_id=top["id"], severity="high")
    findings.transition(eng, fid, "candidate", reason="demo", verdict=top["verdict_rule"])
    print(f"finding #{fid} candidate: {top['assumption']}")

    res = oracle.run(eng, fid, str(ROOT / "oracles" / "demo" / "verify_ok.py"))
    ev = res["evidence"]["ev_id"]
    print(f"oracle ok={res['ok']} evidence={ev} status={res['finding']['status']}")

    # 负样本：同一假设用失败 oracle 走 rejected，证明状态机与审计
    fid2 = findings.add(eng, title="负样本：" + top["assumption"], cls=top["cls"],
                        target=top["target"], endpoint=top["endpoint"], severity="low")
    findings.transition(eng, fid2, "candidate", reason="negative sample", verdict=top["verdict_rule"])
    res2 = oracle.run(eng, fid2, str(ROOT / "oracles" / "demo" / "verify_fail.py"))
    print(f"negative: ok={res2['ok']} status={res2['finding']['status']}")

    cmd_status(eng)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="研究闭环 CLI")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("demo")
    sp = sub.add_parser("new"); sp.add_argument("eng")
    sp = sub.add_parser("hypothesize"); sp.add_argument("eng")
    sp = sub.add_parser("candidate"); sp.add_argument("eng"); sp.add_argument("--hyp", required=True)
    sp.add_argument("--title", default=""); sp.add_argument("--verdict", default="")
    sp = sub.add_parser("verify"); sp.add_argument("eng"); sp.add_argument("fid", type=int)
    sp.add_argument("--oracle", required=True)
    sp = sub.add_parser("status"); sp.add_argument("eng")
    sp = sub.add_parser("collect"); sp.add_argument("eng"); sp.add_argument("recon_dir")
    sp = sub.add_parser("review"); sp.add_argument("eng")
    sp = sub.add_parser("sync"); sp.add_argument("eng")
    sp = sub.add_parser("report"); sp.add_argument("eng")
    sp.add_argument("--out-dir", default=None)
    args = ap.parse_args(argv)

    if args.cmd == "demo":
        cmd_demo()
    elif args.cmd == "new":
        cmd_new(args.eng)
    elif args.cmd == "hypothesize":
        cmd_hypothesize(args.eng)
    elif args.cmd == "candidate":
        cmd_candidate(args.eng, args.hyp, args.title, args.verdict)
    elif args.cmd == "verify":
        cmd_verify(args.eng, args.fid, args.oracle)
    elif args.cmd == "status":
        cmd_status(args.eng)
    elif args.cmd == "collect":
        stats = asm_collect.collect(args.eng, args.recon_dir)
        for k, v in stats.items():
            print(f"{k}: {v}")
    elif args.cmd == "review":
        r = review_mod.review(args.eng)
        print(f"verdict={r['verdict']}")
        for c in r["checks"]:
            print(f"  {c['id']:<4} {c['status']:<11} {c['title']}: {c['detail']}")
        return 1 if r["verdict"] == "fail" else 0
    elif args.cmd == "sync":
        out = graph_sync.sync(args.eng)
        print(f"新增节点 {len(out['created_nodes'])} / 新增边 {len(out['created_edges'])}")
        for e in out["created_edges"]:
            print("  +", e)
    elif args.cmd == "report":
        print(report_mod.build(args.eng, args.out_dir))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
