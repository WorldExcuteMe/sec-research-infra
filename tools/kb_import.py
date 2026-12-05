"""WSTG / ASVS 全量导入器（离线）。

OWASP 原文是 Markdown 仓库，字段（前置条件/请求/判据）不能可靠自动抽取，所以分两层：
- `--wstg-dir`：扫描本地 clone 的 *.md，抽出 `WSTG-XXX-NN` 编号与标题，产出 **stub**（status=stub）；
- stub 进入 `knowledge/wstg_extra.json`，`kb.imported()` 可读；**stub 不会进入 hypothesis 引擎**
  （因为没有判据），但会出现在覆盖缺口中，逼着补全。

用法：
  git clone --depth 1 https://github.com/OWASP/wstg.git
  py tools/kb_import.py --wstg-dir wstg/document

  # 也可以用现成 JSON 合并
  py tools/kb_import.py --from-json extra.json
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
KB = ROOT / "knowledge"
SEED = KB / "wstg_seed.json"
OUT = KB / "wstg_extra.json"
ASVS_OUT = KB / "asvs_extra.json"
ASVS_SEED = KB / "asvs_seed.json"

ID_RE = re.compile(r"\b(WSTG-[A-Z]{4}-\d{2})\b")
HEAD_RE = re.compile(r"^#{1,4}\s+(.+)$")


def parse_dir(path: Path) -> list[dict]:
    found: dict[str, dict] = {}
    for md in sorted(path.rglob("*.md")):
        current_title = ""
        for line in md.read_text(encoding="utf-8", errors="replace").splitlines():
            head = HEAD_RE.match(line.strip())
            if head:
                current_title = head.group(1).strip()
            for m in ID_RE.finditer(line):
                cid = m.group(1)
                if cid in found:
                    continue
                title = current_title or line.strip()[:80]
                found[cid] = {"id": cid, "title": title[:120], "domain": cid.split("-")[1],
                              "status": "stub", "source": str(md.relative_to(path))}
    return sorted(found.values(), key=lambda x: x["id"])


def merge(items: list[dict], out: Path = OUT) -> dict:
    seed_ids = {c["id"] for d in json.loads(SEED.read_text(encoding="utf-8"))["domains"]
                for c in d["checks"]}
    existing = []
    if out.exists():
        existing = json.loads(out.read_text(encoding="utf-8")).get("checks", [])
    have = {c["id"] for c in existing} | seed_ids
    added = [i for i in items if i["id"] not in have]
    merged = existing + added
    out.write_text(json.dumps({"version": "imported", "checks": merged},
                              ensure_ascii=False, indent=2), encoding="utf-8")
    return {"parsed": len(items), "added": len(added), "total_extra": len(merged),
            "out": str(out)}


def import_asvs(path: Path) -> dict:
    """ASVS 4.0 JSON → 统一 chapters 结构。

    兼容两种 schema：
    - 嵌套：{"Requirements":[{Shortcode,Name,Items:[{Shortcode,Name,Items:[{Shortcode,Description,L1/L2}]}]}]}
    - 扁平：[{chapter_id,chapter_name,section_name,req_id,req_description,level1,level2}]
    """
    raw = json.loads(path.read_text(encoding="utf-8"))
    chapters: list[dict] = []

    if isinstance(raw, dict) and "Requirements" in raw:
        for ch in raw["Requirements"]:
            reqs = []
            for sec in ch.get("Items", []):
                for it in sec.get("Items", []):
                    lvl = 1 if it.get("L1", {}).get("Required") else (
                        2 if it.get("L2", {}).get("Required") else 3)
                    reqs.append({"id": it.get("Shortcode", ""), "level": lvl,
                                 "text": (it.get("Description") or "").strip()[:400],
                                 "section": sec.get("Name", "")})
            chapters.append({"id": ch.get("Shortcode", ""), "name": ch.get("Name", ""),
                             "requirements": reqs})
    else:
        reqs = raw.get("requirements", raw) if isinstance(raw, dict) else raw
        grouped: dict[str, dict] = {}
        for r in reqs:
            cid = str(r.get("chapter_id", "")).zfill(2)
            key = r.get("chapter_name") or cid
            ch = grouped.setdefault(key, {"id": f"V{int(cid)}" if cid.isdigit() else cid,
                                          "name": key, "requirements": []})
            lvl = 1 if r.get("level1") else (2 if r.get("level2") else 3)
            ch["requirements"].append({"id": r.get("req_id", ""), "level": lvl,
                                       "text": (r.get("req_description") or "").strip()[:400],
                                       "section": r.get("section_name", "")})
        chapters = list(grouped.values())

    out = {"version": "asvs-imported", "source": path.name,
           "chapters": sorted(chapters, key=lambda c: c["id"])}
    ASVS_OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    total = sum(len(c["requirements"]) for c in out["chapters"])
    return {"chapters": len(out["chapters"]), "requirements": total, "out": str(ASVS_OUT)}


def main(argv: list[str] | None = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="WSTG 导入（离线）")
    ap.add_argument("--wstg-dir")
    ap.add_argument("--from-json")
    ap.add_argument("--asvs-json")
    args = ap.parse_args(argv)
    if args.wstg_dir:
        items = parse_dir(Path(args.wstg_dir))
        print(json.dumps(merge(items), ensure_ascii=False))
    elif args.asvs_json:
        print(json.dumps(import_asvs(Path(args.asvs_json)), ensure_ascii=False))
    elif args.from_json:
        items = json.loads(Path(args.from_json).read_text(encoding="utf-8"))
        if isinstance(items, dict):
            items = items.get("checks", [])
        print(json.dumps(merge(items), ensure_ascii=False))
    else:
        print("需要 --wstg-dir 或 --from-json")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
