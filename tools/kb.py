"""知识库加载器：WSTG 检查项 + ASVS 要求。

契约：
- 每条 WSTG check 必须含 preconditions/request/verdict/false_positive，缺字段直接报错退出。
- 只读，不写；全量导入由 kb_import.py 负责（从 OWASP 官方仓库解析 Markdown）。
"""
from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
KB = ROOT / "knowledge"
SKILLS = ROOT / "skills"
REQUIRED = ("id", "title", "preconditions", "request", "verdict", "false_positive")


def _load(name: str) -> dict:
    path = KB / name
    if not path.exists():
        raise SystemExit(f"知识库缺失: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def wstg() -> dict:
    data = _load("wstg_seed.json")
    for domain in data["domains"]:
        for check in domain["checks"]:
            missing = [k for k in REQUIRED if not check.get(k)]
            if missing:
                raise SystemExit(f"WSTG 检查项 {check.get('id')} 缺字段: {missing}")
            check["domain"] = domain["id"]
            check["domain_name"] = domain["name"]
    return data


def checks(domain: str | None = None) -> list[dict]:
    out = []
    for d in wstg()["domains"]:
        if domain and d["id"] != domain:
            continue
        out.extend(d["checks"])
    return out


def check(check_id: str) -> dict:
    for c in checks():
        if c["id"] == check_id:
            return c
    raise KeyError(check_id)


def asvs(level: int | None = 2) -> list[dict]:
    """种子 + 导入的 ASVS 合并；同 id 以导入内容为准。"""
    merged: dict[str, dict] = {}
    extra = KB / "asvs_extra.json"
    if extra.exists():
        for ch in json.loads(extra.read_text(encoding="utf-8")).get("chapters", []):
            for req in ch["requirements"]:
                merged[req["id"]] = {**req, "chapter": ch["id"], "chapter_name": ch["name"]}
    for ch in _load("asvs_seed.json")["chapters"]:
        for req in ch["requirements"]:
            merged.setdefault(req["id"], {**req, "chapter": ch["id"], "chapter_name": ch["name"]})
    out = [r for r in merged.values() if level is None or r["level"] == level]
    return sorted(out, key=lambda r: [int(x) if x.isdigit() else x for x in r["id"].strip("V").split(".")])


def imported() -> list[dict]:
    """kb_import 产出的 stub（只有 id/title/domain，没有判据）。"""
    path = KB / "wstg_extra.json"
    if not path.exists():
        return []
    return json.loads(path.read_text(encoding="utf-8")).get("checks", [])


def skill_wstg() -> set[str]:
    """扫描 skills/*/SKILL.md 的 front-matter，收集已覆盖的 WSTG 编号。"""
    out: set[str] = set()
    for p in SKILLS.glob("*/SKILL.md"):
        head = p.read_text(encoding="utf-8").split("---")[1] if "---" in p.read_text(encoding="utf-8") else ""
        out |= set(re.findall(r"WSTG-[A-Z]{4}-\d{2}", head))
    return out


def coverage(skill_wstg: set[str]) -> dict:
    """覆盖矩阵：多少检查项有 Skill、多少是缺口、导入的 stub 有多少。"""
    seeded = checks()
    gaps = [c["id"] for c in seeded if c["id"] not in skill_wstg]
    return {"seeded": len(seeded),
            "with_skill": len(seeded) - len(gaps),
            "gaps": gaps,
            "stubs": len(imported())}


def gaps(skill_wstg: set[str]) -> list[dict]:
    """WSTG 中没有任何 Skill 覆盖的检查项 —— 这是训练/开发清单。"""
    return [c for c in checks() if c["id"] not in skill_wstg]


if __name__ == "__main__":
    d = wstg()
    print(f"WSTG {d['version']}: {len(d['domains'])} 域 / {len(checks())} 检查项")
    for dom in d["domains"]:
        print(f"  {dom['id']:<6} {dom['name']:<32} {len(dom['checks'])}")
    print(f"ASVS {len(asvs())} 条 L2 要求")
