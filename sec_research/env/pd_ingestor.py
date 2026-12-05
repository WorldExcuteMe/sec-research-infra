"""ProjectDiscovery JSON & HAR/OpenAPI Attack Surface Ingestor (§12 & §10.4).

Strictly enforces Scope Guard on every host/URL. Nuclei hits are staged as 'candidate'
findings (never directly 'verified') and require Independent Validator verification.
"""
from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from sec_research.engine.research_engine import ResearchEngine


def ingest_pd_jsonl(engine: ResearchEngine, project_id: str, jsonl_path: str | Path, tool_name: str) -> dict:
    """Ingest JSONL output from subfinder, httpx, katana, or nuclei into ASM / candidate findings."""
    p = Path(jsonl_path)
    if not p.exists():
        raise FileNotFoundError(f"PD JSONL file not found: {p}")
    assets: list[dict] = []
    endpoints: list[dict] = []
    staged_candidates = 0

    for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue

        if tool_name == "subfinder":
            host = rec.get("host") or rec.get("domain") or ""
            if host:
                assets.append({"host": host, "scheme": "https", "source": "pd:subfinder"})
        elif tool_name == "httpx":
            url = rec.get("url") or ""
            if "://" not in url:
                continue
            u = urlsplit(url)
            tech = rec.get("tech") or rec.get("technologies") or []
            assets.append({"host": u.hostname or "", "scheme": u.scheme, "port": u.port, "tech": tech, "source": "pd:httpx"})
            endpoints.append({
                "host": u.hostname or "", "scheme": u.scheme, "port": u.port,
                "method": "GET", "path": u.path or "/",
                "params": sorted(parse_qs(u.query).keys()),
                "status": rec.get("status_code") or rec.get("status-code"),
                "source": "pd:httpx",
            })
        elif tool_name == "katana":
            req = rec.get("request") or {}
            url = req.get("endpoint") or rec.get("url") or ""
            method = (req.get("method") or "GET").upper()
            if "://" not in url:
                continue
            u = urlsplit(url)
            endpoints.append({
                "host": u.hostname or "", "scheme": u.scheme, "port": u.port,
                "method": method, "path": u.path or "/",
                "params": sorted(parse_qs(u.query).keys()),
                "source": "pd:katana",
            })
        elif tool_name == "nuclei":
            # Nuclei hits ONLY enter as candidate findings, NEVER verified!
            matched = rec.get("matched-at") or rec.get("host") or ""
            tid = rec.get("template-id") or "nuclei-hit"
            info = rec.get("info") or {}
            if matched and engine.get_scope_gateway(project_id).check(matched, "GET").allowed:
                u = urlsplit(matched if "://" in matched else f"https://{matched}")
                f = engine.create_finding(
                    project_id=project_id,
                    title=f"[Nuclei Candidate] {info.get('name', tid)}",
                    cls=tid,
                    target=u.hostname or matched,
                    endpoint=f"GET {u.path or '/'}",
                    severity=(info.get("severity") or "medium").lower(),
                )
                engine.transition_finding(
                    f["finding_id"], "candidate", actor="pd_ingestor",
                    reason=f"Staged from nuclei template {tid}; awaiting independent validation",
                    verdict=f"Independent verification required for nuclei template {tid}",
                )
                staged_candidates += 1

    asm_res = engine.update_attack_surface(project_id, assets=assets, endpoints=endpoints)
    return {**asm_res, "tool": tool_name, "nuclei_candidates_staged": staged_candidates}
