#!/usr/bin/env python3
"""Antigravity Stop hook: V6 Anti-Satisficing Completion Gate (stdlib only).

Blocks premature stopping ONLY when:
  1. terminationReason == "NO_TOOL_CALL"
  2. backlog/active-audit.json exists and has status == "in_progress"
  3. manifest.json has undispositioned PENDING slices OR ledger.json has
     candidates missing cold falsification (EV-pruned dropped_low_ev /
     out_of_policy verdicts pass legally) or confirmed without shadowing probe
  4. forced continuation count < max_forced_continuations (default 8)

Always exits 0 with valid strict protojson on stdout.
"""

from __future__ import annotations

import json
import pathlib
import sys
from typing import Any

VALID_VERDICTS = {"confirmed", "falsified", "inconclusive", "dropped_low_ev", "out_of_policy"}


def emit(obj: dict[str, Any]) -> int:
    sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
    sys.stdout.flush()
    return 0


def resolve_root(payload: dict[str, Any]) -> pathlib.Path:
    ws = payload.get("workspacePaths")
    if isinstance(ws, list) and ws:
        p = pathlib.Path(ws[0])
        if p.is_dir():
            return p
    cwd = payload.get("cwd")
    if isinstance(cwd, str) and cwd:
        p = pathlib.Path(cwd)
        if p.is_dir():
            return p
    return pathlib.Path(__file__).resolve().parents[2]


def state_file_for(payload: dict[str, Any], root: pathlib.Path) -> pathlib.Path:
    art = payload.get("artifactDirectoryPath")
    if isinstance(art, str) and art.strip():
        return pathlib.Path(art) / "scratch" / ".v5_stop_hook_state.json"
    return root / "backlog" / ".stop-hook-state.json"


def load_json(path: pathlib.Path) -> dict[str, Any] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def main() -> int:
    try:
        raw = sys.stdin.read()
        payload = json.loads(raw) if raw.strip() else {}
        if not isinstance(payload, dict):
            return emit({})
    except Exception:
        return emit({})

    if payload.get("terminationReason") != "NO_TOOL_CALL":
        return emit({})

    root = resolve_root(payload)
    active_path = root / "backlog" / "active-audit.json"
    if not active_path.is_file():
        return emit({})
    active = load_json(active_path)
    if not active or active.get("status") != "in_progress":
        return emit({})

    manifest_rel = active.get("manifest_path")
    ledger_rel = active.get("ledger_path")
    if not isinstance(manifest_rel, str) or not isinstance(ledger_rel, str):
        return emit({})
    manifest_path = pathlib.Path(manifest_rel) if pathlib.Path(manifest_rel).is_absolute() else (root / manifest_rel)
    ledger_path = pathlib.Path(ledger_rel) if pathlib.Path(ledger_rel).is_absolute() else (root / ledger_rel)
    manifest = load_json(manifest_path)
    ledger = load_json(ledger_path)
    if not manifest or not ledger:
        return emit({})

    ledger_slices = ledger.get("slices") if isinstance(ledger.get("slices"), dict) else {}
    pending_slices: list[str] = []
    for s in manifest.get("slices") or []:
        if not isinstance(s, dict):
            continue
        sid = str(s.get("slice_id", ""))
        if not sid:
            continue
        entry = ledger_slices.get(sid)
        files = s.get("files") or []
        if not isinstance(entry, dict) or entry.get("status") != "DONE":
            pending_slices.append(sid)
        elif files and not entry.get("items"):
            pending_slices.append(f"{sid}(empty-ledger)")

    unverified_vulns: list[str] = []
    for idx, c in enumerate(ledger.get("candidates") or [], start=1):
        if not isinstance(c, dict):
            continue
        cid = str(c.get("id") or f"cand-{idx}")
        verdict = str(c.get("cold_falsification_status") or "").strip().lower()
        if verdict not in VALID_VERDICTS:
            unverified_vulns.append(f"{cid}(needs-falsification)")
        elif verdict == "confirmed" and not c.get("shadowing_probe_done"):
            unverified_vulns.append(f"{cid}(needs-shadowing-probe)")

    if not pending_slices and not unverified_vulns:
        return emit({})

    max_forced = int(active.get("max_forced_continuations", 8) or 8)
    conv_key = str(payload.get("conversationId") or "default") + "::" + str(active.get("case") or "")
    sf = state_file_for(payload, root)
    state = load_json(sf) or {}
    count = int(state.get(conv_key, 0) or 0)
    if count >= max_forced:
        return emit({})

    state[conv_key] = count + 1
    try:
        sf.parent.mkdir(parents=True, exist_ok=True)
        sf.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    except Exception:
        pass

    parts = []
    if pending_slices:
        preview = ", ".join(pending_slices[:5])
        more = f" (+{len(pending_slices) - 5} more)" if len(pending_slices) > 5 else ""
        parts.append(f"{len(pending_slices)} pending slice(s): {preview}{more}")
    if unverified_vulns:
        preview = ", ".join(unverified_vulns[:5])
        more = f" (+{len(unverified_vulns) - 5} more)" if len(unverified_vulns) > 5 else ""
        parts.append(f"{len(unverified_vulns)} unverified candidate(s): {preview}{more}")

    reason = (
        f"[V6 Anti-Satisficing Gate {count + 1}/{max_forced}] Active audit '{active.get('case', '')}' is incomplete: "
        + "; ".join(parts)
        + ". Continue auditing/verifying and update ledger.json (or set backlog/active-audit.json status to 'paused'/'completed' if intentionally stopping)."
    )
    return emit({"decision": "continue", "reason": reason})


if __name__ == "__main__":
    raise SystemExit(main())
