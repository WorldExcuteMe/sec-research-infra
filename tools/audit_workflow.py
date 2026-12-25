"""LEGACY SINGLE-AGENT FALLBACK ONLY — DO NOT MIX WITH `/swarm`.

WARNING: Lean V6 uses `/swarm` + `tools/ev_gate.py` (see `.agents/skills/deep-audit-v6/SKILL.md`).
This script (`tools/audit_workflow.py`) is retained solely as a legacy `run_workflow`
single-agent fallback and MUST NEVER be invoked alongside `/swarm` on the same case.

---
Lean V5 Dual-Track Anti-Satisficing Workflow for Antigravity run_workflow.

Runs inside Antigravity's `run_workflow` Python runtime:
  run_workflow(
      ScriptPath="<workspace>/tools/audit_workflow.py",
      Description="Legacy V5 fallback audit on <slug>",
      Args={
          "case_dir": "verify/cases/<slug>",
          "batch_size": 3,
          "p1_model": "flash",
          "max_seconds": 10800,
          "max_agents": 24,
          "run_wave2": True,
          "run_wave3": True,
      },
  )

Resumable across batch boundaries: completed slices stay DONE in audit/ledger.json.
"""

import datetime as dt
import json
import pathlib
import time

root = pathlib.Path(WORKSPACES[0]) if WORKSPACES else pathlib.Path.cwd()
case_dir_raw = args.get("case_dir")
if not case_dir_raw:
    raise ValueError("args.case_dir is required (e.g. 'verify/cases/<slug>')")
case_dir = pathlib.Path(case_dir_raw)
if not case_dir.is_absolute():
    case_dir = root / case_dir

audit_dir = case_dir / "audit"
manifest_path = audit_dir / "manifest.json"
ledger_path = audit_dir / "ledger.json"
primitives_path = audit_dir / "primitives.jsonl"
hardened_path = audit_dir / "hardened_assumptions.md"
invariant_path = audit_dir / "invariant_pack.md"
exclusion_path = audit_dir / "collision_exclusions.json"
radars_path = audit_dir / "wave0_radars.md"
metrics_path = audit_dir / "metrics.json"

batch_size = max(1, int(args.get("batch_size", 3)))
p1_model = str(args.get("p1_model", "flash"))
max_seconds = int(args.get("max_seconds", 10800))
max_agents = int(args.get("max_agents", 24))
max_tokens = args.get("max_tokens")
run_wave2 = bool(args.get("run_wave2", True))
run_wave3 = bool(args.get("run_wave3", True))
only_priority = args.get("only_priority")

t_start = time.monotonic()


def utc_now():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def read_text(p, default=""):
    try:
        return p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return default


def read_json(p, default=None):
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return default if default is not None else {}


def save_json(p, data):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


manifest = read_json(manifest_path)
if not manifest or not manifest.get("slices"):
    raise RuntimeError(f"Missing or empty manifest: {manifest_path}. Run tools/wave0_slice.py first.")

ledger = read_json(ledger_path, {"schema_version": "v5.0", "slices": {}, "candidates": []})
exclusions = read_json(exclusion_path, {})
radars_excerpt = read_text(radars_path)[:6000]
src_path = manifest.get("source_path", str(case_dir / "src"))

SLICE_SCHEMA = {
    "type": "object",
    "required": [
        "slice_id",
        "summary",
        "disposition_ledger",
        "candidates",
        "primitives",
        "shadowing_probes",
        "hardened_assumptions",
    ],
    "properties": {
        "slice_id": {"type": "string"},
        "summary": {"type": "string"},
        "disposition_ledger": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["target", "status", "evidence"],
                "properties": {
                    "target": {"type": "string"},
                    "status": {"type": "string", "enum": ["VULN", "HARDENED", "OUT-OF-SCOPE"]},
                    "evidence": {"type": "string"},
                },
            },
        },
        "candidates": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["id", "title", "severity_guess", "location", "failure_class", "hypothesis"],
                "properties": {
                    "id": {"type": "string"},
                    "title": {"type": "string"},
                    "severity_guess": {"type": "string"},
                    "location": {"type": "string"},
                    "failure_class": {"type": "string"},
                    "hypothesis": {"type": "string"},
                    "shadowing_probe": {"type": "string"},
                },
            },
        },
        "primitives": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["id", "location", "kind", "effect", "precondition"],
                "properties": {
                    "id": {"type": "string"},
                    "location": {"type": "string"},
                    "kind": {"type": "string"},
                    "effect": {"type": "string"},
                    "precondition": {"type": "string"},
                },
            },
        },
        "shadowing_probes": {"type": "array", "items": {"type": "string"}},
        "hardened_assumptions": {"type": "array", "items": {"type": "string"}},
    },
}

WAVE2_SCHEMA = {
    "type": "object",
    "required": ["chains_found", "verified_candidates", "needs_wave3", "wave3_reason"],
    "properties": {
        "chains_found": {"type": "array", "items": {"type": "string"}},
        "verified_candidates": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["id", "cold_falsification_status", "shadowing_probe_done", "collision_status", "release_check", "evidence"],
                "properties": {
                    "id": {"type": "string"},
                    "cold_falsification_status": {"type": "string", "enum": ["confirmed", "falsified", "inconclusive"]},
                    "shadowing_probe_done": {"type": "boolean"},
                    "collision_status": {"type": "string"},
                    "release_check": {"type": "string"},
                    "evidence": {"type": "string"},
                },
            },
        },
        "needs_wave3": {"type": "boolean"},
        "wave3_reason": {"type": "string"},
    },
}


async def run_audit(scope):
    # Phase 0.5: Shared Project Invariant Pack (compact 15-25 lines)
    inv_text = read_text(invariant_path)
    if "TODO: Wave 0.5" in inv_text or not inv_text.strip():
        phase("Wave 0.5: Shared Invariant Pack")
        inv_prompt = (
            f"Analyze the repository at {src_path} and write a compact 15-25 line Shared Project Invariant Pack "
            f"into {invariant_path}. Focus on: roles/RBAC hierarchy, tenant/org isolation keys, core state-machine "
            f"invariants, ownership/provenance/cache contracts, and latest Final release boundary.\n\n"
            f"Wave-0 radar summary:\n{radars_excerpt}\n\n"
            f"Temperature/collision context:\n{json.dumps(exclusions, ensure_ascii=False)[:1500]}\n\n"
            f"Return the exact 15-25 line markdown text via finish."
        )
        inv_text = await agent(inv_prompt, schema={"type": "string"}, role="Invariant Pack Builder", model="inherit")
        invariant_path.write_text(inv_text.strip() + "\n", encoding="utf-8")
        log("Saved Shared Invariant Pack.")

    # Phase 1: Wave 1 — Tiered Parallel Bounded-Slice Explorers
    phase("Wave 1: Bounded-Slice Explorers")
    all_slices = manifest.get("slices", [])
    pending = []
    for s in all_slices:
        sid = s["slice_id"]
        if only_priority and s.get("priority") != only_priority:
            continue
        cur = ledger.get("slices", {}).get(sid, {})
        if cur.get("status") != "DONE":
            pending.append(s)

    pending.sort(key=lambda s: (0 if s.get("priority") == "P0" else 1, -int(s.get("risk_score", 0))))
    log(f"Pending slices: {len(pending)} / {len(all_slices)} (mode={manifest.get('mode')})")

    def make_explorer_prompt(s, lens_label="standard"):
        files_text = "\n".join(f"- {fp}" for fp in s.get("files", []))
        hardened_text = read_text(hardened_path)[-2500:]
        exc_items = exclusions.get("recent_security_items", [])[:10]
        lens_hint = {
            "sink_backward": "ORTHOGONAL LENS: Start from terminal authority sinks and trace backward k>=2 hops for confused-deputy/provenance-loss paths.",
            "invariant_forward": "ORTHOGONAL LENS: Enumerate every (Sensitive_Entry, Invariant_i) pair from the Invariant Pack and hunt counterexamples forward.",
            "standard": "Trace both terminal sinks backward and (Sensitive_Entry, Invariant_i) pairs forward; never restrict creativity to a checklist.",
        }[lens_label]
        return (
            f"Audit slice `{s['slice_id']}` (priority={s.get('priority')}, loc={s.get('loc')}) in repo `{src_path}`.\n"
            f"{lens_hint}\n\n"
            f"SHARED PROJECT INVARIANT PACK:\n{inv_text}\n\n"
            f"COLLISION EXCLUSIONS (recent <30d items — do not waste time re-reporting these exact swept bugs):\n"
            f"{json.dumps(exc_items, ensure_ascii=False)[:1200]}\n\n"
            f"PROJECT-LOCAL HARDENED ASSUMPTIONS (already falsified):\n{hardened_text}\n\n"
            f"TARGET MANIFEST (must account for 100% of files below in disposition_ledger):\n{files_text}\n\n"
            f"Rules:\n"
            f"1. Read defensive comments adversarially ('before|skip|exempt|otherwise|fallback|assume').\n"
            f"2. Test 3 formal failure classes at guards: Representation Differential (R1!=R2), Non-Monotonic State Laundering, Provenance Loss.\n"
            f"3. Do NOT stop after finding 1-3 bugs — finish 100% of your slice manifest.\n"
            f"4. Record weak/composable primitives e_i in `primitives` so Wave 2 can chain cross-slice paths.\n"
            f"5. For every VULN candidate, include a Shadowing Probe ('if patched, what deeper bug lies downstream?').\n"
            f"6. Use rg/fd/ast-grep fast CLI tools instead of guessing."
        )

    if manifest.get("mode") == "full_repo_dual_lens" and len(pending) == 1:
        s = pending[0]
        lenses = ["sink_backward", "invariant_forward"]
        results = await parallel(
            lenses,
            lambda lens: agent(
                make_explorer_prompt(s, lens),
                schema=SLICE_SCHEMA,
                role=f"Full-Repo ({lens})",
                model="inherit",
            ),
        )
        merged_items = []
        merged_cands = []
        for lens, res in zip(lenses, results):
            merged_items.extend(res.get("disposition_ledger", []))
            for c in res.get("candidates", []):
                c["slice_id"] = s["slice_id"]
                c["lens"] = lens
                merged_cands.append(c)
            with primitives_path.open("a", encoding="utf-8") as pf:
                for p in res.get("primitives", []):
                    p["slice_id"] = s["slice_id"]
                    p["lens"] = lens
                    pf.write(json.dumps(p, ensure_ascii=False) + "\n")
            if res.get("hardened_assumptions"):
                with hardened_path.open("a", encoding="utf-8") as hf:
                    for h in res["hardened_assumptions"]:
                        hf.write(f"- [{s['slice_id']}:{lens}] {h}\n")
        ledger.setdefault("slices", {})[s["slice_id"]] = {
            "status": "DONE",
            "model": "inherit(dual-lens)",
            "summary": " | ".join(r.get("summary", "") for r in results),
            "items": merged_items,
            "completed_utc": utc_now(),
        }
        ledger.setdefault("candidates", []).extend(merged_cands)
        ledger["updated_utc"] = utc_now()
        save_json(ledger_path, ledger)
        log(f"Completed dual-lens full-repo slice: {len(merged_cands)} candidate(s).")
    else:
        for i in range(0, len(pending), batch_size):
            batch = pending[i : i + batch_size]
            log(f"Running Wave 1 batch {i // batch_size + 1}: {[b['slice_id'] for b in batch]}")
            results = await parallel(
                batch,
                lambda s: agent(
                    make_explorer_prompt(s),
                    schema=SLICE_SCHEMA,
                    role=f"{s.get('priority')} {s['slice_id']}",
                    model="inherit" if s.get("priority") == "P0" else p1_model,
                ),
            )
            for s, res in zip(batch, results):
                sid = s["slice_id"]
                ledger.setdefault("slices", {})[sid] = {
                    "status": "DONE",
                    "model": "inherit" if s.get("priority") == "P0" else p1_model,
                    "summary": res.get("summary", ""),
                    "items": res.get("disposition_ledger", []),
                    "completed_utc": utc_now(),
                }
                for c in res.get("candidates", []):
                    c["slice_id"] = sid
                    ledger.setdefault("candidates", []).append(c)
                with primitives_path.open("a", encoding="utf-8") as pf:
                    for p in res.get("primitives", []):
                        p["slice_id"] = sid
                        pf.write(json.dumps(p, ensure_ascii=False) + "\n")
                if res.get("hardened_assumptions"):
                    with hardened_path.open("a", encoding="utf-8") as hf:
                        for h in res["hardened_assumptions"]:
                            hf.write(f"- [{sid}] {h}\n")
            ledger["updated_utc"] = utc_now()
            save_json(ledger_path, ledger)
            log(f"Checkpoint saved. Total candidates so far: {len(ledger.get('candidates', []))}")

    # Phase 2: Wave 2 — Escalation Chainer + Cold Falsification
    wave2_out = {"needs_wave3": False, "wave3_reason": ""}
    if run_wave2 and (ledger.get("candidates") or read_text(primitives_path).strip()):
        phase("Wave 2: Chaining & Cold Falsification")
        prims_text = read_text(primitives_path)[:16000]
        cands_text = json.dumps(ledger.get("candidates", []), indent=2, ensure_ascii=False)[:16000]
        w2_prompt = (
            f"Perform Wave 2 escalation chaining and cold falsification for case `{case_dir}` (repo `{src_path}`).\n\n"
            f"STEP 2A — Pairwise Chaining & Sibling Sweep:\n"
            f"- Inspect primitives.jsonl below and chain e_i + e_j -> Terminal Authority Sinks.\n"
            f"- Reconcile cross-slice invariants against:\n{inv_text}\n"
            f"- For every strong bug pattern, run ast-grep/rg sibling sweeps across the full repo.\n\n"
            f"STEP 2B — Cold Falsification & 4-Channel Collision:\n"
            f"- For every candidate below, execute real verification using `python3 verify/tools/case.py run <slug> <label> -- ...` "
            f"(positive PoC + negative control + minimal patch regression; prefer property tests / real entrypoints over mocks; "
            f"check backlog/env-capabilities.json for Docker vs native services).\n"
            f"- Perform 4-channel collision check (git log --all if full clone, GitHub Open+Closed Issues/PRs, CVEs/GHSAs, vendor tracker; mark Unverified if not directly queried).\n"
            f"- Verify against the latest Final release branch/tag (never report SNAPSHOT-only WIP without noting it).\n"
            f"- Confirm Shadowing Probe for every confirmed finding.\n\n"
            f"CANDIDATES:\n{cands_text}\n\n"
            f"PRIMITIVES:\n{prims_text}\n"
        )
        wave2_out = await agent(w2_prompt, schema=WAVE2_SCHEMA, role="Wave 2 Chainer & Falsifier", model="inherit")
        verdict_by_id = {v["id"]: v for v in wave2_out.get("verified_candidates", [])}
        for c in ledger.get("candidates", []):
            cid = c.get("id")
            if cid in verdict_by_id:
                c.update(verdict_by_id[cid])
        ledger["updated_utc"] = utc_now()
        save_json(ledger_path, ledger)
        log(f"Wave 2 complete. Chains={len(wave2_out.get('chains_found', []))}, needs_wave3={wave2_out.get('needs_wave3')}")

    # Phase 3: Conditional Wave 3 — Deep Escalation / Fresh-Context Second Pass
    if run_wave3 and wave2_out.get("needs_wave3"):
        phase("Wave 3: Conditional Critical Escalation")
        w3_prompt = (
            f"Fresh-context orthogonal Wave 3 escalation for case `{case_dir}` (repo `{src_path}`).\n"
            f"Trigger reason: {wave2_out.get('wave3_reason')}\n\n"
            f"Inspect `audit/ledger.json`, `audit/primitives.jsonl`, and `audit/invariant_pack.md`. "
            f"Push any k>=2 chain or near-Critical primitive to a runnable end-to-end PoC + negative control + minimal patch regression "
            f"via `python3 verify/tools/case.py run`, update `audit/ledger.json`, and summarize results."
        )
        w3_summary = await agent(w3_prompt, schema={"type": "string"}, role="Wave 3 Escalation", model="inherit")
        log(f"Wave 3 summary: {w3_summary[:500]}")

    # Metrics & closeout
    slices_state = ledger.get("slices", {})
    cands = ledger.get("candidates", [])
    prim_lines = [ln for ln in read_text(primitives_path).splitlines() if ln.strip()]
    metrics = {
        "completed_utc": utc_now(),
        "elapsed_s": round(time.monotonic() - t_start, 1),
        "slices_total": len(all_slices),
        "slices_done": sum(1 for v in slices_state.values() if v.get("status") == "DONE"),
        "candidates_found": len(cands),
        "confirmed": sum(1 for c in cands if c.get("cold_falsification_status") == "confirmed"),
        "falsified": sum(1 for c in cands if c.get("cold_falsification_status") == "falsified"),
        "inconclusive": sum(1 for c in cands if c.get("cold_falsification_status") == "inconclusive"),
        "primitives_collected": len(prim_lines),
        "tokens_used": tokens_used(scope),
    }
    save_json(metrics_path, metrics)
    log("METRICS:", json.dumps(metrics))
    return metrics


budget_kwargs = {"max_agents": max_agents, "max_seconds": max_seconds}
if max_tokens is not None:
    budget_kwargs["max_tokens"] = int(max_tokens)

try:
    result = await with_budget(run_audit, **budget_kwargs)
except BudgetExceeded as e:
    log(f"BudgetExceeded (checkpoint preserved in {ledger_path}): {e}")
    result = {"status": "budget_exceeded", "error": str(e)}

print(json.dumps(result, indent=2, ensure_ascii=False))
