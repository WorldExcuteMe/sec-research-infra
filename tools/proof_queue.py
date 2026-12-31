#!/usr/bin/env python3
"""Lean proof queue: a tiny, fail-closed run ledger for security research.

Usage:
  python3 tools/proof_queue.py init <run_dir> --target NAME --families auth_state,render
  python3 tools/proof_queue.py check <run_dir> [--require-clean] [--json]

The run directory holds:
  run.json       target binding, family coverage, candidate proof queue
  recon_pack.md  shared reconnaissance context (generated once, reused by readers)

Fail-closed semantics:
  clean       all families assessed/excluded; every candidate settled; no verified finding
  findings    all families assessed/excluded; every candidate settled; at least one verified finding
  incomplete  any family unassessed/active/partial, or any candidate queued/testing/blocked
  invalid     schema, references, duplicate task signatures, or missing artifacts

Exit codes: 0 complete (clean/findings), 1 incomplete (or findings with --require-clean), 2 invalid.
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = "lean-proof-queue/1"
FAMILY_STATUSES = {"unassessed", "active", "partial", "assessed", "excluded"}
FAMILY_SETTLED = {"assessed", "excluded"}
CANDIDATE_STATUSES = {"queued", "testing", "verified", "blocked", "native", "rejected"}
CANDIDATE_SETTLED = {"verified", "native", "rejected"}
CANDIDATE_UNSETTLED = {"queued", "testing", "blocked"}
CANDIDATE_REQUIRED = (
    "id", "family", "class", "title", "input", "sink", "context", "proof", "status",
)


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def norm(value: object) -> str:
    return " ".join(str(value).strip().lower().split())


def paths(arg: str) -> tuple[Path, Path]:
    p = Path(arg).expanduser().resolve()
    if p.is_file() and p.name == "run.json":
        return p.parent, p
    return p, p / "run.json"


def artifact_exists(run_dir: Path, value: str) -> bool:
    p = Path(value).expanduser()
    if not p.is_absolute():
        p = run_dir / p
    return p.exists()


def render_recon_pack(target: str, families: list[str]) -> str:
    fam = ", ".join(families)
    return f"""# Recon Pack — {target}

> Shared context for every reader on this run. Read this before the source tree.
> Append only verified facts (with file/route references). Put unverified hypotheses in
> run.json candidates, not here. Keep this pack short; facts that do not change a decision
> should not be repeated.

## Binding
- Target: {target}
- URL / environment:
- Source / revision:
- Authorized scope / no-touch constraints:
- Run directory:
- Families in scope: {fam}

## Entry points and routes
## Roles, authentication, sessions, tokens, CSRF
## Trust boundaries and protected assets
## Data model, storage, caches, queues, files
## Parsers, renderers, uploads, configuration writers, other sinks
## Subsystem ownership and coverage blocks
| subsystem | files / ranges | LOC | owner | state |
| --- | --- | --- | --- | --- |

## Invariants and verified behaviors
## Constraints, non-goals, do-not-touch
## Open questions / unverified (close or carry as a gap)
## Change log
"""


def initial_doc(args: argparse.Namespace) -> dict:
    families = []
    seen = set()
    for raw in args.families.split(","):
        name = raw.strip()
        if not name:
            continue
        if name in seen:
            raise SystemExit(f"duplicate family in --families: {name}")
        seen.add(name)
        families.append({"name": name, "owner": "", "status": "unassessed", "fragment": "", "notes": ""})
    if not families:
        raise SystemExit("--families must contain at least one family")
    return {
        "schema": SCHEMA,
        "target": {
            "name": args.target,
            "url": args.url,
            "source": args.source,
            "revision": args.revision,
        },
        "families": families,
        "candidates": [],
        "updated_at": utc_now(),
    }


def validate(doc: object, run_dir: Path) -> tuple[str, list[str], dict]:
    errors: list[str] = []
    reasons: list[str] = []
    counts = {
        "families": {},
        "candidates": {},
    }

    def err(msg: str) -> None:
        errors.append(msg)

    if not isinstance(doc, dict):
        return "invalid", ["run.json must be a JSON object"], counts
    if doc.get("schema") != SCHEMA:
        err(f"schema must be {SCHEMA!r}")
    target = doc.get("target")
    if not isinstance(target, dict) or not isinstance(target.get("name"), str) or not target["name"].strip():
        err("target.name is required")

    families = doc.get("families")
    family_names: set[str] = set()
    unsettled_families: list[str] = []
    if not isinstance(families, list) or not families:
        err("families must be a non-empty list")
        families = []
    for i, fam in enumerate(families):
        where = f"families[{i}]"
        if not isinstance(fam, dict):
            err(f"{where} must be an object")
            continue
        name = fam.get("name")
        if not isinstance(name, str) or not name.strip():
            err(f"{where}.name must be a non-empty string")
            continue
        if name in family_names:
            err(f"duplicate family name: {name}")
        family_names.add(name)
        status = fam.get("status")
        if status not in FAMILY_STATUSES:
            err(f"family {name!r}: status must be one of {sorted(FAMILY_STATUSES)}")
            continue
        counts["families"][status] = counts["families"].get(status, 0) + 1
        fragment = fam.get("fragment", "")
        notes = fam.get("notes", "")
        if not isinstance(fragment, str) or not isinstance(notes, str):
            err(f"family {name!r}: fragment/notes must be strings")
            continue
        if fragment.strip() and not artifact_exists(run_dir, fragment):
            err(f"family {name!r}: fragment does not exist: {fragment}")
        if status in FAMILY_SETTLED:
            if not (fragment.strip() or notes.strip()):
                err(f"family {name!r} is {status} but has neither fragment nor notes")
        else:
            unsettled_families.append(f"{name} ({status})")

    candidates = doc.get("candidates", [])
    if not isinstance(candidates, list):
        err("candidates must be a list")
        candidates = []
    ids: set[str] = set()
    signatures: dict[tuple[str, ...], str] = {}
    unsettled_candidates: list[str] = []
    verified: list[str] = []
    for i, cand in enumerate(candidates):
        where = f"candidates[{i}]"
        if not isinstance(cand, dict):
            err(f"{where} must be an object")
            continue
        missing = [k for k in CANDIDATE_REQUIRED if not isinstance(cand.get(k), str) or not cand[k].strip()]
        if missing:
            err(f"{where} ({cand.get('id', '?')}): missing/empty required fields: {', '.join(missing)}")
            continue
        cid = cand["id"].strip()
        if cid in ids:
            err(f"duplicate candidate id: {cid}")
        ids.add(cid)
        if cand["family"] not in family_names:
            err(f"candidate {cid!r}: unknown family {cand['family']!r}")
        status = cand["status"]
        if status not in CANDIDATE_STATUSES:
            err(f"candidate {cid!r}: status must be one of {sorted(CANDIDATE_STATUSES)}")
            continue
        counts["candidates"][status] = counts["candidates"].get(status, 0) + 1
        evidence = cand.get("evidence", "")
        if not isinstance(evidence, str):
            err(f"candidate {cid!r}: evidence must be a string")
            evidence = ""
        if status not in {"queued", "testing"} and not evidence.strip():
            err(f"candidate {cid!r}: evidence is required when status is {status}")
        artifact = cand.get("artifact", "")
        if not isinstance(artifact, str):
            err(f"candidate {cid!r}: artifact must be a string")
            artifact = ""
        if artifact.strip() and not artifact_exists(run_dir, artifact):
            err(f"candidate {cid!r}: artifact does not exist: {artifact}")
        sig = tuple(norm(cand.get(k, "")) for k in ("family", "class", "input", "sink", "context"))
        if sig in signatures:
            err(
                f"duplicate task signature: {signatures[sig]!r} and {cid!r} "
                "(same family/class/input/sink/context; merge them or make the context/defense distinct)"
            )
        else:
            signatures[sig] = cid
        if status in CANDIDATE_UNSETTLED:
            unsettled_candidates.append(f"{cid} ({status})")
        elif status == "verified":
            verified.append(cid)

    if errors:
        return "invalid", errors, counts

    if unsettled_families:
        reasons.append("unsettled families: " + ", ".join(unsettled_families))
    if unsettled_candidates:
        reasons.append("unsettled candidates: " + ", ".join(unsettled_candidates))
    if reasons:
        return "incomplete", reasons, counts
    if verified:
        return "findings", [f"verified candidates: {', '.join(verified)}"], counts
    return "clean", [], counts


def cmd_init(args: argparse.Namespace) -> int:
    run_dir, run_file = paths(args.run_dir)
    if run_file.exists():
        print(f"refusing to overwrite existing {run_file}; edit it or choose a new run directory", file=sys.stderr)
        return 2
    run_dir.mkdir(parents=True, exist_ok=True)
    doc = initial_doc(args)
    run_file.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    pack = run_dir / "recon_pack.md"
    if not pack.exists():
        pack.write_text(render_recon_pack(args.target, [f["name"] for f in doc["families"]]), encoding="utf-8")
    print(f"created {run_file}")
    print(f"created {pack}")
    print("next: fill target/recon_pack.md once, add candidates to run.json, then run: "
          f"python3 tools/proof_queue.py check {run_dir}")
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    run_dir, run_file = paths(args.run_dir)
    if not run_file.is_file():
        state, reasons, counts = "invalid", [f"run file not found: {run_file}"], {"families": {}, "candidates": {}}
    else:
        try:
            doc = json.loads(run_file.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            state, reasons, counts = "invalid", [f"cannot read run.json: {exc}"], {"families": {}, "candidates": {}}
        else:
            state, reasons, counts = validate(doc, run_dir)
    out = {"run": str(run_dir), "state": state, "counts": counts, "reasons": reasons}
    if args.json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
    else:
        print(f"run: {run_dir}")
        print(f"state: {state}")
        if counts["families"]:
            print("families: " + ", ".join(f"{k}={v}" for k, v in sorted(counts["families"].items())))
        if counts["candidates"]:
            print("candidates: " + ", ".join(f"{k}={v}" for k, v in sorted(counts["candidates"].items())))
        if reasons:
            print("reasons:")
            for reason in reasons:
                print(f"  - {reason}")
    if state == "invalid":
        return 2
    if state == "incomplete":
        return 1
    if args.require_clean and state != "clean":
        return 1
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Fail-closed proof queue and coverage ledger for security research")
    sub = ap.add_subparsers(dest="cmd", required=True)
    init = sub.add_parser("init", help="create run.json and recon_pack.md for a research run")
    init.add_argument("run_dir")
    init.add_argument("--target", required=True)
    init.add_argument("--url", default="")
    init.add_argument("--source", default="")
    init.add_argument("--revision", default="")
    init.add_argument("--families", default="general", help="comma-separated effect families")
    init.set_defaults(func=cmd_init)
    check = sub.add_parser("check", help="validate the queue and print the fail-closed gate state")
    check.add_argument("run_dir")
    check.add_argument("--require-clean", action="store_true", help="exit 1 when findings exist")
    check.add_argument("--json", action="store_true", help="emit a JSON summary")
    check.set_defaults(func=cmd_check)
    args = ap.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
