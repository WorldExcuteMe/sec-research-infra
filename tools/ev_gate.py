#!/usr/bin/env python3
"""Deterministic Wave-1 -> Wave-2 Merger, Deduplicator, and Tiered EV Kill Gate (pure stdlib).

Merges:
  - audit/manifest.json
  - <slices-dir>/*.json (Wave-1 slice outputs)
  - audit/scope_policy.json (or --policy)
  - existing audit/ledger.json (preserves ALL already-verified candidate fields & DONE slices)

Outputs (unless --dry-run):
  - <out-dir>/ledger.json
  - <out-dir>/primitives.jsonl
  - <out-dir>/hardened_assumptions.md
  - <out-dir>/wave2_queue.json  (ranked surviving candidates + batched Ch2 GitHub query plan)
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import pathlib
import re
import sys
from typing import Any

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

ROOT = pathlib.Path(__file__).resolve().parents[1]
CASES = ROOT / "verify" / "cases"

SEV_RANK: dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
    "informational": 4,
}

TERMINAL_VERDICTS = {"confirmed", "falsified", "inconclusive"}

STOPWORDS = {
    "the", "and", "for", "with", "from", "into", "that", "this", "when", "without",
    "via", "can", "may", "are", "was", "not", "all", "any", "per", "use", "using",
    "over", "under", "allows", "allow", "leads", "lead", "check", "checks", "missing",
    "in", "on", "to", "of", "at", "by", "or", "is", "be", "as", "an",
}

# Keywords protecting a Medium candidate from being auto-dropped as pure out-of-policy noise.
HIGH_IMPACT_PROTECT_RE = re.compile(
    r"\b(?:rce|command\s+injection|sql\s*i(?:njection)?|ssrf|auth(?:n|z)?\s*bypass|"
    r"privilege\s+escalation|idor|cross[- ]?(?:tenant|namespace)|exfil(?:trat\w*)?|"
    r"secret\s+(?:read|leak|exfil|steal)|credential\s+(?:leak|steal|exfil|override)|"
    r"token\s+(?:leak|forge|steal|override|hijack)|arbitrary\s+(?:file|read|write|delete|code)|"
    r"path\s+traversal|zip\s*slip|tar\s*slip|deserializ\w*|ssti|account\s+takeover|"
    r"confused\s+deputy|provenance\s+loss|ownership\s+hijack|adopt\w*\s+existing)\b",
    re.IGNORECASE,
)

EXCLUSION_MATCHERS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "excludes_dos",
        re.compile(
            r"\b(?:dos|ddos|denial[\s-]+of[\s-]+service|oom|out[\s-]?of[\s-]?memory|"
            r"unbounded\s+(?:alloc|buffer|memory|loop|retry)|resource\s+exhaust\w*|"
            r"infinite\s+loop|panic|nil\s+deref|crash|brute[\s-]?force|rate[\s-]?limit|"
            r"cpu\s+spike|redos)\b",
            re.IGNORECASE,
        ),
        "matches scope_policy excludes_dos without auth/data-exfil impact",
    ),
    (
        "excludes_text_injection",
        re.compile(
            r"\b(?:text\s+injection|log\s+injection|log\s+spoof\w*|content\s+spoofing|"
            r"event\s+message\s+spoof\w*|crlf\s+in\s+log)\b",
            re.IGNORECASE,
        ),
        "matches scope_policy excludes_text_injection without auth/data-exfil impact",
    ),
    (
        "excludes_descriptive_errors",
        re.compile(
            r"\b(?:descriptive\s+error|stack\s+trace|verbose\s+error|banner\s+identification|"
            r"version\s+disclosure|error\s+message\s+leak)\b",
            re.IGNORECASE,
        ),
        "matches scope_policy excludes_descriptive_errors without auth/data-exfil impact",
    ),
    (
        "excludes_best_practices",
        re.compile(
            r"\b(?:missing\s+best\s+practice|security\s+headers?|csp|x-frame-options|"
            r"clickjacking|spf|dkim|dmarc|hsts|cookie\s+flag|hardening\s+only|missing\s+webhook\s+only)\b",
            re.IGNORECASE,
        ),
        "matches scope_policy excludes_best_practices without auth/data-exfil impact",
    ),
    (
        "excludes_social_engineering",
        re.compile(r"\b(?:social\s+engineering|phishing|vishing|smishing)\b", re.IGNORECASE),
        "matches scope_policy excludes_social_engineering",
    ),
    (
        "excludes_theoretical",
        re.compile(r"\b(?:theoretical\s+only|speculative|hypothetical\s+only|no\s+concrete\s+impact)\b", re.IGNORECASE),
        "matches scope_policy excludes_theoretical",
    ),
]


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def read_json(path: pathlib.Path, default: Any = None) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default if default is not None else {}


def norm_sev(raw: Any) -> str:
    s = str(raw or "").strip().lower()
    if "crit" in s:
        return "critical"
    if "high" in s:
        return "high"
    if "med" in s:
        return "medium"
    if "low" in s:
        return "low"
    if "info" in s:
        return "info"
    return "medium"


def sev_display(norm: str) -> str:
    return norm.capitalize()


def is_truthy_flag(val: Any) -> bool:
    return val is True or (isinstance(val, str) and val.strip().lower() == "true")


def parse_primary_location(loc: str) -> tuple[str, int | None]:
    if not loc:
        return "", None
    first = re.split(r"[,;\s|]+", loc.strip())[0]
    m = re.match(r"^([^:]+?)(?::(\d+))?(?:-\d+)?$", first)
    if not m:
        return first.lower().replace("\\", "/"), None
    fp = m.group(1).lower().replace("\\", "/").lstrip("./")
    line = int(m.group(2)) if m.group(2) else None
    return fp, line


def tokenize(text: str) -> set[str]:
    toks = re.findall(r"[a-z][a-z0-9_]{2,}", text.lower())
    return {t for t in toks if t not in STOPWORDS}


def jaccard(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def should_merge(cluster: dict[str, Any], cand: dict[str, Any]) -> bool:
    fp_a, ln_a = cluster["_primary_file"], cluster["_primary_line"]
    fp_b, ln_b = cand["_primary_file"], cand["_primary_line"]
    sim = jaccard(cluster["_tokens"], cand["_tokens"])

    # Exact explicit cross-reference
    cid_b = str(cand.get("id") or "")
    if cid_b and cid_b in cluster["source_ids"]:
        return True
    if fp_a and fp_a == fp_b:
        if ln_a is not None and ln_b is not None and abs(ln_a - ln_b) <= 15:
            return True
        if sim >= 0.42:
            return True
    if fp_a and fp_b and pathlib.PurePosixPath(fp_a).parent == pathlib.PurePosixPath(fp_b).parent and sim >= 0.62:
        return True
    if sim >= 0.72:
        return True
    return False


def infer_lens(slice_path: pathlib.Path, cand: dict[str, Any]) -> str:
    if cand.get("lens"):
        return str(cand["lens"])
    stem = slice_path.stem.lower()
    if "sink" in stem:
        return "sink_backward"
    if "invariant" in stem:
        return "invariant_forward"
    return "standard"


def load_raw_slice_outputs(slices_dir: pathlib.Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[tuple[str, str]]]:
    raw_cands: list[dict[str, Any]] = []
    raw_prims: list[dict[str, Any]] = []
    raw_hardened: list[tuple[str, str]] = []

    if not slices_dir.is_dir():
        return raw_cands, raw_prims, raw_hardened

    for p in sorted(slices_dir.glob("*.json")):
        data = read_json(p)
        if not isinstance(data, dict):
            continue
        sid = str(data.get("slice_id") or p.stem)
        for c in data.get("candidates") or []:
            if not isinstance(c, dict):
                continue
            item = dict(c)
            item.setdefault("slice_id", sid)
            item["lens"] = infer_lens(p, item)
            item["_primary_file"], item["_primary_line"] = parse_primary_location(str(item.get("location", "")))
            item["_tokens"] = tokenize(f"{item.get('title', '')} {item.get('failure_class', '')} {item.get('hypothesis', '')[:160]}")
            item["_sev_norm"] = norm_sev(item.get("severity_guess"))
            raw_cands.append(item)
        for pr in data.get("primitives") or []:
            if isinstance(pr, dict):
                pi = dict(pr)
                pi.setdefault("slice_id", sid)
                pi.setdefault("lens", infer_lens(p, pi))
                raw_prims.append(pi)
        for h in data.get("hardened_assumptions") or []:
            if isinstance(h, str) and h.strip():
                raw_hardened.append((f"{sid}:{p.stem}", h.strip()))
    return raw_cands, raw_prims, raw_hardened


def dedup_candidates(raw_cands: list[dict[str, Any]]) -> list[dict[str, Any]]:
    ordered = sorted(
        raw_cands,
        key=lambda c: (
            SEV_RANK.get(c["_sev_norm"], 9),
            str(c.get("id", "")),
            c["_primary_file"],
            c["_primary_line"] if c["_primary_line"] is not None else 0,
        ),
    )
    clusters: list[dict[str, Any]] = []
    for c in ordered:
        matched = None
        for cl in clusters:
            if should_merge(cl, c):
                matched = cl
                break
        if matched is None:
            sid = str(c.get("id") or "")
            lenses = {c["lens"]} if c.get("lens") else set()
            cl = {
                "title": str(c.get("title", "")).strip(),
                "severity_guess": sev_display(c["_sev_norm"]),
                "_sev_norm": c["_sev_norm"],
                "location": str(c.get("location", "")).strip(),
                "failure_class": str(c.get("failure_class", "")).strip(),
                "hypothesis": str(c.get("hypothesis", "")).strip(),
                "shadowing_probe": str(c.get("shadowing_probe", "")).strip(),
                "slice_id": str(c.get("slice_id", "")),
                "source_ids": [sid] if sid else [],
                "_lenses": lenses,
                "_primary_file": c["_primary_file"],
                "_primary_line": c["_primary_line"],
                "_tokens": set(c["_tokens"]),
                "escalates_chain": is_truthy_flag(c.get("escalates_chain")) or is_truthy_flag(c.get("chain_member")),
            }
            clusters.append(cl)
        else:
            sid = str(c.get("id") or "")
            if sid and sid not in matched["source_ids"]:
                matched["source_ids"].append(sid)
            if c.get("lens"):
                matched["_lenses"].add(c["lens"])
            if SEV_RANK.get(c["_sev_norm"], 9) < SEV_RANK.get(matched["_sev_norm"], 9):
                matched["_sev_norm"] = c["_sev_norm"]
                matched["severity_guess"] = sev_display(c["_sev_norm"])
            if is_truthy_flag(c.get("escalates_chain")) or is_truthy_flag(c.get("chain_member")):
                matched["escalates_chain"] = True
            for field in ("location", "failure_class", "hypothesis", "shadowing_probe"):
                val = str(c.get(field, "")).strip()
                if val and val not in matched[field]:
                    prefix = f"[{sid}] " if sid and matched[field] else ""
                    if matched[field]:
                        if len(matched[field]) < 1400:
                            matched[field] = f"{matched[field]} | {prefix}{val}"
                    else:
                        matched[field] = val
            matched["_tokens"] |= c["_tokens"]

    # Format output objects
    out: list[dict[str, Any]] = []
    for cl in clusters:
        lenses = sorted(cl.pop("_lenses"))
        if len(lenses) > 1:
            lens_val = "both"
        elif lenses:
            lens_val = lenses[0]
        else:
            lens_val = "standard"
        cl["lens"] = lens_val
        cl.pop("_tokens", None)
        out.append(cl)
    return out


def match_existing_candidate(
    merged: dict[str, Any],
    existing_list: list[dict[str, Any]],
    used_indices: set[int],
) -> dict[str, Any] | None:
    src_ids = set(merged.get("source_ids") or [])
    fp = merged.get("_primary_file", "")
    toks = tokenize(f"{merged.get('title', '')} {merged.get('failure_class', '')}")

    # Pass 1: exact source_id overlap
    for idx, ex in enumerate(existing_list):
        if idx in used_indices:
            continue
        ex_sids = set(ex.get("source_ids") or [])
        if ex.get("id"):
            ex_sids.add(str(ex["id"]))
        if src_ids & ex_sids:
            used_indices.add(idx)
            return ex

    # Pass 2: file + title similarity
    best_idx = -1
    best_score = 0.0
    for idx, ex in enumerate(existing_list):
        if idx in used_indices:
            continue
        ex_fp, _ = parse_primary_location(str(ex.get("location", "")))
        ex_toks = tokenize(f"{ex.get('title', '')} {ex.get('failure_class', '')}")
        sim = jaccard(toks, ex_toks)
        if fp and ex_fp == fp and sim >= 0.38 and sim > best_score:
            best_idx = idx
            best_score = sim
    if best_idx >= 0:
        used_indices.add(best_idx)
        return existing_list[best_idx]
    return None


def assign_canonical_ids(cands: list[dict[str, Any]], used_ids: set[str]) -> None:
    counter = 1
    for c in cands:
        if c.get("id"):
            used_ids.add(str(c["id"]))
            continue
        while f"C-{counter:02d}" in used_ids:
            counter += 1
        cid = f"C-{counter:02d}"
        c["id"] = cid
        used_ids.add(cid)
        counter += 1


def apply_ev_gate(cands: list[dict[str, Any]], policy: dict[str, Any]) -> tuple[list[dict[str, Any]], dict[str, int]]:
    stats = {
        "total": len(cands),
        "preserved_verified": 0,
        "queued": 0,
        "dropped_low_ev": 0,
        "out_of_policy": 0,
    }
    survivors: list[dict[str, Any]] = []

    for c in cands:
        existing_status = str(c.get("cold_falsification_status") or "").strip().lower()
        if existing_status in TERMINAL_VERDICTS:
            stats["preserved_verified"] += 1
            survivors.append(c)
            continue

        sev = norm_sev(c.get("verified_severity") or c.get("severity_guess"))
        escalates = is_truthy_flag(c.get("escalates_chain"))
        blob = " ".join(
            str(c.get(k, ""))
            for k in ("title", "failure_class", "hypothesis", "ev_assessment")
        )

        # Tier 1: Low / Info unless chain-escalating
        if sev in ("low", "info") and not escalates:
            c["cold_falsification_status"] = "dropped_low_ev"
            c["ev_gate_reason"] = f"severity_guess={sev_display(sev)} with escalates_chain=false"
            stats["dropped_low_ev"] += 1
            continue

        # Tier 2: Hard scope_policy exclusions (non-Critical/High only, without protected impact)
        dropped_policy = None
        if sev not in ("critical", "high") and not HIGH_IMPACT_PROTECT_RE.search(blob):
            for flag, rx, reason in EXCLUSION_MATCHERS:
                if policy.get(flag) and rx.search(blob):
                    dropped_policy = reason
                    break

        if dropped_policy:
            c["cold_falsification_status"] = "out_of_policy"
            c["ev_gate_reason"] = dropped_policy
            stats["out_of_policy"] += 1
            continue

        if not existing_status:
            c["cold_falsification_status"] = "pending_wave2"
        c["ev_gate_reason"] = "escalates_chain=true" if (sev in ("low", "info") and escalates) else f"in_scope_{sev}"
        stats["queued"] += 1
        survivors.append(c)

    survivors.sort(
        key=lambda c: (
            SEV_RANK.get(norm_sev(c.get("verified_severity") or c.get("severity_guess")), 9),
            0 if c.get("cold_falsification_status") == "pending_wave2" else 1,
            str(c.get("id", "")),
        )
    )
    return survivors, stats


def build_ch2_query_plan(
    repo: str | None,
    survivors: list[dict[str, Any]],
    max_queries: int,
) -> list[dict[str, Any]]:
    """Build compact batched GitHub search/issues queries with <=5 boolean operators each."""
    if max_queries <= 0 or not survivors:
        return []

    # Extract concise unique search terms per candidate (prefer file stem / camelCase identifier)
    cand_terms: list[tuple[str, str]] = []
    seen_terms: set[str] = set()
    for c in survivors:
        cid = str(c.get("id", ""))
        fp, _ = parse_primary_location(str(c.get("location", "")))
        stem = pathlib.PurePosixPath(fp).stem if fp else ""
        # Pick informative identifier from stem or title
        term = ""
        if stem and stem.lower() not in {"main", "index", "util", "utils", "helper", "helpers", "types", "reconciler", "controller", "server"}:
            term = re.sub(r"_(?:controller|webhook|types|test)$", "", stem)
        if not term:
            toks = sorted(tokenize(str(c.get("title", ""))), key=len, reverse=True)
            term = toks[0] if toks else ""
        term = term.strip()
        if not term or term.lower() in seen_terms:
            continue
        seen_terms.add(term.lower())
        cand_terms.append((cid, term))

    # Group up to 4 terms per query -> at most 3 OR operators (safely <= 5 GH boolean operator cap).
    batch_size = 4
    queries: list[dict[str, Any]] = []
    repo_qual = f"repo:{repo} " if repo else ""
    for i in range(0, len(cand_terms), batch_size):
        if len(queries) >= max_queries:
            break
        batch = cand_terms[i : i + batch_size]
        or_expr = " OR ".join(t for _, t in batch)
        # Count explicit boolean operators (AND/OR/NOT)
        op_count = len(re.findall(r"\b(?:OR|AND|NOT)\b", or_expr))
        q = f"{repo_qual}({or_expr})" if len(batch) > 1 else f"{repo_qual}{or_expr}"
        queries.append({
            "query_id": f"Q{len(queries) + 1}",
            "operator_count": op_count,
            "candidate_ids": [cid for cid, _ in batch],
            "query": q,
        })
    return queries


def merge_primitives(existing_path: pathlib.Path, new_prims: list[dict[str, Any]]) -> list[dict[str, Any]]:
    merged: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    seen_keys: set[tuple[str, str]] = set()
    if existing_path.is_file():
        for ln in existing_path.read_text(encoding="utf-8", errors="replace").splitlines():
            ln = ln.strip()
            if not ln:
                continue
            try:
                obj = json.loads(ln)
            except json.JSONDecodeError:
                continue
            merged.append(obj)
            if obj.get("id"):
                seen_ids.add(str(obj["id"]))
            for sid in obj.get("source_ids") or []:
                seen_ids.add(str(sid))
            seen_keys.add((str(obj.get("location", "")).lower(), str(obj.get("effect", "")).lower()[:80]))

    for pr in new_prims:
        pid = str(pr.get("id", ""))
        key = (str(pr.get("location", "")).lower(), str(pr.get("effect", "")).lower()[:80])
        if (pid and pid in seen_ids) or key in seen_keys:
            continue
        merged.append(pr)
        if pid:
            seen_ids.add(pid)
        seen_keys.add(key)
    return merged


def parse_args() -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="Deterministic Wave-1 merger, deduplicator, and EV Kill Gate.")
    ap.add_argument("--case", required=True, help="Case slug under verify/cases/<slug>.")
    ap.add_argument("--policy", type=pathlib.Path, default=None, help="Path to scope_policy.json.")
    ap.add_argument("--slices-dir", type=pathlib.Path, default=None, help="Directory holding Wave-1 slice JSON files.")
    ap.add_argument("--out-dir", type=pathlib.Path, default=None, help="Output directory (defaults to case audit/).")
    ap.add_argument("--dry-run", action="store_true", help="Print summary only; write no files.")
    ap.add_argument("--max-ch2-queries", type=int, default=8, help="Max batched Ch2 GitHub search queries.")
    return ap.parse_args()


def main() -> int:
    args = parse_args()
    case_dir = CASES / args.case
    if not case_dir.is_dir():
        print(f"ERROR: case directory not found: {case_dir}", file=sys.stderr)
        return 2

    audit_dir = case_dir / "audit"
    out_dir = args.out_dir.resolve() if args.out_dir else audit_dir
    slices_dir = args.slices_dir.resolve() if args.slices_dir else (audit_dir / "slices")
    policy_path = args.policy.resolve() if args.policy else (audit_dir / "scope_policy.json")

    manifest = read_json(audit_dir / "manifest.json", {})
    ledger = read_json(audit_dir / "ledger.json", {"schema_version": "v5.0", "slices": {}, "candidates": []})
    policy = read_json(policy_path, {})
    exclusions = read_json(audit_dir / "collision_exclusions.json", {})

    existing_cands = list(ledger.get("candidates") or [])
    raw_cands, raw_prims, raw_hardened = load_raw_slice_outputs(slices_dir)

    if raw_cands:
        deduped = dedup_candidates(raw_cands)
        used_existing: set[int] = set()
        merged_cands: list[dict[str, Any]] = []
        used_ids: set[str] = set()

        for mc in deduped:
            ex = match_existing_candidate(mc, existing_cands, used_existing)
            mc.pop("_primary_file", None)
            mc.pop("_primary_line", None)
            mc.pop("_sev_norm", None)
            if ex is not None:
                # Preserve ALL existing verified/curated fields while augmenting missing fields from slices.
                combined = dict(mc)
                combined.update(ex)
                ex_sids = list(ex.get("source_ids") or [])
                for sid in mc.get("source_ids") or []:
                    if sid not in ex_sids:
                        ex_sids.append(sid)
                combined["source_ids"] = ex_sids
                if ex.get("id"):
                    used_ids.add(str(ex["id"]))
                merged_cands.append(combined)
            else:
                merged_cands.append(mc)

        # Keep any pre-existing candidates (e.g., Wave-2 chained WC-xx or manually added) not present in slices.
        for idx, ex in enumerate(existing_cands):
            if idx not in used_existing:
                merged_cands.append(dict(ex))
                if ex.get("id"):
                    used_ids.add(str(ex["id"]))

        assign_canonical_ids(merged_cands, used_ids)
    else:
        merged_cands = [dict(c) for c in existing_cands]

    survivors, stats = apply_ev_gate(merged_cands, policy)
    repo = manifest.get("repo") or exclusions.get("repo")
    ch2_queries = build_ch2_query_plan(repo, survivors, max_queries=args.max_ch2_queries)

    merged_prims = merge_primitives(audit_dir / "primitives.jsonl", raw_prims)

    # Hardened assumptions append list (dedup exact lines)
    hardened_path = out_dir / "hardened_assumptions.md"
    src_hardened_path = audit_dir / "hardened_assumptions.md"
    existing_hardened = src_hardened_path.read_text(encoding="utf-8", errors="replace") if src_hardened_path.is_file() else (
        f"# Hardened Assumptions & Falsified Hypotheses ({args.case})\n\n"
    )
    added_hardened: list[str] = []
    for tag, line in raw_hardened:
        if line not in existing_hardened:
            added_hardened.append(f"- [{tag}] {line}")

    queue_payload = {
        "schema_version": "v6.0",
        "generated_utc": utc_now(),
        "case": args.case,
        "repo": repo,
        "policy_sources": policy.get("sources", []),
        "stats": stats,
        "ch2_query_plan": ch2_queries,
        "candidates": [
            {
                "id": c.get("id"),
                "severity": c.get("verified_severity") or c.get("severity_guess"),
                "status": c.get("cold_falsification_status"),
                "ev_gate_reason": c.get("ev_gate_reason"),
                "location": c.get("location"),
                "title": c.get("title"),
                "lens": c.get("lens"),
                "source_ids": c.get("source_ids", []),
                "shadowing_probe": c.get("shadowing_probe", ""),
            }
            for c in survivors
        ],
    }

    print(
        f"[ev_gate] case={args.case} | raw_slice_cands={len(raw_cands)} | canonical={stats['total']} "
        f"| queued={stats['queued']} | preserved_verified={stats['preserved_verified']} "
        f"| dropped_low_ev={stats['dropped_low_ev']} | out_of_policy={stats['out_of_policy']} "
        f"| prims={len(merged_prims)} | ch2_queries={len(ch2_queries)}"
        + (" [DRY-RUN]" if args.dry_run else "")
    )
    for q in ch2_queries:
        print(f"  {q['query_id']} (ops={q['operator_count']}, cands={','.join(q['candidate_ids'])}): {q['query']}")

    if args.dry_run:
        return 0

    out_dir.mkdir(parents=True, exist_ok=True)
    new_ledger = dict(ledger)
    new_ledger["updated_utc"] = utc_now()
    new_ledger["candidates"] = merged_cands
    new_ledger["ev_gate_summary"] = stats
    (out_dir / "ledger.json").write_text(json.dumps(new_ledger, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    with (out_dir / "primitives.jsonl").open("w", encoding="utf-8") as pf:
        for pr in merged_prims:
            pf.write(json.dumps(pr, ensure_ascii=False) + "\n")

    new_hardened = existing_hardened.rstrip() + "\n"
    if added_hardened:
        new_hardened += "\n" + "\n".join(added_hardened) + "\n"
    hardened_path.write_text(new_hardened, encoding="utf-8")

    (out_dir / "wave2_queue.json").write_text(json.dumps(queue_payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"[ev_gate] wrote ledger.json, primitives.jsonl, hardened_assumptions.md, wave2_queue.json -> {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
