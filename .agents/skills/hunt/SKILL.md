---
name: hunt
description: Lean source-first security hunting for large codebases. Map structure, split trust-boundary blocks, run a multi-reader proof queue, follow shadows, verify independently, reconcile peers and hand off. Use for source-available targets and general security research.
---
# Lean Security Hunting

Source-available applications/services. Web/API also load `web-audit`. This guide covers discovery and self-verification; final verdict is an independent cold verifier. Keep reasoning free.

## 1. 3-line boundary card
Before deep reading, write: (1) attacker identity and controllable inputs; (2) what legitimate high-privileged roles already have (no-water-bug baseline); (3) explicit defenses and prior advisories relevant to the target.

## 2. Map, divide, and keep a ledger
- Run `python3 tools/repo_map.py --case <slug>` first: structure, entry points, trust boundaries, custom subsystems, likely high-risk blocks. No static scanners before free reading.
- >=25k LOC: split into 3k–6k LOC trust-boundary blocks or effect families; use multiple independent readers; one reader does not close a large repo. Small repos can use two orthogonal readers.
- Large/multi-reader: `python3 tools/proof_queue.py init <run_dir> --target <name> --families ...`; fill shared `recon_pack.md` once before readers start. Each reader reads it first and writes only its own `findings/fragment-<family>.json`, report, PoCs and notes; root maintains `run.json` (`check` fail-closed); handoff uses the same state.
- Read complete paths (entry → authn/authz → handler/service → model/DB → output/sink) and non-mainline lifecycle (restore/sync/import/export/migrate/retry/cancel/rollback/delete). Inventory custom subsystems—renderers/templates, config validators/writers, serializers, path/URL builders, state machines, tokens/sessions, jobs—not just routes; mark read/verified/excluded/unresolved.

## 3. Explore: divergence first, then proof
- Zero pre-scan. LLM sources first: write attacker inputs, preconditions, invariants and postconditions; form hypotheses before running anything. Search (grep/ast-grep) is for finding siblings/callers after a hypothesis.
- Useful questions (optional): do layers normalize/validate the same value differently? Is cached/derived state updated atomically with its source of truth? Does a less-guarded sibling entry reach the same operation? Do errors/fallbacks/flags/content types/downgrade modes change protection? Is a validated value dangerous at a later sink or second grammar? Does an ownership check use a local identifier while the operation keys on another scope?
- Do not stop at the first 1–2 findings. For every candidate do a Shadowing Follow-Up: assume the current bug is fixed, then look for the adjacent guard gap, stale derived state, deeper invariant or alternate path exposed. A shadowed defect that is independently reachable is a separate finding.
- End each block with a 3–5 line coverage receipt: read deeply; verified-safe defenses; cross-block primitives to hand off; unread/unexcluded risks.
- Candidate record: one controlled input → one dangerous operation/state → exact context/precondition → minimal observable proof. If you cannot state this, keep it in notes rather than promoting it.

## 4. Verify in the inner loop
- Minimal targeted run; positive + negative controls; clean state; reproducible commands/output.
- PoC: self-contained, relative paths, LF, env/random markers, no hidden setup. Web/services: independent observer, state diff, record or real browser execution — never self-reported 2xx/local write. Load `web-audit` for Web specifics.
- Do not edit target source/config/DB or use privileged channels to fabricate effect (test harness excepted); no admin/owner capabilities the attacker lacks; clean up and record leftovers.
- Fuzzing only after a hypothesis, bounded; record hypothesis/flavor/budget.
- Layered defects: if B appears only after masking A is fixed, validate B on an A-fixed copy and report separately with dependency; also try an A-bypass on the original.
- Self-verification is inner-loop; final judgement is an independent cold verifier (`verify/TRIAGE.md`). Never self-approve or inflate.

## 5. Team/reader protocol
- First pass independent: readers do not read each other's fragment/report/notes while exploring.
- After first pass: 15–20 min peer reconciliation: read the other's fragment/report (plus targeted checks); challenge false positives, preconditions, duplicates/masking, counterexamples and missed coverage. Write `findings/reconciliation-<family>.md`; never edit peer files/`final.json`. Root merges.
- Context/time/quota interruption: start a fresh reader with the shared `run.json` + `recon_pack.md` + prior notes/scripts. Handoff states verified facts, dead ends, open candidates, next one or two verification steps.
- Lead reads structured state (gate output, fragment summaries, proof lines), not raw logs; keep active tasks bounded and rotate phase leads with the same state pack if context pressure grows.

## 6. Soft attention priors
- `heuristics/attention_priors.yaml` contains open, cross-repo-derived questions only. For an audit, optionally sample at most 2–3 relevant priors as extra lenses; do not treat them as a checklist, exclusion rule, or mandatory procedure. Record which (if any) you used.
- Toolbox: `tools/repo_map.py`, `tools/proof_queue.py`, `verify/tools/case.py`, `verify/tools/prior_art_check.py`, `tools/sanitize_check.py`.
