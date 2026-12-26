---
name: hunt
description: Lean V7 unshackled LLM-driven security hunting workflow using zero-scanner structural mapping (repo_map.py), Playground bounded-chunk anti-satisficing, post-hypothesis 4C16G/Docker verification, and cold-context Cynical Triager review.
---

# Lean V7 Hunting Guide (Zero-Scanner · Zero-Shackle · Anti-N/A)

## 1. 3-Line Threat-Model Boundary Card
Before reading code or dispatching `/swarm` hunters, inspect `SECURITY.md` (or `audit/scope.md`) and top-level architecture, then write three lines and pass them verbatim to every hunter:
1. **Attacker identity & controlled inputs** (unauthenticated, low-priv tenant, untrusted repo/archive/webhook/AI prompt, etc.).
2. **Already-privileged baseline (no water bugs)**: what legitimate high-priv roles *already* have by design (e.g., arbitrary script step, admin CLI, host root) — do not report capabilities inside that baseline.
3. **Explicit defenses & prior CVE precedents**: named checks, sandboxes, validators, or historical advisories that prove a bypass matters to the vendor.

## 2. Zero-Scanner Exploration + Playground Anti-Satisficing
Run structural mapping only — **never run static scanners before LLM exploration** (they anchor attention on trivial duplicates):
```bash
python3 tools/repo_map.py --case <slug>
```
- **`< 25k` ProdLOC (`whole_repo`)**: dispatch 2 `/swarm` hunters over the whole repo from orthogonal mental angles (e.g., *Inputs / Parsers / Protocol / Deserialization* vs *Auth / State / Persistence / Side-Effects*).
- **`>= 25k` ProdLOC (`chunked`)**: coordinator picks the trust-boundary chunks from `audit/repo_map.md` and assigns **one bounded `3k–6k LOC` chunk per `/swarm` hunter** (small enough for deep reading, zero scanner risk hints).

**Soft Anti-Satisficing Contract** (discipline, not a Stop Hook or 100%-file JSON bureaucracy):
- Finding 1–2 bugs does **not** finish a chunk. Read all trust-boundary code inside the assigned chunk.
- For every candidate found, run a **Shadowing Follow-Up**: *"If this bug is patched tomorrow, what deeper or adjacent bug remains behind it?"*
- End each chunk report with a **3–5 line Coverage Receipt**:
  - Subsystems/files actually read deeply.
  - Non-obvious defenses verified safe.
  - Cross-chunk primitives handed off to other chunks (e.g., untrusted field entering another chunk's decoder/sink).

## 3. Adversarial Reading & Deep Semantic Bug Classes
Do not trust defensive comments (`already validated`, `safe here`, `before`, `skip`, `exempt`, `fallback`, `cannot happen`) — verify them against actual callers and data flow. Prioritize deep flaws static rules miss:
- **Representation Differential (`R1 != R2`)**: validator parses/normalizes differently from consumer (URL fragments, path normalization, Unicode/case, dual JSON/YAML/XML parsers).
- **Non-Monotonic State Laundering**: `0 -> 1 -> 0` toggles, set/collection merges, cache/queue poisoning, retries, or replay flipping authorization/trust state.
- **Provenance Loss**: privileged consumer trusting unauthenticated or low-privilege data written through an indirect store, CRD, header, webhook, or file.
- **Non-Mainline Lifecycles**: restore, sync, import/export, migrate, rollback, batch, callback, upgrade, and teardown paths.

## 4. Post-Hypothesis 4C16G/Docker Verification & Amplification
Spend compute **only after** LLM reasoning forms a concrete hypothesis:
- **Share build notes once**: before spawning parallel verification workers, run one minimal build/test pass in a single worktree and put the exact working command plus environment quirks (e.g., SDK version/flag overrides) in `audit/env_notes.md` or directly in worker briefs so workers do not repeat the same setup errors.
- **3-strike loop stop**: if a verification worker hits the same build/environment error 3 consecutive times without progress, stop immediately and report the blocker to the coordinator (or mark `HOLD`/falsified) instead of churning turns.
1. **Isolate & reproduce**: `python3 verify/tools/case.py worktree <slug> <id> --source repo`; run native unit/integration tests or direct restricted Docker containers:
   ```bash
   docker run --rm -p 127.0.0.1:<port>:<container_port> --memory=4g --cpus=2 <image>
   ```
2. **Targeted semantic fuzzing / property tests** (optional, when parsing/state complexity warrants): write a focused 30-line `go test -fuzz` / Hypothesis / differential test and run under `nice -n 10` (`GOMAXPROCS=2`).
3. **Cold empirical bar**: prove **positive PoC + negative control + minimal patch regression** in isolation.
4. **Post-discovery variant sweep**: *only after* confirming a real bug, run `rg` or one-liner `ast-grep` across the entire repo to catch sibling instances and turn one finding into a complete family.
5. Clean up temporary containers and worktrees (`case.py worktree-clean <slug>`).

## 5. Cold Triager Gate & Dual Delivery
1. Dispatch a **fresh, cold-context `/swarm` reviewer** using `verify/TRIAGE.md` (`SHIP` / `HOLD` / `DROP`).
2. Verify all four collision channels (`git log --all` incl. remote branches/unmerged PRs, GH Open+Closed Issues/PRs, OSV/CVE/GHSA, latest final release tag) — mark unqueried channels `Unverified`.
3. Only `SHIP` findings become standalone submissions: write Chinese master `report/report.md`, run `case.py export` for clean English single-vulnerability packs (no internal jargon), and finish with `case.py seal <slug>` / `python3 tools/sanitize_check.py <path>` (must exit `0`).
