# Cynical Triager Card (Cold-Context Pre-Submission Gate)

Run this card in a **fresh, cold-context `/swarm` reviewer** that did **not** participate in hunting the bug.
Give the reviewer ONLY: (1) the candidate draft, (2) the relevant source excerpts, and (3) the hunt's 3-line Threat-Model Boundary Card.

Assume the vendor triager wants to close the report as **Not Applicable** or **Duplicate**. Answer all four checks honestly:

1. **Threat-Model So-What Test**
   - What real privilege, data, or security boundary does the attacker gain *beyond* what they already legitimately possess?
   - Fail immediately if a privileged role already has equivalent capability by design (e.g., arbitrary script execution / cluster admin / intended config power) or if impact relies on unverified speculation.
2. **Explicit Defense / Vendor Precedent Test**
   - Which explicit security check, guard, isolation boundary, or documented invariant in the codebase is bypassed? Or which prior vendor CVE/advisory establishes the same class as in-scope?
   - Fail or downgrade if this is pure missing hardening / defense-in-depth / explicitly excluded in `SECURITY.md`.
3. **Novelty & Collision Test (Anti-Duplicate)**
   - Could default Semgrep/CodeQL rules flag this pattern in seconds? If yes, verify it is genuinely non-trivial or deeply chained before shipping.
   - Check all four channels: `git log --all` (incl. remote branches / unmerged PRs), GitHub Open+Closed Issues/PRs, OSV/CVE/GHSA, and the latest final release tag. Mark any unqueried channel `Unverified`.
4. **End-to-End Empirical Proof Test**
   - Was a real positive PoC **and** a negative control executed locally in an isolated environment (`127.0.0.1`, unit test, or Docker container) demonstrating actual vendor risk with zero hand-waving?

## Verdict

- **`SHIP`**: All 4 checks pass with concrete impact and clean novelty — export standalone English submission pack.
- **`HOLD`**: Plausible real risk, but missing proof, stronger chain, or an unverified collision channel — fix the gap first.
- **`DROP`**: Fails Threat-Model, Explicit Defense, or Novelty/Collision — discard silently; protect researcher signal and do not submit water bugs.
