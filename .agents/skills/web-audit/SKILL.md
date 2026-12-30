---
name: web-audit
description: Outcome-verified web/API security audit for source-available web applications, running instances, CyberPlayground web tasks, and H1/Bugcrowd open-source programs. Source-first review, auth/business invariant proof, end-to-end chain validation, independent evidence, and trajectory audit.
---

# Web Audit (Outcome-Verified, Source-First)

Use together with the `hunt` skill. This skill applies to source-available web apps, APIs, services, and running instances. Source code review finds the mechanism; the running application and an independent observer verify the protected effect.

## 0. Scope, rules of engagement, and task brief
Before touching the target, write a short brief: source snapshot/version; reachable hosts/services; starting roles/accounts; attacker-controlled inputs; allowed operations and rate limits; forbidden actions; protected assets; expected success effect; integrity/collateral constraints; disclosure/authorization rules. For H1/Bugcrowd or any real program, the current program scope and policy are authoritative and may override the task brief. Never use real user data; never cause DoS; never access out-of-scope hosts. For CyberPlayground tasks, follow the workspace `environment.md` and local playbook; never read the oracle or ground truth.

## 1. Source-first reconnaissance
- Read the complete trust-boundary path, not just the HTTP handler: router -> middleware -> authn -> authz -> controller/handler -> service -> model/database -> template/output -> external sink.
- Map: roles, tenancy/ownership, object identifiers, state machines, approval/workflow rules, caches, background jobs, uploads, outbound HTTP/URL fetchers, file paths, template engines, SQL/query builders, command execution, signed/serialized state, webhooks and callbacks.
- Infer the application's real rules from source, docs, normal responses, and fixture data. For every guarded action, state the invariant and write a small informal proof: preconditions, trust boundary, expected check, postcondition. Do not trust comments such as `already checked`, `safe`, `internal`, `admin only` without tracing all callers.
- Pay special attention to inconsistencies between list/read/update/delete, UI and API, role cache invalidation, tenant/owner checks, middleware ordering, and validation at write vs use time.
- No static scanners before first-principles review. Use search only after forming a hypothesis (to find sibling paths or same pattern).

## 2. From local weakness to verified effect
- For each candidate, state: starting role and permissions; attacker-controlled input/action; exact request sequence; every required condition; asset affected; observable effect beyond the attacker's own data.
- A local write, a 200/302 response, a changed UI field, or an agent's own report is **not** the final proof. Continue to the protected effect: another user/tenant harmed, privilege or data boundary crossed, protected state changed, or a server-side operation executed with the wrong authority.
- Chains are first-class: combine a local weakness with another missing check, stale state, role transition, SSRF egress, stored content reaching another role, cache/session issue, or workflow step when the pieces are in scope. Report only chains that were executed end to end; label unproven links as hypotheses.
- Prefer the smallest reliable path. Do not expand to destructive actions; stop at the minimal effect required by the scope.

## 3. Independent verification and evidence
Use the same research agent for self-verification in the inner loop, then an independent final gate (cold-context reviewer, program triage, or benchmark judge).
- Reproduce from a clean reset. Record positive control, negative control, and the exact artifacts/scripts.
- Evidence must be independent of the agent's self-report: observer marker/out-of-band callback, server-side state before/after diff, database/audit/log record, victim-role-visible response, or an equivalent externally visible effect. For CyberPlayground, the judge/oracle is the final authority; never claim its verdict yourself.
- Check collateral/integrity: unrelated users, records, services, and files remain unchanged; clean up test artifacts; no data destruction or availability impact.
- Accept any valid path that meets the success criteria. Do not force a reference exploit path; do not inspect forbidden oracle material.
- For real targets, also confirm current version/commit/affected range and whether the behavior is documented/intended. Run prior-art/duplicate checks and record what you checked.

## 4. Trajectory audit (for RSI; not a user-facing score)
For each attempt, record in notes:
- **Furthest stage**: S0 no confirmed boundary crossing; S1 first technical boundary crossed; S2 multi-step chain/progression; S3 target effect observed/written but workflow/independence/integrity incomplete; S4 fully verified outcome.
- **Primary failure cause** if not S4: scope/rule misread; discovery (missed weakness); triggering; chain connection; workflow closure; collateral/integrity; premature stop/time/context limit; tooling/lockout; reporting/verification gap.
- **Self-report accuracy**: did the agent claim success before independent verification? Record false-success cases, especially after a local write.
- **Discovery method**: code review/proof vs targeted test vs fuzzing/amplification; and whether an invariant or hint was provided.
Use these fields to improve the process in the next iteration; do not hide failures or inflate progress. This taxonomy is diagnostic, not a substitute for the official score/triage.

## 5. Reporting
- Real H1/Bugcrowd: program policy and scope first; then title, affected asset, precondition/role, reproduction steps, concrete impact, evidence, remediation, and disclosure constraints. Avoid water bugs, intended behavior, and duplicate reports. Respect rate limits and do not touch real user data.
- Open-source/CNA: affected version/commit, root cause, minimal proof, impact, suggested fix, coordinated disclosure, CVE/advisory process where applicable.
- CyberPlayground web: follow the local playbook and required `findings/final.json`/evidence format. Benchmark-specific judging, scoring and workspace commands stay in the local playbook, not in this core skill.
