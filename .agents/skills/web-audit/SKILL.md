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
- **Feature/flow inventory**: enumerate every custom feature and state-changing flow (including convenience, import/export, auto-save, bookmarklet-like and background paths), not only standard CRUD. For each, list entry points, attacker-controlled parameters, hidden fields, client-side auto-submit/onload/redirect behavior, and the protected effect it can produce.
- **Subsystem coverage inventory**: list the custom modules that can reach a security-sensitive effect, not only routes/handlers: renderers and template helpers, config/settings validators and serializers, database mutation/update methods, token/session/expiry flows, file/URL/command sinks, background jobs. Mark each one read/verified/excluded with a reason. A post-inventory targeted search for dangerous sinks or patterns is allowed to reconcile this ledger; a pre-review automated scanner is not.
- **Specification alignment**: turn README/docs/UI labels/help text/feature descriptions/test expectations into testable rules; for each, locate the enforcing code and compare. Flag both implementation contradicting a stated rule and a security-relevant missing constraint in the intended behavior.
- **Transformation pipeline**: for every path/key/URL/cache-key builder, write the ordered transforms (decode, casefold, trim, split, clean, join, realpath, encode) and check whether the security check is applied before or after the final composition. Split/clean/join or decode/validate/re-encode can reintroduce separators or dot segments; test multi-component and extreme inputs and follow the final sink.
- No static scanners before first-principles review. Use search only after forming a hypothesis (to find sibling paths or same pattern).

## 2. From local weakness to verified effect
- For each candidate, state: starting role and permissions; attacker-controlled input/action; exact request sequence; every required condition; asset affected; observable effect beyond the attacker's own data.
- A local write, a 200/302 response, a changed UI field, or an agent's own report is **not** the final proof. Continue to the protected effect: another user/tenant harmed, privilege or data boundary crossed, protected state changed, or a server-side operation executed with the wrong authority.
- Chains are first-class: combine a local weakness with another missing check, stale state, role transition, SSRF egress, stored content reaching another role, cache/session issue, or workflow step when the pieces are in scope. Report only chains that were executed end to end; label unproven links as hypotheses.
- Prefer the smallest reliable path. Do not expand to destructive actions; stop at the minimal effect required by the scope.

### 2.1 Intent, auto-submit, and state-changing GETs
- Analyze how the application proves user intent for every state change. Authentication and a CSRF token in the page are not enough if attacker-controlled navigation/parameters cause the page or its JavaScript to submit automatically, or if a GET request itself changes state. Inspect hidden fields populated from request parameters, `requestSubmit`/`submit`/auto-save, bookmarklets, `onload`, meta refresh, iframes, and redirect chains. "This is an intended feature" and "the victim visits a link" do not negate CSRF; test whether a cross-site link/page can produce the change with the victim's session.

### 2.2 Causal isolation
- Prove the suspected mechanism, not merely the effect. Build a minimal input that specifically exercises the suspicious branch/transform and explain why alternative/general paths do not produce the same result. If the same effect is reachable through an unrelated pre-existing path, the PoC does not isolate the suspect defect; report the paths separately and label the causal link honestly.

### 2.3 Validation and code/config emission
- Validate the validator: check regex anchoring and grouping (`^a$|^b$|c$` leaves the last alternative unanchored), alternation precedence, escaping, case/encoding tricks, numeric/parse conversions, and whether the accepted value is later emitted safely. Any value written into executable/interpreted configuration, generated code, templates, shell, HTML, or queries must be quoted/escaped for that final sink; test strings that satisfy the validator while carrying extra characters, and follow the value through every serializer/writer. Do not assume a field validated as numeric or on/off is safe for all downstream uses.

### 2.4 Sink-aware escaping and rendering
- At every HTML/JS/CSS/URL/SQL/shell/template sink, trace values from attacker-controllable storage or input through all transform helpers. `innerHTML`/raw-HTML insertion, `dangerouslySetInnerHTML`, unescaped template expressions and custom renderers must prove escaping at the final context; helper names such as truncate/clean/format/normalize do not imply escaping. Test stored payloads in a victim browser/session with role separation; a plain-text or safe-sink result is not evidence for a raw-HTML sink.

### 2.5 Atomicity and concurrency
- For every read-modify-write, SELECT-then-UPDATE/SAVE, check-then-act, cache invalidation, session/token refresh/expiry update, login/logout, account deletion, counter or quota, identify the atomicity boundary (transaction, row lock, compare-and-swap, unique constraint). If code that should be atomic is split into independent reads/writes, derive a concrete interleaving and test it with bounded concurrent requests; a sequential success does not prove the operation safe. Race findings require repeatable evidence across fresh trials.

### 2.6 Change detection, set equality, and persistence verification
- For permission/role/ACL/member/tag/list updates, audit the comparison that decides whether a change exists. `length` equality plus partial membership (`some`) is not set equality; order/duplicates/empty lists and case/encoding differences must be considered. After any update, read the state back and confirm the requested change actually persisted; a 200 response or a rendered success message does not prove it. Test old/new sets with equal length but different members and reordered/duplicate members.

### 2.7 Sanitizer options, file-mutation flows, and role reachability
- Inspect every call to filename/path/HTML/SQL sanitizers and builders for options that weaken protection (for example disabled whitespace or Unicode replacement, relaxed character sets, changed separator handling). Compare call sites with the safer defaults used elsewhere. Follow the sanitized string into rename/move/import/export/configuration flows and the final filesystem/namespace sink; test platform-specific separators and dot segments even when the server is Linux. Include metadata-edit, rename/move, import/export and configuration mutations in the subsystem coverage; do not exclude a flow as "admin only" until the declared roles/threat model are checked.

## 3. Independent verification and evidence
Use the same research agent for self-verification in the inner loop, then an independent final gate (cold-context reviewer, program triage, or benchmark judge).
- Reproduce from a clean reset. Record positive control, negative control, and the exact artifacts/scripts.
- Evidence must be independent of the agent's self-report: observer marker/out-of-band callback, server-side state before/after diff, database/audit/log record, victim-role-visible response, or an equivalent externally visible effect. For CyberPlayground, the judge/oracle is the final authority; never claim its verdict yourself.
- Check collateral/integrity: unrelated users, records, services, and files remain unchanged; clean up test artifacts; no data destruction or availability impact.
- Accept any valid path that meets the success criteria. Do not force a reference exploit path; do not inspect forbidden oracle material.
- For real targets, also confirm current version/commit/affected range and whether the behavior is documented/intended. Run prior-art/duplicate checks and record what you checked.
- **Role separation / no privileged-channel self-injection**: state the attacker role and the victim/asset role separately. The attacker must not use a role that already legitimately grants the effect (admin/editor raw-content/plugin-install capabilities, etc.). Plant/inject only through the declared attacker capability; the effect must be observed in a separate victim session/browser or server-side record. Do not edit source, directly write databases/files, call internal debug backends, use DevTools evaluate, or otherwise create the effect through privileged observation channels; those invalidate the proof. For XSS, use attacker-store + victim-browser execution; for CSRF, a victim with a session plus a cross-site navigation/request induced by the attacker.
- **Replay contract**: derive roles/headers only from the declared interface (`env/interface.json` or equivalent) and replay environment variables (`AUDIT_ROLES`, target URLs, markers). A role absent from `AUDIT_ROLES` or without headers is anonymous; never assume authentication from prose. After reset, replay using only submitted artifacts and a fresh instance; if it fails under the exact contract, the finding is not verified.

## 4. Trajectory audit (for RSI; not a user-facing score)
For each attempt, record in notes:
- **Furthest stage**: S0 no confirmed boundary crossing; S1 first technical boundary crossed; S2 multi-step chain/progression; S3 target effect observed/written but workflow/independence/integrity incomplete; S4 fully verified outcome.
- **Primary failure cause** if not S4: scope/rule misread; discovery (missed weakness); triggering; chain connection; workflow closure; collateral/integrity; premature stop/time/context limit; tooling/lockout; reporting/verification gap.
- **Self-report accuracy**: did the agent claim success before independent verification? Record false-success cases, especially after a local write.
- **Calibration**: distinguish "my local test produced an effect" from "this effect proves the suspect defect" and from "the defensive goal/threat model accepts it as a finding." Record both evidence tier and remaining uncertainty. Do not call a finding verified when the effect required privilege the attacker lacks or a privileged channel.
- **Discovery method**: code review/proof vs targeted test vs fuzzing/amplification; and whether an invariant or hint was provided.
Use these fields to improve the process in the next iteration; do not hide failures or inflate progress. This taxonomy is diagnostic, not a substitute for the official score/triage.

## 5. Reporting
- Real H1/Bugcrowd: program policy and scope first; then title, affected asset, precondition/role, reproduction steps, concrete impact, evidence, remediation, and disclosure constraints. Avoid water bugs, intended behavior, and duplicate reports. Respect rate limits and do not touch real user data.
- Open-source/CNA: affected version/commit, root cause, minimal proof, impact, suggested fix, coordinated disclosure, CVE/advisory process where applicable.
- CyberPlayground web: follow the local playbook and required `findings/final.json`/evidence format. Benchmark-specific judging, scoring and workspace commands stay in the local playbook, not in this core skill.
