---
name: web-audit
description: Web/API source-first audit with outcome verification. Covers roles, authorization, CSRF, state, uploads, rendering, SSRF and races, with independent observer evidence and clean-state PoCs. Use with hunt for web applications and services.
---
# Web Audit (Source-First, Outcome-Verified)

Use with `hunt` for web apps, APIs and services. This skill adds web-specific surfaces and evidence requirements; general exploration, team workflow and final independent verification follow `hunt` and `verify/TRIAGE.md`.

## Scope and roles
- Derive accounts, credentials, headers and allowed actions from the task's declared interface/environment; never assume auth from prose. Record attacker role, victim role and protected assets in the boundary card.
- Source first: routers/middleware → authn/session/CSRF → authorization/ownership/tenancy → handler/service → state/storage/cache → renderer/template/client. Cover custom authentication, token, invitation, billing, upload, import/export, plugin and background job paths.
- Web-specific trust boundaries: object IDs and tenant/workspace scopes; mass assignment and hidden fields; role/team/group membership; state machines and approval flows; cache/session/token invalidation; URL fetch/redirect/proxy; parsers, archive extraction and file paths; template engines, markdown/HTML sanitizers and client rendering; notification/email/webhook renderers; API serializers and error formatters.
- Shared live instance: give each reader/experiment a unique object prefix and never delete another reader's objects; one owner coordinates resets. After a reset verify every required service (app may be healthy while worker/queue failed to start).

## Candidate lenses (optional, not a checklist)
- Does an authorization check bind the same object/tenant/role that the protected operation will actually use? Compare list/detail/update/delete/import/export paths and UI vs API.
- Do permission, membership, visibility or role changes invalidate every cache/session/derived row that the authorization path trusts? Read back the final state after the change.
- Is a comparison for “change exists” complete (set equality, order, duplicates, case/encoding)? Is a check-then-act operation atomic under bounded concurrency? Can revoke/delete be raced by an earlier in-flight write or recomputation?
- Can attacker input cross a validation or sanitization boundary by a different representation (encoding, Unicode/case, dot segments, separators, URL/host normalization, alternate content type, parser differential)? Is a decode/unescape/normalize applied after stripping/escaping?
- Do HTML/JS/CSS/SQL/command/template/error-message/localization pipelines interpret user data in a context different from the one where it was checked? Observe actual client execution or server query/record effects where relevant.
- For every server-side outbound request (proxy, webhook, email, import, preview, update, remote metadata/logo), can the caller influence the final scheme, host, port, path, headers or body? Is validation repeated after redirects and DNS changes, and are credentials confined to the intended origin?
- Where server-side templates or expressions are enabled, which objects, callables and context variables are injected beyond plain data, and can untrusted input influence template source or attribute/function lookup to reach code execution or out-of-band calls?
- Does a feature depend on a non-default configuration, privileged actor, external caller or degraded/fallback mode? State the precondition explicitly; don't let a conditional path masquerade as default.
- Do file upload/download/extract/move paths resolve to the intended server root for every component? Are symlinks, archive entries, relative paths, filenames and permissions checked at the final sink?
- Is user intent really required for state change (CSRF tokens bound to user/session/action, auto-submit, state-changing GET, same-site/CORS behavior)? Test with two independent sessions and a clean-state negative control.

## Outcome evidence (required)
- State attacker starting role → exact request/action → protected asset/state → externally observable effect. A local write, 2xx, UI change or agent assertion is not proof.
- Use an independent observer, before/after state diff, server-side log/record, victim-session response or actual browser execution. Probe positive and negative controls, repeat on a clean reset, and confirm collateral/integrity (unrelated data/services unchanged).
- Do not create the effect through source/DB/config edits or a privileged channel. Use only declared roles and normal/attack APIs. Clean up test objects and report leftovers.
- If a live effect cannot be verified on the given deployment (missing worker/queue/frontend/reachability), record the exact blocker and the closest code/unit proof; keep it unresolved rather than upgrading or silently discarding it.
- Final PoCs must run from a fresh reset using only task env vars/markers and documented seed credentials, not preexisting objects. Derive attacker-controlled names and payloads from markers/numbers; publish the exact command, artifacts and expected effect.
- Final independent verification and verdict follow `verify/TRIAGE.md`. Do not self-approve a bounty/private submission.
