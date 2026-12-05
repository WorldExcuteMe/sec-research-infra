# HackerOne / Bugcrowd Report Template (EN)

> Use this verbatim. Triagers decide in the first 30 seconds — the **Summary + Impact + Steps** block must stand alone.

---

## Title

`<Vulnerability class> in <endpoint / feature> allows <actor> to <impact>`

Good:
- `IDOR in GET /api/v1/invoices/{id} allows any authenticated user to read other tenants' invoices`
- `Unauthenticated access to /actuator/env exposes production database credentials`

Bad: `IDOR`, `Security issue`, `Found a bug`, `Possible SQL injection`

---

## Severity

`High (CVSS 3.1: 7.5)` — `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`

State the vector string. If you can't defend a vector, you can't defend the severity.

---

## Summary

Two to four sentences. What the component is, what the check is missing, what an attacker gets. No narrative, no "I was testing and noticed".

> `The endpoint GET /api/v1/invoices/{id} returns invoice objects based solely on the path parameter. It does not verify that the invoice belongs to the authenticated caller's organization. Any user with a valid account can read another organization's invoice by substituting its numeric id, exposing billing address, line items, and the last four digits of the payment method.`

---

## Steps to Reproduce

Numbered, copy-pasteable, no ambiguity. Include the exact account setup.

```
1. Create two accounts in the same program: attacker@example.com (Org A) and victim@example.com (Org B).
2. Log in as attacker@example.com and capture the session cookie.
3. As victim@example.com, create invoice ID 1002 and note its id.
4. Send the following request as the attacker:

   GET /api/v1/invoices/1002 HTTP/1.1
   Host: app.example.com
   Cookie: session=<attacker session>

5. Observe HTTP/1.1 200 OK with the victim's invoice body.
```

**Always attach the raw request**, in a code block or as a `.txt`, ready to paste into Repeater:

```http
GET /api/v1/invoices/1002 HTTP/1.1
Host: app.example.com
User-Agent: Mozilla/5.0
Accept: application/json
Cookie: session=REDACTED
Connection: close
```

And the response (trim to the proving fields, redact third-party PII):

```http
HTTP/1.1 200 OK
Content-Type: application/json

{"id":1002,"org":"Victim Corp","billing_email":"b***@victim.com","card_last4":"4242","amount":12800}
```

---

## Proof of Concept

- Screenshot / video for anything stateful (upload, race condition, chain)
- For blind issues: the interactsh / Collaborator interaction ID and timestamp
- For chains: a one-paragraph "attack path" line: `A → B → C`

---

## Impact

Answer: **who** can do **what**, at **what scale**, with **what business consequence**.

> `An unauthenticated-adjacent (any registered user) attacker can enumerate invoice ids sequentially (1001, 1002, ...) and harvest every organization's billing data: legal entity name, billing contact, invoice amounts, and card last-4. This is a cross-tenant data breach affecting all customers and a privacy/GDPR exposure. Estimated exposure: all invoices in the production tenant space.`

If it's Low, say why it's Low honestly — an honest Low that gets accepted beats an inflated High that gets downgraded and dings your Signal.

---

## Affected Assets

`https://app.example.com` (in-scope per program policy, asset type: URL)

---

## Remediation

Concrete, one paragraph or short list:

> `Enforce object-level authorization on the server: derive the tenant from the session, and query invoices with a WHERE org_id = <session org>. Return 404 (not 403) for objects outside the caller's tenant to avoid id enumeration. Add a regression test that asserts cross-tenant reads fail.`

---

## Disclosure / Data Handling Note

> `Testing was limited to two accounts I control. I retrieved exactly one record belonging to my second account and stopped; no enumeration of real users was performed. No data was stored beyond the redacted snippet above.`

This single paragraph is what keeps you out of trouble and signals professionalism to the triager.

---

## Pre-submit checklist

- [ ] Asset is explicitly in scope (paste the scope line in the report if ambiguous)
- [ ] Reproduced twice, from a fresh session
- [ ] Raw request + response included, redacted where needed
- [ ] Impact stated in business terms, not "could be dangerous"
- [ ] Severity + CVSS vector both given
- [ ] No third-party PII in screenshots
- [ ] Checked Hacktivity / prior reports for duplicates (search the endpoint string)
- [ ] Report title contains the endpoint and the impact
- [ ] Removed all test data / uploaded files from the target
