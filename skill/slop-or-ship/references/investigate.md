# Investigate

## Triage the rule findings
For each high and medium, open the file and answer with code, not a hunch:
- **Secret:** is it a live credential, or a placeholder, hash, public key or test value? What uses it? Don't try it.
- **Injection:** trace backwards. Can someone outside reach this input, and what cleans it on the way?
- **Phantom package:** typo, alias, transitive package, or invented? What is it supposed to do?
- **Vulnerable package:** is the affected feature used here? If you can't tell, leave the finding.
- **Swallowed error:** what does the user see when it fails?

Confirm it, dismiss it with a quote that shows why, or leave it alone if you can't tell.

## Hunt for what rules miss
Read the README first and list what it claims. Then read entry points, login, payments, data access, uploads, admin routes and webhooks. Look for:
1. **Claims with no code.** A feature the README or UI promises that is missing, stubbed or returns fixed data.
2. **Missing checks.** Routes with no login check; records fetched by an ID without checking the owner; webhooks with no signature check; rules enforced only in the browser.
3. **Invented APIs.** Methods or options that don't exist in the version installed.
4. **Fake success.** Errors turned into empty lists, defaults or "ok".
5. **Hollow tests.** Tests that mock the thing under test, or restate the code.
6. **Unfinished rewrites.** Two ways of doing the same thing, dead files, code nothing calls. Search for callers before saying so.
7. **Wrong logic.** Off-by-one, time zones, money in floats, races, unbounded queries.

## Bar for adding a finding
You can name the input or state, the path through the code, and the damage. Style, naming and "could be cleaner" don't count. Never say AI wrote it: you can't know, and it doesn't matter.

- **high:** a stranger or an ordinary user can cause data loss, exposure, account access or lost money, or a core promised feature is fake.
- **medium:** real bug or risk with a narrower trigger.
- **low:** worth fixing, little harm.
