---
name: slop-or-ship
description: Run a security and code-quality threat assessment on a repo. Use when the user asks to check a repo or folder for leaked secrets, vulnerable dependencies, injection risks, insecure config, AI slop, placeholder code or missing tests, or says "slop or ship".
---

# Slop or Ship: repo threat assessment

12 rule-based scanners check a repo, then you (the agent) review the findings with the user. Verdict: SHIP, DRY DOCK or SLOP.

## Run it
1. Work out the target: a local folder (default: the current repo) or a public GitHub repo as `owner/repo`.
2. Run, with Node 18 or newer:
   `node <this skill's folder>/scripts/slop-or-ship.mjs <target> --json`
   Local folders are read on this machine; only package names and versions are sent to OSV.dev. Exit code 1 means SLOP.
3. Read the JSON and report to the user:
   - The verdict, score and counts in one line.
   - High findings first, each with file:line and a one-line fix.
   - Then the structure and slop findings, grouped.
4. Never print a full secret value. The tool masks them; keep them masked.
5. If a real credential is found, tell the user to rotate it: deleting it from the code leaves it in git history.
6. Offer to fix what can be fixed in code (move secrets to env vars, parameterize SQL, add .env to .gitignore, add SECURITY.md). Don't change anything until they say yes.

## What the scanners check
- Security: hardcoded keys and tokens, committed .env/key/credential files, vulnerable packages (OSV.dev), eval and shell injection, SQL built from strings, TLS verification disabled, open CORS, hardcoded JWT secrets.
- Structure: no tests, no CI, very large files, duplicate files, code dumped in the root.
- Slop: placeholder code ("// ... rest of code", "TODO: implement"), pasted chatbot text, placeholder values, backup/copy files, debug prints, TODO piles.
- Hygiene and history: README, LICENSE, SECURITY.md, .gitignore, lockfiles, commits that "removed" a secret.

Pattern-based: a finding means "go look", not proof. Say so when reporting.
