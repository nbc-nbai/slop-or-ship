# Slop or Ship

A threat assessment for your code. 12 scanners check a repo for security holes and AI slop: leaked keys, committed .env files, vulnerable packages (OSV.dev), injection risks, insecure config, placeholder code, pasted chatbot text, missing tests. Verdict: SHIP, DRY DOCK or SLOP.

- **Web** (`index.html`): paste a public GitHub repo. Runs in the browser; nothing goes to a server.
- **Claude skill** (`slop-or-ship-skill.zip`): scan any local folder, private repos included.
- **CLI / CI**: `node skill/slop-or-ship/scripts/slop-or-ship.mjs ./my-repo [--json]`. Exits 1 when SLOP.

Source: `core.js` (the scanners), `ui.html` (the page), `cli.mjs` (the CLI). `index.html` is ui.html with core.js inlined.
Deploy: any static host (Netlify publish directory `.`).
Pattern-based: a finding means "go look", not proof.
