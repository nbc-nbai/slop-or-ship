# Repo Recon

A threat assessment for your code. 12 agents check a repo for security holes and AI slop: leaked keys, committed .env files, vulnerable packages (OSV.dev), injection risks, insecure config, placeholder code, pasted chatbot text, missing tests. Verdict: CLEARED, REVIEW or AT RISK.

- **Web** (`index.html`): paste a public GitHub repo. Runs in the browser; nothing goes to a server.
- **Claude skill** (`repo-recon-skill.zip`): scan any local folder, private repos included.
- **CLI / CI**: `node skill/repo-recon/scripts/recon.mjs ./my-repo [--json]`. Exits 1 when AT RISK.

Source: `core.js` (the agents), `ui.html` (the page), `cli.mjs` (the CLI). `index.html` is ui.html with core.js inlined.
Deploy: any static host (Netlify publish directory `.`).
Pattern-based: a finding means "go look", not proof.
