# santa.ai

Is your repo naughty or nice? 12 agents check a public GitHub repo for leaked keys, committed .env files, vulnerable packages (OSV.dev), injection patterns, insecure config and repo hygiene. Santa makes the call.

One static HTML file. Runs in the browser: the repo is read through GitHub's public API, nothing goes to a server.

- `core.js`: the 12 agents (also runs in Node 18+)
- `ui.html`: the page; `index.html` is ui.html with core.js inlined

Deploy: any static host (Netlify: publish directory `.`).
Limits: public repos, up to 200 files, 60 GitHub API requests an hour per visitor (each scan uses 3). Pattern-based: findings mean "go look", not proof.
