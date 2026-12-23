# Slop or Ship

Rules find it. An agent investigates it.

- **Website** (`index.html`): paste a public GitHub repo. 12 rule-based scanners run in your browser. No AI, no server.
- **Claude skill** (`slop-or-ship-skill.zip`): the same scanners on any folder, then an agentic AI review. It opens the riskiest files, traces whether findings are real, looks for what rules miss, and challenges its own serious findings before they count.
- **CLI / CI** (rules only): `node skill/slop-or-ship/scripts/slop-or-ship.mjs ./my-repo [--json]`

## Verdicts
| Call | Meaning | Exit |
|---|---|---|
| SHIP | Nothing serious in what was read | 0 |
| DRY DOCK | Fixable problems | 0 |
| SLOP | An exposed secret, or too many problems | 1 |
| UNCHARTED | Can't tell: too little code read, or a check failed | 3 |

## Keeping the AI honest
- Every AI finding or dismissal must quote the code. `review.mjs` checks the quote against the file and throws out what doesn't match.
- The model never sets the verdict. Code does the scoring.
- A serious AI finding counts as serious only after a second pass fails to knock it down.
- AI can't clear a leaked credential alone; the result is UNCHARTED until a person looks.

## Limits
A finding means "go look", not proof, and this is not a full audit. Rules cover JavaScript, TypeScript and Python best. It does not claim to detect who or what wrote the code. Package names go to OSV.dev and npm; in the AI review, files the agent opens go to Claude.

## Work on it
`skill/slop-or-ship/scripts/core.js` is the only copy of the scanners; the page loads it directly. After changing the skill: `npm run build && npm test`. Deploy: any static host, publish directory `.`.

## License
MIT. See `LICENSE`.
