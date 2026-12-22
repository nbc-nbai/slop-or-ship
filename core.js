// Slop or Ship core: 12 rule-based scanners assess a repo for security risk and AI slop.
// Works in the browser (GitHub source) and in Node 18+ (GitHub or local folder source, see cli.mjs).
(function (root) {
  const GH = 'https://api.github.com';
  const RAW = 'https://raw.githubusercontent.com';
  const SKIP_DIR = /(^|\/)(node_modules|vendor|dist|build|out|\.next|\.nuxt|\.git|coverage|__pycache__|\.venv|venv|env|site-packages|target|bin|obj)\//;
  const SKIP_EXT = /\.(png|jpe?g|gif|webp|ico|svg|mp4|mov|webm|mp3|wav|woff2?|ttf|otf|eot|pdf|zip|gz|tar|lock|map|min\.js|min\.css|wasm|onnx|bin|exe|dll|so|dylib|psd|heic|pyc|class|jar)$/i;
  const READ_EXT = /\.(js|mjs|cjs|jsx|ts|tsx|py|rb|go|php|java|kt|cs|rs|sh|bash|yml|yaml|json|toml|ini|cfg|conf|env|tf|html|vue|svelte|sql|properties|xml|txt|md|pem|key)$|(^|\/)(\.env[^/]*|Dockerfile|\.npmrc|\.gitignore|requirements[^/]*\.txt)$/i;
  const CODE = /\.(js|mjs|cjs|jsx|ts|tsx|py|rb|go|php|java|kt|cs|rs|vue|svelte)$/i;
  const MAX_FILES = 250, MAX_SIZE = 400000;

  const AGENTS = [
    { id: 'intake', unit: 'Recon', name: 'Intake', job: 'Pulls the repo and maps its file tree' },
    { id: 'triage', unit: 'Recon', name: 'Triage', job: 'Selects files worth reading, skips vendor and binaries' },
    { id: 'secrets', unit: 'Security', name: 'Secret Sniffer', job: 'API keys, tokens and private keys in code' },
    { id: 'envleak', unit: 'Security', name: 'Exposure', job: '.env, key and credential files committed' },
    { id: 'deps', unit: 'Security', name: 'Supply Chain', job: 'Packages checked against the OSV vulnerability database' },
    { id: 'inject', unit: 'Security', name: 'Injection', job: 'eval, shell commands and SQL built from strings' },
    { id: 'config', unit: 'Security', name: 'Config', job: 'TLS checks disabled, DEBUG on, CORS open' },
    { id: 'structure', unit: 'Structure', name: 'Structure', job: 'Tests, CI, file size, duplication, layout' },
    { id: 'slop', unit: 'Structure', name: 'Slop Detector', job: 'Placeholder code, pasted chatbot text, debug leftovers' },
    { id: 'hygiene', unit: 'Structure', name: 'Hygiene', job: 'README, LICENSE, SECURITY.md, .gitignore, lockfiles' },
    { id: 'history', unit: 'Structure', name: 'History', job: 'Commits that "removed" a secret that may still be in history' },
    { id: 'verdict', unit: 'Command', name: 'Verdict', job: 'Scores the findings and makes the call' },
  ];

  const SECRET_RULES = [
    ['AWS access key', /AKIA[0-9A-Z]{16}/g, 'high'],
    ['GitHub token', /gh[pousr]_[A-Za-z0-9]{36,}/g, 'high'],
    ['Stripe live key', /sk_live_[0-9a-zA-Z]{20,}/g, 'high'],
    ['Anthropic API key', /sk-ant-[A-Za-z0-9_\-]{20,}/g, 'high'],
    ['OpenAI API key', /sk-(?:proj-)?[A-Za-z0-9_\-]{32,}/g, 'high'],
    ['Slack token', /xox[baprs]-[0-9A-Za-z-]{10,}/g, 'high'],
    ['Google API key', /AIza[0-9A-Za-z_\-]{35}/g, 'medium'],
    ['Private key', /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/g, 'high'],
    ['Hardcoded secret', /(?:api[_-]?key|secret|passw(?:or)?d|auth[_-]?token|access[_-]?token)["']?\s*[:=]\s*["']([^"'\s]{12,})["']/gi, 'medium'],
  ];
  const PLACEHOLDER = /(your|example|xxx|changeme|placeholder|dummy|test|sample|<|\$\{|process\.env|os\.environ|getenv|redacted|\*\*\*)/i;

  const INJECT_RULES = [
    ['eval() call', /\beval\s*\(/g, 'medium', /\.(js|mjs|cjs|jsx|ts|tsx|py|php|rb)$/i],
    ['new Function()', /new Function\s*\(/g, 'medium', /\.(js|mjs|cjs|jsx|ts|tsx)$/i],
    ['Shell command built from a template string', /(?<![\w.])(?:exec|execSync|spawnSync)\s*\(\s*`[^`]*\$\{/g, 'high', /\.(js|mjs|cjs|ts)$/i, /child_process|from ["']execa|shelljs/],
    ['subprocess with shell=True', /subprocess\.\w+\([^)]*shell\s*=\s*True/g, 'high', /\.py$/i],
    ['os.system()', /\bos\.system\s*\(/g, 'medium', /\.py$/i],
    ['exec()', /(^|[^.\w])exec\s*\(/g, 'medium', /\.py$/i],
    ['pickle.load on untrusted data', /pickle\.loads?\s*\(/g, 'medium', /\.py$/i],
    ['yaml.load without SafeLoader', /yaml\.load\s*\((?![^)]*Loader)/g, 'medium', /\.py$/i],
    ['SQL built by string concatenation', /["'`]\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^"'`]*["'`]\s*\+\s*\w/gi, 'high', /\.(js|ts|py|php|java|rb|go|cs)$/i],
    ['SQL built with an f-string', /f["'](?:SELECT|INSERT|UPDATE|DELETE)\b[^"']*\{/gi, 'high', /\.py$/i],
    ['SQL built with a template literal', /`\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{/gi, 'medium', /\.(js|mjs|ts)$/i],
    ['SQL built from request input', /(?:query|execute)\s*\([^)]*(?:req\.(?:body|query|params)|\$_(?:GET|POST|REQUEST))/gi, 'high', /\.(js|ts|php)$/i],
    ['innerHTML assignment (XSS risk)', /\.innerHTML\s*\+?=/g, 'low', /\.(js|mjs|jsx|ts|tsx|html)$/i],
    ['dangerouslySetInnerHTML', /dangerouslySetInnerHTML/g, 'low', /\.(jsx|tsx|js)$/i],
  ];
  const CONFIG_RULES = [
    ['TLS verification disabled', /verify\s*=\s*False/g, 'high'],
    ['TLS verification disabled', /rejectUnauthorized\s*:\s*false/g, 'high'],
    ['TLS verification disabled', /NODE_TLS_REJECT_UNAUTHORIZED["']?\s*[=:]\s*["']?0/g, 'high'],
    ['DEBUG left on', /\bDEBUG\s*=\s*True\b/g, 'medium'],
    ['CORS open to any origin', /Access-Control-Allow-Origin["']?\s*[:,]\s*["']\*["']/g, 'medium'],
    ['CORS open to any origin', /origin\s*:\s*["']\*["']/g, 'low'],
    ['Hardcoded JWT secret', /jwt\.sign\([^)]*,\s*["'][^"']{4,}["']/g, 'high'],
  ];
  const SLOP_RULES = [
    ['Chatbot text pasted into code', /As an AI language model|Certainly! Here(?:'s| is)|I hope this helps|Here's the (?:updated|complete|full) code/gi, 'medium'],
    ['Placeholder left where code should be', /(?:\/\/|#)\s*\.\.\.\s*(?:rest|existing|remaining|other)\b|(?:\/\/|#)\s*(?:TODO|FIXME):?\s*implement|throw new Error\(\s*["']Not implemented|raise NotImplementedError/gi, 'medium'],
    ['Placeholder value shipped', /your[-_ ]?api[-_ ]?key[-_ ]?here|YOUR_API_KEY_HERE|lorem ipsum|INSERT_.*_HERE/gi, 'low'],
  ];
  const WEIGHT = { high: 18, medium: 6, low: 2 };

  function parseRepo(input) {
    const s = String(input || '').trim().replace(/\.git$/, '').replace(/\/+$/, '').replace(/\/tree\/.*$/, '');
    const m = s.match(/(?:github\.com[/:])?([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)$/);
    if (!m) throw new Error('Enter a public repo as owner/repo or https://github.com/owner/repo');
    return { owner: m[1], repo: m[2] };
  }
  const mask = (v) => (v.length <= 8 ? '••••' : v.slice(0, 4) + '••••' + v.slice(-2));
  const lineOf = (text, idx) => text.slice(0, idx).split('\n').length;
  const snip = (text, line, hide) => { let l = (text.split('\n')[line - 1] || '').trim(); if (hide) l = l.split(hide).join(mask(hide)); return l.length > 140 ? l.slice(0, 137) + '…' : l; };
  const isExample = (p) => /(example|sample|template|fixture|mock|tests?\/|spec|docs?\/|\.md$)/i.test(p);
  const isTest = (p) => /(^|\/)(tests?|__tests__|spec|e2e)\/|\.(test|spec)\.[jt]sx?$|_test\.(py|go)$|(^|\/)test_[^/]*\.py$/i.test(p);

  async function pool(items, n, fn) {
    const out = new Array(items.length); let i = 0;
    await Promise.all(Array.from({ length: Math.min(n, items.length) }, async () => {
      while (i < items.length) { const k = i++; try { out[k] = await fn(items[k], k); } catch (e) { out[k] = null; } }
    }));
    return out;
  }

  // GitHub source: returns {label, branch, paths, pick(list)->files, commits(), fileUrl}
  function githubSource(input, fetchFn) {
    const { owner, repo } = parseRepo(input);
    const getJSON = async (url) => {
      const r = await fetchFn(url, { headers: { Accept: 'application/vnd.github+json' } });
      if (r.status === 403 || r.status === 429) throw new Error('GitHub rate limit reached (60 requests an hour without sign-in). Try again later, or run the downloadable skill locally.');
      if (r.status === 404) throw new Error('Repo not found or private. The web version reads public repos only; the skill can scan private ones locally.');
      if (!r.ok) throw new Error('GitHub answered ' + r.status);
      return r.json();
    };
    let branch;
    const enc = (p) => p.split('/').map(encodeURIComponent).join('/');
    return {
      label: `${owner}/${repo}`,
      async load() {
        const meta = await getJSON(`${GH}/repos/${owner}/${repo}`);
        branch = meta.default_branch;
        const tree = await getJSON(`${GH}/repos/${owner}/${repo}/git/trees/${encodeURIComponent(branch)}?recursive=1`);
        const blobs = (tree.tree || []).filter((t) => t.type === 'blob').map((b) => ({ path: b.path, size: b.size || 0 }));
        return { branch, blobs, truncated: !!tree.truncated, license: !!meta.license };
      },
      async read(list) {
        const texts = await pool(list, 8, async (b) => { const r = await fetchFn(`${RAW}/${owner}/${repo}/${encodeURIComponent(branch)}/${enc(b.path)}`); return r.ok ? r.text() : null; });
        return list.map((b, i) => ({ path: b.path, text: texts[i] }));
      },
      async commits() {
        try { const c = await getJSON(`${GH}/repos/${owner}/${repo}/commits?per_page=50`); return c.map((x) => ({ message: (x.commit && x.commit.message) || '', url: x.html_url })); } catch (e) { return []; }
      },
      fileUrl: (p, line) => `https://github.com/${owner}/${repo}/blob/${branch}/${enc(p)}${line ? '#L' + line : ''}`,
    };
  }

  async function scan(input, opts = {}) {
    const fetchFn = opts.fetch || (root.fetch && root.fetch.bind(root));
    const src = opts.source || githubSource(input, fetchFn);
    const on = opts.onEvent || (() => {});
    const findings = [];
    const add = (agent, f) => { const x = { agent, ...f }; findings.push(x); on({ type: 'finding', agent, finding: x }); };
    const count = (id) => findings.filter((f) => f.agent === id).length;
    const start = (id) => on({ type: 'start', agent: id });
    const done = (id, note) => on({ type: 'done', agent: id, note, count: count(id) });
    const t0 = Date.now();
    const fileUrl = src.fileUrl;

    start('intake');
    const { branch, blobs, truncated, license } = await src.load();
    const paths = new Set(blobs.map((b) => b.path));
    done('intake', `${blobs.length} files${branch ? ' on ' + branch : ''}${truncated ? ' (tree truncated)' : ''}`);

    start('triage');
    const rank = (p) => (/\.env|config|settings|secret|key|auth|db|api|server|route|controller/i.test(p) ? 2 : 0) + (CODE.test(p) ? 1 : 0) + (/\.(md|txt)$/i.test(p) ? -2 : 0);
    const readable = blobs.filter((b) => !SKIP_DIR.test(b.path) && !SKIP_EXT.test(b.path) && READ_EXT.test(b.path) && b.size < MAX_SIZE)
      .sort((a, b) => rank(b.path) - rank(a.path)).slice(0, MAX_FILES);
    const files = (await src.read(readable)).filter((f) => typeof f.text === 'string');
    on({ type: 'files', paths: files.map((f) => f.path) });
    done('triage', `read ${files.length} of ${blobs.length}`);

    start('secrets');
    for (const f of files) for (const [label, re, sev] of SECRET_RULES) {
      re.lastIndex = 0; let m;
      while ((m = re.exec(f.text))) {
        if (label === 'Hardcoded secret' && PLACEHOLDER.test(m[0])) continue;
        if (label === 'Private key' && isExample(f.path)) continue;
        const line = lineOf(f.text, m.index);
        add('secrets', { sev: isExample(f.path) && sev === 'high' ? 'medium' : sev, title: label, path: f.path, line, url: fileUrl(f.path, line), detail: label === 'Private key' ? 'private key block' : mask(m[1] || m[0]), snippet: label === 'Private key' ? '-----BEGIN PRIVATE KEY----- …' : snip(f.text, line, m[1] || m[0]) });
        if (count('secrets') > 40) break;
      }
    }
    done('secrets');

    start('envleak');
    for (const p of paths) {
      if (SKIP_DIR.test(p)) continue;
      const base = p.split('/').pop();
      if (/^\.env(\..+)?$/.test(base) && !/\.(example|sample|template|dist|defaults)$/i.test(base)) add('envleak', { sev: 'high', title: '.env file committed', path: p, url: fileUrl(p) });
      else if (/\.(pem|p12|pfx|key)$/i.test(base) && !isExample(p)) add('envleak', { sev: 'high', title: 'Key or certificate file committed', path: p, url: fileUrl(p) });
      else if (/^(id_rsa|id_ed25519|id_ecdsa)$/.test(base)) add('envleak', { sev: 'high', title: 'SSH private key committed', path: p, url: fileUrl(p) });
      else if (/^(credentials|service[-_]?account[^/]*)\.json$/i.test(base)) add('envleak', { sev: 'high', title: 'Credentials JSON committed', path: p, url: fileUrl(p) });
    }
    const npmrc = files.find((f) => /(^|\/)\.npmrc$/.test(f.path) && /_authToken\s*=\s*[^$\s]/.test(f.text));
    if (npmrc) add('envleak', { sev: 'high', title: '.npmrc holds an auth token', path: npmrc.path, url: fileUrl(npmrc.path) });
    done('envleak');

    start('deps');
    const queries = [];
    for (const f of files) {
      if (/(^|\/)package\.json$/.test(f.path)) {
        try { const j = JSON.parse(f.text); for (const [name, v] of Object.entries({ ...(j.dependencies || {}), ...(j.devDependencies || {}) })) { const ver = String(v).replace(/^[\^~>=<\s]+/, '').split(' ')[0]; if (/^\d+\.\d+/.test(ver)) queries.push({ package: { name, ecosystem: 'npm' }, version: ver, _file: f.path }); } } catch (e) {}
      }
      if (/(^|\/)requirements[^/]*\.txt$/.test(f.path)) for (const ln of f.text.split('\n')) { const m = ln.trim().match(/^([A-Za-z0-9_.\-\[\]]+)==([0-9][^\s;#]*)/); if (m) queries.push({ package: { name: m[1].replace(/\[.*\]/, ''), ecosystem: 'PyPI' }, version: m[2], _file: f.path }); }
    }
    let depNote = queries.length ? `${queries.length} packages checked` : 'no package.json or pinned requirements';
    if (queries.length && fetchFn) {
      try {
        const q = queries.slice(0, 300);
        const r = await fetchFn('https://api.osv.dev/v1/querybatch', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ queries: q.map(({ package: p, version }) => ({ package: p, version })) }) });
        const j = await r.json();
        (j.results || []).forEach((res, i) => { const v = res.vulns || []; if (v.length) add('deps', { sev: v.length >= 3 ? 'high' : 'medium', title: `${q[i].package.name}@${q[i].version}: ${v.length} known vulnerabilit${v.length > 1 ? 'ies' : 'y'}`, path: q[i]._file, url: `https://osv.dev/list?ecosystem=${q[i].package.ecosystem}&q=${encodeURIComponent(q[i].package.name)}`, detail: v.slice(0, 3).map((x) => x.id).join(', ') }); });
      } catch (e) { depNote = 'OSV unreachable, packages not checked'; }
    }
    done('deps', depNote);

    const runRules = (agent, rules, withExt) => {
      for (const f of files) for (const rule of rules) {
        const [label, re, sev, ext, needs] = rule;
        if (withExt && !ext.test(f.path)) continue;
        if (needs && !needs.test(f.text)) continue;
        if (!withExt && agent === 'slop' && (isExample(f.path) || !CODE.test(f.path))) continue;
        re.lastIndex = 0; let m, n = 0;
        while ((m = re.exec(f.text)) && n++ < 5) { const line = lineOf(f.text, m.index); add(agent, { sev: isExample(f.path) ? 'low' : sev, title: label, path: f.path, line, url: fileUrl(f.path, line), snippet: snip(f.text, line) }); }
      }
    };
    start('inject'); runRules('inject', INJECT_RULES, true); done('inject');
    start('config'); runRules('config', CONFIG_RULES, false); done('config');

    start('structure');
    const code = files.filter((f) => CODE.test(f.path) && !isTest(f.path));
    const allCode = [...paths].filter((p) => CODE.test(p) && !SKIP_DIR.test(p));
    if (allCode.length >= 5 && ![...paths].some(isTest)) add('structure', { sev: 'medium', title: `No tests found for ${allCode.length} code files` });
    if (allCode.length >= 5 && ![...paths].some((p) => /^\.github\/workflows\/|^\.gitlab-ci\.yml$|^\.circleci\//.test(p))) add('structure', { sev: 'low', title: 'No CI pipeline (nothing runs checks on each push)' });
    let big = 0;
    for (const f of code) { const n = f.text.split('\n').length; if (n > 800 && big++ < 5) add('structure', { sev: n > 2000 ? 'medium' : 'low', title: `${n.toLocaleString('en-US')}-line file`, path: f.path, url: fileUrl(f.path), detail: 'hard to review and test' }); }
    const rootCode = allCode.filter((p) => !p.includes('/')).length;
    if (rootCode > 20) add('structure', { sev: 'low', title: `${rootCode} code files dumped in the root folder` });
    const seen = new Map(); let dup = 0;
    for (const f of code) { if (f.text.length < 600) continue; const k = f.text.length + ':' + f.text.slice(0, 200) + f.text.slice(-200); if (seen.has(k) && dup++ < 5) add('structure', { sev: 'low', title: 'Duplicate file', path: f.path, url: fileUrl(f.path), detail: 'same as ' + seen.get(k) }); else seen.set(k, f.path); }
    done('structure', `${allCode.length} code files`);

    start('slop');
    runRules('slop', SLOP_RULES, false);
    const backups = [...paths].filter((p) => !SKIP_DIR.test(p) && !SKIP_EXT.test(p) && /(\s(copy|\(\d+\))|[_-](old|backup|bak|final|copy)|\.bak|\.orig)(\.[a-z0-9]+)?$/i.test(p));
    backups.slice(0, 5).forEach((p) => add('slop', { sev: 'low', title: 'Backup or copy file committed', path: p, url: fileUrl(p) }));
    let logs = 0, todos = 0;
    for (const f of code) { logs += (f.text.match(/console\.log\(|^\s*print\(/gm) || []).length; todos += (f.text.match(/\b(TODO|FIXME|HACK|XXX)\b/g) || []).length; }
    if (logs > 25) add('slop', { sev: 'low', title: `${logs} debug print statements left in code` });
    if (todos > 25) add('slop', { sev: 'low', title: `${todos} TODO/FIXME markers` });
    done('slop');

    start('hygiene');
    const top = [...paths].filter((p) => !p.includes('/') || p.startsWith('.github/')).map((p) => p.toLowerCase());
    const has = (re) => top.some((p) => re.test(p));
    if (!has(/^readme/)) add('hygiene', { sev: 'low', title: 'No README' });
    if (!has(/^(license|licence|copying)/) && !license) add('hygiene', { sev: 'low', title: 'No LICENSE' });
    if (!has(/(^|\/)security(\.md)?$/)) add('hygiene', { sev: 'low', title: 'No SECURITY.md (no way to report a vulnerability)' });
    const gi = files.find((f) => f.path === '.gitignore');
    if (!paths.has('.gitignore')) add('hygiene', { sev: 'low', title: 'No .gitignore' });
    else if (gi && !/\.env/.test(gi.text)) add('hygiene', { sev: 'low', title: '.gitignore does not exclude .env files', path: '.gitignore', url: fileUrl('.gitignore') });
    for (const p of [...paths].filter((x) => /(^|\/)package\.json$/.test(x) && !SKIP_DIR.test(x))) {
      const d = p.replace(/package\.json$/, '');
      if (!['package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lockb', 'bun.lock'].some((l) => paths.has(d + l))) add('hygiene', { sev: 'low', title: 'No lockfile, so dependency versions can drift', path: p, url: fileUrl(p) });
    }
    done('hygiene');

    start('history');
    const commits = await src.commits();
    for (const c of commits) {
      const msg = c.message.split('\n')[0];
      if (/\b(remove|delete|revoke|rotate|hide|oops)\b.*\b(key|secret|token|password|credential|\.env)s?\b/i.test(msg)) add('history', { sev: 'medium', title: 'Secret "removed" in a commit, so it is likely still in git history', url: c.url, detail: msg.slice(0, 90) });
    }
    done('history', commits.length ? `${commits.length} recent commits read` : 'commit history unavailable');

    start('verdict');
    const counts = { high: 0, medium: 0, low: 0 }; const by = { Security: 0, Structure: 0 };
    const unitOf = Object.fromEntries(AGENTS.map((a) => [a.id, a.unit]));
    for (const f of findings) { counts[f.sev]++; if (by[unitOf[f.agent]] !== undefined) by[unitOf[f.agent]]++; }
    let score = 100 - (Math.min(counts.high * WEIGHT.high, 72) + Math.min(counts.medium * WEIGHT.medium, 36) + Math.min(counts.low * WEIGHT.low, 16));
    score = Math.max(0, Math.round(score));
    const verdict = counts.high ? 'SLOP' : score >= 80 ? 'SHIP' : score >= 55 ? 'DRY DOCK' : 'SLOP';
    const line = {
      SHIP: 'No high-risk findings. Clear to ship.',
      'DRY DOCK': 'No critical exposure, but fixable issues. Address them before the next release.',
      SLOP: counts.high ? 'High-risk findings. Fix them, and rotate any exposed credential before shipping.' : 'Too many warnings to clear. Clean up before shipping.',
    }[verdict];
    done('verdict', `${verdict} · ${score}/100`);
    const result = { label: src.label, branch, filesTotal: blobs.length, filesRead: files.length, findings, counts, byUnit: by, score, verdict, line, ms: Date.now() - t0 };
    on({ type: 'result', result });
    return result;
  }

  const api = { AGENTS, scan, parseRepo, mask, githubSource, READ_EXT, SKIP_DIR, SKIP_EXT };
  if (typeof module !== 'undefined' && module.exports) module.exports = api; else root.SlopOrShip = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
