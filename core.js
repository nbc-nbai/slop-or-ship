// santa.ai core: 12 agents that check a public GitHub repo. Runs in the browser or Node 18+.
(function (root) {
  const GH = 'https://api.github.com';
  const RAW = 'https://raw.githubusercontent.com';
  const SKIP_DIR = /(^|\/)(node_modules|vendor|dist|build|\.next|\.git|coverage|__pycache__|\.venv|venv|site-packages)\//;
  const SKIP_EXT = /\.(png|jpe?g|gif|webp|ico|svg|mp4|mov|webm|mp3|wav|woff2?|ttf|otf|eot|pdf|zip|gz|tar|lock|map|min\.js|min\.css|wasm|onnx|bin|exe|dll|so|dylib|psd|heic)$/i;
  const READ_EXT = /\.(js|mjs|cjs|jsx|ts|tsx|py|rb|go|php|java|kt|cs|rs|sh|bash|yml|yaml|json|toml|ini|cfg|conf|env|tf|html|vue|svelte|sql|properties|xml|txt|md|pem|key)$|(^|\/)(\.env[^/]*|Dockerfile|\.npmrc|requirements\.txt)$/i;
  const MAX_FILES = 200, MAX_SIZE = 300000;

  const AGENTS = [
    { id: 'intake', team: 'Intake', name: 'Intake Elf', job: 'Loads the repo and its file tree' },
    { id: 'triage', team: 'Intake', name: 'Triage Elf', job: 'Picks which files are worth reading' },
    { id: 'secrets', team: 'Workshop', name: 'Secret Sniffer', job: 'Hunts for API keys, tokens and private keys' },
    { id: 'envleak', team: 'Workshop', name: 'Env Leak Elf', job: 'Finds .env, .pem and credential files committed' },
    { id: 'deps', team: 'Workshop', name: 'Dependency Auditor', job: 'Checks packages against the OSV vulnerability database' },
    { id: 'inject', team: 'Workshop', name: 'Injection Inspector', job: 'Flags eval, shell=True, SQL built from strings' },
    { id: 'config', team: 'Workshop', name: 'Config Cop', job: 'Spots TLS turned off, DEBUG on, CORS wide open' },
    { id: 'lockfile', team: 'Delivery', name: 'Lockfile Elf', job: 'Makes sure dependencies are pinned' },
    { id: 'hygiene', team: 'Delivery', name: 'Hygiene Elf', job: 'README, LICENSE, SECURITY.md, .gitignore' },
    { id: 'history', team: 'Delivery', name: 'History Elf', job: 'Reads recent commits for secrets "removed" later' },
    { id: 'score', team: 'Finance', name: 'Scorekeeper', job: 'Turns findings into a score out of 100' },
    { id: 'santa', team: 'Santa', name: 'Santa', job: 'Makes the call: naughty or nice' },
  ];

  const SECRET_RULES = [
    ['AWS access key', /AKIA[0-9A-Z]{16}/g, 'high'],
    ['GitHub token', /gh[pousr]_[A-Za-z0-9]{36,}/g, 'high'],
    ['Stripe live key', /sk_live_[0-9a-zA-Z]{20,}/g, 'high'],
    ['Anthropic key', /sk-ant-[A-Za-z0-9_\-]{20,}/g, 'high'],
    ['OpenAI key', /sk-(?:proj-)?[A-Za-z0-9_\-]{32,}/g, 'high'],
    ['Slack token', /xox[baprs]-[0-9A-Za-z-]{10,}/g, 'high'],
    ['Google API key', /AIza[0-9A-Za-z_\-]{35}/g, 'medium'],
    ['Private key', /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/g, 'high'],
    ['Hardcoded secret', /(?:api[_-]?key|secret|passw(?:or)?d|auth[_-]?token|access[_-]?token)["']?\s*[:=]\s*["']([^"'\s]{12,})["']/gi, 'medium'],
  ];
  const PLACEHOLDER = /(your|example|xxx|changeme|placeholder|dummy|test|sample|<|\$\{|process\.env|os\.environ|getenv|redacted|\*\*\*)/i;

  const INJECT_RULES = [
    ['eval() on dynamic input', /\beval\s*\(/g, 'medium', /\.(js|mjs|cjs|jsx|ts|tsx|py|php|rb)$/i],
    ['new Function()', /new Function\s*\(/g, 'medium', /\.(js|mjs|cjs|jsx|ts|tsx)$/i],
    ['Shell command built from a template', /exec(?:Sync)?\s*\(\s*`[^`]*\$\{/g, 'high', /\.(js|mjs|cjs|ts)$/i],
    ['subprocess with shell=True', /subprocess\.\w+\([^)]*shell\s*=\s*True/g, 'high', /\.py$/i],
    ['os.system()', /\bos\.system\s*\(/g, 'medium', /\.py$/i],
    ['exec()', /(^|[^.\w])exec\s*\(/g, 'medium', /\.py$/i],
    ['pickle.load on untrusted data', /pickle\.loads?\s*\(/g, 'medium', /\.py$/i],
    ['yaml.load without SafeLoader', /yaml\.load\s*\((?![^)]*Loader)/g, 'medium', /\.py$/i],
    ['SQL built by string concatenation', /["'`]\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^"'`]*["'`]\s*\+\s*\w/gi, 'high', /\.(js|ts|py|php|java|rb|go|cs)$/i],
    ['SQL built with an f-string', /f["'](?:SELECT|INSERT|UPDATE|DELETE)\b[^"']*\{/gi, 'high', /\.py$/i],
    ['SQL built with a template literal', /`\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{/gi, 'high', /\.(js|mjs|ts)$/i],
    ['innerHTML assignment (XSS risk)', /\.innerHTML\s*\+?=/g, 'low', /\.(js|mjs|jsx|ts|tsx|html)$/i],
    ['dangerouslySetInnerHTML', /dangerouslySetInnerHTML/g, 'low', /\.(jsx|tsx|js)$/i],
  ];
  const CONFIG_RULES = [
    ['TLS verification turned off', /verify\s*=\s*False/g, 'high'],
    ['TLS verification turned off', /rejectUnauthorized\s*:\s*false/g, 'high'],
    ['TLS verification turned off', /NODE_TLS_REJECT_UNAUTHORIZED["']?\s*[=:]\s*["']?0/g, 'high'],
    ['DEBUG left on', /\bDEBUG\s*=\s*True\b/g, 'medium'],
    ['CORS open to everyone', /Access-Control-Allow-Origin["']?\s*[:,]\s*["']\*["']/g, 'medium'],
    ['CORS open to everyone', /origin\s*:\s*["']\*["']/g, 'low'],
    ['Plain-http API endpoint', /["']http:\/\/(?!localhost|127\.0\.0\.1|0\.0\.0\.0|www\.w3\.org|schemas\.|example\.)[^"'\s]+\/api[^"'\s]*["']/g, 'low'],
  ];
  const WEIGHT = { high: 18, medium: 6, low: 2 };

  function parseRepo(input) {
    const s = String(input || '').trim().replace(/\.git$/, '').replace(/\/+$/, '');
    const m = s.match(/(?:github\.com[/:])?([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)$/);
    if (!m) throw new Error('Enter a public repo like owner/repo or https://github.com/owner/repo');
    return { owner: m[1], repo: m[2] };
  }
  function mask(v) { return v.length <= 8 ? '••••' : v.slice(0, 4) + '••••' + v.slice(-2); }
  function lineOf(text, idx) { return text.slice(0, idx).split('\n').length; }
  function isExampleFile(p) { return /(example|sample|template|fixture|mock|test|spec|docs?\/)/i.test(p); }

  async function getJSON(fetchFn, url) {
    const r = await fetchFn(url, { headers: { Accept: 'application/vnd.github+json' } });
    if (r.status === 403 || r.status === 429) throw new Error('GitHub rate limit hit (60 requests an hour without sign-in). Try again later.');
    if (r.status === 404) throw new Error('Repo not found, or it is private. santa.ai only reads public repos.');
    if (!r.ok) throw new Error('GitHub answered ' + r.status);
    return r.json();
  }

  async function pool(items, n, fn) {
    const out = new Array(items.length); let i = 0;
    await Promise.all(Array.from({ length: Math.min(n, items.length) }, async () => {
      while (i < items.length) { const k = i++; try { out[k] = await fn(items[k], k); } catch (e) { out[k] = null; } }
    }));
    return out;
  }

  async function scan(input, opts = {}) {
    const fetchFn = opts.fetch || root.fetch.bind(root);
    const on = opts.onEvent || (() => {});
    const findings = [];
    const add = (agent, f) => { const x = { agent, ...f }; findings.push(x); on({ type: 'finding', agent, finding: x }); };
    const start = (id) => on({ type: 'start', agent: id });
    const done = (id, note) => on({ type: 'done', agent: id, note, count: findings.filter((f) => f.agent === id).length });
    const t0 = Date.now();

    // 1 Intake
    start('intake');
    const { owner, repo } = parseRepo(input);
    const meta = await getJSON(fetchFn, `${GH}/repos/${owner}/${repo}`);
    const branch = meta.default_branch;
    const tree = await getJSON(fetchFn, `${GH}/repos/${owner}/${repo}/git/trees/${encodeURIComponent(branch)}?recursive=1`);
    const blobs = (tree.tree || []).filter((t) => t.type === 'blob');
    done('intake', `${blobs.length} files on ${branch}`);
    const fileUrl = (p, line) => `https://github.com/${owner}/${repo}/blob/${branch}/${p.split('/').map(encodeURIComponent).join('/')}${line ? '#L' + line : ''}`;

    // 2 Triage
    start('triage');
    const paths = new Set(blobs.map((b) => b.path));
    const readable = blobs
      .filter((b) => !SKIP_DIR.test(b.path) && !SKIP_EXT.test(b.path) && READ_EXT.test(b.path) && (b.size || 0) < MAX_SIZE)
      .sort((a, b) => score(b.path) - score(a.path))
      .slice(0, MAX_FILES);
    function score(p) { return (/\.env|config|settings|secret|key|auth|db|api|server/i.test(p) ? 2 : 0) + (/\.(md|txt)$/i.test(p) ? -2 : 0); }
    const texts = await pool(readable, 8, async (b) => {
      const r = await fetchFn(`${RAW}/${owner}/${repo}/${encodeURIComponent(branch)}/${b.path.split('/').map(encodeURIComponent).join('/')}`);
      return r.ok ? r.text() : null;
    });
    const files = readable.map((b, i) => ({ path: b.path, text: texts[i] })).filter((f) => typeof f.text === 'string');
    done('triage', `read ${files.length} of ${blobs.length}${blobs.length > files.length ? ' (skipped vendor, binaries, media)' : ''}`);

    // 3 Secrets
    start('secrets');
    for (const f of files) {
      for (const [label, re, sev] of SECRET_RULES) {
        re.lastIndex = 0; let m;
        while ((m = re.exec(f.text))) {
          const val = m[1] || m[0];
          if (label === 'Hardcoded secret' && PLACEHOLDER.test(m[0])) continue;
          if (label === 'Private key' && isExampleFile(f.path)) continue;
          const line = lineOf(f.text, m.index);
          add('secrets', { sev: isExampleFile(f.path) && sev === 'high' ? 'medium' : sev, title: label, path: f.path, line, url: fileUrl(f.path, line), detail: label === 'Private key' ? 'private key block' : mask(val) });
          if (findings.filter((x) => x.agent === 'secrets').length > 40) break;
        }
      }
    }
    done('secrets');

    // 4 Env leaks
    start('envleak');
    for (const p of paths) {
      const base = p.split('/').pop();
      if (/^\.env(\..+)?$/.test(base) && !/\.(example|sample|template|dist|defaults)$/i.test(base)) add('envleak', { sev: 'high', title: '.env file committed', path: p, url: fileUrl(p) });
      else if (/\.(pem|p12|pfx|key)$/i.test(base) && !isExampleFile(p)) add('envleak', { sev: 'high', title: 'Key or certificate file committed', path: p, url: fileUrl(p) });
      else if (/^(id_rsa|id_ed25519|id_ecdsa)$/.test(base)) add('envleak', { sev: 'high', title: 'SSH private key committed', path: p, url: fileUrl(p) });
      else if (/^(credentials|service[-_]?account.*)\.json$/i.test(base)) add('envleak', { sev: 'high', title: 'Credentials JSON committed', path: p, url: fileUrl(p) });
    }
    const npmrc = files.find((f) => /(^|\/)\.npmrc$/.test(f.path) && /_authToken\s*=\s*[^$\s]/.test(f.text));
    if (npmrc) add('envleak', { sev: 'high', title: '.npmrc holds an auth token', path: npmrc.path, url: fileUrl(npmrc.path) });
    done('envleak');

    // 5 Dependencies (OSV)
    start('deps');
    const queries = [];
    for (const f of files) {
      if (/(^|\/)package\.json$/.test(f.path) && !SKIP_DIR.test(f.path)) {
        try {
          const j = JSON.parse(f.text);
          for (const [name, v] of Object.entries({ ...(j.dependencies || {}), ...(j.devDependencies || {}) })) {
            const ver = String(v).replace(/^[\^~>=<\s]+/, '').split(' ')[0];
            if (/^\d+\.\d+/.test(ver)) queries.push({ package: { name, ecosystem: 'npm' }, version: ver, _file: f.path });
          }
        } catch (e) {}
      }
      if (/(^|\/)requirements[^/]*\.txt$/.test(f.path)) {
        for (const ln of f.text.split('\n')) {
          const m = ln.trim().match(/^([A-Za-z0-9_.\-\[\]]+)==([0-9][^\s;#]*)/);
          if (m) queries.push({ package: { name: m[1].replace(/\[.*\]/, ''), ecosystem: 'PyPI' }, version: m[2], _file: f.path });
        }
      }
    }
    let depNote = queries.length ? `${queries.length} packages checked` : 'no package.json or pinned requirements found';
    if (queries.length) {
      try {
        const q = queries.slice(0, 300);
        const r = await fetchFn('https://api.osv.dev/v1/querybatch', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ queries: q.map(({ package: p, version }) => ({ package: p, version })) }) });
        const j = await r.json();
        (j.results || []).forEach((res, i) => {
          const vulns = res.vulns || [];
          if (vulns.length) add('deps', { sev: vulns.length >= 3 ? 'high' : 'medium', title: `${q[i].package.name}@${q[i].version}: ${vulns.length} known vulnerabilit${vulns.length > 1 ? 'ies' : 'y'}`, path: q[i]._file, url: `https://osv.dev/list?ecosystem=${q[i].package.ecosystem}&q=${encodeURIComponent(q[i].package.name)}`, detail: vulns.slice(0, 3).map((v) => v.id).join(', ') });
        });
      } catch (e) { depNote = 'OSV lookup failed, dependencies not checked'; }
    }
    done('deps', depNote);

    // 6 Injection
    start('inject');
    for (const f of files) for (const [label, re, sev, ext] of INJECT_RULES) {
      if (!ext.test(f.path)) continue;
      re.lastIndex = 0; let m, n = 0;
      while ((m = re.exec(f.text)) && n++ < 5) { const line = lineOf(f.text, m.index); add('inject', { sev: isExampleFile(f.path) ? 'low' : sev, title: label, path: f.path, line, url: fileUrl(f.path, line) }); }
    }
    done('inject');

    // 7 Config
    start('config');
    for (const f of files) for (const [label, re, sev] of CONFIG_RULES) {
      re.lastIndex = 0; let m, n = 0;
      while ((m = re.exec(f.text)) && n++ < 5) { const line = lineOf(f.text, m.index); add('config', { sev: isExampleFile(f.path) ? 'low' : sev, title: label, path: f.path, line, url: fileUrl(f.path, line) }); }
    }
    done('config');

    // 8 Lockfile
    start('lockfile');
    const pkgDirs = [...paths].filter((p) => /(^|\/)package\.json$/.test(p) && !SKIP_DIR.test(p)).map((p) => p.replace(/package\.json$/, ''));
    for (const d of pkgDirs) {
      const has = ['package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lockb', 'bun.lock'].some((l) => paths.has(d + l));
      const pkg = files.find((f) => f.path === d + 'package.json');
      let deps = 0; try { const j = JSON.parse(pkg.text); deps = Object.keys({ ...(j.dependencies || {}), ...(j.devDependencies || {}) }).length; } catch (e) {}
      if (!has && deps) add('lockfile', { sev: 'low', title: 'No lockfile next to package.json', path: d + 'package.json', url: fileUrl(d + 'package.json') });
    }
    done('lockfile', pkgDirs.length ? `${pkgDirs.length} package.json checked` : 'no Node packages');

    // 9 Hygiene
    start('hygiene');
    const top = new Set([...paths].filter((p) => !p.includes('/') || p.startsWith('.github/')).map((p) => p.toLowerCase()));
    const has = (re) => [...top].some((p) => re.test(p));
    if (!has(/^readme/)) add('hygiene', { sev: 'low', title: 'No README' });
    if (!has(/^(license|licence|copying)/) && !meta.license) add('hygiene', { sev: 'low', title: 'No LICENSE' });
    if (!has(/(^|\/)security(\.md)?$/)) add('hygiene', { sev: 'low', title: 'No SECURITY.md (how to report a vulnerability)' });
    const gi = files.find((f) => f.path === '.gitignore');
    if (!paths.has('.gitignore')) add('hygiene', { sev: 'low', title: 'No .gitignore' });
    else if (gi && !/\.env/.test(gi.text)) add('hygiene', { sev: 'low', title: '.gitignore does not ignore .env files', path: '.gitignore', url: fileUrl('.gitignore') });
    done('hygiene');

    // 10 History
    start('history');
    let commits = [];
    try { commits = await getJSON(fetchFn, `${GH}/repos/${owner}/${repo}/commits?per_page=50`); } catch (e) {}
    const lateNight = [];
    for (const c of commits) {
      const msg = (c.commit && c.commit.message || '').split('\n')[0];
      if (/\b(remove|delete|revoke|rotate|hide|oops)\b.*\b(key|secret|token|password|credential|\.env)s?\b/i.test(msg)) add('history', { sev: 'medium', title: 'A secret was "removed" in a commit, so it may still be in git history', url: c.html_url, detail: msg.slice(0, 80) });
      const d = c.commit && c.commit.author && c.commit.author.date; if (d) { const h = new Date(d).getUTCHours(); if (h >= 7 && h <= 10) lateNight.push(c); }
    }
    done('history', commits.length ? `${commits.length} commits read${lateNight.length ? `, ${lateNight.length} after midnight US time (Santa saw)` : ''}` : 'commits unavailable');

    // 11 Score
    start('score');
    let pts = 100; const caps = { high: 0, medium: 0, low: 0 };
    for (const f of findings) { caps[f.sev]++; }
    pts -= Math.min(caps.high * WEIGHT.high, 72) + Math.min(caps.medium * WEIGHT.medium, 36) + Math.min(caps.low * WEIGHT.low, 16);
    pts = Math.max(0, Math.round(pts));
    done('score', `${pts}/100 · ${caps.high} high, ${caps.medium} medium, ${caps.low} low`);

    // 12 Santa
    start('santa');
    const verdict = caps.high ? 'NAUGHTY' : pts >= 80 ? 'NICE' : pts >= 55 ? 'NICE-ISH' : 'NAUGHTY';
    const line = {
      NICE: 'Clean repo. Santa is adding a bonus present.',
      'NICE-ISH': 'Mostly good. A little coal for the low-hanging fixes.',
      NAUGHTY: caps.high ? 'Santa found something that should never be in a repo. Coal, and rotate those keys.' : 'Too many warnings. Coal this year, but there is time before next Christmas.',
    }[verdict];
    done('santa', verdict);
    const result = { owner, repo, branch, stars: meta.stargazers_count, filesTotal: blobs.length, filesRead: files.length, findings, counts: caps, score: pts, verdict, line, ms: Date.now() - t0 };
    on({ type: 'result', result });
    return result;
  }

  const api = { AGENTS, scan, parseRepo, mask };
  if (typeof module !== 'undefined' && module.exports) module.exports = api; else root.SantaAI = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
