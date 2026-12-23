// Slop or Ship core: 12 rule-based scanners assess a repo for security risk and slop.
// Runs in the browser (GitHub source) and in Node 18+ (GitHub or local folder source, see slop-or-ship.mjs).
(function (root) {
  const GH = 'https://api.github.com';
  const RAW = 'https://raw.githubusercontent.com';
  const SKIP_DIR = /(^|\/)(node_modules|vendor|dist|build|out|\.next|\.nuxt|\.git|coverage|__pycache__|\.venv|venv|env|site-packages|target|bin|obj)\//;
  const SKIP_EXT = /\.(png|jpe?g|gif|webp|ico|svg|mp4|mov|webm|mp3|wav|woff2?|ttf|otf|eot|pdf|zip|gz|tar|lock|map|min\.js|min\.css|wasm|onnx|bin|exe|dll|so|dylib|psd|heic|pyc|class|jar)$/i;
  const READ_EXT = /\.(js|mjs|cjs|jsx|ts|tsx|py|rb|go|php|java|kt|cs|rs|sh|bash|yml|yaml|json|toml|ini|cfg|conf|env|tf|html|vue|svelte|sql|properties|xml|txt|md|pem|key)$|(^|\/)(\.env[^/]*|Dockerfile|\.npmrc|\.gitignore|requirements[^/]*\.txt)$/i;
  const CODE = /\.(js|mjs|cjs|jsx|ts|tsx|py|rb|go|php|java|kt|cs|rs|vue|svelte|html)$/i;
  const JS = /\.(js|mjs|cjs|jsx|ts|tsx)$/i;
  const PAGE = /\.(html|vue|svelte)$/i;
  const HASH = /\.(py|rb|sh|bash|yml|yaml|toml|env|conf|cfg|ini|properties)$|(^|\/)(Dockerfile|\.env[^/]*)$/i;
  const DEEP = /\.(js|mjs|cjs|jsx|ts|tsx|py|vue|svelte|html)$/i; // languages the rules cover well
  const MANIFEST = /(^|\/)(package\.json|package-lock\.json|requirements[^/]*\.txt|\.npmrc|\.gitignore|[jt]sconfig[^/]*\.json)$/;
  const MAX_FILES = 250, MAX_SIZE = 1000000, MAX_LOCK = 8000000;

  // step: true = pipeline stage, not a scanner. There are 12 scanners.
  const AGENTS = [
    { id: 'intake', step: true, unit: 'Pipeline', name: 'Intake', job: 'Pulls the repo and maps its file tree' },
    { id: 'triage', step: true, unit: 'Pipeline', name: 'Triage', job: 'Selects files worth reading, skips vendor and binaries' },
    { id: 'secrets', unit: 'Security', name: 'Secret Sniffer', job: 'API keys, tokens and private keys in code' },
    { id: 'envleak', unit: 'Security', name: 'Exposure', job: '.env, key and credential files committed' },
    { id: 'deps', unit: 'Security', name: 'Supply Chain', job: 'Package versions checked against the OSV vulnerability database' },
    { id: 'inject', unit: 'Security', name: 'Injection', job: 'eval, shell commands and SQL built from strings' },
    { id: 'config', unit: 'Security', name: 'Config', job: 'TLS checks disabled, DEBUG on, CORS open' },
    { id: 'history', unit: 'Security', name: 'History', job: 'Commits that "removed" a secret that may still be in history' },
    { id: 'imports', unit: 'Slop', name: 'Phantom Packages', job: 'Imports that are not declared, or do not exist on npm' },
    { id: 'errors', unit: 'Slop', name: 'Error Handling', job: 'Failures swallowed in silence or reported as success' },
    { id: 'tests', unit: 'Slop', name: 'Test Quality', job: 'Missing tests, and tests that check nothing' },
    { id: 'slop', unit: 'Slop', name: 'Slop Detector', job: 'Placeholder code, pasted chatbot text, dead buttons' },
    { id: 'structure', unit: 'Slop', name: 'Structure', job: 'Giant files, one-file apps, copy-pasted logic' },
    { id: 'hygiene', unit: 'Slop', name: 'Hygiene', job: 'README, LICENSE, SECURITY.md, .gitignore, lockfiles, CI' },
    { id: 'verdict', step: true, unit: 'Verdict', name: 'Verdict', job: 'Scores the findings, or says it cannot tell' },
  ];

  // [label, regex, severity, strong]. strong = a known credential format, enough to fail a repo on its own.
  const SECRET_RULES = [
    ['AWS access key', /(?<![A-Z0-9])AKIA[0-9A-Z]{16}(?![A-Z0-9])/g, 'high', true],
    ['GitHub token', /gh[pousr]_[A-Za-z0-9]{36,}/g, 'high', true],
    ['Stripe live key', /sk_live_[0-9a-zA-Z]{20,}/g, 'high', true],
    ['Anthropic API key', /(?<![\w-])sk-ant-[A-Za-z0-9_-]{20,}/g, 'high', true],
    ['OpenAI API key', /(?<![\w-])sk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,}/g, 'high', true],
    ['Slack token', /xox[baprs]-[0-9A-Za-z-]{10,}/g, 'high', true],
    ['Google API key', /AIza[0-9A-Za-z_-]{35}/g, 'medium', false],
    ['Private key', /-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----(?=[\s\S]{0,200}?[A-Za-z0-9+/]{48})/g, 'high', true],
    ['Hardcoded secret', /(?:api[_-]?key|secret|passw(?:or)?d|auth[_-]?token|access[_-]?token)["']?\s*[:=]\s*["']([^"'\s]{12,})["']/gi, 'medium', false],
  ];
  const PLACEHOLDER = /(your|example|xxx|changeme|placeholder|dummy|test|sample|<|\$\{|process\.env|os\.environ|getenv|redacted|\*\*\*)/i;
  // A real key mixes cases and digits. "sk-list-item-checkbox-container" does not.
  const looksRandom = (v) => /[0-9]/.test(v) && /[A-Za-z]/.test(v) && new Set(v).size >= 10 && !/EXAMPLE/i.test(v);

  // on: which layer of the file a rule reads. code = strings and comments blanked, text = comments blanked, comment = comments only.
  const SQL = '(?:SELECT\\b[^"\'`]*\\bFROM|INSERT\\s+INTO|UPDATE\\b[^"\'`]*\\bSET|DELETE\\s+FROM)\\b';
  const INJECT_RULES = [
    { t: 'eval() call', re: /(?<![.\w])eval\s*\(/g, sev: 'medium', ext: /\.(js|mjs|cjs|jsx|ts|tsx|py|php|rb|html|vue|svelte)$/i, on: 'code' },
    { t: 'new Function()', re: /new Function\s*\(/g, sev: 'medium', ext: /\.(js|mjs|cjs|jsx|ts|tsx|html|vue|svelte)$/i, on: 'code' },
    { t: 'Shell command built from a template string', re: /(?<![\w.])(?:exec|execSync|spawnSync)\s*\(\s*`[^`]*\$\{/g, sev: 'high', ext: JS, on: 'text', needs: /child_process|from ["']execa|shelljs/ },
    { t: 'subprocess with shell=True', re: /subprocess\.\w+\([^)]*shell\s*=\s*True/g, sev: 'high', ext: /\.py$/i, on: 'code' },
    { t: 'os.system()', re: /\bos\.system\s*\(/g, sev: 'medium', ext: /\.py$/i, on: 'code' },
    { t: 'exec()', re: /(?<![.\w])exec\s*\(/g, sev: 'medium', ext: /\.py$/i, on: 'code' },
    { t: 'pickle.load on untrusted data', re: /pickle\.loads?\s*\(/g, sev: 'medium', ext: /\.py$/i, on: 'code' },
    { t: 'yaml.load without SafeLoader', re: /yaml\.load\s*\((?![^)]*Loader)/g, sev: 'medium', ext: /\.py$/i, on: 'code' },
    { t: 'SQL built by string concatenation', re: new RegExp('["\'`]\\s*' + SQL + '[^"\'`]*["\'`]\\s*\\+\\s*\\w', 'gi'), sev: 'high', ext: /\.(js|mjs|cjs|ts|tsx|py|php|java|rb|go|cs)$/i, on: 'text' },
    { t: 'SQL built with an f-string', re: /f["']{1,3}\s*(?:SELECT\b[^"']*\bFROM|INSERT\s+INTO|UPDATE\b[^"']*\bSET|DELETE\s+FROM)\b[^"']*\{/gi, sev: 'high', ext: /\.py$/i, on: 'text' },
    { t: 'SQL built with a template literal', re: new RegExp('(?<!sql)`\\s*' + SQL + '[^`]*\\$\\{', 'gi'), sev: 'medium', ext: JS, on: 'text' },
    { t: 'SQL built from request input', re: /(?:query|execute)\s*\([^)\[]*(?:\+|\$\{|\.)\s*(?:req\.(?:body|query|params)|\$_(?:GET|POST|REQUEST))/gi, sev: 'high', ext: /\.(js|ts|php)$/i, on: 'text' },
    { t: 'innerHTML assignment (XSS risk)', re: /\.innerHTML\s*\+?=(?!=)/g, sev: 'low', ext: /\.(js|mjs|jsx|ts|tsx|html|vue|svelte)$/i, on: 'code', once: true },
    { t: 'dangerouslySetInnerHTML', re: /dangerouslySetInnerHTML/g, sev: 'low', ext: /\.(jsx|tsx|js)$/i, on: 'code', once: true },
  ];
  const CONFIG_RULES = [
    { t: 'TLS verification disabled', re: /\bverify\s*=\s*False\b/g, sev: 'high', on: 'code', ext: CODE },
    { t: 'TLS verification disabled', re: /rejectUnauthorized\s*:\s*false/g, sev: 'high', on: 'code', ext: CODE },
    { t: 'TLS verification disabled', re: /NODE_TLS_REJECT_UNAUTHORIZED["']?\]?\s*[=:]\s*["']?0/g, sev: 'high', on: 'text' },
    { t: 'DEBUG left on', re: /^\s*DEBUG\s*=\s*True\b/gm, sev: 'medium', on: 'code' },
    { t: 'CORS open to any origin', re: /Access-Control-Allow-Origin["']?\s*[:,]\s*["']\*["']/g, sev: 'medium', on: 'text' },
    { t: 'CORS open to any origin', re: /\borigin\s*:\s*["']\*["']/g, sev: 'low', on: 'text' },
    { t: 'Hardcoded JWT secret', re: /jwt\.sign\([^)]*,\s*["'][^"']{4,}["']/g, sev: 'high', on: 'text', hideStrings: true },
  ];
  const SLOP_RULES = [
    { t: 'Chatbot text pasted into code', re: /As an AI language model|Certainly! Here(?:'s| is)|I hope this helps|Here's the (?:updated|complete|full) code/gi, sev: 'medium', on: 'comment', ext: CODE },
    { t: 'Placeholder left where code should be', re: /(?:\/\/|#|\/\*|<!--)\s*(?:\.\.\.|…)\s*(?:rest|existing|remaining|other)\b|(?:\/\/|#)\s*(?:TODO|FIXME):?\s*implement\b|(?:\/\/|#)\s*(?:your|add your) (?:code|logic|implementation) here/gi, sev: 'medium', on: 'comment', ext: CODE },
    { t: 'Function that only throws "not implemented"', re: /throw new Error\(\s*["'`]Not implemented|^(?: {4}|\t)raise NotImplementedError/gim, sev: 'low', on: 'text', ext: CODE },
    { t: 'Placeholder value shipped', re: /your[-_ ]?api[-_ ]?key[-_ ]?here|lorem ipsum|INSERT_\w*_HERE/gi, sev: 'low', on: 'text', ext: CODE },
    { t: 'Button or handler that does nothing', re: /\bon(?:Click|Submit|Press)=\{\s*\(?\w*\)?\s*=>\s*\{\s*\}\s*\}/g, sev: 'medium', on: 'code', ext: /\.(jsx|tsx|js)$/i },
  ];
  const WEIGHT = { high: 18, medium: 6, low: 2 };
  const BUILTIN = new Set('assert async_hooks buffer child_process cluster console constants crypto dgram diagnostics_channel dns domain events fs http http2 https inspector module net os path perf_hooks process punycode querystring readline repl stream string_decoder sys timers tls trace_events tty url util v8 vm wasi worker_threads zlib electron vscode bun'.split(' '));

  function parseRepo(input) {
    const s = String(input || '').trim().replace(/\/+$/, '').replace(/\/tree\/.*$/, '').replace(/\.git$/, '');
    const m = s.match(/^(?:(?:https?:\/\/)?(?:www\.)?github\.com\/|git@github\.com:)?([A-Za-z0-9][A-Za-z0-9-]*)\/([A-Za-z0-9_.-]+)$/);
    if (!m) throw new Error('Enter a public repo as owner/repo or https://github.com/owner/repo');
    return { owner: m[1], repo: m[2] };
  }
  const mask = (v) => (v.length <= 12 ? '••••' : v.slice(0, 4) + '••••' + v.slice(-2));
  const lineOf = (text, idx) => { let n = 1; for (let i = text.indexOf('\n'); i !== -1 && i < idx; i = text.indexOf('\n', i + 1)) n++; return n; };
  // Every snippet goes through redact(), so no finding can print another finding's secret.
  function redact(s, hideStrings) {
    for (const [, re] of SECRET_RULES) s = s.replace(new RegExp(re.source, re.flags), // a copy: replace() resets lastIndex on the shared one
      (m, v) => (typeof v === 'string' ? m.replace(v, () => mask(v)) : mask(m)));
    s = s.replace(/((?:key|secret|passw(?:or)?d|pwd|token|credential)\w*["']?\s*[:=]\s*)(["'`]?)([^"'`\s,;)}]{4,})/gi, (m, a, q, v) => (q || /^\S*_?authToken/i.test(a) ? a + q + mask(v) : m));
    s = s.replace(/(:\/\/[^:/\s]+:)[^@/\s]+@/g, '$1••••@');
    if (hideStrings) s = s.replace(/(["'`])([^"'`]{4,})\1/g, (m, q) => q + '••••' + q);
    return s;
  }
  const snip = (text, line, hideStrings) => { const l = redact((text.split('\n')[line - 1] || '').trim().slice(0, 2000), hideStrings); return l.length > 140 ? l.slice(0, 137) + '…' : l; };
  const isExample = (p) => /(^|[/._-])(examples?|samples?|templates?|fixtures?|mocks?|tests?|specs?|docs?|e2e|testdata|demos?)([/._-]|$)|\.md$/i.test(p);
  const isTest = (p) => /(^|\/)(tests?|__tests__|spec|e2e)\/|\.(test|spec)\.[cm]?[jt]sx?$|_test\.(py|go)$|(^|\/)test_[^/]*\.py$/i.test(p);

  // Small lexer: labels every character as code, string, comment, regex or page markup.
  const K = { code: 0, str: 1, com: 2, re: 3, page: 4 };
  function lexRange(t, k, i, end, hash, regexOk) {
    const tpl = []; let depth = 0, prev = '', word = '';
    const fill = (a, b, v) => k.fill(v, a, b);
    const str = (q, from) => { // returns index after the string
      let j = from;
      while (j < end) {
        if (t[j] === '\\') { j += 2; continue; }
        if (q === '`' && t[j] === '$' && t[j + 1] === '{') { fill(from, j, K.str); tpl.push(depth); depth = 0; return j + 2; }
        if (t[j] === q) { fill(from, j, K.str); return j + 1; }
        if (t[j] === '\n' && q !== '`') { fill(from, j, K.str); return j; }
        j++;
      }
      fill(from, Math.min(j, end), K.str); return end;
    };
    while (i < end) {
      const c = t[i], two = t.substr(i, 2);
      if (hash ? c === '#' : two === '//') { let j = t.indexOf('\n', i); if (j < 0 || j > end) j = end; fill(i, j, K.com); i = j; continue; }
      if (!hash && two === '/*') { let j = t.indexOf('*/', i + 2); j = j < 0 || j > end ? end : j + 2; fill(i, j, K.com); i = j; continue; }
      if (hash && (t.substr(i, 3) === '"""' || t.substr(i, 3) === "'''")) { const q = t.substr(i, 3); let j = t.indexOf(q, i + 3); j = j < 0 || j > end ? end : j; fill(i + 3, j, K.str); i = j + 3; prev = '"'; word = ''; continue; }
      if (c === '"' || c === "'" || (c === '`' && !hash)) { i = str(c, i + 1); prev = '"'; word = ''; continue; }
      if (regexOk && c === '/' && (prev === '' || '(,=:[!&|?{;+*%~^\n'.includes(prev) || /^(return|typeof|case|of|in|yield|await)$/.test(word))) {
        let j = i + 1, cls = false;
        while (j < end && t[j] !== '\n' && (cls || t[j] !== '/')) { if (t[j] === '\\') j++; else if (t[j] === '[') cls = true; else if (t[j] === ']') cls = false; j++; }
        if (t[j] === '/') { fill(i + 1, j, K.re); i = j + 1; prev = '/'; word = ''; continue; }
      }
      if (tpl.length && c === '{') depth++;
      if (tpl.length && c === '}') { if (depth === 0) { depth = tpl.pop(); i = str('`', i + 1); prev = '"'; word = ''; continue; } depth--; }
      if (/\s/.test(c)) { i++; continue; }
      if (/[\w$]/.test(c)) word = i && /[\w$]/.test(t[i - 1]) ? word + c : c; else word = '';
      prev = c; i++;
    }
  }
  function lex(path, t) {
    const k = new Uint8Array(t.length);
    let scriptLines = 0;
    if (PAGE.test(path)) {
      k.fill(K.page); let m;
      const com = /<!--[\s\S]*?-->/g; while ((m = com.exec(t))) k.fill(K.com, m.index, m.index + m[0].length);
      const sc = /<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi;
      while ((m = sc.exec(t))) { if (/type\s*=\s*["'][^"']*(json|template|x-)/i.test(m[1])) continue; const a = m.index + m[0].indexOf('>') + 1, b = a + m[2].length; scriptLines += m[2].split('\n').length; k.fill(K.code, a, b); lexRange(t, k, a, b, false, true); }
    } else if (/\.(md|txt|json|xml|pem|key|sql)$/i.test(path)) k.fill(K.page);
    else lexRange(t, k, 0, t.length, HASH.test(path), JS.test(path));
    const layer = (keep) => { let out = '', from = 0; for (let i = 0; i <= t.length; i++) { if (i < t.length && (keep[k[i]] || t[i] === '\n')) continue; out += t.slice(from, i); if (i < t.length) out += ' '; from = i + 1; } return out; };
    const cache = {};
    const KEEP = { code: [1, 0, 0, 0, 0], text: [1, 1, 0, 0, 1], comment: [0, 0, 1, 0, 0] };
    return { kind: k, scriptLines, on: (n) => (cache[n] = cache[n] === undefined ? layer(KEEP[n]) : cache[n]) };
  }

  async function pool(items, n, fn) {
    const out = new Array(items.length); let i = 0;
    await Promise.all(Array.from({ length: Math.min(n, items.length) }, async () => {
      while (i < items.length) { const at = i++; try { out[at] = await fn(items[at], at); } catch (e) { out[at] = null; /* unread files lower the coverage figure */ } }
    }));
    return out;
  }

  // Source contract: load() -> {branch, blobs:[{path,size,tracked}], truncated, license}, read(list), commits(), fileUrl(path,line)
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
        const blobs = (tree.tree || []).filter((t) => t.type === 'blob' && t.mode !== '120000').map((b) => ({ path: b.path, size: b.size || 0, tracked: true }));
        return { branch, blobs, truncated: !!tree.truncated, license: !!meta.license };
      },
      async read(list) {
        const texts = await pool(list, 8, async (b) => { const r = await fetchFn(`${RAW}/${owner}/${repo}/${encodeURIComponent(branch)}/${enc(b.path)}`); return r.ok ? r.text() : null; });
        return list.map((b, i) => ({ path: b.path, text: texts[i] }));
      },
      async commits() {
        try { const c = await getJSON(`${GH}/repos/${owner}/${repo}/commits?per_page=50`); return c.map((x) => ({ message: (x.commit && x.commit.message) || '', url: x.html_url })); } catch (e) { return []; /* reported as "history unavailable" */ }
      },
      fileUrl: (p, line) => `https://github.com/${owner}/${repo}/blob/${branch}/${enc(p)}${line ? '#L' + line : ''}`,
    };
  }

  const parseJSON = (t) => { try { return JSON.parse(t); } catch (e) { return null; } };

  // Direct dependencies with the best version we can establish. exact=false means we only know the lowest version allowed.
  function readDeps(files) {
    const out = [], text = new Map(files.map((f) => [f.path, f.text]));
    for (const f of files) {
      if (/(^|\/)package\.json$/.test(f.path)) {
        const j = parseJSON(f.text); if (!j) continue;
        const dir = f.path.replace(/package\.json$/, '');
        const lock = parseJSON(text.get(dir + 'package-lock.json') || text.get('package-lock.json') || 'null');
        for (const [set, dev] of [[j.dependencies, false], [j.devDependencies, true]]) for (const [name, v] of Object.entries(set || {})) {
          const locked = lock && ((lock.packages && lock.packages['node_modules/' + name]) || (lock.dependencies && lock.dependencies[name]));
          const ver = locked && locked.version ? locked.version : String(v).replace(/^[\^~>=<\s]+/, '').split(' ')[0];
          if (/^\d+\.\d+/.test(ver)) out.push({ name, version: ver, ecosystem: 'npm', file: f.path, dev, exact: !!(locked && locked.version) || /^\d/.test(String(v)) });
        }
      }
      if (/(^|\/)requirements[^/]*\.txt$/.test(f.path)) for (const ln of f.text.split('\n')) { const m = ln.trim().match(/^([A-Za-z0-9_.\-[\]]+)==([0-9][^\s;#]*)/); if (m) out.push({ name: m[1].replace(/\[.*\]/, ''), version: m[2], ecosystem: 'PyPI', file: f.path, dev: /dev|test|doc/i.test(f.path), exact: true }); }
    }
    return out;
  }

  function decide(findings, gaps, extra = {}) {
    const counts = { high: 0, medium: 0, low: 0 };
    for (const f of findings) counts[f.sev]++;
    const score = Math.max(0, Math.round(100 - (Math.min(counts.high * WEIGHT.high, 72) + Math.min(counts.medium * WEIGHT.medium, 36) + Math.min(counts.low * WEIGHT.low, 16))));
    const proven = findings.some((f) => f.confirmed);
    let verdict;
    if (proven) verdict = 'SLOP';
    else if (score < 55 && (counts.high || new Set(findings.filter((f) => f.sev === 'medium').map((f) => f.title)).size >= 3)) verdict = 'SLOP';
    else if (score < 80 || counts.high) verdict = 'DRY DOCK';
    else verdict = 'SHIP';
    // Never clear what we could not see. Problems already found still stand.
    if (verdict === 'SHIP' && gaps.length) verdict = 'UNCHARTED';
    if (extra.unsettled && verdict !== 'SLOP') verdict = 'UNCHARTED';
    const line = {
      SHIP: 'Nothing serious found in what we read. Clear to ship.',
      'DRY DOCK': 'Fixable issues. Address them before the next release.',
      SLOP: proven ? 'Strong evidence of an exposed secret or serious flaw. Fix it, and rotate any exposed credential, before shipping.' : 'Too many problems to clear. Clean up before shipping.',
      UNCHARTED: "We can't call this one. Not enough evidence to clear it or sink it.",
    }[verdict];
    return { counts, score, verdict, line };
  }

  async function scan(input, opts = {}) {
    const fetchFn = opts.fetch || (root.fetch && root.fetch.bind(root));
    const src = opts.source || githubSource(input, fetchFn);
    const on = opts.onEvent || (() => {});
    const findings = [], gaps = [];
    const add = (agent, f) => { const x = { id: 'R' + (findings.length + 1), source: 'rule', agent, ...f }; findings.push(x); on({ type: 'finding', agent, finding: x }); };
    const count = (id) => findings.filter((f) => f.agent === id).length;
    const start = (id) => on({ type: 'start', agent: id });
    const done = (id, note) => on({ type: 'done', agent: id, note, count: count(id) });
    const t0 = Date.now();
    const fileUrl = src.fileUrl;

    start('intake');
    const { branch, blobs, truncated, license } = await src.load();
    const paths = new Set(blobs.map((b) => b.path));
    if (truncated) gaps.push('GitHub returned only part of the file tree');
    done('intake', `${blobs.length} files${branch ? ' on ' + branch : ''}${truncated ? ' (tree truncated)' : ''}`);

    start('triage');
    const rank = (p) => (MANIFEST.test(p) ? 20 : 0) + (/(^|\/)\.env|\.(pem|key)$/i.test(p) ? 10 : 0) + (/config|settings|secret|key|auth|db|api|server|route|controller/i.test(p) ? 2 : 0) + (CODE.test(p) ? 3 : 0) + (isExample(p) ? -3 : 0);
    const wanted = blobs.filter((b) => !SKIP_DIR.test(b.path) && !SKIP_EXT.test(b.path) && READ_EXT.test(b.path));
    const tooBig = wanted.filter((b) => b.size >= (/package-lock\.json$/.test(b.path) ? MAX_LOCK : MAX_SIZE));
    const readable = wanted.filter((b) => !tooBig.includes(b)).sort((a, b) => rank(b.path) - rank(a.path)).slice(0, src.maxFiles || MAX_FILES);
    const files = (await src.read(readable)).filter((f) => typeof f.text === 'string');
    const got = new Set(files.map((f) => f.path));
    const codeWanted = wanted.filter((b) => CODE.test(b.path) && !isExample(b.path));
    const codeRead = codeWanted.filter((b) => got.has(b.path)).length;
    const coverage = { read: codeRead, total: codeWanted.length, pct: codeWanted.length ? Math.round((codeRead / codeWanted.length) * 100) : 0 };
    if (!codeWanted.length) gaps.push('No source code in a language this tool reads');
    else if (coverage.pct < 60) gaps.push(`Read only ${codeRead} of ${codeWanted.length} code files`);
    const deep = codeWanted.filter((b) => DEEP.test(b.path)).length;
    if (codeWanted.length && deep / codeWanted.length < 0.5) gaps.push('Mostly written in a language the rules barely cover');
    const lx = new Map(); const L = (f) => { if (!lx.has(f.path)) lx.set(f.path, lex(f.path, f.text)); return lx.get(f.path); };
    // Bundled or minified output is somebody's build, not code to judge. It is still checked for secrets.
    const authored = files.filter((f) => !(CODE.test(f.path) && !PAGE.test(f.path) && f.text.length > 5000 && f.text.length / f.text.split('\n').length > 300) && !/package-lock\.json$/.test(f.path));
    on({ type: 'files', paths: files.map((f) => f.path) });
    done('triage', `read ${files.length} of ${blobs.length} files, ${coverage.pct}% of code`);

    start('secrets');
    for (const f of files) {
      if (/package-lock\.json$/.test(f.path)) continue;
      for (const [label, re, sev, strong] of SECRET_RULES) {
        re.lastIndex = 0; let m;
        while ((m = re.exec(f.text)) && count('secrets') <= 40) {
          const v = m[1] || m[0];
          if (label === 'Hardcoded secret' && PLACEHOLDER.test(m[0])) continue;
          if (label !== 'Private key' && label !== 'Hardcoded secret' && !looksRandom(v)) continue;
          const eg = isExample(f.path), line = lineOf(f.text, m.index);
          const s = eg ? (strong ? 'medium' : 'low') : label === 'Hardcoded secret' && !/\d/.test(v) ? 'low' : sev;
          add('secrets', { sev: s, confirmed: strong && !eg, title: label, path: f.path, line, url: fileUrl(f.path, line), detail: label === 'Private key' ? 'private key block' : mask(v), snippet: label === 'Private key' ? 'private key header, contents hidden' : snip(f.text, line) });
        }
      }
    }
    done('secrets');

    start('envleak');
    const textOf = new Map(files.map((f) => [f.path, f.text]));
    const keyed = new Set(findings.map((f) => f.path));
    for (const b of blobs) {
      const p = b.path; if (SKIP_DIR.test(p)) continue;
      const base = p.split('/').pop(), t = textOf.get(p), eg = isExample(p);
      if (/^\.env(\..+)?$/.test(base) && !/\.(example|sample|template|dist|defaults)$/i.test(base)) {
        if (!b.tracked) { add('envleak', { sev: 'low', title: '.env file is not ignored by git, so it could be committed', path: p, url: fileUrl(p) }); continue; }
        const live = (t || '').split('\n').map((l) => l.match(/^\s*(?:export\s+)?(\w*(?:KEY|SECRET|TOKEN|PASS|PWD|CREDENTIAL|DATABASE_URL|DSN)\w*)\s*=\s*["']?([^"'\s#]{8,})/i)).filter((m) => m && !PLACEHOLDER.test(m[2]) && !/^(NEXT_PUBLIC|VITE|REACT_APP|PUBLIC)_/.test(m[1]));
        if (live.length) add('envleak', { sev: eg ? 'medium' : 'high', confirmed: !eg, title: '.env file committed with live-looking secrets', path: p, url: fileUrl(p), detail: live.slice(0, 4).map((m) => m[1]).join(', ') });
        else add('envleak', { sev: t === undefined ? 'medium' : 'low', title: t === undefined ? '.env file committed (could not read it)' : '.env file committed, no secrets seen in it', path: p, url: fileUrl(p) });
      } else if (keyed.has(p) || !b.tracked) continue;
      else if (/\.(p12|pfx)$/i.test(base) || /^(id_rsa|id_ed25519|id_ecdsa)$/.test(base)) add('envleak', { sev: eg ? 'medium' : 'high', title: 'Private key file committed', path: p, url: fileUrl(p) });
      else if (/^(credentials|service[-_]?account[^/]*)\.json$/i.test(base)) add('envleak', { sev: eg ? 'medium' : 'high', title: 'Credentials JSON committed', path: p, url: fileUrl(p) });
    }
    const npmrc = files.find((f) => /(^|\/)\.npmrc$/.test(f.path) && /_authToken\s*=\s*[^$\s]/.test(f.text));
    if (npmrc) add('envleak', { sev: 'high', confirmed: true, title: '.npmrc holds an auth token', path: npmrc.path, url: fileUrl(npmrc.path) });
    done('envleak');

    start('deps');
    const deps = readDeps(files.filter((f) => !isExample(f.path) || !/\//.test(f.path)));
    let depNote = deps.length ? '' : 'no package.json or pinned requirements';
    if (deps.length) {
      let checked = 0;
      try {
        for (let i = 0; i < deps.length; i += 500) {
          const q = deps.slice(i, i + 500);
          const r = await fetchFn('https://api.osv.dev/v1/querybatch', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ queries: q.map((d) => ({ package: { name: d.name, ecosystem: d.ecosystem }, version: d.version })) }) });
          if (!r.ok) throw new Error('OSV answered ' + r.status);
          const j = await r.json();
          if (!Array.isArray(j.results) || j.results.length !== q.length) throw new Error('unexpected OSV answer');
          j.results.forEach((res, n) => {
            const v = (res && res.vulns) || [], d = q[n]; if (!v.length) return;
            add('deps', { sev: !d.exact ? 'low' : d.dev ? 'low' : v.length >= 3 ? 'high' : 'medium', title: `${d.name}@${d.version}: ${v.length} known vulnerabilit${v.length > 1 ? 'ies' : 'y'}`, path: d.file, url: `https://osv.dev/list?ecosystem=${d.ecosystem}&q=${encodeURIComponent(d.name)}`, detail: v.slice(0, 3).map((x) => x.id).join(', ') + (d.exact ? '' : ' · lowest version allowed, installed version unknown') + (d.dev ? ' · dev only' : '') });
          });
          checked += q.length;
        }
        depNote = `${checked} packages checked`;
      } catch (e) { depNote = `check failed after ${checked} of ${deps.length} packages`; gaps.push('Packages could not be checked for known vulnerabilities'); }
    }
    done('deps', depNote);

    const runRules = (agent, rules) => {
      for (const f of authored) for (const r of rules) {
        if (r.ext && !r.ext.test(f.path)) continue;
        if (r.needs && !r.needs.test(f.text)) continue;
        if (!r.ext && /\.(md|txt)$/i.test(f.path)) continue;
        if (agent === 'slop' && isExample(f.path)) continue;
        const text = L(f).on(r.on); r.re.lastIndex = 0; let m, n = 0; const hits = [];
        while ((m = r.re.exec(text)) && n++ < 50) hits.push(m.index + (m[0].length - m[0].trimStart().length));
        for (const at of r.once ? hits.slice(0, 1) : hits.slice(0, 5)) { const line = lineOf(f.text, at); add(agent, { sev: isExample(f.path) ? 'low' : r.sev, title: r.t, path: f.path, line, url: fileUrl(f.path, line), detail: r.once && hits.length > 1 ? `${hits.length} places in this file` : undefined, snippet: snip(f.text, line, r.hideStrings) }); }
      }
    };
    start('inject'); runRules('inject', INJECT_RULES); done('inject');
    start('config'); runRules('config', CONFIG_RULES); done('config');

    start('history');
    const commits = await src.commits();
    for (const c of commits) {
      const msg = c.message.split('\n')[0];
      if (/\b(remove|delete|revoke|rotate|hide|oops|leaked?)\b.*\b(api[ _-]?key|secret|password|credential|\.env)s?\b/i.test(msg)) add('history', { sev: 'low', title: 'Commit message suggests a secret was removed; check it is not still in git history', url: c.url, detail: redact(msg).slice(0, 90) });
    }
    done('history', commits.length ? `${commits.length} recent commits read` : 'commit history unavailable');

    start('imports');
    const code = authored.filter((f) => CODE.test(f.path) && !isExample(f.path) && !isTest(f.path));
    const pkgs = files.filter((f) => /(^|\/)package\.json$/.test(f.path)).map((f) => parseJSON(f.text)).filter(Boolean);
    let importNote = 'no package.json';
    if (pkgs.length && code.some((f) => JS.test(f.path))) {
      const known = new Set(), alias = [];
      for (const j of pkgs) { if (j.name) known.add(j.name); for (const s of ['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies']) for (const n of Object.keys(j[s] || {})) { known.add(n); if (n.startsWith('@types/')) known.add(n.slice(7).replace('__', '/').replace(/^(?=.*\/)/, '@')); } }
      for (const f of files) if (/[jt]sconfig[^/]*\.json$/.test(f.path)) for (const m of f.text.matchAll(/"([^"\n]+?)\/?\*?"\s*:\s*\[/g)) alias.push(m[1]);
      const dirs = new Set([...paths].flatMap((p) => p.split('/').slice(0, -1)));
      const missing = new Map();
      for (const f of code) {
        if (!JS.test(f.path)) continue;
        const lxf = L(f), text = lxf.on('text');
        for (const m of text.matchAll(/(?<![.\w$])(?:import\s*(?:[\w$*{}\s,]*?\bfrom\s*)?|export\s[\w$*{}\s,]*?\bfrom\s*|(?:require|import)\s*\(\s*)["']([^"'\n]+)["']/g)) {
          if (lxf.kind[m.index] !== K.code) continue;
          const s = m[1], name = s.startsWith('@') ? s.split('/').slice(0, 2).join('/') : s.split('/')[0];
          if (!/^(@[a-z0-9~-][\w.~-]*\/)?[a-z0-9~-][\w.~-]*$/.test(name) || /^[~#]/.test(name) || s.includes(':') || BUILTIN.has(name) || known.has(name) || dirs.has(name)) continue;
          if (alias.some((a) => a && (s === a || s.startsWith(a)))) continue;
          if (!missing.has(name)) missing.set(name, { f, at: m.index });
        }
      }
      const names = [...missing.keys()].slice(0, 25);
      const exists = await pool(names, 6, async (n) => { const r = await fetchFn('https://registry.npmjs.org/' + n.replace('/', '%2f') + '/latest'); return r.ok ? true : r.status === 404 ? false : null; });
      names.forEach((n, i) => {
        const { f, at } = missing.get(n), line = lineOf(f.text, at), fake = exists[i] === false && !n.startsWith('@');
        add('imports', { sev: fake ? 'high' : 'low', title: fake ? `Imports "${n}", which does not exist on npm` : `Imports "${n}", which package.json does not list`, path: f.path, line, url: fileUrl(f.path, line), detail: fake ? 'often an invented package name; anyone could register it' : exists[i] === false ? 'not public on npm; may be a private package' : undefined, snippet: snip(f.text, line) });
      });
      importNote = `${known.size} declared packages compared`;
    }
    done('imports', importNote);

    start('errors');
    const quiet = [];
    for (const f of code) {
      const t = L(f).on('code');
      for (const m of t.matchAll(/\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}|\.catch\(\s*\(?\s*\w*\s*\)?\s*=>\s*\{\s*\}\s*\)|\bexcept(?:\s+(?:Base)?Exception[^\n:]*)?:\s*\n\s*pass\b/g)) {
        const raw = f.text.slice(m.index, m.index + m[0].length + (/pass$/.test(m[0]) ? 80 : 0)).split('\n').slice(0, /pass$/.test(m[0]) ? m[0].split('\n').length : undefined).join('\n');
        if (!/\/\/|\/\*|#/.test(raw)) quiet.push({ f, at: m.index }); // a comment explaining the choice is enough
      }
      for (const m of t.matchAll(/\bcatch\s*(?:\([^)]*\))?\s*\{[^{}]*return\s*\{[^{}]*\b(?:success|ok)\s*:\s*true/g)) { const line = lineOf(f.text, m.index); add('errors', { sev: 'medium', title: 'Failure reported as success', path: f.path, line, url: fileUrl(f.path, line), snippet: snip(f.text, line) }); }
    }
    if (quiet.length) { const { f, at } = quiet[0], line = lineOf(f.text, at); add('errors', { sev: quiet.length >= 10 ? 'medium' : 'low', title: `${quiet.length} error${quiet.length > 1 ? 's' : ''} swallowed in silence`, path: f.path, line, url: fileUrl(f.path, line), detail: quiet.length > 1 ? 'first of ' + quiet.length + '; also ' + [...new Set(quiet.slice(1).map((q) => q.f.path + ':' + lineOf(q.f.text, q.at)))].slice(0, 3).join(', ') : undefined, snippet: snip(f.text, line) }); }
    done('errors');

    start('tests');
    const allCode = codeWanted.map((b) => b.path);
    const testFiles = [...paths].filter((p) => isTest(p) && CODE.test(p) && !SKIP_DIR.test(p));
    if (allCode.length >= 5 && !testFiles.length) add('tests', { sev: 'medium', title: `No tests found for ${allCode.length} code files` });
    let hollow = 0;
    for (const f of authored) {
      if (!/\.(test|spec)\.[cm]?[jt]sx?$|(^|\/)test_[^/]*\.py$|_test\.py$/i.test(f.path)) continue;
      const t = L(f).on('code');
      if (!/\b(?:it|test)\s*\(|\bdef test/.test(t)) continue;
      const real = t.replace(/expect\(\s*true\s*\)\.toBe(?:Truthy)?\(\s*(?:true)?\s*\)|assert\s+True\b|assert(?:\.ok)?\(\s*true\s*\)/g, '');
      if (!/\b(expect|assert\w*|should|raises|rejects|throws|verify|snapshot|request|done|exec\w*|spawn\w*|run\w*)\b|\bt\.\w+|\.(is|deepEqual|equal)\(|expectType/i.test(real) && hollow++ < 5) add('tests', { sev: 'medium', title: 'Test file that checks nothing', path: f.path, url: fileUrl(f.path) });
    }
    done('tests', `${testFiles.length} test files`);

    start('slop');
    runRules('slop', SLOP_RULES);
    const backups = [...paths].filter((p) => !SKIP_DIR.test(p) && !SKIP_EXT.test(p) && !isExample(p) && /(\s(copy|\(\d+\))|[_-](old|backup|bak|final|copy)|\.bak|\.orig)(\.[a-z0-9]+)?$/i.test(p));
    backups.slice(0, 5).forEach((p) => add('slop', { sev: 'low', title: 'Backup or copy file committed', path: p, url: fileUrl(p) }));
    let logs = 0, todos = 0;
    for (const f of code) { if (JS.test(f.path) || PAGE.test(f.path)) logs += (L(f).on('code').match(/console\.log\(/g) || []).length; todos += (L(f).on('comment').match(/\b(TODO|FIXME|HACK|XXX)\b/g) || []).length; }
    if (logs > 25) add('slop', { sev: 'low', title: `${logs} console.log calls left in code` });
    if (todos > 25) add('slop', { sev: 'low', title: `${todos} TODO/FIXME markers` });
    done('slop');

    start('structure');
    const large = [];
    for (const f of code) {
      const page = PAGE.test(f.path), n = f.text.split('\n').length;
      const mixed = page && n > 800 && L(f).scriptLines > 300 && /<style\b/i.test(f.text);
      if (mixed) { add('structure', { sev: n > 1500 ? 'medium' : 'low', title: `${n.toLocaleString('en-US')}-line page with markup, styles and logic in one file`, path: f.path, url: fileUrl(f.path), detail: `${L(f).scriptLines.toLocaleString('en-US')} lines of script; hard to review or test` }); continue; }
      const c = page ? n : L(f).on('code').split('\n').filter((l) => /\w/.test(l)).length;
      if (c > 800) large.push({ path: f.path, c });
    }
    if (large.length) { large.sort((x, y) => y.c - x.c); add('structure', { sev: large[0].c > 2000 ? 'medium' : 'low', title: `${large.length} very large file${large.length > 1 ? 's' : ''}, biggest ${large[0].c.toLocaleString('en-US')} lines of code`, path: large[0].path, url: fileUrl(large[0].path), detail: large.length > 1 ? 'also ' + large.slice(1, 4).map((x) => x.path).join(', ') : 'hard to review and test' }); }
    for (const b of tooBig.filter((x) => CODE.test(x.path) && !isExample(x.path)).slice(0, 5)) add('structure', { sev: 'medium', title: `${Math.round(b.size / 1000).toLocaleString('en-US')} KB source file, too large to read`, path: b.path, url: fileUrl(b.path) });
    const rootCode = allCode.filter((p) => !p.includes('/')).length;
    if (rootCode > 20) add('structure', { sev: 'low', title: `${rootCode} code files dumped in the root folder` });
    // Copy-paste: the same 12 meaningful lines in two places, ignoring string values, comments and spacing.
    const WIN = 12, seen = new Map(), dups = []; let codeLines = 0, dupLines = 0;
    for (const f of code) {
      const ls = L(f).on('code').split('\n').map((s, i) => [s.replace(/\s+/g, ' ').trim(), i + 1]).filter(([s]) => (s.match(/\w/g) || []).length >= 5);
      codeLines += ls.length; let run = null;
      for (let i = 0; i + WIN <= ls.length; i++) {
        const w = ls.slice(i, i + WIN).map((x) => x[0]);
        if (new Set(w).size < 8) { run = null; continue; }
        const key = w.join('\n'), hit = seen.get(key);
        if (hit && (hit.path !== f.path || i - hit.i >= WIN)) { if (run && i - run.last <= 1) { run.last = i; run.len++; dupLines++; } else { run = { a: f.path, line: ls[i][1], b: hit.path, bl: hit.line, last: i, len: WIN }; dups.push(run); dupLines += WIN; } } else { run = null; if (!hit) seen.set(key, { path: f.path, line: ls[i][1], i }); }
      }
    }
    if (dups.length) { const d = dups.sort((x, y) => y.len - x.len)[0]; add('structure', { sev: dupLines > 150 && dupLines / codeLines > 0.1 ? 'medium' : 'low', title: `${dupLines} lines of copy-pasted logic (${Math.round((dupLines / codeLines) * 100)}% of code)`, path: d.a, line: d.line, url: fileUrl(d.a, d.line), detail: `biggest: ${d.len} lines, same as ${d.b}:${d.bl}` }); }
    done('structure', `${allCode.length} code files`);

    start('hygiene');
    const top = [...paths].filter((p) => !p.includes('/') || p.startsWith('.github/') || /^docs\//.test(p)).map((p) => p.toLowerCase());
    const has = (re) => top.some((p) => re.test(p));
    if (!has(/^readme/)) add('hygiene', { sev: 'low', title: 'No README' });
    if (!has(/^(license|licence|copying)/) && !license) add('hygiene', { sev: 'low', title: 'No LICENSE' });
    if (!has(/(^|\/)security(\.\w+)?$/)) add('hygiene', { sev: 'low', title: 'No SECURITY.md (no way to report a vulnerability)' });
    const gi = textOf.get('.gitignore');
    if (!paths.has('.gitignore')) add('hygiene', { sev: 'low', title: 'No .gitignore' });
    else if (gi && !/\.env/.test(gi)) add('hygiene', { sev: 'low', title: '.gitignore does not exclude .env files', path: '.gitignore', url: fileUrl('.gitignore') });
    if (allCode.length >= 5 && ![...paths].some((p) => /^\.github\/workflows\/|^\.gitlab-ci\.yml$|^\.circleci\/|^azure-pipelines\.yml$/.test(p))) add('hygiene', { sev: 'low', title: 'No CI pipeline (nothing runs checks on each push)' });
    const LOCKS = ['package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lockb', 'bun.lock'];
    const unlocked = files.filter((f) => /(^|\/)package\.json$/.test(f.path) && !isExample(f.path)).filter((f) => { const j = parseJSON(f.text) || {}; const d = f.path.replace(/package\.json$/, ''); return Object.keys({ ...j.dependencies, ...j.devDependencies }).length && !LOCKS.some((l) => paths.has(d + l) || paths.has(l)); });
    if (unlocked.length) add('hygiene', { sev: 'low', title: 'No lockfile, so dependency versions can drift', path: unlocked[0].path, url: fileUrl(unlocked[0].path), detail: unlocked.length > 1 ? `${unlocked.length} packages` : undefined });
    done('hygiene');

    start('verdict');
    const by = { Security: 0, Slop: 0 }, unitOf = Object.fromEntries(AGENTS.map((a) => [a.id, a.unit]));
    for (const f of findings) by[unitOf[f.agent]]++;
    const d = decide(findings, gaps);
    done('verdict', `${d.verdict} · ${d.score}/100`);
    const result = { label: src.label, branch, filesTotal: blobs.length, filesRead: files.length, coverage, gaps, findings, byUnit: by, ...d, reviewedBy: 'rules', ms: Date.now() - t0 };
    on({ type: 'result', result });
    return result;
  }

  const api = { AGENTS, scan, decide, parseRepo, mask, redact, lex, githubSource, SKIP_DIR };
  if (typeof module !== 'undefined' && module.exports) module.exports = api; else root.SlopOrShip = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
