#!/usr/bin/env node
// Slop or Ship CLI.
//   slop-or-ship.mjs <folder | owner/repo> [--json]          rule scan
//   slop-or-ship.mjs <folder> --review <review.json> [--json] merge an AI review into the scan and re-score it
// Exit codes: 0 SHIP or DRY DOCK, 1 SLOP, 3 UNCHARTED, 2 error.
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { mergeReview } from './review.mjs';
const S = createRequire(import.meta.url)('./core.js');

const args = process.argv.slice(2);
const json = args.includes('--json');
const ri = args.indexOf('--review');
const reviewFile = ri >= 0 ? args[ri + 1] : null;
const target = args.find((a, i) => !a.startsWith('--') && (ri < 0 || i !== ri + 1)) || '.';
const fail = (m) => { console.error('slop-or-ship: ' + m); process.exit(2); };

function localSource(dir) {
  const rootDir = path.resolve(dir);
  const git = (...a) => execFileSync('git', ['-C', rootDir, ...a], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], maxBuffer: 1 << 28 });
  const tryGit = (...a) => { try { return git(...a); } catch (e) { return null; /* not a git repo, or no commits yet */ } };
  const walk = (d, out = []) => {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      const rel = path.relative(rootDir, path.join(d, e.name)).split(path.sep).join('/');
      if (e.isDirectory()) { if (!S.SKIP_DIR.test(rel + '/')) walk(path.join(d, e.name), out); } else out.push(rel);
    }
    return out;
  };
  const list = () => {
    const tracked = tryGit('ls-files', '-z');
    const names = tracked === null ? walk(rootDir) : [...new Set((tracked + (tryGit('ls-files', '-z', '--others', '--exclude-standard') || '')).split('\0').filter(Boolean))];
    const inGit = new Set((tracked || '').split('\0'));
    return names.flatMap((p) => { const st = fs.lstatSync(path.join(rootDir, p), { throwIfNoEntry: false }); return st && st.isFile() ? [{ path: p, size: st.size, tracked: inGit.has(p) }] : []; });
  };
  return {
    label: path.basename(rootDir), maxFiles: 5000,
    async load() { return { branch: (tryGit('rev-parse', '--abbrev-ref', 'HEAD') || '').trim(), blobs: list(), truncated: false, license: false }; },
    async read(items) { return items.map((b) => { try { return { path: b.path, text: fs.readFileSync(path.join(rootDir, b.path), 'utf8') }; } catch (e) { return { path: b.path, text: null }; } }); },
    async commits() { return (tryGit('log', '-50', '--format=%H%x09%s') || '').trim().split('\n').filter(Boolean).map((l) => { const [h, ...m] = l.split('\t'); return { message: m.join('\t'), url: h.slice(0, 10) }; }); },
    fileUrl: (p, line) => p + (line ? ':' + line : ''),
  };
}

const isLocal = fs.existsSync(target) && fs.statSync(target).isDirectory();
if (!isLocal && (/^[.~/]/.test(target) || target.split('/').length !== 2 && !/github\.com/.test(target))) fail(`no such folder: ${target}`);
if (reviewFile && !isLocal) fail('--review needs a local folder, so quotes can be checked against the files');

let res;
try {
  res = await S.scan(target, { source: isLocal ? localSource(target) : undefined, fetch: globalThis.fetch, onEvent: (e) => {
    if (json || reviewFile || e.type !== 'done') return;
    const a = S.AGENTS.find((x) => x.id === e.agent);
    process.stderr.write(`  ${e.count ? '■' : '□'} ${a.name.padEnd(17)} ${a.step ? '' : e.count ? e.count + ' finding' + (e.count > 1 ? 's' : '') : 'clear'}${e.note ? '  · ' + e.note : ''}\n`);
  } });
  if (reviewFile) res = mergeReview(res, JSON.parse(fs.readFileSync(reviewFile, 'utf8')), path.resolve(target), S);
} catch (e) { fail(e.message); }

process.exitCode = { SLOP: 1, UNCHARTED: 3 }[res.verdict] || 0;
if (json) console.log(JSON.stringify(res, null, 2));
else {
  const order = { high: 0, medium: 1, low: 2 };
  console.log(`\n  ${res.verdict}  ·  ${res.label}  ·  ${res.score}/100  ·  ${res.counts.high} high, ${res.counts.medium} medium, ${res.counts.low} low  ·  read ${res.coverage.pct}% of code  ·  by ${res.reviewedBy}`);
  console.log(`  ${res.line}`);
  for (const g of res.gaps) console.log(`  ? ${g}`);
  if (res.aiFilesRead) console.log(`  AI opened ${res.aiFilesRead.length} files. Rules alone said ${res.rulesVerdict}.`);
  for (const l of res.limits || []) console.log(`  · ${l}`);
  console.log('');
  for (const f of [...res.findings].sort((a, b) => order[a.sev] - order[b.sev]).slice(0, 50)) console.log(`  [${f.sev.toUpperCase().padEnd(6)}] ${f.source === 'ai' ? 'AI   ' : 'Rule '} ${f.title}${f.path ? '  ' + f.path + (f.line ? ':' + f.line : '') : ''}${f.detail ? '  (' + f.detail + ')' : ''}${f.why ? '\n             ' + f.why : ''}`);
  if (res.findings.length > 50) console.log(`  … ${res.findings.length - 50} more (use --json for all)`);
  if (res.dismissed && res.dismissed.length) { console.log('\n  Dismissed by AI review:'); for (const f of res.dismissed) console.log(`  - ${f.title}  ${f.path || ''}${f.line ? ':' + f.line : ''}\n      ${f.reason}`); }
  if (res.rejected && res.rejected.length) { console.log('\n  Thrown out (AI claim did not check out):'); for (const r of res.rejected) console.log(`  - ${r.what}: ${r.why}`); }
}
