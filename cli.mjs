#!/usr/bin/env node
// Slop or Ship CLI. Usage:
//   node slop-or-ship.mjs <path-to-local-repo>      scan a folder (private repos too, nothing leaves your machine except package names sent to OSV)
//   node slop-or-ship.mjs owner/repo                scan a public GitHub repo
//   add --json for machine-readable output
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const S = require('./core.cjs');

const args = process.argv.slice(2);
const json = args.includes('--json');
const target = args.find((a) => !a.startsWith('--')) || '.';

function localSource(dir) {
  const rootDir = path.resolve(dir);
  const walk = (d, out = []) => {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      const full = path.join(d, e.name), rel = path.relative(rootDir, full).split(path.sep).join('/');
      if (e.isDirectory()) { if (!S.SKIP_DIR.test(rel + '/')) walk(full, out); }
      else if (e.isFile()) out.push({ path: rel, size: fs.statSync(full).size });
    }
    return out;
  };
  let branch = '';
  try { branch = execFileSync('git', ['-C', rootDir, 'rev-parse', '--abbrev-ref', 'HEAD'], { encoding: 'utf8' }).trim(); } catch (e) {}
  return {
    label: path.basename(rootDir),
    async load() { return { branch, blobs: walk(rootDir), truncated: false, license: false }; },
    async read(list) { return list.map((b) => { try { return { path: b.path, text: fs.readFileSync(path.join(rootDir, b.path), 'utf8') }; } catch (e) { return { path: b.path, text: null }; } }); },
    async commits() {
      try { return execFileSync('git', ['-C', rootDir, 'log', '-50', '--format=%H%x09%s'], { encoding: 'utf8' }).trim().split('\n').filter(Boolean).map((l) => { const [h, ...m] = l.split('\t'); return { message: m.join('\t'), url: h.slice(0, 10) }; }); } catch (e) { return []; }
    },
    fileUrl: (p, line) => p + (line ? ':' + line : ''),
  };
}

const isLocal = fs.existsSync(target) && fs.statSync(target).isDirectory();
const source = isLocal ? localSource(target) : undefined;
const res = await S.scan(target, { source, fetch: globalThis.fetch, onEvent: (e) => {
  if (!json && e.type === 'done') { const a = S.AGENTS.find((x) => x.id === e.agent); process.stderr.write(`  ${e.count ? '■' : '□'} ${a.name.padEnd(15)} ${e.count ? e.count + ' finding' + (e.count > 1 ? 's' : '') : 'clear'}${e.note ? '  · ' + e.note : ''}\n`); }
} }).catch((e) => { console.error('slop-or-ship: ' + e.message); process.exit(2); });

if (json) { console.log(JSON.stringify(res, null, 2)); process.exit(res.verdict === 'SLOP' ? 1 : 0); }
const order = { high: 0, medium: 1, low: 2 };
console.log(`\n  ${res.verdict}  ·  ${res.label}  ·  ${res.score}/100  ·  ${res.counts.high} high, ${res.counts.medium} medium, ${res.counts.low} low  ·  ${(res.ms / 1000).toFixed(1)}s`);
console.log(`  ${res.line}\n`);
for (const f of [...res.findings].sort((a, b) => order[a.sev] - order[b.sev]).slice(0, 50)) console.log(`  [${f.sev.toUpperCase().padEnd(6)}] ${f.title}${f.path ? '  ' + f.path + (f.line ? ':' + f.line : '') : ''}${f.detail ? '  (' + f.detail + ')' : ''}`);
if (res.findings.length > 50) console.log(`  … ${res.findings.length - 50} more (use --json for all)`);
process.exit(res.verdict === 'SLOP' ? 1 : 0);
