import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { mergeReview } from '../skill/slop-or-ship/scripts/review.mjs';
const ROOT = path.resolve(import.meta.dirname, '..');
const DIR = path.join(ROOT, 'skill/slop-or-ship/scripts');
const S = createRequire(import.meta.url)(path.join(DIR, 'core.js'));

// Fake credentials are assembled at run time so no scanner (ours or GitHub's) sees one in this file.
const AWS = 'AKIA' + 'Q3ZX7RT2WY5PLM8N', ANT = 'sk-' + 'ant-' + 'a1B2c3D4e5F6'.repeat(3);
const okFetch = (over = {}) => async (url, o) => {
  if (url.includes('osv.dev')) { const q = JSON.parse(o.body).queries; if (over.sent) over.sent.push(...q); if (over.osv) return over.osv; return { ok: true, status: 200, json: async () => ({ results: q.map(() => ({})) }) }; }
  if (url.includes('npmjs')) return { ok: !over.missing, status: over.missing ? 404 : 200 };
  throw new Error('unexpected ' + url);
};
const scan = (files, over = {}) => S.scan('x', { fetch: okFetch(over), source: {
  label: 't', load: async () => ({ branch: 'm', license: true, blobs: Object.entries(files).map(([p, t]) => ({ path: p, size: t.length, tracked: true })) }),
  read: async (l) => l.map((b) => ({ path: b.path, text: files[b.path] })), commits: async () => [], fileUrl: (p) => p } });
const titles = (r, agent) => r.findings.filter((f) => !agent || f.agent === agent).map((f) => f.title);

test('there are exactly 12 scanners', () => assert.equal(S.AGENTS.filter((a) => !a.step).length, 12));

test('no finding prints any secret, even another one on the same line', async () => {
  const r = await scan({ 'a.js': `x={password:"Hunter2Hunter2AA",secret:"Zebra99Zebra99BB",k:"${AWS}"};\njwt.sign(p, "SuperRealSecret99")` });
  const out = JSON.stringify(r);
  for (const s of ['Hunter2Hunter2AA', 'Zebra99Zebra99BB', AWS, 'SuperRealSecret99']) assert.ok(!out.includes(s), 'leaked ' + s.slice(0, 4));
  assert.equal(titles(r, 'secrets').length, 3);
});
test('one key is one finding, and it sinks the repo', async () => {
  const r = await scan({ 'src/a.js': `const k="${ANT}"` });
  assert.deepEqual(titles(r, 'secrets'), ['Anthropic API key']); assert.equal(r.verdict, 'SLOP');
});
test('CSS classes and key labels are not secrets', async () => {
  const r = await scan({ 'a.html': '<li class="task-list-item-checkbox-container-wrapper-large">', 'b.js': "const c='sk-list-item-checkbox-container-wrapper-big'; const h='-----BEGIN PRIVATE KEY-----'" });
  assert.deepEqual(titles(r, 'secrets'), []);
});
test('"inspector.js" is not an example file; tests/ is', async () => {
  const r = await scan({ 'src/inspector.js': `k="${AWS}"`, 'tests/a.js': `k="${AWS}"` });
  assert.deepEqual(r.findings.filter((f) => f.agent === 'secrets').map((f) => [f.path, f.sev]).sort(), [['src/inspector.js', 'high'], ['tests/a.js', 'medium']]);
});
test('.env is judged by what is in it', async () => {
  const dummy = await scan({ 'app/.env': 'FOO=env\nSPAM=1', 'a.js': 'a()' }), real = await scan({ '.env': 'DB_PASSWORD=k3Jd92mfPq', 'a.js': 'a()' });
  assert.equal(dummy.verdict, 'SHIP'); assert.equal(real.verdict, 'SLOP'); assert.ok(!JSON.stringify(real).includes('k3Jd92mfPq'));
});
test('package.json is read however many code files there are, and thin coverage is UNCHARTED', async () => {
  const f = { 'package.json': '{"dependencies":{"lodash":"4.17.4"}}', 'x.test.js': 'test("a",()=>{expect(1).toBe(1)})' }, sent = [];
  for (let i = 0; i < 600; i++) f[`src/f${i}.js`] = 'let a=1';
  const r = await scan(f, { sent });
  assert.equal(sent.length, 1); assert.equal(r.verdict, 'UNCHARTED'); assert.ok(r.coverage.pct < 60);
});
test('a failed vulnerability check is UNCHARTED, never SHIP', async () => {
  const r = await scan({ 'package.json': '{"dependencies":{"lodash":"4.17.4"}}', 'a.js': 'a()' }, { osv: { ok: false, status: 500, json: async () => ({}) } });
  assert.equal(r.verdict, 'UNCHARTED'); assert.match(r.gaps.join(), /could not be checked/);
});
test('the installed version comes from the lockfile', async () => {
  const sent = []; await scan({ 'package.json': '{"dependencies":{"lodash":"^4.17.4"}}', 'package-lock.json': '{"packages":{"node_modules/lodash":{"version":"4.17.21"}}}' }, { sent });
  assert.equal(sent[0].version, '4.17.21');
});
test('rules ignore strings, comments and regexes; catch the real thing', async () => {
  const quiet = await scan({ 'a.js': 'const r=/eval(x)/; const s="eval(x)"; // eval(x)\nconst t=`${a} eval(x)`' }), loud = await scan({ 'a.js': 'const r=`${eval(x)}`' });
  assert.deepEqual(titles(quiet, 'inject'), []); assert.deepEqual(titles(loud, 'inject'), ['eval() call']);
});
test('JSX and apostrophes do not derail the lexer', async () => {
  const r = await scan({ 'a.jsx': "const A=()=><p>Don't <b>{x}</b></p>;\nconst b=<i/>;\neval(y)" });
  assert.deepEqual(r.findings.filter((f) => f.agent === 'inject').map((f) => f.line), [3]);
});
test('one-file HTML apps are read and flagged', async () => {
  const r = await scan({ 'index.html': '<style>a{}</style><script>\neval(q)\ntry{a()}catch(e){}\n' + 'go(1)\n'.repeat(1600) + '</script>' });
  assert.match(titles(r, 'structure').join(), /markup, styles and logic/); assert.equal(titles(r, 'inject').length, 1); assert.equal(titles(r, 'errors').length, 1);
});
test('invented packages are high, undeclared ones low, aliases and builtins ignored', async () => {
  const f = { 'package.json': '{"dependencies":{"react":"18.0.0"}}', 'tsconfig.json': '{"compilerOptions":{"paths":{"@app/*":["src/*"]}}}', 'a.ts': 'import React from "react";\nimport fs from "node:fs";\nimport p from "path";\nimport z from "@app/z";\nimport l from "./l";\nimport { x } from "super-made-up";' };
  const fake = (await scan(f, { missing: true })).findings.filter((x) => x.agent === 'imports'), real = (await scan(f)).findings.filter((x) => x.agent === 'imports');
  assert.deepEqual(fake.map((x) => [x.sev, x.line]), [['high', 6]]); assert.deepEqual(real.map((x) => x.sev), ['low']);
});
test('fake success, hollow tests, dead buttons and copy-paste are caught', async () => {
  const block = Array.from({ length: 14 }, (_, i) => `const value${i} = compute${i}(input, ${i});`).join('\n');
  const r = await scan({ 'a.js': 'try{save()}catch(e){ return { success: true } }\n' + block, 'b.jsx': 'const B=<button onClick={() => {}}>Pay</button>\n' + block, 'a.test.js': 'test("works",()=>{ save(); expect(true).toBe(true) })' });
  for (const re of [/reported as success/, /checks nothing/, /does nothing/, /copy-pasted/]) assert.match(titles(r).join('\n'), re);
});
test('commented catches and abstract methods are fine', async () => {
  const r = await scan({ 'a.js': 'try{a()}catch(e){/* optional */}', 'b.py': 'class A:\n    def f(self):\n        raise NotImplementedError\n' });
  assert.deepEqual([...titles(r, 'errors'), ...titles(r, 'slop')], []);
});

test('AI review: evidence is checked, and scoring stays in code', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'sos-')); fs.writeFileSync(path.join(root, 'a.js'), `const k="${AWS}";\neval(userInput)\nsendMoney(req.body.to)\n`);
  const r = await scan({ 'a.js': fs.readFileSync(path.join(root, 'a.js'), 'utf8') });
  const id = (t) => r.findings.find((f) => f.title === t).id;
  const hi = { sev: 'high', title: 'No login check', path: 'a.js', line: 3, quote: 'sendMoney(req.body.to)', why: 'anyone can pay' };
  const m = mergeReview(r, { filesRead: ['a.js'], dismissed: [{ id: id('AWS access key'), reason: 'fake', path: 'a.js', line: 1, quote: 'const k=' }, { id: id('eval() call'), reason: 'fine', path: 'a.js', line: 2, quote: 'not in the file' }],
    added: [hi, { ...hi, title: 'Proven', challenged: 'survived' }, { ...hi, title: 'Made up', quote: 'dropTable()' }, { ...hi, title: 'Escape', path: '../../etc/passwd' }] }, root, S);
  assert.equal(m.verdict, 'UNCHARTED', 'a model alone cannot clear a credential');
  assert.deepEqual(m.findings.filter((f) => f.source === 'ai').map((f) => [f.title, f.sev]), [['No login check', 'medium'], ['Proven', 'high']]);
  assert.equal(m.rejected.length, 3);
});

test('AI review: routine limits do not block SHIP, real gaps do', async () => {
  const r = await scan({ 'a.js': 'a()' });
  assert.equal(mergeReview(r, { filesRead: ['a.js'], limits: ['Nothing was run'] }, ROOT, S).verdict, 'SHIP');
  assert.equal(mergeReview(r, { filesRead: ['a.js'], gaps: ['No access to payments'] }, ROOT, S).verdict, 'UNCHARTED');
});

test('CLI: gitignored .env is not "committed"; bad paths fail locally; it ships itself', () => {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'sos-')), run = (...a) => spawnSync(process.execPath, [path.join(DIR, 'slop-or-ship.mjs'), ...a], { encoding: 'utf8' });
  execFileSync('git', ['init', '-q', d]); fs.writeFileSync(path.join(d, '.gitignore'), '.env\n'); fs.writeFileSync(path.join(d, '.env'), 'API_KEY=k3Jd92mfPqZZ\n'); fs.writeFileSync(path.join(d, 'a.js'), 'a()\n');
  assert.deepEqual(JSON.parse(run(d, '--json').stdout).findings.filter((f) => f.agent === 'envleak'), []);
  assert.match(run('./nope').stderr, /no such folder/);
  assert.equal(JSON.parse(run(ROOT, '--json').stdout).verdict, 'SHIP');
});
test('the download matches the source', () => {
  for (const f of ['LICENSE', 'SKILL.md', 'references/investigate.md', 'references/challenge.md', 'scripts/core.js', 'scripts/review.mjs', 'scripts/slop-or-ship.mjs', 'scripts/package.json'])
    assert.equal(execFileSync('unzip', ['-p', path.join(ROOT, 'slop-or-ship-skill.zip'), 'slop-or-ship/' + f], { encoding: 'utf8' }), fs.readFileSync(path.join(ROOT, 'skill/slop-or-ship', f), 'utf8'), f + ': run npm run build');
});
