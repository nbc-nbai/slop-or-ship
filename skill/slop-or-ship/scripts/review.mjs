// Merges an AI review into a rule scan. The model proposes; this code checks its evidence and does the scoring.
import fs from 'node:fs';
import path from 'node:path';

const norm = (s) => String(s).replace(/\s+/g, ' ').trim();

// True when `quote` really appears within 3 lines of `line` in a file inside root.
export function quoteHolds(root, file, line, quote) {
  const full = path.resolve(root, String(file || ''));
  if (!full.startsWith(path.resolve(root) + path.sep) || !fs.existsSync(full)) return 'file not found';
  if (!fs.realpathSync(full).startsWith(fs.realpathSync(root) + path.sep)) return 'file is outside the repo';
  const q = norm(quote || ''); if (q.length < 6) return 'no usable quote';
  const lines = fs.readFileSync(full, 'utf8').split('\n'), n = Number(line);
  if (!Number.isInteger(n) || n < 1 || n > lines.length) return 'line number out of range';
  return norm(lines.slice(Math.max(0, n - 4), n + 3 + String(quote).split('\n').length).join('\n')).includes(q) ? null : 'quote is not at that line';
}

export function mergeReview(scan, review, root, S) {
  const byId = new Map(scan.findings.map((f) => [f.id, f]));
  const rejected = [], dismissed = [], gone = new Set(), gaps = [...scan.gaps];
  let unsettled = false;
  for (const d of review.dismissed || []) {
    const f = byId.get(d.id);
    if (!f) { rejected.push({ what: `dismissal of ${d.id}`, why: 'no such finding' }); continue; }
    const bad = !norm(d.reason || '') ? 'no reason given' : quoteHolds(root, d.path, d.line, d.quote);
    if (bad) { rejected.push({ what: `dismissal of ${d.id} (${f.title})`, why: bad }); continue; }
    gone.add(f.id); dismissed.push({ ...f, reason: norm(d.reason) });
    // A model alone can't clear a leaked credential. A person has to look.
    if (f.confirmed) { unsettled = true; gaps.push(`AI review thinks "${f.title}" in ${f.path} is a false alarm; a person must confirm`); }
  }
  const findings = scan.findings.filter((f) => !gone.has(f.id));
  for (const c of review.confirmed || []) { const f = byId.get(c.id); if (f && !gone.has(f.id)) f.why = S.redact(norm(c.why || '')); }
  let n = 0;
  for (const a of review.added || []) {
    const bad = !['high', 'medium', 'low'].includes(a.sev) ? 'bad severity' : !norm(a.title || '') || !norm(a.why || '') ? 'missing title or explanation' : quoteHolds(root, a.path, a.line, a.quote);
    if (bad) { rejected.push({ what: a.title || 'untitled finding', why: bad }); continue; }
    // A high finding only stands if the second reviewer failed to knock it down.
    const survived = a.challenged === 'survived';
    findings.push({ id: 'A' + ++n, source: 'ai', agent: 'review', sev: a.sev === 'high' && !survived ? 'medium' : a.sev, confirmed: false, title: S.redact(norm(a.title)), path: a.path, line: Number(a.line), url: `${a.path}:${a.line}`, why: S.redact(norm(a.why)), fix: S.redact(norm(a.fix || '')), snippet: S.redact(norm(a.quote)).slice(0, 140) });
  }
  if (!(review.filesRead || []).length) { gaps.push('The AI review listed no files read'); }
  for (const g of review.gaps || []) gaps.push(norm(g));
  return { ...scan, findings, gaps, dismissed, rejected, limits: (review.limits || []).map(norm), aiFilesRead: review.filesRead || [], ...S.decide(findings, gaps, { unsettled }), rulesVerdict: scan.verdict, reviewedBy: 'rules + AI review' };
}
