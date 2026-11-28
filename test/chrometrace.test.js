'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {
  parseChromeTrace,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryMarkdown,
  buildInventoryCsv,
} = require('../src/chrometrace');
const { ChromeTraceViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

const SAMPLE_DIR = path.join(__dirname, '..', 'samples');

test('parses Clang -ftime-trace sample with metadata, B/E pairs, counters and findings', () => {
  const buf = fs.readFileSync(path.join(SAMPLE_DIR, 'clang-build.trace.json'));
  const parsed = parseChromeTrace(buf, 'clang-build.trace.json');
  assert.equal(parsed.meta.format, 'Clang -ftime-trace');
  assert.ok(parsed.stats.hotspotCount >= 5);
  assert.ok(parsed.stats.runtimeCount >= 4);
  assert.ok(parsed.findings.some((f) => f.rule === 'LONG_MAIN_SPAN' && f.severity === 'error'));
  assert.ok(parsed.findings.some((f) => f.rule === 'COUNTER_SPIKE'));
  assert.ok(parsed.rows.some((r) => r.scope.includes('clang-18 / MainCompilerThread')));
});

test('parses PyTorch Perfetto JSON sample', () => {
  const buf = fs.readFileSync(path.join(SAMPLE_DIR, 'pytorch-step.perfetto.json'));
  const parsed = parseChromeTrace(buf, 'pytorch-step.perfetto.json');
  assert.equal(parsed.meta.format, 'PyTorch Profiler Trace');
  assert.ok(parsed.hotspots.some((h) => h.name === 'aten::matmul'));
  assert.ok(parsed.findings.some((f) => f.rule === 'LONG_MAIN_SPAN'));
});

test('detects hardcoded secrets in trace event args and unclosed B spans', () => {
  const trace = JSON.stringify([
    { ph: 'X', pid: 1, tid: 1, ts: 0, dur: 15000, cat: 'http', name: 'FetchAPI', args: { header: 'Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9' } },
    { ph: 'B', pid: 1, tid: 1, ts: 20000, cat: 'work', name: 'OrphanBegin' },
  ]);
  const parsed = parseChromeTrace(trace, 'leak.chrome-trace');
  assert.ok(parsed.findings.some((f) => f.rule === 'SECRET_IN_ARGS' && f.severity === 'error'));
  assert.ok(parsed.findings.some((f) => f.rule === 'UNMATCHED_DURATION' && f.severity === 'warning'));
});

test('view model filters by text, kind and findings and returns detail', () => {
  const buf = fs.readFileSync(path.join(SAMPLE_DIR, 'clang-build.trace.json'));
  const parsed = parseChromeTrace(buf, 'clang-build.trace.json');
  const vm = new ChromeTraceViewModel(parsed, 'clang-build.trace.json', buf.length);
  assert.equal(vm.count(), parsed.rows.length);
  assert.ok(vm.setFilter({ kind: 'findings' }) >= 1);
  assert.ok(vm.setFilter({ text: 'InstantiateClass' }) >= 1);
  const d = vm.detail(parsed.rows[0].index);
  assert.ok(d && d.attrs && d.raw);
});

test('builds audit, diff and CSV/Markdown inventories', () => {
  const a = parseChromeTrace(fs.readFileSync(path.join(SAMPLE_DIR, 'clang-build.trace.json')), 'clang-build.trace.json');
  const b = parseChromeTrace(fs.readFileSync(path.join(SAMPLE_DIR, 'pytorch-step.perfetto.json')), 'pytorch-step.perfetto.json');
  const audit = buildAuditMarkdown([{ fileName: 'clang-build.trace.json', parsed: a }]);
  const diff = buildDiffMarkdown('clang-build.trace.json', a, 'pytorch-step.perfetto.json', b);
  const invMd = buildInventoryMarkdown(a, 'clang-build.trace.json');
  const invCsv = buildInventoryCsv(a);
  assert.ok(audit.includes('# Chrome Trace & Perf Audit'));
  assert.ok(diff.includes('# Chrome Trace Diff'));
  assert.ok(invMd.includes('InstantiateClass'));
  assert.ok(invCsv.startsWith('index,event_seq,name,scope,kind,badge,value,risk,security'));
});

test('editorHtml enforces strict CSP with nonce', () => {
  const html = editorHtml({ cspSource: 'vscode-webview://x', script: 's.js', styleUri: 's.css', title: 't.trace.json', nonce: 'abc123' });
  assert.ok(html.includes(csp('vscode-webview://x', 'abc123')));
  assert.ok(html.includes('nonce="abc123"'));
});
