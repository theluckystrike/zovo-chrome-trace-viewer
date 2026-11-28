'use strict';
// Offline Chrome Trace Event Format parser & auditor (.trace.json, .chrome-trace, .ftime-trace, .perfetto.json).
// Supports Chromium/V8/Node traces, Clang -ftime-trace, PyTorch Profiler and Go trace JSON exports.

const SECRET_RE = /(?:sk_live_[A-Za-z0-9]{10,}|ghp_[A-Za-z0-9]{16,}|gho_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9._\-]{16,}|(?:password|passwd|api[_-]?key|secret|token|authorization)\s*[:=]\s*["']?[^\s"',}{]{6,})/i;

function fmtUs(us) {
  const v = Number(us) || 0;
  if (Math.abs(v) >= 1_000_000) return `${(v / 1_000_000).toFixed(2)} s`;
  if (Math.abs(v) >= 1_000) return `${(v / 1_000).toFixed(2)} ms`;
  return `${Math.round(v)} us`;
}

function safeJsonString(obj) {
  try {
    return JSON.stringify(obj, null, 2);
  } catch (e) {
    return String(obj);
  }
}

function detectDialect(root, events, fileName) {
  const lower = String(fileName || '').toLowerCase();
  if (lower.endsWith('.ftime-trace') || (root && root.beginningOfTime && events.some((e) => e && (e.name === 'Total ExecuteCompiler' || e.name === 'Frontend' || e.name === 'InstantiateClass')))) {
    return 'Clang -ftime-trace';
  }
  if (root && root.schemaVersion && events.some((e) => e && /aten::|cuda|cpu_op/i.test(`${e.cat || ''} ${e.name || ''}`))) {
    return 'PyTorch Profiler Trace';
  }
  if (events.some((e) => e && /runtime\.|GC|Proc|Goroutine/i.test(`${e.cat || ''} ${e.name || ''}`))) {
    return 'Go Execution Trace';
  }
  if (lower.endsWith('.perfetto.json')) return 'Perfetto JSON Trace';
  return 'Chrome Trace Event JSON';
}

function parseRawEvents(text) {
  const trimmed = text.trim();
  if (!trimmed) throw new Error('Trace file is empty.');
  let root = null;
  let events = null;
  try {
    const parsed = JSON.parse(trimmed);
    if (Array.isArray(parsed)) {
      events = parsed;
    } else if (parsed && typeof parsed === 'object') {
      root = parsed;
      if (Array.isArray(parsed.traceEvents)) events = parsed.traceEvents;
      else if (Array.isArray(parsed.events)) events = parsed.events;
      else if (Array.isArray(parsed.samples)) events = parsed.samples;
    }
  } catch (e) {
    // Try NDJSON or truncated Chrome trace array (missing trailing ]})
    const lines = trimmed.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    const nd = [];
    for (const line of lines) {
      const cleaned = line.replace(/,$/, '');
      if (cleaned.startsWith('{') && cleaned.endsWith('}')) {
        try { nd.push(JSON.parse(cleaned)); } catch (_) { /* skip malformed line */ }
      }
    }
    if (nd.length) events = nd;
    else throw new Error(`Invalid Chrome Trace JSON: ${e.message}`);
  }
  if (!Array.isArray(events) || events.length === 0) {
    throw new Error('No traceEvents array or trace event objects found in this file.');
  }
  return { root, events };
}

function parseChromeTrace(buf, fileName = 'trace.json') {
  const text = Buffer.isBuffer(buf) ? buf.toString('utf8') : String(buf || '');
  const totalLines = text ? text.split(/\r?\n/).length : 0;
  const { root, events } = parseRawEvents(text);

  const procNames = new Map();
  const threadNames = new Map();
  for (const ev of events) {
    if (!ev || typeof ev !== 'object') continue;
    if (ev.ph === 'M' && ev.args && ev.args.name) {
      if (ev.name === 'process_name') procNames.set(String(ev.pid), String(ev.args.name));
      else if (ev.name === 'thread_name') threadNames.set(`${ev.pid}:${ev.tid}`, String(ev.args.name));
    }
  }

  const dialect = detectDialect(root, events, fileName);
  const rows = [];
  const hotspots = [];
  const runtime = [];
  const findings = [];
  const catTotals = new Map();
  const openStacks = new Map(); // pid:tid -> stack of B events
  const counterHistory = new Map(); // name:key -> prev value

  let minTs = Infinity;
  let maxTs = -Infinity;
  let totalDurUs = 0;
  let spanCount = 0;
  let counterCount = 0;
  let asyncCount = 0;

  function scopeLabel(ev) {
    const pName = procNames.get(String(ev.pid)) || `pid:${ev.pid ?? 0}`;
    const tName = threadNames.get(`${ev.pid}:${ev.tid}`) || `tid:${ev.tid ?? 0}`;
    return `${pName} / ${tName}`;
  }

  function addFinding(row, severity, rule, message) {
    const f = { severity, rule, scope: row.scope, message, line: row.line };
    findings.push(f);
    row.findings.push(f);
    if (severity === 'error') row.errorCount += 1;
    else row.warningCount += 1;
    if (severity === 'error') row.risk = 'error';
    else if (row.risk !== 'error') row.risk = 'warning';
  }

  function checkSecrets(row, ev) {
    if (!ev.args || typeof ev.args !== 'object') return;
    const rawArgs = safeJsonString(ev.args);
    if (SECRET_RE.test(rawArgs)) {
      addFinding(row, 'error', 'SECRET_IN_ARGS', `Event "${row.name}" args appear to contain a hardcoded token, key or credential.`);
    }
  }

  let rowIdx = 0;
  for (let i = 0; i < events.length; i += 1) {
    const ev = events[i];
    if (!ev || typeof ev !== 'object') continue;
    const ph = String(ev.ph || 'X');
    const name = String(ev.name || '(unnamed)');
    const cat = String(ev.cat || 'default');
    const ts = Number(ev.ts);
    const hasTs = Number.isFinite(ts);
    if (hasTs) {
      if (ts < minTs) minTs = ts;
      if (ts > maxTs) maxTs = ts;
    }

    if (ph === 'B') {
      const sk = `${ev.pid ?? 0}:${ev.tid ?? 0}`;
      if (!openStacks.has(sk)) openStacks.set(sk, []);
      openStacks.get(sk).push({ ev, seq: i + 1 });
      continue;
    }

    if (ph === 'E') {
      const sk = `${ev.pid ?? 0}:${ev.tid ?? 0}`;
      const stack = openStacks.get(sk);
      const started = stack && stack.length ? stack.pop() : null;
      const startEv = started ? started.ev : null;
      const dur = startEv && hasTs && Number.isFinite(Number(startEv.ts)) ? ts - Number(startEv.ts) : 0;
      const evName = startEv ? String(startEv.name || name) : name;
      const evCat = startEv ? String(startEv.cat || cat) : cat;
      const mergedArgs = { ...(startEv && startEv.args ? startEv.args : {}), ...(ev.args || {}) };
      if (hasTs && dur > 0 && ts > maxTs) maxTs = ts;
      spanCount += 1;
      if (dur > 0) {
        totalDurUs += dur;
        catTotals.set(evCat, (catTotals.get(evCat) || 0) + dur);
      }
      const row = {
        index: rowIdx++,
        line: started ? started.seq : i + 1,
        name: evName,
        scope: scopeLabel(startEv || ev),
        kind: 'hotspot',
        badge: `B/E · ${evCat}`,
        value: fmtUs(dur),
        durUs: dur,
        security: 'OK',
        risk: 'ok',
        errorCount: 0,
        warningCount: 0,
        findings: [],
        attrs: {
          Phase: 'B/E (Duration Pair)',
          Category: evCat,
          Duration: fmtUs(dur),
          Timestamp: hasTs ? fmtUs(startEv ? startEv.ts : ts) : 'n/a',
          PID: String(ev.pid ?? 0),
          TID: String(ev.tid ?? 0),
        },
        raw: safeJsonString({ begin: startEv, end: ev }),
      };
      if (!startEv) addFinding(row, 'warning', 'UNMATCHED_DURATION', `End event "${evName}" has no matching Begin ("B") event.`);
      if (dur < 0) addFinding(row, 'warning', 'UNMATCHED_DURATION', `Duration pair "${evName}" produced negative duration (${fmtUs(dur)}).`);
      if (dur >= 200_000) addFinding(row, 'error', 'LONG_MAIN_SPAN', `Span "${evName}" took ${fmtUs(dur)} (>= 200 ms), blocking thread execution.`);
      else if (dur >= 50_000) addFinding(row, 'warning', 'LONG_MAIN_SPAN', `Span "${evName}" took ${fmtUs(dur)} (>= 50 ms).`);
      checkSecrets(row, { args: mergedArgs });
      row.security = row.errorCount ? `${row.errorCount} error(s)` : row.warningCount ? `${row.warningCount} warning(s)` : 'OK';
      rows.push(row);
      hotspots.push(row);
      continue;
    }

    if (ph === 'X') {
      const dur = Number(ev.dur) || 0;
      if (hasTs && dur > 0 && ts + dur > maxTs) maxTs = ts + dur;
      spanCount += 1;
      if (dur > 0) {
        totalDurUs += dur;
        catTotals.set(cat, (catTotals.get(cat) || 0) + dur);
      }
      const row = {
        index: rowIdx++,
        line: i + 1,
        name,
        scope: scopeLabel(ev),
        kind: 'hotspot',
        badge: `X · ${cat}`,
        value: fmtUs(dur),
        durUs: dur,
        security: 'OK',
        risk: 'ok',
        errorCount: 0,
        warningCount: 0,
        findings: [],
        attrs: {
          Phase: 'X (Complete)',
          Category: cat,
          Duration: fmtUs(dur),
          Timestamp: hasTs ? fmtUs(ts) : 'n/a',
          PID: String(ev.pid ?? 0),
          TID: String(ev.tid ?? 0),
        },
        raw: safeJsonString(ev),
      };
      if (dur < 0) addFinding(row, 'warning', 'UNMATCHED_DURATION', `Complete event "${name}" has negative duration (${fmtUs(dur)}).`);
      if (dur >= 200_000) addFinding(row, 'error', 'LONG_MAIN_SPAN', `Span "${name}" took ${fmtUs(dur)} (>= 200 ms), causing long-task stall.`);
      else if (dur >= 50_000) addFinding(row, 'warning', 'LONG_MAIN_SPAN', `Span "${name}" took ${fmtUs(dur)} (>= 50 ms).`);
      checkSecrets(row, ev);
      row.security = row.errorCount ? `${row.errorCount} error(s)` : row.warningCount ? `${row.warningCount} warning(s)` : 'OK';
      rows.push(row);
      hotspots.push(row);
      continue;
    }

    if (ph === 'C') {
      counterCount += 1;
      const argsObj = ev.args && typeof ev.args === 'object' ? ev.args : {};
      const entries = Object.entries(argsObj).filter(([, v]) => typeof v === 'number');
      const valText = entries.map(([k, v]) => `${k}=${v}`).join(', ') || 'counter';
      const row = {
        index: rowIdx++,
        line: i + 1,
        name,
        scope: scopeLabel(ev),
        kind: 'runtime',
        badge: 'C · Counter',
        value: valText,
        durUs: 0,
        security: 'OK',
        risk: 'ok',
        errorCount: 0,
        warningCount: 0,
        findings: [],
        attrs: {
          Phase: 'C (Counter)',
          Category: cat,
          Values: valText,
          Timestamp: hasTs ? fmtUs(ts) : 'n/a',
          PID: String(ev.pid ?? 0),
        },
        raw: safeJsonString(ev),
      };
      for (const [k, v] of entries) {
        const ck = `${name}:${k}`;
        const prev = counterHistory.get(ck);
        if (typeof prev === 'number' && prev > 0 && v >= prev * 2 && (v - prev) >= 10) {
          addFinding(row, 'warning', 'COUNTER_SPIKE', `Counter "${name}.${k}" spiked from ${prev} to ${v} (${(v / prev).toFixed(1)}x).`);
        }
        counterHistory.set(ck, v);
      }
      checkSecrets(row, ev);
      row.security = row.errorCount ? `${row.errorCount} error(s)` : row.warningCount ? `${row.warningCount} warning(s)` : 'OK';
      rows.push(row);
      runtime.push(row);
      continue;
    }

    if (ph === 'M' || ph === 'i' || ph === 'I' || ph === 'b' || ph === 'e' || ph === 'S' || ph === 'F') {
      const isAsync = ph === 'b' || ph === 'e' || ph === 'S' || ph === 'F';
      if (isAsync) asyncCount += 1;
      const label = ph === 'M' ? 'M · Metadata' : isAsync ? `${ph} · Async` : `${ph} · Instant`;
      const valText = ev.args && ev.args.name ? String(ev.args.name) : (ev.id ? `id:${ev.id}` : fmtUs(hasTs ? ts : 0));
      const row = {
        index: rowIdx++,
        line: i + 1,
        name,
        scope: scopeLabel(ev),
        kind: 'runtime',
        badge: label,
        value: valText,
        durUs: 0,
        security: 'OK',
        risk: 'ok',
        errorCount: 0,
        warningCount: 0,
        findings: [],
        attrs: {
          Phase: label,
          Category: cat,
          Detail: valText,
          Timestamp: hasTs ? fmtUs(ts) : 'n/a',
          PID: String(ev.pid ?? 0),
          TID: String(ev.tid ?? 0),
        },
        raw: safeJsonString(ev),
      };
      checkSecrets(row, ev);
      row.security = row.errorCount ? `${row.errorCount} error(s)` : row.warningCount ? `${row.warningCount} warning(s)` : 'OK';
      rows.push(row);
      runtime.push(row);
    }
  }

  // Flag any unmatched B events left on stack
  for (const [, stack] of openStacks.entries()) {
    for (const item of stack) {
      const ev = item.ev;
      const row = {
        index: rowIdx++,
        line: item.seq,
        name: String(ev.name || '(unclosed)'),
        scope: scopeLabel(ev),
        kind: 'runtime',
        badge: 'B · Unclosed',
        value: 'missing E',
        durUs: 0,
        security: '1 warning(s)',
        risk: 'warning',
        errorCount: 0,
        warningCount: 1,
        findings: [],
        attrs: { Phase: 'B (Unclosed)', Category: String(ev.cat || 'default'), PID: String(ev.pid ?? 0), TID: String(ev.tid ?? 0) },
        raw: safeJsonString(ev),
      };
      const f = { severity: 'warning', rule: 'UNMATCHED_DURATION', scope: row.scope, message: `Begin event "${row.name}" was never closed with a matching "E" event.`, line: row.line };
      row.findings.push(f);
      findings.push(f);
      rows.push(row);
      runtime.push(row);
    }
  }

  // Flag dominant slow category if any single category exceeds 500ms and 40% of total span duration
  if (totalDurUs >= 500_000) {
    for (const [cat, dur] of catTotals.entries()) {
      const pct = (dur / totalDurUs) * 100;
      if (dur >= 500_000 && pct >= 40) {
        findings.push({
          severity: 'warning',
          rule: 'SLOW_CATEGORY',
          scope: `category:${cat}`,
          message: `Category "${cat}" accounts for ${fmtUs(dur)} (${pct.toFixed(1)}% of total measured span duration).`,
          line: 1,
        });
      }
    }
  }

  hotspots.sort((a, b) => (b.durUs || 0) - (a.durUs || 0));
  const wallUs = Number.isFinite(minTs) && Number.isFinite(maxTs) && maxTs >= minTs ? (maxTs - minTs) : totalDurUs;
  const findingErrors = findings.filter((f) => f.severity === 'error').length;
  const findingWarnings = findings.filter((f) => f.severity === 'warning').length;

  return {
    meta: {
      format: dialect,
      duration: `wall ${fmtUs(wallUs)}`,
      wallUs,
      totalDurUs,
      eventCount: events.length,
      spanCount,
      counterCount,
      asyncCount,
    },
    totalLines,
    rows,
    hotspots,
    runtime,
    findings,
    stats: {
      rowCount: rows.length,
      hotspotCount: hotspots.length,
      runtimeCount: runtime.length,
      findingErrors,
      findingWarnings,
    },
  };
}

function buildAuditMarkdown(entries) {
  const lines = ['# Chrome Trace & Perf Audit', ''];
  for (const { fileName, parsed } of entries) {
    const s = parsed.stats;
    lines.push(`## ${fileName}`);
    lines.push(`- **Format**: ${parsed.meta.format}`);
    lines.push(`- **Wall Window**: ${parsed.meta.duration} (${parsed.meta.eventCount} raw events, ${s.hotspotCount} spans, ${parsed.meta.counterCount} counters)`);
    lines.push(`- **Findings**: ${s.findingErrors} error(s), ${s.findingWarnings} warning(s)`);
    lines.push('');
    if (parsed.hotspots.length) {
      lines.push('### Top Spans');
      lines.push('| Span | Thread / Process | Category | Duration | Status |');
      lines.push('| --- | --- | --- | --- | --- |');
      for (const h of parsed.hotspots.slice(0, 15)) {
        lines.push(`| ${h.name} | ${h.scope} | ${h.badge} | ${h.value} | ${h.security} |`);
      }
      lines.push('');
    }
    if (parsed.findings.length) {
      lines.push('### Findings');
      for (const f of parsed.findings) {
        lines.push(`- **[${f.severity.toUpperCase()}]** \`${f.rule}\` (${f.scope}, #${f.line}): ${f.message}`);
      }
      lines.push('');
    }
  }
  return lines.join('\n');
}

function buildDiffMarkdown(leftName, left, rightName, right) {
  const deltaWall = (right.meta.wallUs || 0) - (left.meta.wallUs || 0);
  const deltaSpans = (right.stats.hotspotCount || 0) - (left.stats.hotspotCount || 0);
  const deltaErr = (right.stats.findingErrors || 0) - (left.stats.findingErrors || 0);
  const lines = [
    '# Chrome Trace Diff',
    '',
    `| Metric | ${leftName} | ${rightName} | Delta |`,
    '| --- | --- | --- | --- |',
    `| Format | ${left.meta.format} | ${right.meta.format} | - |`,
    `| Wall Window | ${fmtUs(left.meta.wallUs)} | ${fmtUs(right.meta.wallUs)} | ${deltaWall >= 0 ? '+' : ''}${fmtUs(deltaWall)} |`,
    `| Total Span Time | ${fmtUs(left.meta.totalDurUs)} | ${fmtUs(right.meta.totalDurUs)} | ${fmtUs((right.meta.totalDurUs || 0) - (left.meta.totalDurUs || 0))} |`,
    `| Spans | ${left.stats.hotspotCount} | ${right.stats.hotspotCount} | ${deltaSpans >= 0 ? '+' : ''}${deltaSpans} |`,
    `| Error Findings | ${left.stats.findingErrors} | ${right.stats.findingErrors} | ${deltaErr >= 0 ? '+' : ''}${deltaErr} |`,
    '',
    '## Top Span Comparison',
    '| Span | Baseline | Candidate | Delta |',
    '| --- | --- | --- | --- |',
  ];
  const byName = (p) => {
    const m = new Map();
    for (const h of p.hotspots) m.set(h.name, (m.get(h.name) || 0) + (h.durUs || 0));
    return m;
  };
  const lm = byName(left);
  const rm = byName(right);
  const names = Array.from(new Set([...lm.keys(), ...rm.keys()]));
  names.sort((a, b) => Math.abs((rm.get(b) || 0) - (lm.get(b) || 0)) - Math.abs((rm.get(a) || 0) - (lm.get(a) || 0)));
  for (const n of names.slice(0, 20)) {
    const lv = lm.get(n) || 0;
    const rv = rm.get(n) || 0;
    const d = rv - lv;
    lines.push(`| ${n} | ${fmtUs(lv)} | ${fmtUs(rv)} | ${d >= 0 ? '+' : ''}${fmtUs(d)} |`);
  }
  return lines.join('\n');
}

function buildInventoryMarkdown(parsed, fileName) {
  return buildAuditMarkdown([{ fileName, parsed }]);
}

function csvEsc(v) {
  const s = String(v == null ? '' : v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildInventoryCsv(parsed) {
  const header = ['index', 'event_seq', 'name', 'scope', 'kind', 'badge', 'value', 'risk', 'security'];
  const out = [header.join(',')];
  for (const r of parsed.rows) {
    out.push([r.index, r.line, r.name, r.scope, r.kind, r.badge, r.value, r.risk, r.security].map(csvEsc).join(','));
  }
  return out.join('\n') + '\n';
}

module.exports = {
  parseChromeTrace,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryMarkdown,
  buildInventoryCsv,
  fmtUs,
};
