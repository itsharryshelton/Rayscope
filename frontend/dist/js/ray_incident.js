// Cloudflare incident tools in the Ray view: recent changes (account audit
// log), request-tracer simulations ("Simulate through rules") and batch Ray
// lookups. Everything shown here except our own labels is account / log data:
// build it with h() (text nodes) only.
import { h, icon, mount, api, toast, loading, errorBox, copyBtn, fmtMs, statusClass, timeAgo, go } from './core.js';

export const CHANGE_WINDOWS = [[-1, 'Off'], [6, '6 hours before'], [24, '24 hours before'], [72, '3 days before'], [168, '7 days before']];
const METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'];
const PROTOCOLS = ['HTTP/1.1', 'HTTP/2', 'HTTP/3', 'HTTP/1.0'];
const PHASES = {
  http_request_firewall_custom: 'WAF custom rules', http_request_firewall_managed: 'WAF managed rules', http_ratelimit: 'Rate limiting rules',
  http_request_sbfm: 'Super Bot Fight Mode', ddos_l7: 'HTTP DDoS', http_request_dynamic_redirect: 'Single redirects', http_request_redirect: 'Redirects',
  http_request_transform: 'URL rewrites', http_request_late_transform: 'Request header rules', http_request_origin: 'Origin rules',
  http_request_cache_settings: 'Cache rules', http_config_settings: 'Configuration rules', http_response_headers_transform: 'Response header rules',
};
const SIM_CAVEAT = 'A simulation with Cloudflare\'s request tracer against the zone\'s CURRENT rules — they may differ from when the request was made. Nothing reaches the origin and no configuration changes.';

const statusTag = (s) => h('span.st.' + statusClass(s), s ? String(s) : '—');
const small = (text) => h('p.dim', { style: { margin: '0 0 6px', fontSize: '12px' } }, text);
const phaseName = (p) => PHASES[p] || p || '';

function actionCls(a) {
  a = String(a || '').toLowerCase().replace(/[_-]/g, '');
  if (a === 'block' || a.endsWith('failed') || a.includes('connectionclose')) return 'bad';
  if (a.includes('challenge')) return 'warn';
  if (a.includes('redirect')) return 'info';
  return 'info';
}

/** Ray IDs in pasted text: 16 hex characters, optionally -COLO. */
export function extractRayIds(text) {
  const seen = new Set();
  const out = [];
  for (const m of String(text || '').matchAll(/\b([0-9a-f]{16})(?:-([a-z]{3}))?\b/gi)) {
    const id = m[1].toLowerCase();
    if (seen.has(id)) continue;
    seen.add(id);
    out.push(m[2] ? id + '-' + m[2].toUpperCase() : id);
  }
  return out;
}

function fmtTime(iso) {
  if (!iso) return '';
  const d = new Date(iso);
  return isNaN(d) ? iso : d.toLocaleString();
}

// "42 min before" / "3 h after" relative to the request time.
function relTo(iso, around) {
  if (!iso || !around) return '';
  const diff = (new Date(iso) - new Date(around)) / 60000;
  if (isNaN(diff)) return '';
  const abs = Math.abs(diff);
  const amount = abs < 1 ? '<1 min' : abs < 90 ? Math.round(abs) + ' min' : abs < 2880 ? Math.round(abs / 60) + ' h' : Math.round(abs / 1440) + ' d';
  return amount + (diff < 0 ? ' before' : ' after');
}

// ---------- recent changes (account audit log) ----------
function changesTable(entries, around) {
  return h('div.table-wrap', h('table',
    h('thead', h('tr', h('th', 'When'), h('th', 'Who'), h('th', 'Action'), h('th', 'Resource'), h('th', 'Change'))),
    h('tbody', entries.map((e) => h('tr' + (e.security ? '.sec' : ''),
      h('td', { style: { whiteSpace: 'nowrap' } }, h('div.mono', { style: { fontSize: '12px' } }, fmtTime(e.time)),
        around ? h('div.dim', { style: { fontSize: '11px' } }, relTo(e.time, around)) : null),
      h('td', h('div', e.actorEmail || e.tokenName || e.actorType || '—'),
        h('div.dim', { style: { fontSize: '11px' } }, [e.actorContext || e.interface, e.tokenName && e.actorEmail ? 'token ' + e.tokenName : '', e.actorIp].filter(Boolean).join(' · '))),
      h('td', h('div.bar.wrap', h('b', e.action || '?'),
        e.security ? h('span.chip.warn', 'security') : e.area && e.area !== 'other' ? h('span.chip', e.area) : null,
        e.result && e.result !== 'success' ? h('span.chip.bad', e.result) : null)),
      h('td', h('div', [e.resourceType, e.product].filter(Boolean).join(' · ') || '—'),
        e.zone ? h('div.dim', { style: { fontSize: '11px' } }, e.zone) : null,
        e.method || e.uri ? h('div.mono.dim', { style: { fontSize: '11px' } }, [e.method, e.uri].filter(Boolean).join(' ')) : null),
      h('td.note', e.description ? h('div', e.description) : null, e.change ? h('div.mono', { style: { fontSize: '11px' } }, e.change) : null))))));
}

function changesBody(c, { inRay } = {}) {
  const src = c.source;
  const entries = c.entries || [];
  const parts = [];
  const win = `${fmtTime(c.since)} → ${fmtTime(c.until)}`;
  parts.push(small((c.around ? `Account audit log from ${win}, around the request at ${fmtTime(c.around)}` : `Account audit log, ${win}`) +
    (c.zone ? ` · zone ${c.zone}` : '') + (c.api ? ` · audit log ${c.api}` : '') + '. Changes to WAF rules, rate limits, bot and security settings are highlighted.'));
  if (src && src.status !== 'found' && src.status !== 'not_found') {
    parts.push(h('div.banner.' + (src.status === 'error' ? 'bad' : 'warn'), icon('alert'),
      h('div', h('h3', src.status === 'skipped' ? 'Audit log not read' : 'Audit log unavailable'), h('p', src.detail || ''), src.hint ? h('p', { style: { marginTop: '4px' } }, src.hint) : null)));
  } else if (!src && c.error && !entries.length) {
    parts.push(h('p.dim', c.error));
  }
  if (entries.length) {
    parts.push(changesTable(entries, c.around));
    if (c.truncated) parts.push(small(`Only the newest ${entries.length} are shown; narrow the window to see older ones.`));
  } else if (!c.error) {
    parts.push(h('p.dim', { style: { margin: 0 } }, inRay ? 'No changes recorded in this window.' : 'No changes recorded.'));
  }
  return parts;
}

/** Recent changes section of a Ray result. */
export function changesPanel(c) {
  if (!c) return null;
  const sec = (c.entries || []).filter((e) => e.security).length;
  return h('div.panel.panel-pad',
    h('div.section-title', `Recent changes · ${(c.entries || []).length}` + (sec ? ` · ${sec} security` : '')),
    changesBody(c, { inRay: true }));
}

/** A standalone "what changed" run (CFChanges / history kind cfchanges). */
export function renderChangesRun(run) {
  const c = run.result || run;
  const out = h('div.result');
  const n = (c.entries || []).length;
  const sec = (c.entries || []).filter((e) => e.security).length;
  out.appendChild(h('div.panel.summary',
    h('div.meta', h('span', 'Changes'), h('b', String(n))),
    h('div.meta', h('span', 'Security'), h('b', String(sec))),
    h('div.sep'),
    h('div.meta', h('span', 'Zone'), h('b', c.zone || c.zoneId || 'whole account')),
    h('div.meta', h('span', 'Since'), h('b', c.since ? timeAgo(c.since) : '—')),
    h('div.meta', h('span', 'Took'), h('b', fmtMs(c.durationMs) + ' ms'))));
  out.appendChild(h('div.panel.panel-pad', h('div.section-title', 'Recent changes'), changesBody(c)));
  return out;
}

// ---------- simulation (request tracer) ----------
function matchedList(steps) {
  if (!steps || !steps.length) return null;
  return steps.map((m) => h('div.rule-item',
    h('div.bar.wrap', h('b', m.description || m.name || m.ruleId || m.stepName || 'rule'),
      m.action ? h('span.chip.' + actionCls(m.action), m.action) : null,
      m.phase ? h('span.chip', phaseName(m.phase)) : null),
    m.expression ? h('pre.mono', m.expression) : null,
    m.ruleId ? h('div.dim.mono', { style: { fontSize: '11px', marginTop: '4px' } }, 'rule ' + m.ruleId) : null));
}

function traceTree(steps, depth = 0) {
  if (!steps || !steps.length || depth > 8) return null;
  return h('ul.trace-tree', steps.map((s) => h('li',
    h('div.bar.wrap',
      s.matched ? h('span.chip.ok', 'matched') : h('span.chip', 'no match'),
      s.type ? h('span.dim', s.type) : null,
      h('b', depth === 0 ? phaseName(s.stepName || s.name) || s.type : s.description || s.name || s.stepName || ''),
      s.action ? h('span.chip.' + actionCls(s.action), s.action) : null,
      s.kind ? h('span.dim', s.kind) : null),
    s.expression ? h('div.expr', s.expression) : null,
    traceTree(s.steps, depth + 1))));
}

/** The body of a simulation result: verdict, matched rules, full trace. */
function simulationBody(sim, candidates) {
  if (sim.error) {
    return [h('div.banner.warn', icon('alert'), h('div', h('h3', sim.title || 'Simulation failed'), h('p', sim.error),
      sim.source?.hint ? h('p', { style: { marginTop: '4px' } }, sim.source.hint) : null))];
  }
  const byId = Object.fromEntries((candidates || []).map((c) => [c.id, c]));
  const q = sim.request || {};
  return [
    h('div.banner.' + (sim.level || 'info'), icon(sim.outcome === 'blocked' || sim.outcome === 'challenged' ? 'shield' : sim.level === 'ok' ? 'check' : 'info'),
      h('div', h('h3', sim.title || 'Simulation'), h('p', sim.note || SIM_CAVEAT))),
    sim.confirms?.length ? h('div.chips', sim.confirms.map((id) => h('span.chip.warn', 'Matched by simulation: ' + (byId[id]?.description || id)))) : null,
    h('div.kv', { style: { marginTop: '4px' } },
      h('div', 'Simulated'), h('div', [q.method, q.url].filter(Boolean).join(' ')),
      sim.zone ? [h('div', 'Zone'), h('div', sim.zone)] : null,
      q.headers?.length ? [h('div', 'Headers'), h('div', { style: { whiteSpace: 'pre-wrap' } }, q.headers.map((x) => x.name + ': ' + x.value).join('\n'))] : null,
      q.country ? [h('div', 'Country'), h('div', q.country)] : null,
      q.botScore ? [h('div', 'Bot score'), h('div', String(q.botScore))] : null,
      q.skipChallenge ? [h('div', 'Challenges'), h('div', 'treated as passed')] : null,
      q.protocol ? [h('div', 'Protocol'), h('div', q.protocol)] : null),
    sim.matched?.length ? h('div', { style: { marginTop: '8px' } }, h('div.section-title', `Matched rules · ${sim.matched.length}`), matchedList(sim.matched)) : null,
    sim.steps?.length ? h('details.raw', h('summary', 'Full trace (every phase and rule evaluated)'), traceTree(sim.steps)) : null,
  ];
}

/** A request-tracer run (CFRequestTrace / history kind cftrace). */
export function renderTraceRun(run) {
  const sim = run.result || run;
  return h('div.result', h('div.panel.panel-pad', h('div.section-title', 'Simulation · request tracer'), simulationBody(sim)));
}

function rayURL(r) {
  if (r.simulation?.request?.url) return r.simulation.request.url;
  const q = r.request;
  if (!q || !q.host) return '';
  let scheme = 'https';
  for (const s of r.sources || []) {
    const row = (s.status === 'found' && s.rows?.[0]) || null;
    const v = row && Object.entries(row).find(([k]) => k.toLowerCase() === 'clientrequestscheme');
    if (v && (v[1] === 'http' || v[1] === 'https')) { scheme = v[1]; break; }
  }
  const qs = q.query ? (q.query.startsWith('?') ? q.query : '?' + q.query) : '';
  const enc = (s) => s.replace(/[^\x21-\x7e]|#/gu, (c) => encodeURIComponent(c)); // as the Go side does
  return `${scheme}://${q.host}${enc(q.path || '/')}${enc(qs)}`;
}

/** The "Simulate through rules" form, optionally prefilled from a Ray result. */
export function simulatePanel(r, customerId) {
  const q = (r && r.request) || {};
  const url = h('input', { value: r ? rayURL(r) : '', placeholder: 'https://www.example.com/path?query', spellcheck: 'false', style: { width: '100%' }, 'aria-label': 'URL to simulate' });
  const method = h('select', METHODS.map((m) => h('option', { value: m }, m)));
  method.value = METHODS.includes((q.method || '').toUpperCase()) ? q.method.toUpperCase() : 'GET';
  const protocol = h('select', PROTOCOLS.map((p) => h('option', { value: p }, p)));
  protocol.value = PROTOCOLS.includes(q.protocol) ? q.protocol : 'HTTP/1.1';
  const ua = h('input', { value: q.userAgent || '', placeholder: 'User-Agent (blank = none)', spellcheck: 'false', style: { width: '100%' }, 'aria-label': 'User-Agent' });
  const country = h('input', { value: /^[A-Za-z]{2}$/.test(q.clientCountry || '') ? q.clientCountry.toUpperCase() : '', placeholder: 'GB', maxlength: 2, style: { width: '70px' } });
  const n = Number(q.botScore);
  const bot = h('input', { type: 'number', min: 1, max: 99, value: n >= 1 && n <= 99 ? String(n) : '', placeholder: '1–99', style: { width: '90px' } });
  const skip = h('input', { type: 'checkbox' });
  const extra = h('textarea', { rows: 2, placeholder: 'More headers, one per line — Name: value (accept, accept-language, referer, origin, content-type, sec-fetch-*, …; no cookies or credentials)' });
  const out = h('div');
  const btn = h('button.primary', { onclick: async () => {
    const headers = [];
    if (ua.value.trim()) headers.push({ name: 'user-agent', value: ua.value.trim() });
    for (const line of extra.value.split('\n')) {
      if (!line.trim()) continue;
      const i = line.indexOf(':');
      if (i < 1) return toast('Headers must be "Name: value"', 'bad');
      headers.push({ name: line.slice(0, i).trim(), value: line.slice(i + 1).trim() });
    }
    const req = { url: url.value.trim(), method: method.value, protocol: protocol.value, headers, country: country.value.trim(), botScore: Number(bot.value) || 0, skipChallenge: skip.checked };
    if (!req.url) return url.focus();
    btn.disabled = true;
    mount(out, loading('Simulating through the zone\'s current rules…'));
    try {
      const cust = customerId || await api.ActiveCustomer();
      if (!cust) throw new Error('Pick a customer first');
      const res = await api.CFRequestTrace(cust, req);
      mount(out, simulationBody(res.result, r && r.candidates));
    } catch (e) { mount(out, errorBox(e)); } finally { btn.disabled = false; }
  } }, icon('play'), 'Simulate');
  return h('div.panel.panel-pad.sim-form',
    h('div.section-title', 'Simulate through rules'),
    small(SIM_CAVEAT + (r && r.request ? ' Prefilled from this request.' : '')),
    h('div', { style: { display: 'flex', flexDirection: 'column', gap: '8px' } },
      h('div.bar', method, h('div.grow', url), protocol),
      h('div.bar.wrap', h('div.grow', ua), h('label.bar', { title: 'Visitor country (ISO code)' }, h('span.dim', 'Country'), country),
        h('label.bar', { title: 'Bot score to simulate (1 = automated)' }, h('span.dim', 'Bot score'), bot),
        h('label.bar', { title: 'Evaluate as if challenges were passed, to see rules after a challenge' }, skip, h('span.dim', 'Skip challenges'))),
      extra,
      h('div.bar', btn, h('span.dim', { style: { fontSize: '12px' } }, 'Runs cf request-tracers traces create with the customer\'s cf profile.'))),
    out);
}

/** Sections a Ray result gains: simulation, recent changes, and the simulate form. */
export function rayIncident(r, run) {
  if (!r || r.error) return null;
  return [
    r.simulation ? h('div.panel.panel-pad', h('div.section-title', 'Simulation · request tracer (current configuration)'), simulationBody(r.simulation, r.candidates)) : null,
    changesPanel(r.changes),
    simulatePanel(r, run && run.customer),
  ];
}

// ---------- batch Ray lookup ----------
const OUTCOME_LEVEL = { blocked: 'bad', challenge_failed: 'bad', rate_limited: 'bad', origin_error: 'bad', challenged: 'warn', not_found: 'warn', unavailable: 'warn', error: 'bad', ok: 'ok' };

/** Summary table of a batch; onOpen(row) opens one ray (default: its history entry). */
export function renderRayBatch(run, onOpen) {
  const b = run.result || run;
  const rows = b.rows || [];
  const open = onOpen || ((row) => row.historyId && go('history', { open: row.historyId }));
  const out = h('div.result');
  out.appendChild(h('div.panel.summary',
    h('div.meta', h('span', 'Rays'), h('b', String(rows.length))),
    h('div.sep'),
    b.zone ? h('div.meta', h('span', 'Zone'), h('b', b.zone)) : null,
    h('div.meta', h('span', 'Took'), h('b', fmtMs(b.durationMs) + ' ms')),
    h('div.chips', Object.entries(b.counts || {}).sort((x, y) => y[1] - x[1]).map(([k, v]) => h('span.chip.' + (OUTCOME_LEVEL[k] || 'info'), `${v} ${k.replace(/_/g, ' ')}`)))));
  if (b.invalid?.length) out.appendChild(h('div.banner.warn', icon('alert'), h('div', h('h3', 'Skipped — not Ray IDs'), h('p', b.invalid.join(', ')))));
  out.appendChild(h('div.panel',
    h('div.panel-pad', h('div.section-title', 'Rays'), small('Each ray is also saved to History on its own. Click a row for the full lookup. The batch skips recent changes and simulations; run them from a single ray.')),
    h('div.table-wrap', h('table',
      h('thead', h('tr', h('th', 'Ray'), h('th', 'Colo'), h('th', 'Time'), h('th', 'Request'), h('th', 'Status'), h('th', 'Verdict'), h('th', 'Rule'))),
      h('tbody', rows.map((row) => h('tr.clickable', { onclick: () => open(row), title: row.historyId ? 'Open this ray' : '' },
        h('td.mono', row.rayId || row.input),
        h('td.mono', row.colo || ''),
        h('td.mono.dim', { style: { whiteSpace: 'nowrap' } }, fmtTime(row.time)),
        h('td.mono', [row.method, (row.host || '') + (row.path || '')].filter(Boolean).join(' ')),
        h('td', row.edgeStatus ? statusTag(row.edgeStatus) : '', row.originStatus != null ? h('div.dim', { style: { fontSize: '11px' } }, row.originStatus === 0 ? 'origin not contacted' : 'origin ' + row.originStatus) : null),
        h('td', h('span.chip.' + (row.level || OUTCOME_LEVEL[row.outcome] || 'info'), (row.outcome || 'error').replace(/_/g, ' ')),
          row.verdict ? h('div.dim', { style: { fontSize: '11px', marginTop: '2px' } }, row.verdict) : null),
        h('td', row.error ? h('span.dim', row.error) : row.rule || '',
          row.ruleSource === 'likely' ? h('span.dim', ' (likely)') : row.ruleSource === 'logs' ? h('span.dim', ' (from logs)') : null))))))));
  return out;
}

/** Shows a batch in target; a row opens that ray's lookup with a way back. */
export function showRayBatch(target, run, customerId, renderRay) {
  let list = null;
  const back = () => mount(target, list);
  list = renderRayBatch(run, async (row) => {
    if (!row.historyId) return toast('This ray was not saved to History', 'info');
    mount(target, loading('Loading ' + (row.rayId || row.input) + '…'));
    try {
      const e = await api.HistoryGet(row.historyId);
      const data = typeof e.data === 'string' ? JSON.parse(atob(e.data)) : e.data;
      mount(target, h('div.bar', { style: { marginTop: '16px' } }, h('button.small', { onclick: back }, '← Back to the batch'), copyBtn(row.rayId || '', 'Copy Ray ID')),
        renderRay({ result: data, historyId: e.id, customer: customerId }));
    } catch (err) { mount(target, h('div.bar', h('button.small', { onclick: back }, '← Back')), errorBox(err)); }
  });
  mount(target, list);
}
