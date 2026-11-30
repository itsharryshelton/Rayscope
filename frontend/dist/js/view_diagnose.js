// Origin diagnosis: why does Cloudflare return 52x for a host, and which
// SSL/TLS modes would work with its origin(s)?
// SECURITY: everything in a result except our own labels came from the
// network (headers, certificates, errors) — text nodes only, via h().
import { h, icon, mount, api, loading, errorBox, field, copyBtn, fmtMs, statusClass, timeAgo } from './core.js';

const MODES = [
  ['', 'Customer setting (or unknown)'], ['off', 'Off'], ['flexible', 'Flexible'], ['full', 'Full'],
  ['strict', 'Full (strict)'], ['origin_pull', 'Strict (SSL-only origin pull)'],
];
const SLOW = [['30', '30 s'], ['60', '60 s'], ['125', '125 s (the 524 limit)']];
const LEVEL_ICON = { bad: 'alert', warn: 'alert', ok: 'check', info: 'info' };
const WORKS = {
  yes: { cls: 'ok', label: 'works' }, risk: { cls: 'warn', label: 'at risk' },
  unknown: { cls: 'info', label: 'unknown' }, no: { cls: 'bad', label: 'fails' },
};
const TCP = { open: 'ok', refused: 'bad', timeout: 'warn', unreachable: 'warn', reset: 'warn', error: 'warn' };

const st = (s) => h('span.st.' + statusClass(s), s ? String(s) : 'ERR');
const chip = (cls, text, title) => h('span.chip.' + cls, title ? { title } : {}, text);
const secs = (ms) => (ms >= 10000 ? (ms / 1000).toFixed(0) : (ms / 1000).toFixed(2)) + ' s';

export function diagnoseView() {
  const host = h('input', { placeholder: 'www.example.com or https://www.example.com/path   (Enter to diagnose)', spellcheck: 'false', 'aria-label': 'Host or URL' });
  const path = h('input', { placeholder: '/ (or the URL\'s path)', spellcheck: 'false' });
  const mode = h('select', { 'aria-label': 'SSL/TLS mode' }, MODES.map(([v, l]) => h('option', { value: v }, l)));
  const slow = h('select', { 'aria-label': 'Wait for the origin' }, SLOW.map(([v, l]) => h('option', { value: v }, l)));
  const ips = h('textarea', { rows: 3, spellcheck: 'false', placeholder: 'Origin IPs, one per line.\nBlank = from the active customer\'s pulled DNS (A/AAAA records and CNAMEs).' });
  const fromCust = h('input', { type: 'checkbox' });
  const result = h('div');
  let gen = 0;

  const run = async () => {
    const target = host.value.trim();
    if (!target) return host.focus();
    const list = ips.value.split(/[\n,]/).map((x) => x.trim()).filter(Boolean);
    const spec = { host: target, path: path.value.trim(), originIps: list, sslMode: mode.value, slowMs: Number(slow.value) * 1000, fromCustomer: fromCust.checked };
    const my = ++gen;
    mount(result, loading(`Diagnosing ${target} — edge, then ${list.length ? list.length + ' origin IP(s)' : 'origin IPs from the customer\'s DNS'}: TCP, TLS, certificate, HTTP and a timed request (up to ${slow.value} s)…`));
    try {
      const out = await api.Diagnose(spec);
      if (my === gen) mount(result, renderDiagnose(out));
    } catch (e) {
      if (my === gen) mount(result, errorBox(e));
    }
  };
  host.addEventListener('keydown', (e) => { if (e.key === 'Enter') run(); });

  const el = h('div.view',
    h('div.view-head', h('h1', 'Origin diagnosis'), h('p', 'Why is Cloudflare returning 52x? Checks the edge, then each origin IP directly — TCP, TLS with the real SNI, the certificate, plain HTTP and response time — and predicts every SSL/TLS mode.')),
    h('div.cmd-row', h('div.url-bar', host), h('button.primary', { onclick: run }, icon('alert'), 'Diagnose')),
    h('div.panel.options.panel-pad', h('div', { style: { display: 'flex', flexDirection: 'column', gap: '10px' } },
      h('div.grid2', field('Path', path), field('SSL/TLS mode', mode)),
      h('div.grid2', field('Origin IPs', ips), h('div', { style: { display: 'flex', flexDirection: 'column', gap: '10px' } },
        field('Wait for the origin (524 check)', slow),
        h('label.check', fromCust, 'Also add origin IPs from the customer\'s DNS'))),
      h('p.dim', { style: { margin: 0, fontSize: '12px' } }, 'Direct checks run from this machine, not from Cloudflare. An origin firewalled to Cloudflare\'s IP ranges will refuse or time out here — that\'s expected, not proof of a 521/522. The SSL/TLS mode and Authenticated Origin Pulls come from the active customer\'s pull (with settings) unless you pick a mode.'))),
    result);
  return {
    el,
    prefill: (p) => {
      const target = p.host || p.url;
      if (target && target !== host.value.trim()) {
        // A different site: don't carry over IPs or a path typed for the last one.
        ips.value = '';
        path.value = '';
      }
      if (target) host.value = target;
      if (p.path != null) path.value = p.path === '/' ? '' : p.path;
      if (p.ips) ips.value = p.ips.join('\n');
      if (p.sslMode != null) mode.value = p.sslMode;
      if (p.run) mount(result, renderDiagnose(p.run));
      else if ((p.url || p.host) && p.send) run();
    },
    focus: () => host.focus(),
  };
}

export function renderDiagnose(run) {
  const r = run.result || run;
  const out = h('div.result');
  if (r.error) {
    out.appendChild(h('div.banner.bad', icon('alert'), h('div', h('h3', 'Diagnosis failed'), h('p', r.error))));
    return out;
  }
  const e = r.edge || {};
  const probed = (r.origins || []).filter((o) => !o.cloudflare).length;
  out.appendChild(h('div.panel.summary',
    h('div.meta', h('span', 'Host'), h('b', r.host + (r.path && r.path !== '/' ? r.path : ''))),
    h('div.sep'),
    h('div.meta', h('span', 'Edge'), h('b', e.error ? 'no response' : st(e.status), e.cloudflare ? h('span.chip.cf', { style: { marginLeft: '6px' } }, 'CF' + (e.colo ? ' ' + e.colo : '')) : (e.cdn ? ' ' + e.cdn : ''))),
    e.rayId ? h('div.meta', h('span', 'Ray ID'), h('b', e.rayId)) : null,
    e.rayId ? copyBtn(e.rayId, 'Copy Ray ID') : null,
    h('div.meta', h('span', 'SSL/TLS mode'), h('b', r.sslModeLabel || 'unknown')),
    h('div.meta', h('span', 'Origins probed'), h('b', String(probed))),
    h('div.meta', h('span', 'Took'), h('b', fmtMs(r.durationMs) + ' ms')),
    run.historyId ? h('span.dim', { title: 'History id', style: { marginLeft: 'auto' } }, run.historyId) : null));
  if (r.sslMode && r.sslModeSource) out.appendChild(h('p.dim', { style: { margin: '0', fontSize: '12px' } }, 'Mode from: ' + r.sslModeSource));

  out.appendChild(h('div.diag-verdicts', (r.verdicts || []).map(verdictBanner)));
  out.appendChild(modesPanel(r.modes || []));
  if ((r.origins || []).length) out.appendChild(originsPanel(r.origins));
  for (const n of r.notes || []) out.appendChild(h('div.banner.info', icon('info'), h('div', h('p', n))));
  if (r.zone && r.zone.name) {
    const z = r.zone;
    out.appendChild(h('div.panel.panel-pad', h('div.section-title', 'Zone (customer pull)'),
      h('div.chips',
        chip('cf', z.name), z.plan ? chip('info', z.plan) : null,
        z.ssl ? chip('info', 'ssl: ' + z.ssl) : null,
        z.alwaysUseHttps ? chip('info', 'always_use_https: ' + z.alwaysUseHttps) : null,
        z.minTlsVersion ? chip('info', 'min_tls_version: ' + z.minTlsVersion) : null,
        z.aop != null ? chip(z.aop ? 'ok' : 'info', 'Authenticated Origin Pulls: ' + (z.aop ? 'on' : 'off')) : null,
        z.pulledAt ? h('span.dim', { style: { fontSize: '12px' } }, 'pulled ' + timeAgo(z.pulledAt)) : null)));
  }
  return out;
}

function verdictBanner(v) {
  const lvl = v.level || 'info';
  const showCode = v.code && !['edge', 'mode', 'no-origin', 'cloudflare-ip', 'aop'].includes(v.code);
  return h('div.banner.' + lvl, icon(LEVEL_ICON[lvl] || 'info'),
    h('div',
      h('h3', showCode ? h('span.diag-code', v.code) : null, v.title),
      v.detail ? h('p', v.detail) : null,
      v.modes?.length && v.modes.length < 5 && v.code !== 'mode' ? h('div.chips', { style: { marginTop: '6px' } }, v.modes.map((m) => chip('info', m))) : null,
      v.evidence?.length ? h('ul.diag-evidence', v.evidence.map((x) => h('li', x))) : null,
      v.fix ? h('p.diag-fix', h('b', 'Fix: '), v.fix) : null));
}

function modesPanel(modes) {
  return h('div.panel', h('div.panel-pad', h('div.section-title', 'SSL/TLS modes')),
    h('div.table-wrap', h('table.diag-modes',
      h('thead', h('tr', h('th', 'Mode'), h('th', 'Prediction'), h('th', 'Why'))),
      h('tbody', modes.map((m) => {
        const w = WORKS[m.works] || WORKS.unknown;
        return h('tr' + (m.current ? '.current' : ''),
          h('td', { style: { whiteSpace: 'nowrap' } }, h('b', m.label), m.current ? h('span.chip.cf', { style: { marginLeft: '6px' } }, 'current') : null),
          h('td', { style: { whiteSpace: 'nowrap' } }, chip(w.cls, w.label + (m.code && m.works !== 'yes' ? ' · ' + m.code : ''))),
          h('td.note', m.reason || ''));
      })))));
}

function tcpPart(p) {
  if (!p) return null;
  return h('span', { style: { whiteSpace: 'nowrap' } }, chip(TCP[p.state] || 'warn', `:${p.port} ${p.state}`, p.error || ''),
    h('span.dim', ' ' + fmtMs(p.ms) + ' ms'),
    p.state !== 'open' && p.error ? h('span.dim.mono', { style: { marginLeft: '6px', whiteSpace: 'normal' } }, p.error) : null);
}

function httpCell(c) {
  if (!c) return h('td.dim', 'not tried');
  if (!c.status) {
    return h('td', chip(c.timedOut ? 'warn' : 'bad', c.timedOut ? `no answer in ${secs(c.capMs)}` : 'no response', c.error || ''),
      c.clientCertRequired ? chip('warn', 'client cert required') : null);
  }
  return h('td', st(c.status), h('span.dim', ' ' + secs(c.ttfbMs) + ' TTFB'),
    c.location ? h('div.mono.dim', '→ ' + c.location) : null,
    c.redirectsToHttps ? chip('warn', 'redirects to HTTPS') : null,
    c.clientCertRequired ? chip('warn', 'client cert required') : null);
}

function tlsCell(t) {
  if (!t) return h('td.dim', 'not tried');
  if (t.clientCertRequired) return h('td', chip('warn', 'client cert required', t.error || ''), t.version ? h('span.dim', ' ' + t.version) : null);
  if (!t.ok) return h('td', chip('bad', 'handshake failed'), h('div.mono.dim', t.error || ''));
  return h('td', chip('ok', t.version || 'ok'), h('div.dim', [t.cipher, t.alpn].filter(Boolean).join(' · ')));
}

function certCell(t) {
  const c = t && t.cert;
  if (!c) return h('td.dim', t && t.certError ? t.certError : '—');
  const days = c.daysLeft < 0 ? chip('bad', `expired ${-c.daysLeft}d ago`) : chip(c.daysLeft < 14 ? 'bad' : c.daysLeft < 30 ? 'warn' : 'ok', `${c.daysLeft}d left`);
  return h('td',
    h('div.mono', c.subject), h('div.dim', c.issuer),
    h('div.chips', { style: { marginTop: '4px' } },
      days,
      c.originCa ? chip('cf', 'Cloudflare Origin CA') : c.publicTrusted ? chip('ok', 'publicly trusted') : chip('bad', c.selfSigned ? 'self-signed' : 'untrusted', c.trustError || ''),
      c.matchesHost ? null : chip('bad', 'wrong host'),
      c.missingIntermediates ? chip('warn', 'no intermediates') : null,
      chip(c.validForStrict ? 'ok' : 'bad', c.validForStrict ? 'OK for Full (strict)' : 'fails Full (strict)')),
    (c.problems || []).length ? h('div.note', { style: { marginTop: '4px' } }, c.problems.join('; ')) : null);
}

// One panel per origin IP; the cells are <td>s, so lay them out as a
// two-column table (label, checks).
function originsPanel(origins) {
  return h('div', h('div.section-title', { style: { margin: '6px 0 0' } }, 'Origins'), origins.map((o) => {
    const head = h('div.panel-pad', h('div.bar',
      h('b.mono', o.ip), o.source ? h('span.dim', o.source) : null, h('span.grow'),
      o.private ? chip('bad', 'private / reserved address') : null,
      o.cloudflare ? chip('cf', 'Cloudflare edge IP — skipped') : null));
    if (o.cloudflare) return h('div.panel.diag-origin', head);
    const [p443, p80] = o.tcp || [];
    const row = (label, cell) => h('tr', h('th', { scope: 'row' }, label), cell);
    return h('div.panel.diag-origin', head,
      h('table.diag-origins', h('tbody',
        row('TCP connect', h('td', tcpPart(p443), h('span', { style: { display: 'inline-block', width: '14px' } }), tcpPart(p80))),
        row('TLS (SNI)', tlsCell(o.tls)),
        row('Certificate', certCell(o.tls)),
        row('Plain HTTP', httpCell(o.http)),
        row('HTTPS', httpCell(o.https)))));
  }));
}
