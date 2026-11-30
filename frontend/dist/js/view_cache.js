// Cache explainer: send a URL several times and explain what the cache did,
// citing the header behind each conclusion. All response data is rendered as
// text nodes via h() (never innerHTML).
import { h, icon, mount, api, loading, errorBox, field, store, copyBtn } from './core.js';
import { flagChips, statusTag } from './render.js';

const AREA_LABEL = {
  status: 'Cache status', bypass: 'Why it is (not) cached', eligibility: 'Eligibility', ttl: 'Edge TTL',
  directives: 'Directives', vary: 'Vary', key: 'Cache key', encoding: 'Accept-Encoding',
};
const LEVEL_ICON = { ok: 'check', info: 'info', warn: 'alert', bad: 'alert' };
const NORM_CLASS = { HIT: 'ok', REVALIDATED: 'ok', UPDATING: 'ok', MISS: 'warn', EXPIRED: 'warn', BYPASS: 'bad', STALE: 'bad', DYNAMIC: 'info', NONE: 'info', UNKNOWN: 'info' };

function parseHeaders(text) {
  return (text || '').split('\n').map((l) => l.trim()).filter(Boolean).map((l) => {
    const i = l.indexOf(':');
    return i > 0 ? { name: l.slice(0, i).trim(), value: l.slice(i + 1).trim() } : null;
  }).filter(Boolean);
}

export function cacheView() {
  const saved = store('cacheSpec') || {};
  const url = h('input', { placeholder: 'https://example.com/static/app.js   (Enter to run)', value: saved.url || '', 'aria-label': 'URL', spellcheck: 'false' });
  const tries = h('input', { type: 'number', min: 1, max: 10, value: saved.tries || 3, style: { width: '80px' } });
  const delay = h('input', { type: 'number', min: 0, max: 5000, step: 100, value: saved.delayMs ?? 500, style: { width: '100px' } });
  const resolveIp = h('input', { placeholder: 'Pin an edge IP (optional)', value: saved.resolveIp || '' });
  const bust = h('input', { type: 'checkbox', checked: saved.bust !== false });
  const enc = h('input', { type: 'checkbox', checked: saved.encodings !== false });
  const insecure = h('input', { type: 'checkbox', checked: !!saved.insecure });
  const headers = h('textarea', { rows: 3, placeholder: 'Extra request headers, one per line — e.g.\nCookie: session=…\nUser-Agent: Mozilla/5.0 …', value: saved.headers || '' });
  const runBtn = h('button.primary', icon('cloud'), 'Check cache');
  const result = h('div');

  const run = async () => {
    const u = url.value.trim();
    if (!u) return url.focus();
    const delayMs = +delay.value;
    const spec = {
      url: u, tries: Math.min(10, Math.max(1, +tries.value || 3)), delayMs: delayMs === 0 ? -1 : delayMs || 500,
      resolveIp: resolveIp.value.trim(), bust: bust.checked, skipEncodings: !enc.checked, insecure: insecure.checked,
      headers: parseHeaders(headers.value),
    };
    store('cacheSpec', { url: u, tries: spec.tries, delayMs: +delay.value, resolveIp: spec.resolveIp, bust: bust.checked, encodings: enc.checked, insecure: insecure.checked, headers: headers.value });
    runBtn.disabled = true;
    mount(result, loading(`Requesting ${u} ${spec.tries}×${spec.bust ? ' + cache-key test' : ''}${spec.skipEncodings ? '' : ' + gzip/br/identity'}…`));
    try {
      mount(result, renderCache(await api.CacheCheck(spec)));
    } catch (e) {
      mount(result, errorBox(e));
    }
    runBtn.disabled = false;
  };
  runBtn.onclick = run;
  url.addEventListener('keydown', (e) => { if (e.key === 'Enter') run(); });

  const el = h('div.view',
    h('div.view-head', h('h1', 'Cache'), h('p', 'Send a URL several times and explain what the cache did — and why — citing the header behind each conclusion')),
    h('div.cmd-row', h('div.url-bar', url), runBtn),
    h('div.panel.options.panel-pad', h('div', { style: { display: 'flex', flexDirection: 'column', gap: '10px' } },
      h('div.opts-grid',
        field('Tries', tries), field('Delay between tries (ms)', delay), field('Resolve to IP', resolveIp),
        h('div.field', h('span', 'Experiments'),
          h('label.check', bust, 'Cache-key test (random query string)'),
          h('label.check', enc, 'Accept-Encoding: gzip / br / identity'),
          h('label.check', insecure, 'Skip TLS verify (-k)'))),
      field('Request headers', headers),
      h('p.dim', { style: { margin: 0, fontSize: '12px' } }, 'Each try is a fresh GET. Cloudflare caches per data centre, so tries that land on different colos can disagree. An Edge Cache TTL Cache Rule overrides the origin\'s headers and isn\'t visible in the response.'))),
    result);
  return {
    el,
    prefill: (p) => {
      if (p.url) url.value = p.url;
      if (p.resolveIp != null) resolveIp.value = p.resolveIp || '';
      if (p.run) mount(result, renderCache(p.run));
      else if (p.url && p.send) run();
      url.focus();
    },
    focus: () => url.focus(),
  };
}

function normChip(t) {
  if (!t.status) return h('span.chip.bad', 'ERR');
  if (!t.norm) return h('span.dim', '—');
  return h('span.chip.' + (NORM_CLASS[t.norm] || 'info'), { title: t.cacheHeader ? `${t.cacheHeader}: ${t.cacheStatus}` : '' }, t.norm);
}

function triesTable(title, ts) {
  if (!ts || !ts.length) return null;
  const showEnc = ts.some((t) => t.acceptEncoding || t.contentEncoding);
  return h('div.panel',
    h('div.panel-pad', h('div.section-title', title)),
    h('div.table-wrap', { style: { maxHeight: 'none' } }, h('table',
      h('thead', h('tr', h('th', '#'), h('th', 'Status'), h('th', 'Cache'), h('th', 'Age'), h('th', 'Cache-Control'), h('th', 'Vary'),
        h('th', 'Set-Cookie'), h('th', 'ETag'), showEnc ? h('th', 'Encoding') : null, h('th', 'Colo'), h('th', 'ms'))),
      h('tbody', ts.map((t) => h('tr', { title: t.url },
        h('td.mono', t.label),
        h('td', statusTag(t.status)),
        h('td', normChip(t), t.blocked ? h('span.chip.bad', { style: { marginLeft: '4px' } }, t.blocked) : null),
        h('td.mono', t.age || ''),
        h('td.hval', [t.cfCdnCacheControl ? 'CF-CDN: ' + t.cfCdnCacheControl : null, t.cdnCacheControl ? 'CDN: ' + t.cdnCacheControl : null, t.cacheControl].filter(Boolean).join(' · ')),
        h('td.hval', t.vary || ''),
        h('td.hval', (t.setCookies || []).join(', ')),
        h('td.hval', t.etag || ''),
        showEnc ? h('td.mono', (t.acceptEncoding ? t.acceptEncoding + ' → ' : '') + (t.contentEncoding || 'identity')) : null,
        h('td.mono', t.colo || ''),
        h('td.mono', t.status ? Math.round(t.totalMs) : (t.error || '')),
      ))))));
}

// hideDetail: the TTL finding's detail repeats the notes shown in their own panel.
function findingRow(f, hideDetail) {
  return h('div.cache-finding.' + (f.level || 'info'),
    icon(LEVEL_ICON[f.level] || 'info'),
    h('div',
      h('div.cf-title', f.title),
      f.detail && !hideDetail ? h('p', f.detail) : null,
      f.evidence ? h('div.cf-evidence.mono', '← ' + f.evidence) : null));
}

export function renderCache(run) {
  const r = run.result || run;
  const out = h('div.result');
  if (r.error && !(r.tries || []).some((t) => t.status)) {
    out.append(h('div.banner.bad', icon('alert'), h('div', h('h3', 'Cache check failed'), h('p', r.error))));
    return out;
  }
  const ttl = r.ttl;
  const ttlText = ttl && ttl.seconds != null ? humanSecs(ttl.seconds) + (ttl.remainingSeconds != null ? ` (≈${humanSecs(ttl.remainingSeconds)} left)` : '') : '—';
  out.append(h('div.panel.summary',
    h('div.meta', h('span', 'URL'), h('b.mono', r.url)),
    h('div.meta', h('span', 'Edge'), h('b', r.cdn || '—', (r.colos || []).length ? ' · ' + r.colos.join(', ') : '', r.cloudflare ? h('span.chip.cf', { style: { marginLeft: '6px' } }, 'CF') : null)),
    h('div.meta', h('span', 'Progression'), h('b.mono', r.progression || '—')),
    h('div.meta', h('span', 'Edge TTL'), h('b', { title: ttl ? ttl.source : '' }, ttlText)),
    run.historyId ? h('span.dim', { style: { marginLeft: 'auto' }, title: 'History id' }, run.historyId) : null,
  ));
  out.append(flagChips(r.flags) || '');

  // Findings, grouped by area in the order the backend sorted them.
  const groups = [];
  for (const f of r.findings || []) {
    let g = groups.find((x) => x.area === f.area);
    if (!g) groups.push(g = { area: f.area, items: [] });
    g.items.push(f);
  }
  if (groups.length) {
    out.append(h('div.panel.panel-pad', groups.map((g) => h('div.cache-group',
      h('div.section-title', AREA_LABEL[g.area] || g.area),
      g.items.map((f) => findingRow(f, f.area === 'ttl' && ttl && f.detail === (ttl.notes || []).join(' ')))))));
  }
  if (ttl && (ttl.notes || []).length) {
    out.append(h('div.panel.panel-pad', h('div.section-title', 'How the edge TTL was worked out'),
      h('div.cf-evidence.mono', ttl.source || ''),
      h('ul.cache-notes', ttl.notes.map((n) => h('li', n)))));
  }
  out.append(triesTable('Tries', r.tries) || '');
  out.append(triesTable('Cache-key test (random query string)', r.bust) || '');
  out.append(triesTable('Accept-Encoding variants', r.encodings) || '');
  const last = (r.tries || []).filter((t) => t.status).pop();
  if (last) {
    const raw = [['content-type', last.contentType], ['content-length', last.contentLength], ['last-modified', last.lastModified], ['expires', last.expires], ['date', last.date], ['cf-ray', last.rayId]]
      .filter(([, v]) => v).map(([k, v]) => `${k}: ${v}`).join('\n');
    if (raw) out.append(h('div.codebox', { style: { padding: '10px 12px' } }, h('pre.mono', raw), copyBtn(raw)));
  }
  return out;
}

function humanSecs(s) {
  if (s < 60) return s + 's';
  if (s < 3600) return Math.floor(s / 60) + 'm' + (s % 60 ? ' ' + (s % 60) + 's' : '');
  if (s < 86400) return Math.floor(s / 3600) + 'h' + (s % 3600 >= 60 ? ' ' + Math.floor((s % 3600) / 60) + 'm' : '');
  return Math.floor(s / 86400) + 'd' + (s % 86400 >= 3600 ? ' ' + Math.floor((s % 86400) / 3600) + 'h' : '');
}
