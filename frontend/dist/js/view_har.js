// HAR import: read a DevTools HAR export in the page, hand the text to the
// backend (which strips secrets before storing or returning anything), and
// show the findings. Every value below except our own labels comes from the
// file, so it is untrusted: text nodes only, via h().
import { h, icon, mount, api, toast, go, loading, errorBox, fmtMs, fmtBytes, statusClass } from './core.js';

const MAX_BYTES = 50 * 1024 * 1024; // matches har.MaxBytes
const ROW_CAP = 500;

const stTag = (s) => h('span.st.' + statusClass(s), s ? String(s) : 'ERR');

function hostOf(u) {
  try { return new URL(u).hostname; } catch { return ''; }
}

function pathOf(u) {
  try { const x = new URL(u); return x.pathname + x.search; } catch { return u; }
}

function meta(label, value, cls) {
  return h('div.meta', h('span', label), h('b', cls && value ? { class: 'har-' + cls } : {}, String(value)));
}

export function harView() {
  const file = h('input', { type: 'file', accept: '.har,.json,application/json', 'aria-label': 'HAR file' });
  const result = h('div');
  const drop = h('div.har-drop', { tabindex: 0, role: 'button', 'aria-label': 'Choose or drop a HAR file' },
    icon('list'), h('div', h('b', 'Drop a .har file here'), ' or ', h('span.har-link', 'choose one')),
    h('div.dim', 'DevTools → Network → Export HAR (Chrome, Edge or Firefox). Up to 50 MB.'));

  const importFile = async (f) => {
    if (!f) return;
    if (!/\.(har|json)$/i.test(f.name)) { mount(result, errorBox(`${f.name}: expected a .har or .json file`)); return; }
    if (f.size > MAX_BYTES) {
      mount(result, errorBox(`${f.name} is ${fmtBytes(f.size)}; the limit is 50 MB. In DevTools, filter the Network panel (e.g. to one domain or Doc/Fetch) and export again.`));
      return;
    }
    mount(result, loading(`Reading ${f.name} (${fmtBytes(f.size)})…`));
    try {
      const text = await f.text();
      mount(result, loading(`Sanitising and analysing ${f.name}…`));
      const run = await api.ImportHAR(text, f.name);
      mount(result, renderHAR(run));
      toast(`Imported ${run.result.summary.requests} requests`, 'ok');
    } catch (e) {
      mount(result, errorBox(e));
    } finally {
      file.value = '';
    }
  };
  file.onchange = () => importFile(file.files && file.files[0]);
  drop.onclick = () => file.click();
  drop.onkeydown = (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); file.click(); } };
  drop.ondragover = (e) => { e.preventDefault(); drop.classList.add('over'); };
  drop.ondragleave = () => drop.classList.remove('over');
  drop.ondrop = (e) => {
    e.preventDefault();
    drop.classList.remove('over');
    importFile(e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]);
  };

  const el = h('div.view',
    h('div.view-head', h('h1', 'HAR import'), h('p', 'Analyse a browser recording offline: blocks and challenges, Cloudflare 52x, slow requests and Ray IDs')),
    h('div.panel.panel-pad', drop, h('div.hidden', file),
      h('p.dim', { style: { margin: '8px 0 0', fontSize: '12px' } },
        'Secrets never leave the import step: cookie and credential header values, API keys, tokens and signatures in URLs, request bodies and response bodies are removed before anything is stored, shown or available to Claude. Small HTML/text error pages are scanned for block signatures, then discarded.')),
    result);
  return { el, prefill: (p) => { if (p.run) mount(result, renderHAR(p.run)); }, focus: () => drop.focus() };
}

// ---------- result ----------
export function renderHAR(run) {
  const r = run.result || run;
  const s = r.summary || {};
  const entries = r.entries || [];
  const out = h('div.result');
  const blocked = new Set(s.blocked || []);
  const originErr = new Set(s.originErrors || []);
  const errors = new Set(s.errors || []);

  out.append(h('div.panel.summary',
    meta('File', r.name),
    meta('Requests', s.requests || 0),
    meta('Hosts', (s.hosts || []).length),
    meta('Blocked', blocked.size, 'bad'),
    meta('Challenged', s.challenged || 0, 'warn'),
    meta('CF 52x', originErr.size, 'bad'),
    meta('Failed / 5xx', errors.size, 'warn'),
    meta(`Slow (> ${r.slowMs || 1000} ms)`, (s.slow || []).length, 'warn'),
    meta('Ray IDs', (s.rays || []).length),
    r.durationMs ? meta('Span', (r.durationMs / 1000).toFixed(1) + ' s') : null,
    r.creator ? meta('Exported by', r.creator) : null));

  const rd = r.redactions || {};
  out.append(h('div.banner.ok', icon('shield'), h('div', h('h3', 'Sanitised on import'),
    h('p', `Removed ${rd.headers || 0} credential header values, sensitive query values in ${rd.urls || 0} URLs, ${rd.postData || 0} request bodies, ${rd.bodies || 0} response bodies and ${rd.cookies || 0} cookie lists. Header names and cookie names are kept.`))));
  for (const w of r.warnings || []) out.append(h('div.banner.warn', icon('alert'), h('div', h('p', w))));
  if (run.historyId) out.append(h('div.dim', { style: { fontSize: '12px' } }, 'Saved to history · ' + run.historyId));

  const table = entryTable(r, { blocked, originErr, errors });

  // hosts + rays side by side
  const hostRows = (s.hosts || []).slice(0, 50).map((x) => h('tr.clickable', { onclick: () => table.setHost(x.host) },
    h('td.mono', x.host || '(none)'), h('td', String(x.requests)),
    h('td', x.cloudflare ? h('span.chip.cf', x.cdn || 'Cloudflare') : (x.cdn || '')),
    h('td', x.blocked ? h('span.chip.bad', x.blocked + ' blocked') : null, x.errors ? h('span.chip.warn', x.errors + (x.errors === 1 ? ' error' : ' errors')) : null)));
  const rayRows = (s.rays || []).slice(0, 200).map((ray) => {
    const first = entries.find((e) => e.i === ray.entries[0]);
    return h('tr',
      h('td.mono.har-ray', ray.rayId), h('td.mono', ray.colo || ''),
      h('td', ray.entries.slice(0, 8).map((i) => h('button.small.ghost', { title: 'Show request #' + i, onclick: () => table.select(i) }, '#' + i))),
      h('td', h('button.small', { title: 'Look this Ray ID up in the customer\'s Cloudflare logs and analytics', onclick: () => lookupRay(first || { rayId: ray.rayId, host: '' }) }, icon('search'), 'Look up')));
  });
  out.append(h('div.grid2',
    h('div.panel', h('div.panel-pad', h('div.section-title', `Hosts · ${(s.hosts || []).length}`)),
      h('div.table-wrap', { style: { maxHeight: '320px' } }, h('table.har-table', h('thead', h('tr', h('th', 'Host'), h('th', 'Requests'), h('th', 'Edge'), h('th', ''))), h('tbody', hostRows)))),
    h('div.panel', h('div.panel-pad', h('div.section-title', `Cloudflare Ray IDs · ${(s.rays || []).length}`)),
      rayRows.length ? h('div.table-wrap', { style: { maxHeight: '320px' } }, h('table.har-table', h('thead', h('tr', h('th', 'Ray ID'), h('th', 'Colo'), h('th', 'Requests'), h('th', ''))), h('tbody', rayRows)))
        : h('div.empty', 'No cf-ray headers in this recording'))));

  out.append(table.el);
  return out;
}

function lookupRay(e) {
  go('ray', { ray: e.rayId, zone: e.host || hostOf(e.url || ''), send: true, at: Date.parse(e.startedAt || '') || 0 });
}

async function openAsRequest(e) {
  try {
    const spec = await api.HARReplaySpec(e);
    go('request', { spec });
    toast('Loaded into Request — redacted headers and parameters were left out', 'info');
  } catch (err) { toast(String(err.message || err), 'bad'); }
}

function finding(e, sets) {
  const b = e.block;
  if (sets.originErr.has(e.i)) return h('span.chip.bad', 'origin ' + e.status + (b && b.code && b.code !== String(e.status) ? ' · ' + b.code : ''));
  if (b && b.blocked) return h('span.chip.' + (/challenge/i.test(b.kind + ' ' + (e.mitigated || '')) ? 'warn' : 'bad'), { title: b.detail || '' }, [b.kind, b.code].filter(Boolean).join(' '));
  if (e.error) return h('span.chip.bad', { title: e.error }, e.error.replace(/^net::/, ''));
  if (e.status >= 500) return h('span.chip.warn', 'server error');
  return null;
}

const FILTERS = [
  ['notable', 'Notable (blocked, 52x, failed, slow)'], ['all', 'All requests'], ['blocked', 'Blocked / challenged'],
  ['origin', 'Cloudflare 52x'], ['errors', 'Failed / 5xx'], ['slow', 'Slow'], ['cloudflare', 'Served by Cloudflare'], ['ray', 'Has a Ray ID'],
];

function entryTable(r, sets) {
  const entries = r.entries || [];
  const s = r.summary || {};
  const q = h('input', { placeholder: 'Filter by URL, status, Ray ID…', 'aria-label': 'Filter requests' });
  const cat = h('select', { 'aria-label': 'Show' }, FILTERS.map(([k, l]) => h('option', { value: k }, l)));
  const host = h('select', { 'aria-label': 'Host' }, h('option', { value: '' }, 'All hosts'), (s.hosts || []).map((x) => h('option', { value: x.host }, `${x.host || '(none)'} (${x.requests})`)));
  const slowMs = h('input', { type: 'number', value: r.slowMs || 1000, min: 0, step: 100, title: 'Slow threshold: wait (time to first byte) in ms', style: { width: '90px' } });
  const notableCount = new Set([...sets.blocked, ...sets.originErr, ...sets.errors, ...(s.slow || [])]).size;
  cat.value = notableCount ? 'notable' : 'all';
  const tbody = h('tbody');
  const count = h('span.dim');
  const detail = h('div');
  let selected = null;

  const isSlow = (e) => (e.timings?.wait || 0) > (+slowMs.value || 0);
  const match = (e) => {
    switch (cat.value) {
      case 'notable': if (!(sets.blocked.has(e.i) || sets.originErr.has(e.i) || sets.errors.has(e.i) || isSlow(e))) return false; break;
      case 'blocked': if (!sets.blocked.has(e.i)) return false; break;
      case 'origin': if (!sets.originErr.has(e.i)) return false; break;
      case 'errors': if (!sets.errors.has(e.i)) return false; break;
      case 'slow': if (!isSlow(e)) return false; break;
      case 'cloudflare': if (!(e.serverIsCloudflare || e.cdn === 'Cloudflare')) return false; break;
      case 'ray': if (!e.rayId) return false; break;
      default:
    }
    if (host.value && e.host !== host.value) return false;
    const t = q.value.trim().toLowerCase();
    if (t && !`${e.url} ${e.status} ${e.rayId || ''} ${e.method} ${e.title || ''}`.toLowerCase().includes(t)) return false;
    return true;
  };

  const row = (e) => {
    const tr = h('tr.clickable' + (selected === e.i ? '.selected' : ''), { onclick: () => select(e.i) },
      h('td.mono.dim', String(e.i)),
      h('td.mono', e.method),
      h('td', stTag(e.status)),
      h('td.har-urlcell', { title: e.url }, h('div.har-url', h('span.dim', e.host), h('span.mono', pathOf(e.url)))),
      h('td.dim', e.resourceType || ''),
      h('td', e.cdn ? (e.cdn === 'Cloudflare' ? h('span.chip.cf', 'CF' + (e.colo ? ' ' + e.colo : '')) : e.cdn + (e.colo ? ' ' + e.colo : '')) : ''),
      h('td.mono', e.cacheStatus || ''),
      h('td', finding(e, sets)),
      h('td.mono.har-ray', e.rayId || ''),
      h('td.mono' + (isSlow(e) ? '.har-slow' : ''), fmtMs(e.timings?.wait)),
      h('td.mono', fmtMs(e.timings?.total)),
      h('td.har-actions',
        e.rayId ? h('button.small.ghost', { title: 'Look up this Ray ID', onclick: (ev) => { ev.stopPropagation(); lookupRay(e); } }, icon('search')) : null,
        h('button.small.ghost', { title: 'Open as request (without the redacted secrets)', onclick: (ev) => { ev.stopPropagation(); openAsRequest(e); } }, icon('send'))));
    return tr;
  };

  const fill = () => {
    const rows = entries.filter(match);
    mount(tbody, rows.slice(0, ROW_CAP).map(row));
    if (!rows.length) tbody.append(h('tr', h('td.dim', { colspan: 12 }, 'No requests match.')));
    count.textContent = rows.length > ROW_CAP ? `showing ${ROW_CAP} of ${rows.length} — refine the filter` : `${rows.length} of ${entries.length}`;
  };
  const select = (i) => {
    selected = i;
    const e = entries.find((x) => x.i === i);
    if (!e) return;
    if (!match(e)) { cat.value = 'all'; host.value = ''; q.value = ''; }
    fill();
    mount(detail, entryDetail(e, sets));
    const tr = tbody.querySelector('tr.selected');
    if (tr && tr.scrollIntoView) tr.scrollIntoView({ block: 'nearest' });
  };
  let t;
  q.oninput = () => { clearTimeout(t); t = setTimeout(fill, 150); };
  cat.onchange = fill;
  host.onchange = fill;
  slowMs.oninput = () => { clearTimeout(t); t = setTimeout(fill, 200); };
  fill();

  const el = h('div',
    h('div.panel',
      h('div.filter', q, cat, host, h('label.dim', { style: { display: 'flex', gap: '4px', alignItems: 'center' } }, 'slow >', slowMs, 'ms'), count),
      h('div.table-wrap', h('table.har-table',
        h('thead', h('tr', ['#', 'Method', 'Status', 'URL', 'Type', 'Edge', 'Cache', 'Finding', 'Ray ID', 'Wait', 'Total', ''].map((x) => h('th', x)))),
        tbody))),
    detail);
  return {
    el,
    select,
    setHost: (hv) => { host.value = hv; if (cat.value === 'notable' && !entries.some((e) => e.host === hv && match(e))) cat.value = 'all'; fill(); },
  };
}

function headerTable(title, hs) {
  if (!hs || !hs.length) return null;
  return h('div',
    h('div.panel-pad', { style: { paddingBottom: 0 } }, h('div.section-title', `${title} · ${hs.length}`)),
    h('div.table-wrap', { style: { maxHeight: '360px' } }, h('table', h('tbody', hs.map((x) => h('tr',
      h('td', { style: { width: '1%', whiteSpace: 'nowrap' } }, h('span.hname' + (/^cf-|^server$/i.test(x.name) ? '.cf' : ''), x.name)),
      h('td.hval' + (/REDACTED/.test(x.value) ? '.har-redacted' : ''), x.value)))))));
}

function entryDetail(e, sets) {
  const t = e.timings || {};
  const b = e.block;
  return h('div.panel', { style: { marginTop: '10px' } },
    h('div.panel-pad',
      h('div.bar.wrap', stTag(e.status), h('b.mono', e.method), h('span.mono', { style: { wordBreak: 'break-all' } }, e.url), h('span.grow'),
        e.rayId ? h('button.small', { onclick: () => lookupRay(e) }, icon('search'), 'Look up Ray') : null,
        h('button.small', { onclick: () => openAsRequest(e) }, icon('send'), 'Open as request')),
      b && b.blocked ? h('div.banner.' + (sets.originErr.has(e.i) ? 'bad' : 'warn'), { style: { marginTop: '10px' } }, icon('shield'),
        h('div', h('h3', [b.vendor, b.kind].filter(Boolean).join(' · ') + (b.code ? ' — ' + b.code : '')),
          h('p', [b.detail, b.source === 'edge' ? 'Generated at the edge' : b.source === 'origin' ? 'Generated by the origin' : ''].filter(Boolean).join(' — ')))) : null,
      h('div.kv', { style: { marginTop: '10px' } },
        h('div', 'Started'), h('div', e.startedAt ? new Date(e.startedAt).toLocaleString() : '—'),
        h('div', 'Server IP'), h('div', e.serverIp || '—', e.serverIsCloudflare ? h('span.chip.cf', { style: { marginLeft: '6px' } }, 'Cloudflare') : null),
        h('div', 'Edge'), h('div', [e.cdn, e.colo, e.server].filter(Boolean).join(' · ') || '—'),
        e.rayId ? [h('div', 'Ray ID'), h('div', e.rayId)] : null,
        e.cacheStatus ? [h('div', 'Cache'), h('div', e.cacheStatus)] : null,
        e.mitigated ? [h('div', 'cf-mitigated'), h('div', e.mitigated)] : null,
        e.title ? [h('div', 'Page title'), h('div', e.title)] : null,
        e.error ? [h('div', 'Browser error'), h('div', e.error)] : null,
        e.redirectUrl ? [h('div', 'Redirect'), h('div', e.redirectUrl)] : null,
        h('div', 'Protocol'), h('div', e.httpVersion || '—'),
        h('div', 'Type'), h('div', [e.resourceType, e.mimeType].filter(Boolean).join(' · ') || '—'),
        h('div', 'Size'), h('div', `${fmtBytes(e.bodySize)} body · ${fmtBytes(e.transferSize)} transferred${e.fromCache ? ' · from ' + e.fromCache + ' cache' : ''}`),
        e.postData ? [h('div', 'Request body'), h('div', `${e.postData.mimeType || 'unknown type'} · ${fmtBytes(e.postData.size)} (content not imported)`)] : null,
        h('div', 'Timings'), h('div', `blocked ${fmtMs(t.blocked)} · DNS ${fmtMs(t.dns)} · connect ${fmtMs(t.connect)} (TLS ${fmtMs(t.ssl)}) · send ${fmtMs(t.send)} · wait ${fmtMs(t.wait)} · receive ${fmtMs(t.receive)} · total ${fmtMs(t.total)} ms`))),
    headerTable('Response headers', e.responseHeaders),
    headerTable('Request headers', e.requestHeaders));
}
