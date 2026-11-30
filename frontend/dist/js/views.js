import { h, icon, mount, clear, api, toast, modal, loading, errorBox, store, chipToggles, field, copy, copyBtn, timeAgo, go, on, emit } from './core.js';
import { renderRequest, renderTLS, renderDNS, renderMatrix, renderCompare, renderTrace, renderSuiteRun, renderEntryData, statusTag, renderExposure, renderNmap, renderCFSnapshot, originCandidates, renderRay } from './render.js';
import { securityPanel } from './view_security.js';
import { CHANGE_WINDOWS, extractRayIds, showRayBatch, renderChangesRun, simulatePanel } from './ray_incident.js';
import { renderDiff } from './cfconfig.js';
import { TLS_PROFILES, tlsProfileSelect, TLS_PROFILE_NOTE } from './tlsprofile.js';
import { openReportDialog } from './view_report.js';

const METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'];
let PRESETS = [];
export async function loadPresets() {
  try { PRESETS = await api.UAPresets(); } catch { PRESETS = []; }
}

function viewHead(title, sub) {
  return h('div.view-head', h('h1', title), sub ? h('p', sub) : null);
}

async function runInto(target, fn, render, label) {
  mount(target, loading(label));
  try {
    const run = await fn();
    mount(target, render(run));
    return run;
  } catch (e) {
    mount(target, errorBox(e));
  }
}

function hostFromInput(v) {
  v = (v || '').trim();
  try { if (v.includes('://')) return new URL(v).hostname; } catch { /* ignore */ }
  return v.replace(/\/.*$/, '');
}

// =====================================================================
// Request
// =====================================================================
export function requestView() {
  const saved = store('lastSpec') || {};
  const method = h('select', { 'aria-label': 'Method' }, METHODS.map((m) => h('option', { value: m }, m)));
  method.value = saved.method || 'GET';
  const url = h('input', { placeholder: 'https://example.com/path   (Enter to send)', value: saved.url || '', 'aria-label': 'URL', spellcheck: 'false' });
  const sendBtn = h('button.primary', icon('send'), 'Send');
  const result = h('div');

  // headers editor
  let headers = saved.headers || [];
  const hdrBox = h('div');
  const renderHeaders = () => {
    mount(hdrBox, headers.map((hd, i) => h('div.hdr-row',
      h('input', { value: hd.name, placeholder: 'Header', oninput: (e) => { hd.name = e.target.value; updateCounts(); } }),
      h('input', { value: hd.value, placeholder: 'Value', oninput: (e) => { hd.value = e.target.value; } }),
      h('button.ghost.icon', { title: 'Remove', onclick: () => { headers.splice(i, 1); renderHeaders(); updateCounts(); } }, icon('x')))));
  };
  const uaSel = h('select', { onchange: () => {
    const p = PRESETS.find((x) => x.key === uaSel.value);
    if (!p) return;
    const names = new Set(['user-agent', ...(p.headers || []).map((x) => x.name.toLowerCase())]);
    headers = headers.filter((x) => !names.has(x.name.toLowerCase()));
    headers.push({ name: 'User-Agent', value: p.userAgent }, ...(p.headers || []).map((x) => ({ ...x })));
    renderHeaders();
    updateCounts();
    uaSel.value = '';
  } }, h('option', { value: '' }, 'Apply client preset…'));
  const fillPresets = () => { for (const p of PRESETS) uaSel.appendChild(h('option', { value: p.key }, p.label)); };

  const body = h('textarea', { rows: 6, placeholder: 'Request body (POST/PUT/PATCH)', value: saved.body || '' });
  const resolveIp = h('input', { placeholder: 'e.g. 203.0.113.10 (origin) or edge IP', value: saved.resolveIp || '' });
  const sni = h('input', { placeholder: 'default: URL host', value: saved.sni || '' });
  const httpv = h('select', h('option', { value: 'auto' }, 'auto (h2 → 1.1)'), h('option', { value: '1.1' }, 'HTTP/1.1'), h('option', { value: '2' }, 'HTTP/2'), h('option', { value: '3' }, 'HTTP/3 (QUIC)'));
  httpv.value = saved.httpVersion || 'auto';
  const tlsProfile = tlsProfileSelect(saved.tlsProfile);
  const follow = h('input', { type: 'checkbox', checked: !!saved.followRedirects });
  const insecure = h('input', { type: 'checkbox', checked: !!saved.insecure });
  const timeout = h('input', { type: 'number', value: saved.timeoutMs || 20000, min: 1000, step: 1000 });
  const proxy = h('input', { placeholder: 'http://127.0.0.1:8080', value: saved.proxy || '' });
  const cert = h('input', { placeholder: 'C:\\path\\client.pem', value: saved.clientCert || '' });
  const key = h('input', { placeholder: 'C:\\path\\client.key', value: saved.clientKey || '' });

  const optTabs = h('div.tabs');
  const optBody = h('div');
  let optActive = null;
  const optDefs = {
    headers: () => h('div.panel-pad', hdrBox,
      h('div.bar', h('button.small', { onclick: () => { headers.push({ name: '', value: '' }); renderHeaders(); hdrBox.lastChild?.firstChild?.focus(); } }, icon('plus'), 'Add header'), uaSel,
        h('span.dim', 'Defaults: User-Agent curl/8.18.0, Accept */*. A Host header overrides the Host sent.'))),
    body: () => h('div.panel-pad', body),
    conn: () => h('div.opts-grid',
      field('Resolve to IP (--resolve)', resolveIp), field('SNI override', sni), field('HTTP version', httpv),
      h('label.field', { title: TLS_PROFILE_NOTE }, h('span', 'TLS fingerprint'), tlsProfile),
      field('Timeout (ms)', timeout), field('Proxy', proxy), field('Client cert (mTLS)', cert), field('Client key', key),
      h('div.field', h('span', 'Behaviour'), h('label.check', follow, 'Follow redirects (-L)'), h('label.check', insecure, 'Skip TLS verify (-k)'))),
  };
  const updateCounts = () => {
    const nh = headers.filter((x) => x.name.trim()).length;
    const conn = [resolveIp.value, sni.value, httpv.value !== 'auto', tlsProfile.value !== 'go', follow.checked, insecure.checked, proxy.value, cert.value].filter(Boolean).length;
    clear(optTabs);
    for (const [k, label, count] of [['headers', 'Headers', nh || null], ['body', 'Body', body.value ? '•' : null], ['conn', 'Connection', conn || null]]) {
      optTabs.appendChild(h('button.tab' + (optActive === k ? '.active' : ''), { onclick: () => { optActive = optActive === k ? null : k; updateCounts(); } },
        label, count ? h('span.count', ' ' + count) : null));
    }
    optTabs.appendChild(h('span.grow'));
    if (resolveIp.value) optTabs.appendChild(h('span.chip.cf', { style: { alignSelf: 'center' } }, 'pinned → ' + resolveIp.value));
    mount(optBody, optActive ? optDefs[optActive]() : null);
  };
  for (const el of [resolveIp, sni, proxy, cert, body]) el.addEventListener('input', () => { if (el !== body) updateCountsLight(); });
  const updateCountsLight = () => {
    const pinned = optTabs.querySelector('.chip.cf');
    if (pinned) pinned.textContent = 'pinned → ' + resolveIp.value;
  };
  for (const el of [httpv, tlsProfile, follow, insecure]) el.addEventListener('change', updateCounts);
  resolveIp.addEventListener('change', updateCounts);

  const spec = () => ({
    method: method.value, url: url.value.trim(), headers: headers.filter((x) => x.name.trim()), body: body.value,
    resolveIp: resolveIp.value.trim(), sni: sni.value.trim(), httpVersion: httpv.value, tlsProfile: tlsProfile.value === 'go' ? '' : tlsProfile.value, followRedirects: follow.checked,
    insecure: insecure.checked, timeoutMs: +timeout.value || 20000, proxy: proxy.value.trim(), clientCert: cert.value.trim(), clientKey: key.value.trim(),
  });
  const load = (s) => {
    method.value = (s.method || 'GET').toUpperCase();
    if (!METHODS.includes(method.value)) method.appendChild(h('option', { value: method.value }, method.value));
    method.value = (s.method || 'GET').toUpperCase();
    url.value = s.url || '';
    headers = (s.headers || []).map((x) => ({ ...x }));
    body.value = s.body || '';
    resolveIp.value = s.resolveIp || '';
    sni.value = s.sni || '';
    httpv.value = s.httpVersion || 'auto';
    tlsProfile.value = s.tlsProfile || 'go';
    follow.checked = !!s.followRedirects;
    insecure.checked = !!s.insecure;
    timeout.value = s.timeoutMs || 20000;
    proxy.value = s.proxy || '';
    cert.value = s.clientCert || '';
    key.value = s.clientKey || '';
    renderHeaders();
    updateCounts();
  };

  const send = async () => {
    const s = spec();
    if (!s.url) { url.focus(); return; }
    store('lastSpec', s);
    sendBtn.disabled = true;
    await runInto(result, () => api.Request(s), (run) => renderRequest(run), `Requesting ${s.url}…`);
    sendBtn.disabled = false;
  };
  sendBtn.onclick = send;
  url.addEventListener('keydown', (e) => { if (e.key === 'Enter') send(); });

  const importCurl = () => {
    const ta = h('textarea', { rows: 10, placeholder: "curl 'https://example.com' -H 'accept: text/html' --resolve example.com:443:203.0.113.10 …\n\nPaste from browser DevTools (Copy as cURL — bash or cmd), a runbook, or PowerShell." });
    modal('Import curl command', [ta, h('p.dim', { style: { margin: 0 } }, 'Supports -X -H -d/--data* --json -A -e -b -u -I -G -k -L -m --resolve --connect-to --http1.1 --http2 --compressed -x --cert --key and combined flags like -sSLk.')], [
      { label: 'Cancel', onclick: (c) => c() },
      { label: 'Load into form', onclick: async (c) => {
        try {
          const p = await api.ParseCurl(ta.value);
          load(p.spec);
          (p.warnings || []).forEach((w) => toast(w, 'info'));
          c();
        } catch (e) { toast(String(e.message || e), 'bad'); }
      } },
      { label: 'Run', primary: true, onclick: async (c) => {
        try {
          const p = await api.ParseCurl(ta.value);
          load(p.spec);
          (p.warnings || []).forEach((w) => toast(w, 'info'));
          c();
          send();
        } catch (e) { toast(String(e.message || e), 'bad'); }
      } },
    ]);
  };

  const el = h('div.view',
    viewHead('HTTP request', 'Headers, CDN & Ray ID, block detection, TLS and timings'),
    h('div.cmd-row', h('div.url-bar', method, url), sendBtn,
      h('button', { onclick: importCurl, title: 'Paste a curl command' }, icon('terminal'), 'Import curl')),
    h('div.panel.options', optTabs, optBody),
    result,
  );
  renderHeaders();
  updateCounts();
  return {
    el,
    ready: fillPresets,
    prefill: (p) => {
      if (p.spec) load(p.spec);
      if (p.url) url.value = p.url;
      if (p.run) mount(result, renderRequest(p.run));
      if (p.send) send();
      url.focus();
    },
    focus: () => url.focus(),
  };
}

// =====================================================================
// TLS
// =====================================================================
export function tlsView() {
  const host = h('input', { placeholder: 'example.com  or  example.com:8443  or  https://…', spellcheck: 'false' });
  const port = h('input', { type: 'number', placeholder: '443', style: { width: '90px' } });
  const sni = h('input', { placeholder: 'SNI (default host)' });
  const ip = h('input', { placeholder: 'Connect to IP (optional)' });
  const scanV = h('input', { type: 'checkbox', checked: true });
  const scanC = h('input', { type: 'checkbox' });
  const result = h('div');
  const run = () => {
    if (!host.value.trim()) return host.focus();
    runInto(result, () => api.TLS({ host: host.value.trim(), port: +port.value || 0, sni: sni.value.trim(), resolveIp: ip.value.trim(), scanVersions: scanV.checked, scanCiphers: scanC.checked }),
      renderTLS, 'Handshaking…');
  };
  host.addEventListener('keydown', (e) => { if (e.key === 'Enter') run(); });
  const el = h('div.view',
    viewHead('TLS / SSL inspector', 'Handshake, certificate chain, protocol & cipher support, post-quantum key exchange'),
    h('div.cmd-row', h('div.url-bar', host), h('button.primary', { onclick: run }, icon('lock'), 'Inspect')),
    h('div.panel.options', h('div.opts-grid', field('Port', port), field('SNI', sni), field('Resolve to IP', ip),
      h('div.field', h('span', 'Scans'), h('label.check', scanV, 'Versions + key exchange groups'), h('label.check', scanC, 'TLS 1.2 cipher suites (~25 handshakes)')))),
    result);
  return { el, prefill: (p) => { if (p.host) host.value = p.host; if (p.run) mount(result, renderTLS(p.run)); else if (p.host) run(); }, focus: () => host.focus() };
}

// =====================================================================
// DNS
// =====================================================================
export function dnsView() {
  const name = h('input', { placeholder: 'example.com', spellcheck: 'false' });
  const types = chipToggles(['A', 'AAAA', 'CNAME', 'NS', 'MX', 'TXT', 'CAA', 'HTTPS', 'SOA'], ['A', 'AAAA', 'CNAME', 'NS', 'HTTPS']);
  const resolvers = chipToggles([
    { key: 'system', label: 'System' }, { key: 'cloudflare', label: '1.1.1.1' }, { key: 'google', label: '8.8.8.8' },
    { key: 'quad9', label: '9.9.9.9' }, { key: 'authoritative', label: 'Authoritative NS', title: 'Query the zone\'s own nameserver' },
    { key: 'cloudflare-doh', label: 'Cloudflare DoH' }, { key: 'google-doh', label: 'Google DoH' },
  ], ['system', 'cloudflare', 'authoritative']);
  const custom = h('input', { placeholder: 'Extra resolvers: IP or NS host, comma separated' });
  const checks = h('input', { type: 'checkbox', checked: !!store('dnsChecks') });
  const result = h('div');
  const run = () => {
    const n = hostFromInput(name.value);
    if (!n) return name.focus();
    const rs = [...resolvers.get(), ...custom.value.split(',').map((x) => x.trim()).filter(Boolean)];
    store('dnsChecks', checks.checked);
    runInto(result, () => api.DNS({ name: n, types: types.get(), resolvers: rs, checks: checks.checked }), renderDNS, checks.checked ? 'Resolving and running Cloudflare checks…' : 'Resolving…');
  };
  name.addEventListener('keydown', (e) => { if (e.key === 'Enter') run(); });
  const el = h('div.view',
    viewHead('DNS', 'System vs public vs authoritative answers, Cloudflare proxy detection, HTTPS/ECH records'),
    h('div.cmd-row', h('div.url-bar', name), h('button.primary', { onclick: run }, icon('globe'), 'Resolve')),
    h('div.panel.options.panel-pad', h('div', { style: { display: 'flex', flexDirection: 'column', gap: '10px' } },
      field('Record types', types.el), field('Resolvers', resolvers.el), custom,
      h('label.check', { title: 'Delegation vs the Cloudflare-assigned nameservers (from the active customer\'s pull), lame nameservers, DNSSEC chain (DS at the registrar vs DNSKEY, 1.1.1.1 validation), CAA vs Cloudflare\'s CAs, partial (CNAME) setup' },
        checks, 'Cloudflare checks — delegation, lame NS, DNSSEC, CAA, partial setup'))),
    result);
  return { el, prefill: (p) => { if (p.name) name.value = p.name; if (p.checks) checks.checked = true; if (p.run) mount(result, renderDNS(p.run)); else if (p.name) run(); }, focus: () => name.focus() };
}

// =====================================================================
// 403 / WAF matrix
// =====================================================================
export function matrixView() {
  const url = h('input', { placeholder: 'https://example.com/path', spellcheck: 'false' });
  const ip = h('input', { placeholder: 'Resolve to IP (optional)' });
  const insecure = h('input', { type: 'checkbox' });
  const extra = h('textarea', { rows: 3, placeholder: 'Extra headers, one per line — Name: value' });
  let uas = null;
  const uaBox = h('div');
  const methods = chipToggles(['GET', 'HEAD', 'POST', 'OPTIONS'], ['GET']);
  const versions = chipToggles([{ key: 'auto', label: 'auto' }, { key: '1.1', label: 'HTTP/1.1' }, { key: '2', label: 'HTTP/2' }, { key: '3', label: 'HTTP/3' }], ['auto']);
  const tlsProfiles = chipToggles(TLS_PROFILES.map((p) => ({ key: p.key, label: p.label, title: p.hello })), ['go']);
  const result = h('div');
  let base = {};
  const ready = () => {
    uas = chipToggles(PRESETS.map((p) => ({ key: p.key, label: p.label, title: p.userAgent || '(no User-Agent)' })), ['curl', 'chrome', 'chrome-full', 'googlebot', 'python', 'empty']);
    mount(uaBox, uas.el, h('div.bar', { style: { marginTop: '6px' } },
      h('button.small.ghost', { onclick: () => uas.set(PRESETS.map((p) => p.key)) }, 'all'),
      h('button.small.ghost', { onclick: () => uas.set([]) }, 'none')));
  };
  const run = () => {
    if (!url.value.trim()) return url.focus();
    const hs = extra.value.split('\n').map((l) => l.trim()).filter(Boolean).map((l) => { const i = l.indexOf(':'); return { name: l.slice(0, i).trim(), value: l.slice(i + 1).trim() }; }).filter((x) => x.name);
    const tp = tlsProfiles.get();
    const spec = { base: { ...base, url: url.value.trim(), resolveIp: ip.value.trim(), insecure: insecure.checked, headers: hs, method: '', tlsProfile: '' }, userAgents: uas ? uas.get() : [], methods: methods.get(), httpVersions: versions.get(), tlsProfiles: tp.length ? tp : ['go'] };
    const n = spec.userAgents.length * spec.methods.length * spec.httpVersions.length * spec.tlsProfiles.length;
    runInto(result, () => api.Matrix(spec), renderMatrix, `Running ${n} variants…`);
  };
  url.addEventListener('keydown', (e) => { if (e.key === 'Enter') run(); });
  const el = h('div.view',
    viewHead('403 / WAF matrix', 'Same URL, many clients — find out who gets blocked or challenged, and whether it is the edge or the origin'),
    h('div.cmd-row', h('div.url-bar', url), h('button.primary', { onclick: run }, icon('shield'), 'Run matrix')),
    h('div.panel.options.panel-pad', h('div', { style: { display: 'flex', flexDirection: 'column', gap: '10px' } },
      field('Clients', uaBox),
      h('div.grid2', field('Methods', methods.el), field('HTTP versions', versions.el)),
      h('label.field', { title: TLS_PROFILE_NOTE }, h('span', 'TLS fingerprints (each client is sent with each)'), tlsProfiles.el),
      h('div.grid2', field('Resolve to IP', ip), h('div.field', h('span', 'TLS'), h('label.check', insecure, 'Skip verify'))),
      field('Extra headers', extra),
      h('p.dim', { style: { margin: 0, fontSize: '12px' } }, 'Client presets change headers only. Add a browser TLS fingerprint to also send that browser\'s ClientHello (JA3/JA4) and approximate HTTP/2 settings — e.g. Chrome + browser headers with TLS go and chrome shows whether Bot Management keys on the UA or the fingerprint. ' + TLS_PROFILE_NOTE))),
    result);
  return { el, ready, prefill: (p) => {
    if (p.url) url.value = p.url;
    if (p.base) {
      base = { ...p.base }; ip.value = p.base.resolveIp || ''; insecure.checked = !!p.base.insecure;
      tlsProfiles.set(p.base.tlsProfile && p.base.tlsProfile !== 'go' ? ['go', p.base.tlsProfile] : ['go']);
    }
    if (p.run) mount(result, renderMatrix(p.run));
  }, focus: () => url.focus() };
}

// =====================================================================
// Compare
// =====================================================================
export function compareView() {
  const result = h('div');
  // edge vs origin
  const url = h('input', { placeholder: 'https://www.example.com/path', spellcheck: 'false' });
  const origin = h('input', { placeholder: 'Origin IP e.g. 203.0.113.10' });
  const method = h('select', METHODS.map((m) => h('option', { value: m }, m)));
  const verify = h('input', { type: 'checkbox' });
  let base = {};
  const runEO = () => {
    if (!url.value.trim()) return url.focus();
    if (!origin.value.trim()) return origin.focus();
    runInto(result, () => api.EdgeVsOrigin({ ...base, url: url.value.trim(), method: method.value, resolveIp: '' }, origin.value.trim(), !verify.checked), renderCompare, 'Requesting edge and origin…');
  };
  // custom A/B
  const ca = h('textarea', { rows: 4, placeholder: "curl https://example.com -H 'x-a: 1'" });
  const cb = h('textarea', { rows: 4, placeholder: 'curl https://example.com --resolve example.com:443:203.0.113.10 -k' });
  const runAB = async () => {
    mount(result, loading('Requesting A and B…'));
    try {
      const [a, b] = await Promise.all([api.ParseCurl(ca.value), api.ParseCurl(cb.value)]);
      const run = await api.Compare({ labelA: 'A', labelB: 'B', a: a.spec, b: b.spec });
      mount(result, renderCompare(run));
    } catch (e) { mount(result, errorBox(e)); }
  };
  let mode = 'eo';
  const modeTabs = h('div.tabs');
  const modeBody = h('div');
  const showMode = () => {
    mount(modeTabs,
      h('button.tab' + (mode === 'eo' ? '.active' : ''), { onclick: () => { mode = 'eo'; showMode(); } }, 'Edge vs origin'),
      h('button.tab' + (mode === 'ab' ? '.active' : ''), { onclick: () => { mode = 'ab'; showMode(); } }, 'Custom A / B (curl)'));
    mount(modeBody, mode === 'eo'
      ? h('div.panel-pad', h('div', { style: { display: 'flex', flexDirection: 'column', gap: '10px' } },
        h('div.cmd-row', h('div.url-bar', method, url), h('button.primary', { onclick: runEO }, icon('split'), 'Compare')),
        h('div.grid2', field('Origin IP (request pinned with Host/SNI of the URL)', origin), h('div.field', h('span', 'Origin TLS'), h('label.check', verify, 'Verify origin certificate (off: Origin CA certs are not publicly trusted)')))))
      : h('div.panel-pad', h('div.grid2', field('Request A', ca), field('Request B', cb)), h('div.bar', { style: { marginTop: '10px' } }, h('button.primary', { onclick: runAB }, icon('split'), 'Compare A / B'))));
  };
  showMode();
  url.addEventListener('keydown', (e) => { if (e.key === 'Enter') runEO(); });
  origin.addEventListener('keydown', (e) => { if (e.key === 'Enter') runEO(); });
  const el = h('div.view',
    viewHead('Compare', 'Is it the CDN or the origin? Diff status, headers, body and certificates'),
    h('div.panel', modeTabs, modeBody), result);
  return { el, prefill: (p) => {
    if (p.url) url.value = p.url;
    if (p.base) { base = { ...p.base }; method.value = p.base.method || 'GET'; }
    if (p.run) mount(result, renderCompare(p.run));
    origin.focus();
  }, focus: () => url.focus() };
}

// =====================================================================
// Trace
// =====================================================================
export function traceView() {
  const host = h('input', { placeholder: 'www.example.com (Cloudflare-proxied)', spellcheck: 'false' });
  const ip = h('input', { placeholder: 'Pin edge IP (optional)' });
  const result = h('div');
  const run = () => {
    const hh = hostFromInput(host.value);
    if (!hh) return host.focus();
    runInto(result, () => api.Trace({ host: hh, resolveIp: ip.value.trim() }), renderTrace, 'Fetching /cdn-cgi/trace…');
  };
  host.addEventListener('keydown', (e) => { if (e.key === 'Enter') run(); });
  const el = h('div.view',
    viewHead('Cloudflare trace', '/cdn-cgi/trace — colo, client IP, TLS/HTTP version, WARP & Gateway as Cloudflare sees you'),
    h('div.cmd-row', h('div.url-bar', host), h('div.url-bar', { style: { flex: '0 0 220px' } }, ip), h('button.primary', { onclick: run }, icon('route'), 'Trace')),
    result);
  return { el, prefill: (p) => { if (p.host) host.value = p.host; if (p.resolveIp) ip.value = p.resolveIp; if (p.run) mount(result, renderTrace(p.run)); else if (p.host) run(); }, focus: () => host.focus() };
}

// =====================================================================
// Origin exposure
// =====================================================================
export function exposureView() {
  const host = h('input', { placeholder: 'www.example.com (Cloudflare-fronted)', spellcheck: 'false' });
  const path = h('input', { placeholder: '/', value: '/' });
  const ips = h('textarea', { rows: 4, placeholder: 'Candidate origin IPs, one per line.\nFrom DNS record content, historical DNS, certificate transparency, SPF/MX, or a dev subdomain.' });
  const fromCust = h('button.small', { title: 'Fill from the active customer\'s pulled DNS' }, icon('cloud'), 'From customer DNS');
  const result = h('div');
  const run = () => {
    const hh = hostFromInput(host.value);
    if (!hh) return host.focus();
    const list = ips.value.split('\n').map((x) => x.trim()).filter(Boolean);
    runInto(result, () => api.Exposure({ host: hh, originIps: list, path: path.value.trim() || '/' }), renderExposure, `Testing ${hh} and ${list.length} origin IP(s)…`);
  };
  fromCust.onclick = async () => {
    try {
      const id = await api.ActiveCustomer();
      if (!id) return toast('No active customer — pick one in the sidebar', 'info');
      const snap = await api.CFData(id);
      if (!snap) return toast('No pulled data — open Customers and Pull first', 'info');
      const hh = hostFromInput(host.value);
      const cands = (await api.CFOriginCandidates(id).catch(() => null)) || originCandidates(snap);
      const match = hh ? cands.filter((c) => c.host.toLowerCase() === hh.toLowerCase()) : [];
      const pick = (match.length ? match : cands).flatMap((c) => c.ips);
      if (!pick.length) return toast('No non-Cloudflare origin IPs found in the pulled DNS', 'info');
      ips.value = [...new Set(pick)].join('\n');
      toast(`Loaded ${new Set(pick).size} IP(s)${match.length ? ' for ' + hh : ' from all records'}`, 'ok');
    } catch (e) { toast(String(e.message || e), 'bad'); }
  };
  host.addEventListener('keydown', (e) => { if (e.key === 'Enter') run(); });
  const el = h('div.view',
    viewHead('Origin exposure', 'If a third party learned the origin IP (historical DNS, CT logs, SSRF), could they reach it directly and bypass Cloudflare?'),
    h('div.cmd-row', h('div.url-bar', host), h('button.primary', { onclick: run }, icon('target'), 'Check')),
    h('div.panel.options.panel-pad', h('div', { style: { display: 'flex', flexDirection: 'column', gap: '10px' } },
      h('div.grid2', field('Path', path), h('div.field', h('span', ' '), fromCust)),
      field('Candidate origin IPs', ips),
      h('p.dim', { style: { margin: 0, fontSize: '12px' } }, 'Each IP is probed directly with the real Host and SNI over HTTPS :443 (cert verification off) and plain HTTP :80. "Exposed" means the origin served the site off-Cloudflare — WAF, rate limits and bot management are bypassable. "Reachable on :80" means the IP answers plain HTTP with other content, so it isn\'t locked to Cloudflare. "Unreachable" only means no answer from here on either port. Fix: firewall the origin to Cloudflare IP ranges, enable Authenticated Origin Pulls, or use a Tunnel.'))),
    result);
  return { el, prefill: (p) => { if (p.host) host.value = p.host; if (p.ips) ips.value = p.ips.join('\n'); if (p.run) mount(result, renderExposure(p.run)); else if (p.host && p.send) run(); }, focus: () => host.focus() };
}

// =====================================================================
// Ports (nmap)
// =====================================================================
let NMAP_META = null;
export function portsView() {
  const targets = h('textarea', { rows: 3, placeholder: 'Targets: IPs, hostnames or small CIDRs (one per line or comma separated)\ne.g. 203.0.113.10, origin.example.com, 203.0.113.0/28' });
  const profile = h('select');
  const ports = h('input', { placeholder: 'Explicit ports (overrides profile) e.g. 80,443,8000-8100' });
  const sv = h('input', { type: 'checkbox' });
  const result = h('div');
  const status = h('span.dim');
  let scripts = null;
  const scriptBox = h('div');
  const ready = async () => {
    try {
      NMAP_META = NMAP_META || await api.NmapProfiles();
      clear(profile);
      for (const p of NMAP_META.profiles) profile.appendChild(h('option', { value: p.key }, p.label));
      profile.value = 'common';
      scripts = chipToggles(NMAP_META.scripts, []);
      mount(scriptBox, scripts.el);
    } catch { /* ignore */ }
    try {
      const s = await api.NmapStatus();
      status.textContent = s.installed ? `nmap ${s.version || ''}` : (s.error || 'nmap not found');
      if (!s.installed) status.className = 'err';
    } catch { /* ignore */ }
  };
  const run = () => {
    const list = targets.value.split(/[\n,]/).map((x) => x.trim()).filter(Boolean);
    if (!list.length) return targets.focus();
    const spec = { targets: list, profile: profile.value, ports: ports.value.trim(), serviceVersion: sv.checked, scripts: scripts ? scripts.get() : [] };
    const label = ports.value.trim() ? `ports ${ports.value.trim()}` : profile.value;
    runInto(result, () => api.NmapRun(spec), renderNmap, `Scanning ${list.length} target(s) · ${label}…`);
  };
  const el = h('div.view',
    viewHead('Ports', 'nmap TCP connect scan (no admin). Find services reachable directly — a database, RDP or an origin web port that should sit behind Cloudflare.'),
    h('div.cmd-row', h('div.grow'), status, h('button.primary', { onclick: run }, icon('radar'), 'Scan')),
    h('div.panel.options.panel-pad', h('div', { style: { display: 'flex', flexDirection: 'column', gap: '10px' } },
      field('Targets', targets),
      h('div.grid2', field('Port profile', profile), field('Explicit ports', ports)),
      h('div.grid2', field('Scripts (safe NSE)', scriptBox), h('div.field', h('span', 'Detection'), h('label.check', sv, 'Service / version (-sV)'))),
      h('p.dim', { style: { margin: 0, fontSize: '12px' } }, 'Only scan systems you are authorised to test. Connect scan needs no elevation; a full 65535-port scan is slow.'))),
    result);
  return { el, ready, prefill: (p) => { if (p.targets) targets.value = p.targets.join('\n'); if (p.profile) profile.value = p.profile; if (p.ports) ports.value = p.ports; if (p.run) mount(result, renderNmap(p.run)); else if (p.targets && p.send) run(); }, focus: () => targets.focus() };
}

// =====================================================================
// Customers (engagement context + Cloudflare pull)
// =====================================================================
export function customersView() {
  const listEl = h('div.list');
  const detail = h('div');
  let current = null;
  let lastDiff = null; // {id, diff} from the last pull, shown until another customer is opened

  const refresh = async (selectId) => {
    try {
      const { active, customers } = await api.CustomerList().then((cs) => api.ActiveCustomer().then((a) => ({ active: a, customers: cs })));
      mount(listEl, customers.length ? customers.map((c) => h('div.list-item' + (c.id === (selectId || current) ? '.active' : ''), { onclick: () => open(c.id) },
        h('span.dot.' + (c.id === active ? 'ok' : 'info')),
        h('div.body', h('div.t', c.name, c.id === active ? h('span.chip.cf', { style: { marginLeft: '6px' } }, 'active') : null),
          h('div.sub', c.cfProfile ? 'cf profile: ' + c.cfProfile : 'no cf profile'),
          h('div.meta', c.summary ? h('span', c.summary) : h('span.dim', 'not pulled'), c.lastPull ? h('span', timeAgo(c.lastPull)) : null))))
        : h('div.empty', icon('users'), h('div', 'No customers'), h('p', 'Add a customer, point it at a cf auth profile, and pull their Cloudflare account.')));
      if (selectId) open(selectId);
    } catch (e) { mount(listEl, errorBox(e)); }
  };

  const editor = (c) => {
    const name = h('input', { value: c.name || '', placeholder: 'Customer name' });
    const profile = h('input', { value: c.cfProfile || '', placeholder: 'cf auth profile (cf auth create <name>)', spellcheck: 'false' });
    const account = h('input', { value: c.accountId || '', placeholder: 'Account id (optional)', spellcheck: 'false' });
    const zones = h('textarea', { rows: 3, placeholder: 'Zones to pull, one per line (blank = all zones in the account)' }, (c.zones || []).join('\n'));
    const scope = h('textarea', { rows: 2, placeholder: 'Extra in-scope hosts / IPs (optional)' }, (c.scope || []).join('\n'));
    const edge = h('textarea', { rows: 2, placeholder: 'CIDRs Cloudflare serves for this customer, one per line (BYOIP / Magic Transit / Spectrum)', spellcheck: 'false' }, (c.edgePrefixes || []).join('\n'));
    const notes = h('textarea', { rows: 2, placeholder: 'Notes' }, c.notes || '');
    const pick = h('select', h('option', { value: '' }, 'Pick a cf profile…'));
    api.CFProfiles().then((ps) => { for (const p of ps) pick.appendChild(h('option', { value: p.name }, p.name)); }).catch(() => {});
    pick.onchange = () => { if (pick.value) profile.value = pick.value; };
    modal(c.id ? 'Edit customer' : 'New customer', [
      h('label.field', h('span', 'Name'), name),
      h('div.grid2', h('label.field', h('span', 'cf profile'), profile), h('label.field', h('span', 'from list'), pick)),
      h('label.field', h('span', 'Account id'), account),
      h('div.grid2', h('label.field', h('span', 'Zones'), zones), h('label.field', h('span', 'Extra scope'), scope)),
      h('label.field', { title: 'IPs in these prefixes are treated as Cloudflare edge, not origin: origin candidates, exposure and port-scan verdicts' }, h('span', 'Edge prefixes'), edge),
      h('label.field', h('span', 'Notes'), notes),
      h('p.dim', { style: { margin: 0 } }, 'Rayscope stores no Cloudflare credentials. It calls the cf CLI with this profile; create it once with ', h('span.kbd', 'cf auth create ' + (profile.value || '<name>')), '.'),
    ], [
      { label: 'Cancel', onclick: (close) => close() },
      { label: 'Save', primary: true, onclick: async (close) => {
        const body = { id: c.id, name: name.value.trim(), cfProfile: profile.value.trim(), accountId: account.value.trim(),
          zones: zones.value.split('\n').map((x) => x.trim()).filter(Boolean), scope: scope.value.split('\n').map((x) => x.trim()).filter(Boolean), notes: notes.value.trim(),
          edgePrefixes: edge.value.split('\n').map((x) => x.trim()).filter(Boolean) };
        if (!body.name) return toast('Name is required', 'bad');
        try { const saved = await api.CustomerSave(body); close(); current = saved.id; emit('customers-changed'); refresh(saved.id); }
        catch (e) { toast(String(e.message || e), 'bad'); }
      } },
    ]);
  };

  const open = async (id) => {
    current = id;
    mount(detail, loading());
    try {
      const [c, active, snap] = await Promise.all([api.CustomerGet(id), api.ActiveCustomer(), api.CFData(id).catch(() => null)]);
      const isActive = active === id;
      const dataBox = h('div');
      const renderData = (s) => mount(dataBox, renderCFSnapshot(s));
      renderData(snap);

      const diffBox = h('div');
      if (lastDiff && lastDiff.id === id) mount(diffBox, renderDiff(lastDiff.diff, { compact: true }));
      const full = h('input', { type: 'checkbox', checked: !!store('cust.full') });
      full.onchange = () => store('cust.full', full.checked);
      const pull = async (settings) => {
        const wantFull = settings && full.checked;
        mount(dataBox, loading(wantFull ? 'Pulling the full Cloudflare config via cf (read-only) — rules, certificates, load balancers, Tunnels… this can take a minute.' : 'Pulling Cloudflare account via cf…'));
        try {
          const pr = await api.CFPullWith(id, { settings, full: wantFull });
          lastDiff = pr.diff ? { id, diff: pr.diff } : null;
          if (pr.diff) mount(diffBox, renderDiff(pr.diff, { compact: true }));
          renderData(pr.snapshot);
          toast('Pulled ' + pr.customer.summary, 'ok');
          emit('customers-changed');
          refresh(id);
        } catch (e) { mount(dataBox, errorBox(e)); }
      };
      // Server-side candidates also skip the customer's own edge prefixes.
      const cands = snap ? ((await api.CFOriginCandidates(id).catch(() => null)) || originCandidates(snap)) : [];

      mount(detail,
        h('div.panel.panel-pad',
          h('div.bar',
            h('div.grow', h('h2', { style: { margin: 0, fontSize: '16px' } }, c.name),
              h('div.muted', c.cfProfile ? 'cf profile: ' + c.cfProfile + (c.accountId ? ' · account ' + c.accountId : '') : 'no cf profile set')),
            isActive ? h('span.chip.cf', 'active') : h('button', { onclick: async () => { await api.SetActiveCustomer(id); emit('active-customer', id); emit('customers-changed'); open(id); } }, 'Make active'),
            h('button', { onclick: () => editor(c) }, icon('edit'), 'Edit'),
            h('button.danger', { onclick: async () => { if (confirm(`Delete customer "${c.name}"? History keeps its tag.`)) { await api.CustomerDelete(id); current = null; mount(detail); emit('customers-changed'); refresh(); } } }, icon('trash'))),
          c.notes ? h('p.muted', { style: { marginBottom: 0 } }, c.notes) : null,
          c.edgePrefixes?.length ? h('div.dim', { style: { marginTop: '6px', fontSize: '12px' } }, 'Edge prefixes (treated as Cloudflare): ', h('span.mono', c.edgePrefixes.join(', '))) : null,
          h('div.bar.wrap', { style: { marginTop: '10px' } },
            h('button.primary', { onclick: () => pull(true) }, icon('cloud'), 'Pull Cloudflare account'),
            h('label.check', { title: 'Also read rules, page rules, Workers routes, load balancers, Tunnels, certificates, custom hostnames, DNSSEC and bot management (slower)' }, full, 'Full config'),
            h('button', { onclick: () => pull(false) }, 'Quick pull (no settings)'),
            snap ? h('button', { onclick: () => go('audit', { customer: id }) }, icon('check'), 'Config audit') : null,
            cands.length ? h('button', { onclick: () => go('expose', { host: cands[0].host, ips: cands.flatMap((x) => x.ips) }) }, icon('target'), 'Test origin exposure') : null,
            cands.length ? h('button', { onclick: () => go('ports', { targets: [...new Set(cands.flatMap((x) => x.ips))] }) }, icon('radar'), 'Scan origin IPs') : null)),
        h('div', { style: { marginTop: '10px' } }, diffBox),
        cands.length ? h('div.panel', { style: { marginTop: '10px' } },
          h('div.panel-pad', h('div.section-title', `Origin IPs visible in DNS · ${cands.length} host(s)`),
            h('p.dim', { style: { margin: 0, fontSize: '12px' } }, 'A/AAAA records whose content is not a Cloudflare IP. For proxied (orange-cloud) records the public only sees Cloudflare, but the record content — and historical DNS — reveals the origin.')),
          h('div.table-wrap', h('table', h('thead', h('tr', h('th', 'Host'), h('th', 'Origin IPs'), h('th', ''), h('th', ''))),
            h('tbody', cands.map((cd) => h('tr',
              h('td.mono', cd.host), h('td.mono.hval', cd.ips.join(', ')),
              h('td', cd.proxied ? h('span.chip.cf', 'proxied') : h('span.chip', 'DNS only')),
              h('td', h('button.small.ghost', { title: 'Test exposure', onclick: () => go('expose', { host: cd.host, ips: cd.ips, send: true }) }, icon('target')),
                h('button.small.ghost', { title: 'Scan ports', onclick: () => go('ports', { targets: cd.ips }) }, icon('radar'))))))))) : null,
        h('div', { style: { marginTop: '10px' } }, dataBox));
    } catch (e) { mount(detail, errorBox(e)); }
  };

  const el = h('div.view',
    h('div.view-head', h('h1', 'Customers'), h('p', 'Link a session to a customer: pull their Cloudflare account, test the edge, and check the origin from the outside.'), h('span.grow'),
      h('button', { onclick: () => editor({}) }, icon('plus'), 'New customer')),
    h('div.split', h('div.panel', listEl), detail));
  return { el, onShow: () => refresh(), open };
}

// =====================================================================
// Ray ID lookup (customer's Cloudflare logs / analytics via cf)
// =====================================================================
const RAY_HOURS = [[1, 'last hour'], [6, 'last 6 hours'], [24, 'last 24 hours'], [72, 'last 3 days'], [168, 'last 7 days'], [720, 'last 30 days']];
export function rayView() {
  const customer = h('select', { 'aria-label': 'Customer' });
  const zone = h('input', { placeholder: 'Zone or hostname (blank = the customer\'s only zone / whole account)', spellcheck: 'false', list: 'ray-zones' });
  const zones = h('datalist#ray-zones');
  const ray = h('textarea.ray-ids', { rows: 1, placeholder: 'Ray ID, e.g. 8f1a2b3c4d5e6f70-LHR — or up to 25, one per line or comma-separated', spellcheck: 'false', 'aria-label': 'Ray IDs', title: 'Enter looks up · Shift+Enter adds a line · pasting several IDs works too',
    oninput: () => { ray.rows = Math.min(8, Math.max(1, ray.value.split('\n').length)); } });
  const hours = h('select', { 'aria-label': 'Search window' }, RAY_HOURS.map(([n, l]) => h('option', { value: String(n) }, l)));
  hours.value = '168';
  const changes = h('select', { 'aria-label': 'Recent changes window' }, CHANGE_WINDOWS.map(([n, l]) => h('option', { value: String(n) }, l)));
  changes.value = '24';
  const simulate = h('input', { type: 'checkbox' });
  const result = h('div');
  const status = h('span.dim');

  const loadZones = async () => {
    clear(zones);
    if (!customer.value) return;
    try {
      const snap = await api.CFData(customer.value);
      for (const z of snap?.zones || []) zones.appendChild(h('option', { value: z.name }));
    } catch { /* ignore */ }
  };
  const loadCustomers = async (pick) => {
    try {
      const [cs, active] = await Promise.all([api.CustomerList(), api.ActiveCustomer()]);
      mount(customer, cs.length ? cs.map((c) => h('option', { value: c.id }, c.name + (c.cfProfile ? '' : ' (no cf profile)'))) : h('option', { value: '' }, 'No customers — add one first'));
      customer.value = pick || active || (cs[0] && cs[0].id) || '';
      loadZones();
    } catch (e) { toast(String(e.message || e), 'bad'); }
  };
  let loaded = Promise.resolve();
  const ready = async () => {
    loaded = loadCustomers();
    try {
      const s = await api.CFStatus();
      status.textContent = s.installed ? `cf ${s.version || ''}` : (s.error || 'cf CLI not found');
      if (!s.installed) status.className = 'err';
    } catch { /* ignore */ }
  };
  customer.onchange = loadZones;
  on('active-customer', (id) => { if (id) { customer.value = id; loadZones(); } });
  on('customers-changed', () => loadCustomers(customer.value));

  // Cloudflare analytics trails live traffic by ~30–90 s, so a fresh Ray ID
  // is "not found" at first. Keep looking for a while; each retry replaces
  // the previous "not found" history entry so only the final result stays.
  const RETRY_EVERY = 15;
  const MAX_TRIES = 9; // ~2 minutes
  const FRESH_AGE = 45;
  let timer = null;
  let gen = 0;
  const stop = () => { if (timer) clearInterval(timer); timer = null; };

  const waitThen = (secs, why, fn, myGen) => {
    stop();
    let left = secs;
    const msg = h('p');
    const paint = () => { msg.textContent = `${why} Looking again in ${left}s.`; };
    paint();
    const box = h('div.banner.info', icon('clock'), h('div', h('h3', 'Waiting for Cloudflare analytics'), msg,
      h('div.bar', { style: { marginTop: '8px' } },
        h('button.small', { onclick: () => { stop(); fn(); } }, 'Look now'),
        h('button.small.ghost', { onclick: () => { stop(); box.remove(); } }, 'Stop'))));
    result.prepend(box);
    timer = setInterval(() => {
      if (myGen !== gen) return stop();
      left -= 1;
      if (left <= 0) { stop(); fn(); } else paint();
    }, 1000);
  };

  const lookup = async (myGen, attempt, prevId) => {
    const id = ray.value.trim();
    const zv = hostFromInput(zone.value);
    mount(result, loading(`Looking up ${id}${zv ? ' in ' + zv : ''} — analytics, logs, security events and rules via cf…${attempt > 1 ? ` (attempt ${attempt} of ${MAX_TRIES})` : ''}`));
    let out;
    try {
      out = await api.CFRayLookup(customer.value, { rayId: id, zone: zv, hours: Number(hours.value), simulate: simulate.checked, changesBeforeHours: Number(changes.value) });
    } catch (e) {
      if (myGen === gen) mount(result, errorBox(e));
      return;
    }
    if (myGen !== gen) return; // a newer lookup replaced this one
    if (prevId && out.historyId && out.historyId !== prevId) api.HistoryDelete(prevId).catch(() => {});
    mount(result, renderRay({ ...out, customer: customer.value }));
    if (out.result?.verdict?.outcome === 'not_found' && attempt < MAX_TRIES) {
      waitThen(RETRY_EVERY, `Not in analytics yet (attempt ${attempt} of ${MAX_TRIES}) — it usually trails live traffic by 30–90 seconds.`,
        () => lookup(myGen, attempt + 1, out.historyId), myGen);
    }
  };

  // opts.at: when the request was made (ms), to wait out the analytics lag first.
  const run = (opts) => {
    const id = ray.value.trim();
    if (!id) return ray.focus();
    if (!customer.value) return toast('Pick a customer (Customers → New customer, with a cf profile)', 'info');
    stop();
    const myGen = ++gen;
    const ids = extractRayIds(id);
    if (ids.length > 1) return lookupBatch(myGen, ids);
    const age = opts && opts.at ? (Date.now() - opts.at) / 1000 : Infinity;
    if (age < FRESH_AGE) {
      clear(result);
      waitThen(Math.ceil(FRESH_AGE - age), 'This request was made seconds ago, and Cloudflare analytics trails live traffic by 30–90 seconds.', () => lookup(myGen, 1), myGen);
    } else {
      lookup(myGen, 1);
    }
  };
  // Several IDs: one batch call (three at a time server-side), then a summary table.
  const lookupBatch = async (myGen, ids) => {
    mount(result, loading(`Looking up ${ids.length} Ray IDs (three at a time) — analytics, logs and rules via cf…`));
    try {
      const out = await api.CFRayBatch(customer.value, { zone: hostFromInput(zone.value), hours: Number(hours.value) }, ids);
      if (myGen === gen) showRayBatch(result, out, customer.value, renderRay);
    } catch (e) { if (myGen === gen) mount(result, errorBox(e)); }
  };
  const recentChanges = () => {
    if (!customer.value) return toast('Pick a customer first', 'info');
    stop();
    const myGen = ++gen;
    const hrs = Math.max(Number(changes.value), 24);
    const zv = hostFromInput(zone.value);
    mount(result, loading(`Reading the account audit log for the last ${hrs} hours${zv ? ' for ' + zv : ''}…`));
    api.CFChanges(customer.value, zv, hrs).then((out) => { if (myGen === gen) mount(result, renderChangesRun(out)); },
      (e) => { if (myGen === gen) mount(result, errorBox(e)); });
  };
  for (const x of [ray, zone]) x.addEventListener('keydown', (e) => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); run(); } });

  const el = h('div.view',
    viewHead('Ray ID lookup', 'What happened to one request: was it blocked, challenged or rate limited, by which rule — or did the origin fail? Reads the customer\'s Cloudflare analytics and logs through the cf CLI (read-only).'),
    h('div.cmd-row', h('div.url-bar', ray), status, h('button.primary', { onclick: () => run() }, icon('search'), 'Look up')),
    h('div.panel.options.panel-pad', h('div', { style: { display: 'flex', flexDirection: 'column', gap: '10px' } },
      h('div.grid2', field('Customer', customer), field('Zone', zone)),
      h('div.grid2', field('Search window (analytics)', hours), field('Recent changes (account audit log, around the request)', changes)),
      h('label.bar', { title: 'Uses Cloudflare\'s request tracer: a simulation against the zone\'s current rules; nothing reaches the origin' }, simulate,
        h('span', 'When no log names the rule, simulate the request through the zone\'s current rules (request tracer)')),
      h('p.dim', { style: { margin: 0, fontSize: '12px' } }, 'HTTP analytics works on every plan (status, action, path, user agent; more fields on higher plans). Logpull (Enterprise) and Log Explorer (add-on) add the client IP and the exact rule. Without them, the zone\'s rules with the same action are listed as candidates. Analytics trails live traffic by 30–90 seconds; a fresh Ray ID is retried automatically for about two minutes.'),
      h('div.bar.wrap',
        h('button.small', { onclick: recentChanges, title: 'Account audit log for the zone (or whole account), no Ray ID needed' }, icon('clock'), 'Recent changes only'),
        h('button.small', { onclick: () => { stop(); ++gen; mount(result, h('div.result', simulatePanel(null, customer.value))); }, title: 'Simulate any URL through the zone\'s current rules' }, icon('play'), 'Simulate a request')))),
    zones,
    result);
  return {
    el, ready,
    prefill: (p) => {
      if (p.zone) zone.value = p.zone;
      if (p.ray) ray.value = p.ray;
      if (p.run) mount(result, renderRay({ ...p.run, customer: p.customer }));
      loaded.then(() => {
        if (p.customer && [...customer.options].some((o) => o.value === p.customer)) { customer.value = p.customer; loadZones(); }
        if (!p.run && p.ray && p.send) run({ at: p.at });
      });
    },
    focus: () => ray.focus(),
  };
}

// =====================================================================
// Suites
// =====================================================================
const SUITE_TEMPLATE = {
  name: 'My site checks',
  description: 'Edge regression checks',
  defaults: { baseUrl: 'https://www.example.com', followRedirects: false },
  tests: [
    { name: 'Home served by Cloudflare', request: { url: '/' }, expect: { status: [200], cdn: 'Cloudflare', headers: [{ name: 'cf-ray' }], tlsMinVersion: '1.2' } },
    { name: 'HTTP redirects to HTTPS', request: { url: 'http://www.example.com/' }, expect: { status: [301, 308], location: 'https://' } },
    { name: 'Static asset cached', request: { url: '/favicon.ico' }, expect: { status: [200], cacheStatus: 'HIT' } },
    { name: 'Admin blocked for bots', request: { url: '/wp-admin/', headers: [{ name: 'User-Agent', value: 'python-requests/2.32.3' }] }, expect: { blocked: true } },
  ],
};

export function suitesView() {
  const listEl = h('div.list');
  const detail = h('div');
  let current = null;
  const refresh = async (selectId) => {
    try {
      const suites = await api.SuiteList();
      mount(listEl, suites.length ? suites.map((s) => h('div.list-item' + (s.id === (selectId || current) ? '.active' : ''), { onclick: () => open(s.id) },
        h('div.body', h('div.t', s.name), h('div.sub', s.description || s.id),
          h('div.meta', h('span', `${s.tests} test${s.tests === 1 ? '' : 's'}`), s.createdBy ? h('span.tag' + (s.createdBy === 'claude' ? '.claude' : ''), s.createdBy) : null, s.updatedAt ? h('span', timeAgo(s.updatedAt)) : null))))
        : h('div.empty', icon('flask'), h('div', 'No suites yet'), h('p', 'Create one here, use "Save as test" on a request, or ask Claude Code to build one via MCP.')));
      if (selectId) open(selectId);
    } catch (e) { mount(listEl, errorBox(e)); }
  };
  const editor = (suite) => {
    const ta = h('textarea', { rows: 24 }, JSON.stringify(suite, null, 2));
    modal(suite.id ? `Edit suite — ${suite.name}` : 'New suite', [
      ta,
      h('details', h('summary.muted', 'Assertion reference'), h('pre.mono.dim', { style: { whiteSpace: 'pre-wrap' } },
        'expect: status[], statusNot[], headers[{name, equals|contains|matches|absent}], bodyContains[], bodyNotContains[], bodyMatches,\n' +
        '        cdn, cacheStatus, blocked (bool), blockKind, proto, finalUrl, location, maxTotalMs, maxTtfbMs,\n' +
        '        tlsMinVersion ("1.2"), certMinDays, remoteCloudflare (bool)\n' +
        '        maxOriginMs, maxEdgeMs (Cloudflare Server-Timing cfOrigin / cfEdge; fail if absent)\n' +
        '        mitigated (cf-mitigated contains), colo ["LHR","MAN"], rayPresent (bool)\n' +
        'request: url, method, headers[{name,value}], body, resolveIp, sni, httpVersion, followRedirects, insecure, timeoutMs\n' +
        'defaults: baseUrl (tests may use "/path"), headers, resolveIp, httpVersion, insecure, followRedirects, timeoutMs\n' +
        'skip: true to skip a test')),
    ], [
      { label: 'Cancel', onclick: (c) => c() },
      { label: 'Save', primary: true, onclick: async (c) => {
        let s;
        try { s = JSON.parse(ta.value); } catch (e) { toast('Invalid JSON: ' + e.message, 'bad'); return; }
        try { const saved = await api.SuiteSave(s); c(); toast('Suite saved', 'ok'); current = saved.id; refresh(saved.id); } catch (e) { toast(String(e.message || e), 'bad'); }
      } },
    ]);
  };
  const open = async (id) => {
    current = id;
    [...listEl.children].forEach((x) => x.classList?.remove('active'));
    mount(detail, loading());
    try {
      const s = await api.SuiteGet(id);
      const runBox = h('div');
      const runIt = () => runInto(runBox, () => api.SuiteRun(id), renderSuiteRun, `Running ${s.tests.length} tests…`);
      const expSummary = (e) => {
        const parts = [];
        if (e.status?.length) parts.push('status ' + e.status.join('|'));
        if (e.cdn) parts.push('cdn ' + e.cdn);
        if (e.blocked != null) parts.push(e.blocked ? 'blocked' : 'not blocked');
        if (e.cacheStatus) parts.push('cache ' + e.cacheStatus);
        if (e.headers?.length) parts.push(e.headers.length + ' header check(s)');
        if (e.bodyContains?.length) parts.push('body contains');
        if (e.location) parts.push('location');
        if (e.tlsMinVersion) parts.push('TLS ≥ ' + e.tlsMinVersion);
        if (e.maxTotalMs) parts.push('≤ ' + e.maxTotalMs + 'ms');
        return parts.join(' · ') || 'request completes';
      };
      mount(detail,
        h('div.panel.panel-pad',
          h('div.bar', h('div.grow', h('h2', { style: { margin: 0, fontSize: '16px' } }, s.name), h('div.muted', s.description || '')),
            s.createdBy ? h('span.tag' + (s.createdBy === 'claude' ? '.claude' : ''), 'by ' + s.createdBy) : null,
            h('button.primary', { onclick: runIt }, icon('play'), 'Run'),
            h('button', { onclick: () => editor(s) }, icon('edit'), 'Edit'),
            h('button.danger', { onclick: async () => { if (confirm(`Delete suite "${s.name}"?`)) { await api.SuiteDelete(id); current = null; mount(detail); refresh(); } } }, icon('trash'))),
          s.defaults && (s.defaults.baseUrl || s.defaults.resolveIp) ? h('div.chips', { style: { marginTop: '8px' } },
            s.defaults.baseUrl ? h('span.chip', 'base ' + s.defaults.baseUrl) : null, s.defaults.resolveIp ? h('span.chip.cf', 'pinned ' + s.defaults.resolveIp) : null) : null),
        h('div.panel', { style: { marginTop: '10px' } }, h('table', h('thead', h('tr', h('th', 'Test'), h('th', 'Request'), h('th', 'Expect'), h('th', ''))),
          h('tbody', s.tests.map((t) => h('tr',
            h('td', h('b', t.name), t.skip ? h('span.chip', { style: { marginLeft: '6px' } }, 'skip') : null),
            h('td.mono', (t.request.method || 'GET') + ' ' + t.request.url),
            h('td.muted', expSummary(t.expect || {})),
            h('td', h('button.small.ghost', { title: 'Open in Request view', onclick: () => {
              const sp = { ...t.request };
              if (s.defaults?.baseUrl && sp.url?.startsWith('/')) sp.url = s.defaults.baseUrl.replace(/\/$/, '') + sp.url;
              go('request', { spec: sp });
            } }, icon('external')))))))),
        runBox);
    } catch (e) { mount(detail, errorBox(e)); }
  };
  const el = h('div.view',
    h('div.view-head', h('h1', 'Test suites'), h('p', 'Saved requests + assertions. Shared with the CLI and Claude Code.'), h('span.grow'),
      h('button', { onclick: () => editor(SUITE_TEMPLATE) }, icon('plus'), 'New suite')),
    h('div.split', h('div.panel', listEl), detail));
  return { el, onShow: () => refresh() };
}

// =====================================================================
// History
// =====================================================================
const KIND_LABEL = { request: 'HTTP', tls: 'TLS', dns: 'DNS', matrix: '403', compare: 'Diff', trace: 'Trace', suite: 'Suite', cf: 'CF', ray: 'Ray', raybatch: 'Ray batch', cfchanges: 'Changes', cftrace: 'Simulation', exposure: 'Exposure', nmap: 'Ports', audit: 'Audit', cfdiff: 'CF changes' };
const KIND_VIEW = { request: 'request', tls: 'tls', dns: 'dns', matrix: 'matrix', compare: 'compare', trace: 'trace', exposure: 'expose', nmap: 'ports', ray: 'ray', audit: 'audit', cfdiff: 'audit' };
KIND_LABEL.cache = 'Cache';
KIND_VIEW.cache = 'cache';
KIND_LABEL.diagnose = 'Diagnose';
KIND_VIEW.diagnose = 'diagnose';
Object.assign(KIND_LABEL, { har: 'HAR', report: 'Report' });
Object.assign(KIND_VIEW, { har: 'har' });
KIND_LABEL.takeover = 'Takeover';
KIND_VIEW.takeover = 'takeover';

export function sourceTag(src) {
  return h('span.tag' + (src === 'mcp' ? '.claude' : ''), src === 'mcp' ? 'Claude' : src || 'app');
}

export function historyView() {
  const kind = h('select', h('option', { value: '' }, 'All kinds'), Object.entries(KIND_LABEL).map(([k, v]) => h('option', { value: k }, v)));
  const source = h('select', h('option', { value: '' }, 'All sources'), h('option', { value: 'app' }, 'App'), h('option', { value: 'cli' }, 'CLI'), h('option', { value: 'mcp' }, 'Claude (MCP)'));
  const customer = h('select', h('option', { value: '' }, 'All customers'), h('option', { value: '-' }, 'No customer'));
  api.CustomerList().then((cs) => { for (const c of cs) customer.appendChild(h('option', { value: c.id }, c.name)); }).catch(() => {});
  const q = h('input', { placeholder: 'Search title, summary, notes…' });
  const listEl = h('div.list');
  const detail = h('div');
  let current = null;
  let lastTop = null;
  // Multi-select for "Export report".
  const picked = new Set();
  const exportBtn = h('button.small', { title: 'Build a customer-facing report from the ticked runs (or a customer and time range)', onclick: () => openReportDialog({ ids: [...picked], customer: customer.value }) });
  const syncExport = () => mount(exportBtn, icon('save'), picked.size ? `Export report (${picked.size})` : 'Export report');
  syncExport();
  const pick = (id) => h('input.pick', { type: 'checkbox', checked: picked.has(id), title: 'Select for report', 'aria-label': 'Select for report',
    onclick: (ev) => { ev.stopPropagation(); if (ev.target.checked) picked.add(id); else picked.delete(id); syncExport(); } });
  const refresh = async (force) => {
    try {
      let es = await api.HistoryList({ limit: 300, kind: kind.value, query: q.value, customer: customer.value });
      if (source.value) es = es.filter((e) => e.source === source.value);
      const top = es[0] && es[0].id + es.length;
      if (!force && top === lastTop) return;
      lastTop = top;
      mount(listEl, es.length ? es.map((e) => h('div.list-item' + (e.id === current ? '.active' : ''), { onclick: () => open(e.id) },
        pick(e.id), h('span.dot.' + (e.status || 'info')),
        h('div.body', h('div.t', e.title), h('div.sub', e.summary),
          h('div.meta', h('span.tag', KIND_LABEL[e.kind] || e.kind), sourceTag(e.source), h('span', timeAgo(e.createdAt)),
            e.notes?.length ? h('span.chip.cf', '✎ ' + e.notes.length) : null))))
        : h('div.empty', icon('clock'), h('div', 'No history')));
    } catch (e) { mount(listEl, errorBox(e)); }
  };
  const open = async (id) => {
    current = id;
    [...listEl.children].forEach((x) => x.classList?.toggle('active', false));
    mount(detail, loading());
    try {
      const e = await api.HistoryGet(id);
      const data = typeof e.data === 'string' ? JSON.parse(atob(e.data)) : e.data;
      const noteIn = h('textarea', { rows: 2, placeholder: 'Add a note (visible to Claude via get_history / list_history)…' });
      const reopen = () => {
        const v = KIND_VIEW[e.kind];
        if (e.kind === 'request') go('request', { spec: data.spec, run: { result: data, historyId: e.id } });
        else if (e.kind === 'matrix') go('matrix', { url: data.spec?.base?.url, base: data.spec?.base, run: { result: data } });
        else if (e.kind === 'compare') go('compare', { url: data.spec?.a?.url, base: data.spec?.a, run: { result: data } });
        else if (e.kind === 'tls') go('tls', { host: data.host, run: { result: data } });
        else if (e.kind === 'dns') go('dns', { name: data.name, run: { result: data } });
        else if (e.kind === 'takeover') go('takeover', { run: { result: data } });
        else if (e.kind === 'trace') go('trace', { host: data.spec?.host, run: { result: data } });
        else if (e.kind === 'exposure') go('expose', { host: data.host, run: { result: data } });
        else if (e.kind === 'nmap') go('ports', { run: { result: data } });
        else if (e.kind === 'cache') go('cache', { url: data.url, resolveIp: data.spec?.resolveIp, run: { result: data, historyId: e.id } });
        else if (e.kind === 'diagnose') go('diagnose', { host: data.host, path: data.path, run: { result: data, historyId: e.id } });
        else if (e.kind === 'ray') go('ray', { ray: data.rayId, zone: data.zone?.name || data.zone?.id, customer: e.customer, run: { result: data } });
        else if (e.kind === 'audit' || e.kind === 'cfdiff') go('audit', { customer: e.customer || data.customer });
        else if (e.kind === 'har') go('har', { run: { result: data, historyId: e.id } });
        else if (v) go(v, {});
      };
      mount(detail,
        h('div.panel.panel-pad',
          h('div.bar', h('div.grow', h('h2', { style: { margin: 0, fontSize: '15px', wordBreak: 'break-all' } }, e.title),
            h('div.muted', e.summary), h('div.dim', { style: { fontSize: '12px' } }, `${new Date(e.createdAt).toLocaleString()} · ${e.id}`)),
            sourceTag(e.source),
            KIND_VIEW[e.kind] ? h('button', { onclick: reopen }, icon('external'), 'Open in tool') : null,
            h('button.danger', { title: 'Delete', onclick: async () => { await api.HistoryDelete(id); current = null; mount(detail); refresh(true); } }, icon('trash'))),
          h('div.notes', { style: { marginTop: '10px' } },
            (e.notes || []).map((n) => h('div.note-item' + (n.author === 'claude' ? '.claude' : ''),
              h('div.who', (n.author === 'claude' ? 'Claude' : n.author) + ' · ' + timeAgo(n.createdAt)), h('div.txt', n.text))),
            h('div.bar', noteIn, h('button', { onclick: async () => {
              if (!noteIn.value.trim()) return;
              await api.HistoryAnnotate(id, noteIn.value.trim());
              open(id);
              refresh(true);
            } }, 'Add note')))),
        renderEntryData(e.kind, data));
    } catch (err) { mount(detail, errorBox(err)); }
  };
  for (const x of [kind, source, customer]) x.onchange = () => refresh(true);
  let t;
  q.oninput = () => { clearTimeout(t); t = setTimeout(() => refresh(true), 200); };
  const el = h('div.view',
    h('div.view-head', h('h1', 'History'), h('p', 'Every run from the app, CLI and Claude Code'), h('span.grow'),
      h('button.danger.small', { onclick: async () => { if (confirm('Delete all history?')) { await api.HistoryClear(); current = null; mount(detail); refresh(true); } } }, icon('trash'), 'Clear all')),
    h('div.bar', { style: { marginBottom: '10px' } }, kind, source, customer, h('div.grow', q), exportBtn),
    h('div.split', h('div.panel', listEl), detail));
  return { el, onShow: () => refresh(true), open, poll: () => refresh(false) };
}

// =====================================================================
// Agent access (Claude Code)
// =====================================================================
const TOOLS = [
  ['http_request', 'Request with full header/CDN/block/TLS/timing analysis'],
  ['run_curl', 'Parse & run a curl command'],
  ['waf_matrix', '403/WAF matrix across clients'],
  ['compare_edge_origin', 'Edge vs direct-to-origin diff'],
  ['tls_inspect', 'Handshake, chain, version/cipher scans'],
  ['dns_lookup', 'System / public / authoritative DNS'],
  ['dns_lookup checks · dns_takeover_check', 'Delegation, DNSSEC, CAA, partial setup; dangling CNAMEs'],
  ['cf_trace', '/cdn-cgi/trace'],
  ['cache_check', 'Why is (or isn\'t) it cached — progression, bypass causes, edge TTL'],
  ['list_history · get_history', 'Read your runs from this app'],
  ['annotate_history', 'Leave review notes on a run'],
  ['list_suites · get_suite', 'Read test suites'],
  ['save_suite · add_test', 'Author tests'],
  ['run_suite', 'Execute a suite, get pass/fail per assertion'],
  ['list_customers · set_active_customer', 'Pick the customer that tags runs'],
  ['cf_pull · cf_data · cf_get', 'Read a customer\'s Cloudflare account (read-only)'],
  ['cf_ray', 'Ray ID → blocked / challenged / origin error, and by which rule'],
  ['cf_ray_batch', 'Up to 25 Ray IDs → one summary row each'],
  ['cf_changes', 'What changed recently (account audit log)'],
  ['cf_request_trace', 'Simulate a request through the zone\'s current rules'],
  ['cf_audit · cf_diff', 'Audit the pulled config; what changed between pulls'],
  ['origin_exposure', 'Can the origin be reached directly, bypassing Cloudflare?'],
  ['port_scan', 'nmap TCP connect scan of in-scope hosts'],
  ['diagnose_origin', 'Why 52x? Origin checks + SSL/TLS mode prediction'],
  ['har_import · build_report', 'Analyse a customer HAR (secrets redacted); write up a customer report'],
];

export function agentView() {
  const box = h('div');
  const recent = h('div');
  const load = async () => {
    try {
      const info = await api.Info();
      const cliCmd = `"${info.cliPath}"`;
      mount(box,
        h('div.agent-hero',
          h('div.panel.panel-pad',
            h('div.section-title', '1 · Register the MCP server with Claude Code (once)'),
            h('div.codebox', h('pre.mono', info.mcpCommand), copyBtn(info.mcpCommand)),
            info.cliFound ? null : h('p.err', `rayscope-cli not found at ${info.cliPath}. Build it with build.ps1 — it sits next to the app.`),
            h('p.muted', { style: { marginBottom: 0 } }, 'Then in any Claude Code session: ', h('span.kbd', '/mcp'), ' shows "rayscope". Ask things like "why does https://example.com 403 for curl?", "review my last 5 runs", or "write a suite that checks our edge redirects".')),
          h('div.panel.panel-pad',
            h('div.section-title', '2 · Or let Claude use the CLI directly (JSON output)'),
            h('div.codebox', h('pre.mono', [
              `${cliCmd} request https://example.com --json`,
              `${cliCmd} matrix https://example.com --uas all --json`,
              `${cliCmd} compare https://example.com --origin 203.0.113.10 --json`,
              `${cliCmd} tls example.com --scan --json`,
              `${cliCmd} history list --json`,
              `${cliCmd} suite run my-site-checks --json   # exit code 3 on failures`,
            ].join('\n')), copyBtn(() => box.querySelectorAll('pre')[1].textContent))),
          h('div.panel.panel-pad',
            h('div.section-title', 'MCP tools exposed'),
            h('div.tool-list', TOOLS.map(([n, d]) => h('div.item', h('b', n), h('div', d))))),
          h('div.panel.panel-pad',
            h('div.section-title', 'Shared data'),
            h('div.kv', h('div', 'Data directory'), h('div', info.dataDir), h('div', 'CLI'), h('div', info.cliPath), h('div', 'Version'), h('div', info.version)),
            h('p.dim', { style: { marginBottom: 0 } }, 'History and suites are plain JSON files there. Set RAYSCOPE_HOME to relocate. Runs started by Claude are tagged "Claude" in History and announced with a toast.')),
          securityPanel(),
        ));
    } catch (e) { mount(box, errorBox(e)); }
    try {
      const es = (await api.HistoryList({ limit: 200 })).filter((e) => e.source === 'mcp').slice(0, 12);
      mount(recent, h('div.panel', h('div.panel-pad', h('div.section-title', 'Recent Claude activity')),
        es.length ? h('div.list', { style: { maxHeight: 'none' } }, es.map((e) => h('div.list-item', { onclick: () => go('history', { open: e.id }) },
          h('span.dot.' + (e.status || 'info')), h('div.body', h('div.t', e.title), h('div.sub', e.summary), h('div.meta', h('span', timeAgo(e.createdAt)), e.notes?.length ? h('span.chip.cf', '✎ ' + e.notes.length) : null)))))
          : h('div.empty', 'Nothing yet — Claude\'s runs will appear here.')));
    } catch { /* ignore */ }
  };
  const el = h('div.view', viewHead('Claude Code access', 'Let an agent run tests, read your history and leave review notes'), box, h('div', { style: { marginTop: '12px' } }, recent));
  return { el, onShow: load };
}

export { on, statusTag };
