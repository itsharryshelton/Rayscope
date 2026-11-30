import { h, icon, mount, api, toast, on, emit, store, go } from './core.js';
import { requestView, tlsView, dnsView, matrixView, compareView, traceView, suitesView, historyView, agentView, exposureView, portsView, customersView, rayView, loadPresets } from './views.js';
import { cacheView } from './view_cache.js';
import { diagnoseView } from './view_diagnose.js';
import { auditView } from './view_audit.js';
import { harView } from './view_har.js';
import { takeoverView } from './view_dnschecks.js';

const NAV = [
  { group: 'Customer' },
  { key: 'customers', label: 'Customers', icon: 'users', make: customersView },
  { key: 'ray', label: 'Ray ID lookup', icon: 'search', make: rayView },
  { key: 'audit', label: 'Config audit', icon: 'check', make: auditView },
  { group: 'Probe' },
  { key: 'request', label: 'Request', icon: 'send', make: requestView },
  { key: 'matrix', label: '403 / WAF matrix', icon: 'shield', make: matrixView },
  { key: 'compare', label: 'Edge vs origin', icon: 'split', make: compareView },
  { key: 'cache', label: 'Cache', icon: 'cloud', make: cacheView },
  { key: 'expose', label: 'Origin exposure', icon: 'target', make: exposureView },
  { key: 'diagnose', label: 'Origin diagnosis', icon: 'alert', make: diagnoseView },
  { key: 'ports', label: 'Ports', icon: 'radar', make: portsView },
  { key: 'tls', label: 'TLS / SSL', icon: 'lock', make: tlsView },
  { key: 'dns', label: 'DNS', icon: 'globe', make: dnsView },
  { key: 'takeover', label: 'Subdomain takeover', icon: 'alert', make: takeoverView },
  { key: 'trace', label: 'CF trace', icon: 'route', make: traceView },
  { group: 'Review' },
  { key: 'suites', label: 'Test suites', icon: 'flask', make: suitesView },
  { key: 'har', label: 'HAR import', icon: 'list', make: harView },
  { key: 'history', label: 'History', icon: 'clock', make: historyView },
  { key: 'agent', label: 'Claude Code', icon: 'bot', make: agentView },
];

const views = {};
let current = null;
const navEl = document.getElementById('nav');
const mainEl = document.getElementById('main');
let claudeUnseen = 0;

function renderNav() {
  mount(navEl, NAV.map((n) => n.group
    ? h('div.nav-group', n.group)
    : h('button.nav-item' + (n.key === current ? '.active' : ''), { onclick: () => show(n.key), 'aria-current': n.key === current ? 'page' : null },
      icon(n.icon), n.label,
      n.key === 'history' && claudeUnseen ? h('span.badge', { title: 'New runs by Claude' }, String(claudeUnseen)) : null)));
}

function show(key, prefill) {
  const def = NAV.find((n) => n.key === key);
  if (!def) return;
  if (!views[key]) {
    views[key] = def.make();
    if (views[key].ready) views[key].ready();
  }
  current = key;
  if (key === 'history') claudeUnseen = 0;
  store('view', key);
  mount(mainEl, views[key].el);
  renderNav();
  if (views[key].onShow) views[key].onShow();
  if (prefill) {
    if (key === 'history' && prefill.open) views.history.open(prefill.open);
    else if (views[key].prefill) views[key].prefill(prefill);
  } else if (views[key].focus) views[key].focus();
  mainEl.scrollTop = 0;
}

on('navigate', ({ view, prefill }) => show(view, prefill));

// ---------- active customer switcher ----------
const custBar = document.getElementById('customer-bar');
let activeCustomer = null;
async function renderCustomerBar() {
  try {
    const [customers, active] = await Promise.all([api.CustomerList(), api.ActiveCustomer()]);
    activeCustomer = active;
    const sel = h('select', { 'aria-label': 'Active customer', title: 'Active customer — tags every run and scopes Cloudflare/scan tools' },
      h('option', { value: '' }, customers.length ? 'No customer' : 'No customers yet'),
      customers.map((c) => h('option', { value: c.id }, c.name)));
    sel.value = active || '';
    sel.onchange = async () => {
      try { await api.SetActiveCustomer(sel.value); activeCustomer = sel.value; emit('active-customer', sel.value); toast(sel.value ? 'Active customer set' : 'Customer cleared', 'ok'); }
      catch (e) { toast(String(e.message || e), 'bad'); }
    };
    mount(custBar, h('div.cust-switch', icon('users'), sel,
      h('button.ghost.icon.small', { title: 'Manage customers', onclick: () => show('customers') }, icon('edit'))));
  } catch { mount(custBar); }
}
on('active-customer', renderCustomerBar);
on('customers-changed', renderCustomerBar);

// ---------- theme ----------
const themeBtn = document.getElementById('theme-toggle');
function applyTheme(t) {
  document.documentElement.dataset.theme = t;
  mount(themeBtn, icon(t === 'dark' ? 'sun' : 'moon'), t === 'dark' ? 'Light' : 'Dark');
  store('theme', t);
}
themeBtn.onclick = () => applyTheme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark');
applyTheme(store('theme') || (window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark'));

// ---------- watch for runs made by Claude Code / CLI ----------
let lastSeenId = null;
async function poll() {
  try {
    const es = await api.HistoryList({ limit: 15 });
    if (lastSeenId === null) {
      lastSeenId = es[0] ? es[0].id : '';
      return;
    }
    const fresh = [];
    for (const e of es) {
      if (e.id === lastSeenId) break;
      fresh.push(e);
    }
    if (fresh.length) {
      lastSeenId = es[0].id;
      const ext = fresh.filter((e) => e.source !== 'app');
      for (const e of ext.slice(0, 3)) {
        toast((e.source === 'mcp' ? 'Claude ran: ' : 'CLI ran: ') + e.title + ' — ' + e.summary, e.source === 'mcp' ? 'claude' : 'info', () => show('history', { open: e.id }));
      }
      if (current !== 'history') {
        claudeUnseen += ext.filter((e) => e.source === 'mcp').length;
        renderNav();
      }
      if (current === 'history' && views.history) views.history.poll();
    }
  } catch { /* backend not ready */ }
}

// ---------- keyboard ----------
document.addEventListener('keydown', (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'l') {
    e.preventDefault();
    show('request');
  }
});

// ---------- boot ----------
(async () => {
  await loadPresets();
  try {
    const info = await api.Info();
    document.getElementById('version').textContent = 'v' + info.version;
  } catch { /* ignore */ }
  // Deep link: #view or #request?url=...&send=1 (handy for testing)
  const hash = location.hash.slice(1);
  if (hash) {
    const [view, qs] = hash.split('?');
    const params = Object.fromEntries(new URLSearchParams(qs || ''));
    const prefill = {};
    if (params.url) prefill.url = params.url;
    if (params.host) prefill.host = params.host;
    if (params.name) prefill.name = params.name;
    if (params.checks) prefill.checks = true;
    if (params.ray) prefill.ray = params.ray;
    if (params.zone) prefill.zone = params.zone;
    if (params.send) prefill.send = true;
    show(view, Object.keys(prefill).length ? prefill : null);
  } else {
    show(store('view') || 'request');
  }
  renderCustomerBar();
  poll();
  setInterval(poll, 3000);
})();

export { go };
