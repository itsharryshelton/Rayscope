// Renderers for the full Cloudflare config pull, the config audit and the
// pull diff. Everything except our own labels is account data: text nodes
// only (h()), and the only links are docs/dashboard URLs on an allow-list.
import { h, icon, append, copyBtn, timeAgo } from './core.js';

const add = (el, ...c) => append(el, c);

const SEV = {
  bad: { cls: 'bad', label: 'Bad', icon: 'alert' },
  warn: { cls: 'warn', label: 'Warning', icon: 'alert' },
  info: { cls: 'info', label: 'Info', icon: 'info' },
};
export const SEV_ORDER = ['bad', 'warn', 'info'];

// Only Cloudflare docs and dashboard links become anchors.
const SAFE_LINK = /^https:\/\/(developers|dash)\.cloudflare\.com\/[A-Za-z0-9\-._~/?#=&%+:@]*$/;
export function safeLink(url, text) {
  if (!url || !SAFE_LINK.test(url)) return url ? h('span.mono.dim', url) : null;
  return h('a.ext-link', {
    href: url, target: '_blank', rel: 'noopener noreferrer',
    onclick: (e) => {
      const rt = window.runtime;
      if (rt && typeof rt.BrowserOpenURL === 'function') { e.preventDefault(); rt.BrowserOpenURL(url); }
    },
  }, text || url, icon('external'));
}

const SECTION_LABELS = {
  rulesets: 'Rules', pageRules: 'Page Rules', workerRoutes: 'Workers routes', loadBalancers: 'Load balancers',
  certificatePacks: 'Certificates', customHostnames: 'Custom hostnames', dnssec: 'DNSSEC', botManagement: 'Bot management',
  tunnels: 'Tunnels', pools: 'LB pools', bulkRedirects: 'Bulk Redirects',
};
const SECTION_CLS = { ok: 'ok', unavailable: 'warn', unsupported: 'info', error: 'bad', skipped: 'info' };
const PHASE_LABELS = {
  http_request_firewall_custom: 'WAF custom rules', http_request_firewall_managed: 'WAF managed rules', http_ratelimit: 'Rate limiting rules',
  http_request_cache_settings: 'Cache rules', http_request_origin: 'Origin rules', http_config_settings: 'Configuration rules',
  http_request_dynamic_redirect: 'Single redirects', http_request_redirect: 'Bulk redirects', http_request_transform: 'URL rewrites',
  http_request_late_transform: 'Request header transforms', http_response_headers_transform: 'Response header transforms',
};
const HEALTH_CLS = { healthy: 'ok', degraded: 'warn', unhealthy: 'bad', down: 'bad', inactive: 'info', disabled: 'info', unknown: 'info' };

function sectionChips(sections) {
  return h('div.chips', Object.entries(sections || {}).sort(([a], [b]) => a.localeCompare(b)).map(([k, s]) =>
    h('span.chip.' + (SECTION_CLS[s.status] || 'info'), { title: s.detail || '' },
      `${SECTION_LABELS[k] || k}: ${s.status === 'ok' ? (s.count != null && s.count !== 0 ? s.count : 'ok') : s.status}`)));
}

function fold(title, count, body) {
  if (!count) return null;
  return h('details.cfg-fold', h('summary', `${title} · ${count}`), body);
}

function actionCls(a) {
  a = String(a || '').toLowerCase();
  if (a === 'block') return 'bad';
  if (a.includes('challenge')) return 'warn';
  return 'info';
}

function fmtDate(iso) {
  if (!iso) return '';
  const d = new Date(iso);
  return isNaN(d) ? String(iso) : d.toISOString().slice(0, 10);
}

// ---------- full config in the Customers view ----------
export function renderZoneConfig(z) {
  const c = z.config;
  if (!c) return null;
  const out = h('div.cfg-zone');
  add(out, h('div.section-title', { style: { marginTop: '10px' } }, 'Full config'), sectionChips(c.sections));
  for (const rs of c.rulesets || []) {
    add(out, fold(PHASE_LABELS[rs.phase] || rs.phase, (rs.rules || []).length, h('div.table-wrap', h('table',
      h('thead', h('tr', h('th', 'Rule'), h('th', 'Action'), h('th', 'Expression'), h('th', 'Parameters'))),
      h('tbody', rs.rules.map((r) => h('tr' + (r.enabled ? '' : '.cfg-off'),
        h('td', r.description || h('span.mono.dim', r.ref || r.id), r.enabled ? null : h('span.chip.warn', { style: { marginLeft: '6px' } }, 'disabled')),
        h('td', h('span.chip.' + actionCls(r.action), r.action || '?')),
        h('td.mono.hval', r.expression || ''),
        h('td.note', r.params || ''))))))));
  }
  add(out, fold('Page Rules (legacy)', (c.pageRules || []).length, h('div.table-wrap', h('table',
    h('thead', h('tr', h('th', 'Target'), h('th', 'Actions'), h('th', 'Status'))),
    h('tbody', (c.pageRules || []).map((p) => h('tr', h('td.mono', p.target), h('td.note', (p.actions || []).join(' · ')),
      h('td', h('span.chip.' + (p.status === 'active' ? 'info' : 'warn'), p.status)))))))));
  add(out, fold('Workers routes', (c.workerRoutes || []).length, h('div.table-wrap', h('table',
    h('tbody', (c.workerRoutes || []).map((r) => h('tr', h('td.mono', r.pattern), h('td.mono', r.script || h('span.dim', 'no Worker')))))))));
  add(out, fold('Load balancers', (c.loadBalancers || []).length, h('div.table-wrap', h('table',
    h('thead', h('tr', h('th', 'Name'), h('th', ''), h('th', 'Steering'), h('th', 'Pools'))),
    h('tbody', (c.loadBalancers || []).map((l) => h('tr', h('td.mono', l.name),
      h('td', h('span.chip.' + (l.enabled ? 'ok' : 'warn'), l.enabled ? 'enabled' : 'disabled'), l.proxied ? h('span.chip.cf', { style: { marginLeft: '4px' } }, 'proxied') : null),
      h('td', l.steeringPolicy || ''), h('td.mono.note', [...(l.defaultPools || []), l.fallbackPool ? 'fallback ' + l.fallbackPool : ''].filter(Boolean).join(', ')))))))));
  add(out, fold('Certificate packs', (c.certificatePacks || []).length, h('div.table-wrap', h('table',
    h('thead', h('tr', h('th', 'Hosts'), h('th', 'Type'), h('th', 'Status'), h('th', 'CA'), h('th', 'Validation'), h('th', 'Expires'))),
    h('tbody', (c.certificatePacks || []).map((p) => h('tr',
      h('td.mono', (p.hosts || []).join(', '), (p.validationErrors || []).map((e) => h('div.err', { style: { fontSize: '11px' } }, e))),
      h('td', p.type), h('td', h('span.chip.' + (p.status === 'active' ? 'ok' : /timed_out|expired/.test(p.status) ? 'bad' : 'warn'), p.status)),
      h('td', p.ca || ''), h('td', p.validationMethod || ''), h('td.mono', fmtDate(p.expiresOn)))))))));
  const chs = c.customHostnames || [];
  const failing = chs.filter((x) => x.status !== 'active' || (x.sslStatus && x.sslStatus !== 'active') || (x.errors || []).length);
  add(out, fold(`Custom hostnames (${failing.length} not active)`, chs.length, h('div.table-wrap', h('table',
    h('thead', h('tr', h('th', 'Hostname'), h('th', 'Hostname status'), h('th', 'SSL'), h('th', 'Errors'))),
    h('tbody', [...failing, ...chs.filter((x) => !failing.includes(x))].slice(0, 300).map((x) => h('tr',
      h('td.mono', x.hostname), h('td', h('span.chip.' + (x.status === 'active' ? 'ok' : 'warn'), x.status)),
      h('td', x.sslStatus ? h('span.chip.' + (x.sslStatus === 'active' ? 'ok' : /timed_out|expired/.test(x.sslStatus) ? 'bad' : 'warn'), x.sslStatus) : null, x.sslMethod ? h('span.dim', ' ' + x.sslMethod) : null),
      h('td.note', (x.errors || []).join('; ')))))))));
  if (c.dnssec || c.botManagement) {
    const chips = [];
    if (c.dnssec) chips.push(h('span.chip.' + ({ active: 'ok', pending: 'warn', error: 'bad' }[c.dnssec.status] || 'info'), 'DNSSEC: ' + c.dnssec.status));
    for (const [k, v] of Object.entries(c.botManagement || {}).sort()) chips.push(h('span.chip', `bot ${k}: ${v}`));
    add(out, h('div.chips', { style: { marginTop: '8px' } }, chips));
  }
  return out;
}

export function renderAccountsConfig(accounts) {
  if (!accounts || !accounts.length) return null;
  return accounts.map((a) => h('div.panel.panel-pad', { style: { marginBottom: '10px' } },
    h('div.bar', h('div.grow', h('b', 'Account '), h('span.mono', a.id)), sectionChips(a.sections)),
    fold('Tunnels', (a.tunnels || []).length, h('div.table-wrap', h('table',
      h('thead', h('tr', h('th', 'Tunnel'), h('th', 'Status'), h('th', 'Connections'), h('th', 'Colos'), h('th', 'cloudflared'))),
      h('tbody', (a.tunnels || []).map((t) => h('tr', h('td.mono', t.name), h('td', h('span.chip.' + (HEALTH_CLS[t.status] || 'info'), t.status)),
        h('td', String(t.connections || 0)), h('td.mono', (t.colos || []).join(', ')), h('td.mono.dim', (t.versions || []).join(', ')))))))),
    fold('Load-balancer pools', (a.pools || []).length, h('div.table-wrap', h('table',
      h('thead', h('tr', h('th', 'Pool'), h('th', 'Health'), h('th', 'Origins'))),
      h('tbody', (a.pools || []).map((p) => h('tr', h('td.mono', p.name), h('td', h('span.chip.' + (HEALTH_CLS[p.health] || 'info'), p.health), p.detail ? h('div.dim', { style: { fontSize: '11px' } }, p.detail) : null),
        h('td', (p.origins || []).map((o) => h('div.mono', { style: { fontSize: '12px' } },
          h('span.dot.' + (o.healthy == null ? 'info' : o.healthy ? 'ok' : 'bad')), ' ', `${o.name || ''} ${o.address}`, o.failure ? h('span.err', ' ' + o.failure) : null))))))))),
    fold('Bulk redirect rules', (a.rulesets || []).reduce((n, r) => n + (r.rules || []).length, 0), h('div.table-wrap', h('table',
      h('tbody', (a.rulesets || []).flatMap((r) => r.rules || []).map((r) => h('tr', h('td', r.description || r.id), h('td.mono.hval', r.expression || ''), h('td.note', r.params || '')))))))));
}

// ---------- audit ----------
function findingCard(f) {
  const s = SEV[f.severity] || SEV.info;
  return h('div.finding.' + s.cls,
    h('div.bar.wrap', h('span.chip.' + s.cls, s.label), h('b', f.title),
      f.host && f.host !== f.zone ? h('span.mono.dim', f.host) : null),
    f.detail ? h('p.finding-detail', f.detail) : null,
    f.fix ? h('p.finding-fix', h('b', 'Fix: '), f.fix) : null,
    f.docsUrl ? h('div.finding-docs', safeLink(f.docsUrl, 'Cloudflare docs'), copyBtn(f.docsUrl, 'Copy link')) : null);
}

// renderAudit(run, {group: 'severity'|'zone', show: Set of severities})
export function renderAudit(run, opts = {}) {
  const r = run.result || run;
  const group = opts.group || 'severity';
  const show = opts.show || new Set(SEV_ORDER);
  const out = h('div.result');
  const counts = r.counts || {};
  add(out, h('div.panel.summary',
    h('div.meta', h('span', 'Customer'), h('b', r.customerName || r.customer || '—')),
    h('div.meta', h('span', 'Snapshot'), h('b', r.pulledAt ? timeAgo(r.pulledAt) : '—')),
    h('div.meta', h('span', 'Pull'), h('b', r.full ? 'full config' : 'quick')),
    h('div.meta', h('span', 'Zones'), h('b', String(r.zones ?? '—'))),
    h('div.sep'),
    SEV_ORDER.map((k) => h('span.chip.' + SEV[k].cls, `${counts[k] || 0} ${k}`))));
  if (!r.full) {
    add(out, h('div.banner.info', icon('info'), h('div', h('h3', 'Quick pull — partial audit'),
      h('p', 'Only DNS records and origin-protection settings were pulled. Pull the full config to audit WAF rules, certificates, custom hostnames, load balancers, Tunnels and DNSSEC.'))));
  }
  const fs = (r.findings || []).filter((f) => show.has(f.severity));
  if (!fs.length) {
    add(out, h('div.empty', icon('check'), h('div', (r.findings || []).length ? 'Nothing at the selected severities' : 'No findings')));
    return out;
  }
  const groups = new Map();
  if (group === 'zone') {
    for (const f of fs) {
      const k = f.zone || 'Account-level';
      if (!groups.has(k)) groups.set(k, []);
      groups.get(k).push(f);
    }
  } else {
    for (const k of SEV_ORDER) {
      const xs = fs.filter((f) => f.severity === k);
      if (xs.length) groups.set(k, xs);
    }
  }
  for (const [k, xs] of groups) {
    const title = group === 'zone' ? k : { bad: 'Bad', warn: 'Warnings', info: 'Info' }[k];
    const body = h('div.panel.panel-pad', h('div.section-title', `${title} · ${xs.length}`));
    if (group === 'zone') {
      for (const f of xs) add(body, findingCard(f));
    } else {
      // within a severity, by zone
      let zone;
      for (const f of xs) {
        if (f.zone !== zone) {
          zone = f.zone;
          add(body, h('div.finding-zone', zone || 'Account-level'));
        }
        add(body, findingCard(f));
      }
    }
    add(out, body);
  }
  return out;
}

// ---------- diff ----------
const OP = { added: { cls: 'ok', sign: '+' }, removed: { cls: 'bad', sign: '−' }, changed: { cls: 'warn', sign: '~' } };
const KIND_LABELS = {
  zone: 'zone', record: 'DNS', setting: 'setting', aop: 'AOP', rule: 'rule', pageRule: 'page rule', workerRoute: 'Workers route',
  loadBalancer: 'load balancer', certificate: 'certificate', customHostname: 'custom hostname', dnssec: 'DNSSEC', tunnel: 'Tunnel', pool: 'LB pool',
};
const DIFF_PAGE = 200;

// renderDiff(diff) renders a SnapshotDiff ({from,to,changes,counts,notCompared}).
export function renderDiff(d, { title = 'Changes since last pull', compact = false } = {}) {
  const box = h('div.panel');
  if (!d) return null;
  const counts = d.counts || {};
  const changes = d.changes || [];
  add(box, h('div.panel-pad',
    h('div.bar.wrap', h('div.section-title.grow', { style: { margin: 0 } }, title),
      d.from ? h('span.dim', `${fmtDate(d.from)} → ${fmtDate(d.to)}`) : null,
      ['added', 'removed', 'changed'].map((k) => counts[k] ? h('span.chip.' + OP[k].cls, `${counts[k]} ${k}`) : null),
      counts.notable ? h('span.chip.warn', { title: 'Changes that weaken security or availability' }, `${counts.notable} notable`) : null),
    !changes.length ? h('p.dim', { style: { margin: '6px 0 0' } }, 'No changes.') : null));
  if (changes.length) {
    const tb = h('tbody');
    let shown = 0;
    let zone;
    const more = h('div', { style: { padding: '0 14px' } });
    const paint = () => {
      const next = changes.slice(shown, shown + (compact && shown === 0 ? 40 : DIFF_PAGE));
      for (const c of next) {
        if (c.zone !== zone) {
          zone = c.zone;
          tb.appendChild(h('tr.cfg-zone-row', h('td', { colspan: 4 }, h('b', zone || 'Account-level'))));
        }
        const op = OP[c.op] || OP.changed;
        tb.appendChild(h('tr' + (c.level === 'warn' ? '.diff-warn' : ''),
          h('td', { style: { width: '1%', whiteSpace: 'nowrap' } }, h('span.chip.' + op.cls, op.sign + ' ' + c.op)),
          h('td', { style: { whiteSpace: 'nowrap' } }, KIND_LABELS[c.kind] || c.kind),
          h('td.mono', c.item, c.level === 'warn' ? h('span.chip.warn', { style: { marginLeft: '6px' } }, 'notable') : null),
          h('td.mono.hval', c.op === 'added' ? c.after : c.op === 'removed' ? c.before : [h('span.diff-before', c.before || '∅'), ' → ', h('span.diff-after', c.after || '∅')])));
      }
      shown += next.length;
      more.replaceChildren();
      if (shown < changes.length) more.appendChild(h('button.small', { style: { margin: '10px 0' }, onclick: paint }, `Show ${Math.min(DIFF_PAGE, changes.length - shown)} more of ${changes.length - shown}`));
    };
    paint();
    add(box, h('div.table-wrap', h('table', tb)), more);
  }
  if ((d.notCompared || []).length || d.truncated) {
    add(box, h('div.panel-pad.dim', { style: { fontSize: '12px' } },
      d.truncated ? h('div', 'The change list was truncated.') : null,
      (d.notCompared || []).length ? h('details.raw', h('summary', `${d.notCompared.length} section(s) not compared — only one of the pulls could read them`),
        h('ul', { style: { margin: '6px 0 0', paddingLeft: '18px' } }, d.notCompared.map((n) => h('li', n)))) : null));
  }
  return box;
}

// renderDiffResult renders a service DiffResult (history entries, the audit view).
export function renderDiffResult(res) {
  const r = res.result || res;
  if (!r.diff) return h('div.panel.panel-pad.dim', r.note || 'No earlier pull to compare with.');
  return renderDiff(r.diff);
}
