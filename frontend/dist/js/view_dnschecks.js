// DNS "Cloudflare checks" (rendered inside DNS results) and the dangling-CNAME /
// subdomain-takeover view. SECURITY: check text, evidence, CNAME targets and
// HTTP details carry data from DNS answers and remote pages — build the DOM
// with h() (text nodes) only.
import { h, icon, mount, api, toast, loading, errorBox, field, store } from './core.js';

const LEVEL_LABEL = { ok: 'OK', info: 'Info', warn: 'Warning', bad: 'Problem' };

function chipsOf(flags) {
  if (!flags || !flags.length) return null;
  return h('div.chips', flags.map((f) => h('span.chip.' + (f.level || 'info'), f.text)));
}

// ---------- DNS checks (DNSResult.checks) ----------
export function renderDNSChecks(r) {
  const cs = (r && r.checks) || [];
  if (!cs.length) return null;
  const bad = cs.filter((c) => c.level === 'bad').length;
  const warn = cs.filter((c) => c.level === 'warn').length;
  return h('div.panel',
    h('div.panel-pad', h('div.bar.wrap',
      h('div.section-title', { style: { margin: 0 } }, 'Cloudflare checks'),
      r.zone ? h('span.dim.mono', { style: { fontSize: '12px' } }, 'zone ' + r.zone) : null,
      h('span.grow'),
      bad ? h('span.chip.bad', `${bad} problem${bad > 1 ? 's' : ''}`) : null,
      warn ? h('span.chip.warn', `${warn} warning${warn > 1 ? 's' : ''}`) : null,
      !bad && !warn ? h('span.chip.ok', 'No problems found') : null)),
    h('div.dns-checks', cs.map(checkItem)));
}

function checkItem(c) {
  const lvl = c.level || 'info';
  const problem = lvl === 'bad' || lvl === 'warn';
  return h('div.dns-check.' + lvl,
    h('div.bar', h('span.chip.' + lvl, LEVEL_LABEL[lvl] || lvl), h('b.grow', c.title)),
    c.detail ? h('p', c.detail) : null,
    c.fix ? h('p.fix', h('b', 'Fix: '), c.fix) : null,
    c.evidence && c.evidence.length
      ? h('details.raw', { open: problem }, h('summary', `Evidence (${c.evidence.length})`), h('pre.mono', c.evidence.join('\n')))
      : null);
}

// ---------- takeover result ----------
// Labels per status; the chip colour follows the finding's level.
const STATUS = {
  candidate: { cls: 'bad', label: 'Takeover candidate' },
  possible: { cls: 'warn', label: 'Possible takeover' },
  dangling: { cls: 'warn', label: 'Dangling' },
  live: { cls: 'ok', label: 'Live' },
  'no-address': { cls: 'info', label: 'No address' },
  'no-cname': { cls: '', label: 'No CNAME' },
  error: { cls: 'info', label: 'Error' },
};
const CLAIM = { vulnerable: 'anyone can claim the name', edge: 'claimable in some cases', safe: 'platform blocks re-claiming' };

export function renderTakeover(run, { showHealthy = false } = {}) {
  const r = run.result || run;
  const out = h('div.result');
  if (r.error) {
    out.appendChild(h('div.banner.bad', icon('alert'), h('div', h('h3', 'Takeover check failed'), h('p', r.error))));
    return out;
  }
  const c = r.counts || {};
  out.appendChild(h('div.panel.summary',
    h('div.meta', h('span', 'CNAMEs checked'), h('b', String(c.checked || 0))),
    h('div.meta', h('span', 'Candidates'), h('b', String(c.candidates || 0))),
    h('div.meta', h('span', 'Possible'), h('b', String(c.possible || 0))),
    h('div.meta', h('span', 'Dangling'), h('b', String(c.dangling || 0))),
    h('div.meta', h('span', 'Skipped'), h('b', String(c.skipped || 0))),
    h('div.meta', h('span', 'HTTP GETs'), h('b', String(c.httpGets || 0))),
    h('div.meta', h('span', 'Took'), h('b', Math.round(r.durationMs || 0) + ' ms')),
    c.candidates ? h('span.status-pill.s5', 'TAKEOVER RISK') : null));
  const flags = chipsOf(r.flags);
  if (flags) out.appendChild(flags);

  const findings = r.findings || [];
  const healthy = findings.filter((f) => f.level === 'ok').length;
  const body = h('div');
  const toggle = h('input', { type: 'checkbox', checked: showHealthy });
  const draw = () => {
    const rows = findings.filter((f) => toggle.checked || f.level !== 'ok');
    mount(body, rows.length ? h('div.table-wrap', h('table.takeover-table',
      h('thead', h('tr', h('th', 'Status'), h('th', 'Hostname'), h('th', 'CNAME target'), h('th', 'DNS / HTTP'), h('th', 'Detail'))),
      h('tbody', rows.map(findingRow))))
      : h('div.empty', findings.length ? 'Nothing dangling — every checked CNAME target is live.' : 'No CNAME records matched.'));
  };
  toggle.onchange = draw;
  draw();
  out.appendChild(h('div.panel',
    h('div.panel-pad', h('div.bar', h('div.section-title', { style: { margin: 0 } }, 'Findings'), h('span.grow'),
      healthy ? h('label.check', toggle, `Show ${healthy} healthy`) : null)),
    body));
  return out;
}

function findingRow(f) {
  const st = STATUS[f.status] || { cls: 'info', label: f.status };
  const cls = f.status === 'no-cname' ? '' : f.level || st.cls;
  const net = [];
  if (f.dns) net.push(h('div.mono', 'DNS ' + f.dns));
  if (f.targetIps && f.targetIps.length) net.push(h('div.mono.dim', f.targetIps.join(', ')));
  if (f.httpUrl) net.push(h('div.mono.dim', f.httpStatus ? `GET → ${f.httpStatus}` : 'GET: ' + (f.httpError || 'no response')));
  if (f.fingerprint) net.push(h('div', h('span.chip.bad', 'matched: ' + f.fingerprint)));
  return h('tr',
    h('td', { style: { whiteSpace: 'nowrap' } }, h('span.chip' + (cls ? '.' + cls : ''), st.label)),
    h('td', h('b.mono', f.name), f.proxied ? h('span.chip.cf', { style: { marginLeft: '6px' } }, 'proxied') : null,
      f.zone ? h('div.dim', { style: { fontSize: '11px' } }, 'zone ' + f.zone) : null),
    h('td', h('div.mono', f.target || '—'),
      f.chain && f.chain.length ? h('div.mono.dim', { style: { fontSize: '11px' } }, '→ ' + f.chain.join(' → ')) : null,
      f.service ? h('div.dim', { style: { fontSize: '11px' } }, f.service + (CLAIM[f.claim] ? ' · ' + CLAIM[f.claim] : '')) : null),
    h('td', net),
    h('td.note', f.detail || '', f.fix ? h('div', { style: { marginTop: '4px', color: 'var(--text)' } }, h('b', 'Fix: '), f.fix) : null));
}

// ---------- takeover view ----------
function hostOnly(v) {
  v = (v || '').trim();
  try { if (v.includes('://')) return new URL(v).hostname; } catch { /* ignore */ }
  return v.replace(/\/.*$/, '').replace(/:\d+$/, '');
}

export function takeoverView() {
  const names = h('textarea', { rows: 3, spellcheck: 'false', placeholder: 'Hostnames to check, one per line (optional)\ne.g. assets.example.com, blog.example.com' });
  const fromCust = h('input', { type: 'checkbox', checked: store('takeoverFromCustomer') !== false });
  const custName = h('span.dim');
  const zones = h('input', { placeholder: 'Limit to zones, comma separated (optional)', spellcheck: 'false' });
  const all = h('input', { type: 'checkbox' });
  const noHttp = h('input', { type: 'checkbox' });
  const result = h('div');
  const go_ = h('button.primary', icon('alert'), 'Check');

  const refreshCustomer = async () => {
    try {
      const id = await api.ActiveCustomer();
      custName.textContent = id ? `— active customer: ${id}` : '— no active customer (pick one in the sidebar)';
    } catch { custName.textContent = ''; }
  };
  const run = async () => {
    const list = names.value.split(/[\n,]/).map(hostOnly).filter(Boolean);
    if (!list.length && !fromCust.checked) {
      toast('Add hostnames, or tick "the active customer\'s pulled DNS"', 'info');
      return names.focus();
    }
    store('takeoverFromCustomer', fromCust.checked);
    const req = {
      names: list, fromCustomer: fromCust.checked, all: all.checked, noHttp: noHttp.checked,
      zones: zones.value.split(',').map((x) => x.trim()).filter(Boolean),
    };
    go_.disabled = true;
    mount(result, loading(fromCust.checked ? 'Resolving the customer\'s CNAME targets…' : `Checking ${list.length} hostname(s)…`));
    try {
      mount(result, renderTakeover(await api.DNSTakeover(req)));
    } catch (e) {
      mount(result, errorBox(e));
    } finally {
      go_.disabled = false;
    }
  };
  go_.onclick = run;

  const el = h('div.view',
    h('div.view-head', h('h1', 'Subdomain takeover'),
      h('p', 'Dangling CNAMEs: records that point at a deleted bucket, app or site on a hosting platform, which someone else could re-create to serve content on the customer\'s hostname.')),
    h('div.panel.options.panel-pad', h('div', { style: { display: 'flex', flexDirection: 'column', gap: '10px' } },
      h('label.check', fromCust, 'Every CNAME in the active customer\'s pulled Cloudflare DNS ', custName),
      field('Zones', zones),
      field('Hostnames', names),
      h('div.bar.wrap', { style: { gap: '16px' } },
        h('label.check', { title: 'Resolve every CNAME target, not only those on known takeover-prone platforms. DNS only — no HTTP for unknown platforms.' }, all, 'All CNAME targets (DNS only)'),
        h('label.check', { title: 'Skip the single GET per live host that matches the platform\'s "no such bucket/app" page' }, noHttp, 'No HTTP'),
        h('span.grow'), go_),
      h('p.dim', { style: { margin: 0, fontSize: '12px' } },
        'Each CNAME target on a takeover-prone platform (S3, CloudFront, Azure, Heroku, GitHub Pages, Netlify, Fastly, Pantheon, Shopify, Zendesk, Ghost, Read the Docs, Bitbucket, WP Engine…) is resolved through 1.1.1.1. A target that no longer exists is flagged; a live one gets at most one GET per hostname to match the platform\'s "nothing here" page. Whether a platform lets others re-claim the name follows can-i-take-over-xyz.'))),
    result);
  return {
    el,
    onShow: refreshCustomer,
    focus: () => names.focus(),
    prefill: (p) => {
      if (p.names) names.value = p.names.join('\n');
      if (p.run) mount(result, renderTakeover(p.run));
    },
  };
}
