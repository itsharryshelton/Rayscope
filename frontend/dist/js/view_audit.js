// Config audit: judges a customer's pulled Cloudflare configuration and shows
// what changed since the previous pull. Reads stored snapshots only; "Pull
// full config" refreshes them through the cf CLI (read-only).
import { h, icon, mount, clear, api, toast, loading, errorBox, chipToggles, field, on, emit, store } from './core.js';
import { renderAudit, renderDiff, SEV_ORDER } from './cfconfig.js';

export function auditView() {
  const customer = h('select', { 'aria-label': 'Customer' });
  const status = h('span.dim');
  const auditBox = h('div');
  const diffBox = h('div');
  const versions = h('select', { 'aria-label': 'Compare with' });
  const sev = chipToggles(SEV_ORDER.map((k) => ({ key: k, label: k })), store('audit.sev') || SEV_ORDER);
  const groupBy = chipToggles([{ key: 'severity', label: 'by severity' }, { key: 'zone', label: 'by zone' }], [store('audit.group') || 'severity'], { single: true });
  let last = null;

  const paintAudit = () => {
    if (!last) return;
    store('audit.sev', sev.get());
    store('audit.group', groupBy.get()[0]);
    mount(auditBox, renderAudit(last, { group: groupBy.get()[0], show: new Set(sev.get()) }));
  };
  sev.el.addEventListener('click', paintAudit);
  groupBy.el.addEventListener('click', paintAudit);

  const loadDiff = async () => {
    if (!customer.value) return mount(diffBox);
    mount(diffBox, loading('Comparing with the previous pull…'));
    try {
      const run = await api.CFDiff(customer.value, versions.value || '');
      const r = run.result;
      const keep = versions.value;
      clear(versions);
      versions.appendChild(h('option', { value: '' }, 'previous pull'));
      for (const v of r.versions || []) versions.appendChild(h('option', { value: v.name }, new Date(v.savedAt).toLocaleString()));
      versions.value = [...versions.options].some((o) => o.value === keep) ? keep : '';
      if (!r.diff) return mount(diffBox, h('div.panel.panel-pad', h('div.section-title', 'Changes since last pull'), h('p.dim', { style: { margin: 0 } }, r.note || 'No earlier pull to compare with.')));
      mount(diffBox, renderDiff(r.diff, { title: versions.value ? 'Changes since ' + new Date(r.previous?.pulledAt || r.diff.from).toLocaleString() : 'Changes since last pull' }));
    } catch (e) { mount(diffBox, errorBox(e)); }
  };
  versions.onchange = loadDiff;

  const run = async () => {
    if (!customer.value) {
      mount(auditBox, h('div.empty', icon('users'), h('div', 'No customer'), h('p', 'Add a customer with a cf profile and pull their account first.')));
      return mount(diffBox);
    }
    mount(auditBox, loading('Auditing the pulled configuration…'));
    try {
      last = await api.CFAudit(customer.value);
      paintAudit();
    } catch (e) {
      last = null;
      mount(auditBox, h('div.banner.info', icon('info'), h('div', h('h3', 'Nothing to audit yet'), h('p', String(e.message || e)))));
    }
    loadDiff();
  };

  const pullFull = async () => {
    if (!customer.value) return toast('Pick a customer first', 'info');
    mount(auditBox, loading('Pulling the full Cloudflare config via cf (read-only) — rules, certificates, load balancers, Tunnels… this can take a minute.'));
    mount(diffBox);
    try {
      const pr = await api.CFPullWith(customer.value, { settings: true, full: true });
      toast('Pulled ' + pr.customer.summary, 'ok');
      emit('customers-changed');
    } catch (e) {
      mount(auditBox, errorBox(e));
      return;
    }
    run();
  };

  let wanted = null; // customer asked for by prefill (history "Open in tool")
  const loadCustomers = async (pick) => {
    try {
      const [cs, active] = await Promise.all([api.CustomerList(), api.ActiveCustomer()]);
      mount(customer, cs.length ? cs.map((c) => h('option', { value: c.id }, c.name + (c.lastPull ? '' : ' (not pulled)'))) : h('option', { value: '' }, 'No customers — add one first'));
      const want = pick || wanted || active;
      customer.value = cs.some((c) => c.id === want) ? want : (cs[0] && cs[0].id) || '';
    } catch (e) { toast(String(e.message || e), 'bad'); }
  };
  const ready = async () => {
    await loadCustomers();
    run();
    try {
      const s = await api.CFStatus();
      status.textContent = s.installed ? `cf ${s.version || ''}` : (s.error || 'cf CLI not found');
      if (!s.installed) status.className = 'err';
    } catch { /* ignore */ }
  };
  customer.onchange = () => { wanted = null; versions.value = ''; run(); };
  on('active-customer', (id) => { if (id) { customer.value = id; run(); } });
  on('customers-changed', () => loadCustomers(customer.value));

  const el = h('div.view',
    h('div.view-head', h('h1', 'Config audit'), h('p', 'Checks the customer\'s pulled Cloudflare config (SSL/TLS, origin protection, WAF, certificates, custom hostnames, load balancers, Tunnels, DNSSEC) and shows what changed between pulls. Anything the plan or token couldn\'t read is listed as not checked.')),
    h('div.cmd-row', h('div.grow', field('Customer', customer)), status,
      h('button', { onclick: run }, icon('shield'), 'Audit'),
      h('button.primary', { onclick: pullFull }, icon('cloud'), 'Pull full config')),
    h('div.bar.wrap', { style: { marginTop: '10px' } }, h('span.dim', 'Show'), sev.el, h('span.dim', { style: { marginLeft: '10px' } }, 'Group'), groupBy.el),
    auditBox,
    h('div.bar', { style: { marginTop: '16px', marginBottom: '8px' } }, h('div.section-title.grow', { style: { margin: 0 } }, 'Changes between pulls'), h('span.dim', 'Compare with'), versions),
    diffBox);
  return {
    el, ready,
    onShow: () => { if (customer.value) run(); },
    prefill: (p) => { if (p.customer) { wanted = p.customer; loadCustomers(p.customer).then(run); } },
  };
}
