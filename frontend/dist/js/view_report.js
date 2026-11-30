// Report export from History. The desktop WebView can't reliably trigger a
// browser download, so a report is copied to the clipboard or saved into the
// data directory's reports folder (the path is shown). Report text is built
// from history, so it is shown as text only.
import { h, icon, mount, api, toast, modal, copy, copyBtn, loading, errorBox, field } from './core.js';

const PERIODS = [['24h', 'Last 24 hours'], ['7d', 'Last 7 days'], ['30d', 'Last 30 days'], ['90d', 'Last 90 days']];

export async function openReportDialog({ ids = [], customer = '' } = {}) {
  let customers = [];
  let active = '';
  try { [customers, active] = await Promise.all([api.CustomerList(), api.ActiveCustomer()]); } catch { /* none */ }

  const mode = h('select', { 'aria-label': 'Entries' },
    ids.length ? h('option', { value: 'ids' }, `The ${ids.length} selected entr${ids.length === 1 ? 'y' : 'ies'}`) : null,
    h('option', { value: 'filter' }, 'A customer and time range'));
  const cust = h('select', { 'aria-label': 'Customer' },
    h('option', { value: '' }, 'All customers'), h('option', { value: '-' }, 'No customer'),
    customers.map((c) => h('option', { value: c.id }, c.name)));
  cust.value = customer || active || '';
  const since = h('select', { 'aria-label': 'Period' }, PERIODS.map(([v, l]) => h('option', { value: v }, l)));
  since.value = '7d';
  const title = h('input', { placeholder: 'Default: Edge review — <customer>' });
  const format = h('select', { 'aria-label': 'Format' }, h('option', { value: 'md' }, 'Markdown'), h('option', { value: 'html' }, 'HTML (standalone page, no scripts)'));
  const redact = h('input', { type: 'checkbox', checked: true });
  const redactWarn = h('p.err.hidden', { style: { margin: 0, fontSize: '12px' } }, 'Origin IPs will appear in the report. Only use this internally — a leaked origin IP lets anyone bypass Cloudflare.');
  redact.onchange = () => redactWarn.classList.toggle('hidden', redact.checked);
  const periodField = field('Period', since);
  const syncMode = () => periodField.classList.toggle('hidden', mode.value === 'ids');
  mode.onchange = syncMode;
  syncMode();
  const out = h('div');

  const spec = (save) => ({
    ids: mode.value === 'ids' ? ids : [],
    customer: cust.value,
    since: mode.value === 'ids' ? '' : since.value,
    title: title.value.trim(),
    format: format.value,
    redactOriginIps: redact.checked,
    save,
  });
  let busy = false;
  const build = async (save) => {
    if (busy) return null;
    busy = true;
    mount(out, loading(save ? 'Building and saving report…' : 'Building report…'));
    try {
      const run = await api.BuildReport(spec(save));
      mount(out, reportPreview(run.result));
      return run.result;
    } catch (e) {
      mount(out, errorBox(e));
      return null;
    } finally {
      busy = false;
    }
  };

  modal('Export report', [
    h('p.muted', { style: { margin: 0 } }, 'A customer-facing summary of the selected runs: findings, notes and Ray IDs. Request secrets are always removed.'),
    h('div.grid2', field('Include', mode), field('Customer', cust)),
    h('div.grid2', periodField, field('Format', format)),
    field('Title', title),
    h('label.check', redact, 'Replace origin IPs with placeholders (origin-1, origin-2…) — Cloudflare IPs are kept'),
    redactWarn,
    out,
  ], [
    { label: 'Close', onclick: (close) => close() },
    { label: 'Preview', onclick: () => build(false) },
    { label: 'Copy', onclick: async () => { const r = await build(false); if (r) copy(r.content, `Report copied (${r.format === 'html' ? 'HTML' : 'Markdown'})`); } },
    { label: 'Save to data dir', primary: true, onclick: async () => { const r = await build(true); if (r && r.path) toast('Report saved', 'ok'); } },
  ]);
}

function reportPreview(r) {
  return h('div', { style: { display: 'flex', flexDirection: 'column', gap: '8px' } },
    h('div.bar.wrap',
      h('span.chip', `${r.entries} entr${r.entries === 1 ? 'y' : 'ies'}`),
      h('span.chip', `${r.rayIds} Ray ID${r.rayIds === 1 ? '' : 's'}`),
      r.originIpsRedacted ? h('span.chip.ok', `${r.redactedIps} origin IP${r.redactedIps === 1 ? '' : 's'} redacted`) : h('span.chip.bad', 'origin IPs NOT redacted'),
      h('span.chip', r.format === 'html' ? 'HTML' : 'Markdown')),
    (r.warnings || []).map((w) => h('div.banner.warn', icon('alert'), h('div', h('p', w)))),
    r.path ? h('div.panel.panel-pad', h('div.section-title', 'Saved to'), h('div.codebox', h('pre.mono', r.path), copyBtn(r.path, 'Copy path'))) : null,
    h('div.codebox', h('pre.mono.report-preview', r.content), copyBtn(() => r.content, 'Copy report')));
}

// renderReportEntry shows a saved report from History.
export function renderReportEntry(data) {
  if (!data || typeof data !== 'object') return h('div.empty', 'No report data');
  return h('div.result', reportPreview(data));
}
