// Privacy & platform settings panel (shown in the Claude Code view):
// history redaction (keep secrets on/off, redact existing runs) and the
// Cloudflare IP ranges in use. Values from the backend go in as text nodes.
import { h, mount, api, toast, loading, errorBox, timeAgo } from './core.js';

const SOURCE = {
  live: { cls: 'ok', label: 'live', title: 'Checked against Cloudflare\'s API by this process' },
  cache: { cls: 'cf', label: 'cached', title: 'Loaded from cf-ips.json in the data directory' },
  embedded: { cls: 'warn', label: 'built in', title: 'The list compiled into Rayscope (no fetch has succeeded yet)' },
};

export function securityPanel() {
  const secrets = h('div');
  const ranges = h('div');

  const renderSecrets = async () => {
    try {
      const keep = await api.KeepSecrets();
      const box = h('input', { type: 'checkbox', checked: keep });
      box.onchange = async () => {
        try {
          await api.SetKeepSecrets(box.checked);
          toast(box.checked ? 'Secrets will be kept in history' : 'Secrets will be redacted from history', 'ok');
        } catch (e) { box.checked = !box.checked; toast(String(e.message || e), 'bad'); }
        renderSecrets();
      };
      const scrub = h('button.small', { title: 'Redact credentials in runs already saved' }, 'Redact existing history');
      scrub.onclick = async () => {
        if (!confirm('Redact Authorization / Cookie / API-key values, cookies and URL tokens in every saved run? This cannot be undone.')) return;
        scrub.disabled = true;
        try { const n = await api.RedactHistory(); toast(`Redacted ${n} run${n === 1 ? '' : 's'}`, 'ok'); }
        catch (e) { toast(String(e.message || e), 'bad'); }
        scrub.disabled = false;
      };
      mount(secrets,
        h('div.bar.wrap', h('label.check', box, 'Keep secrets in history'), h('span.grow'), scrub),
        h('p.dim', { style: { margin: '6px 0 0', fontSize: '12px' } }, keep
          ? 'On: runs are saved verbatim, including Authorization, Cookie and API-key headers, Set-Cookie values, curl credentials and URL tokens. Claude can read them through get_history.'
          : 'Off (default): before a run is saved, Authorization / Cookie / API-key header values, Set-Cookie values, curl credentials (-u, -b, bearer tokens, passwords in --data) and sensitive URL parameters (token, key, sig, code…) are replaced with [redacted]. Cookie names and the auth scheme are kept; the result on screen is unaffected. Re-running a redacted run from History sends the placeholder, so re-enter the credential.'));
    } catch (e) { mount(secrets, errorBox(e)); }
  };

  const renderRanges = async (refresh) => {
    mount(ranges, loading(refresh ? 'Fetching Cloudflare\'s IP list…' : 'Loading…'));
    try {
      const st = await api.CFIPs(!!refresh);
      const src = SOURCE[st.source] || SOURCE.embedded;
      const btn = h('button.small', { onclick: () => renderRanges(true) }, 'Refresh now');
      mount(ranges,
        h('div.bar.wrap',
          h('span.chip.' + src.cls, { title: src.title }, src.label),
          h('span.dim', `${(st.ipv4 || []).length} IPv4 · ${(st.ipv6 || []).length} IPv6 · ${(st.china || []).length} China Network`),
          st.checkedAt ? h('span.dim', 'checked ' + timeAgo(st.checkedAt)) : null,
          h('span.grow'), btn),
        st.error ? h('p.err', { style: { margin: '6px 0 0', fontSize: '12px' } }, st.error) : null,
        h('p.dim', { style: { margin: '6px 0 0', fontSize: '12px' } },
          'Used to tell Cloudflare\'s edge from an origin (CF chips, origin candidates, exposure and port-scan verdicts). Refreshed from ', h('span.mono', st.endpoint || 'api.cloudflare.com/client/v4/ips'),
          ' at most weekly in the background; offline, the cached or built-in list is used. A customer\'s own BYOIP / Magic Transit / Spectrum prefixes are set per customer.'));
    } catch (e) { mount(ranges, errorBox(e)); }
  };

  renderSecrets();
  renderRanges(false);
  return h('div.panel.panel-pad',
    h('div.section-title', 'Privacy · history redaction'), secrets,
    h('div.section-title', { style: { marginTop: '14px' } }, 'Cloudflare IP ranges'), ranges);
}
