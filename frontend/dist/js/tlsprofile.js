// Client TLS profiles: Go's own crypto/tls, or a browser ClientHello sent
// through uTLS. Keys match probe.TLSProfiles.
import { h } from './core.js';

export const TLS_PROFILES = [
  { key: 'go', label: 'Go', hello: 'Go crypto/tls (default)' },
  { key: 'chrome', label: 'Chrome', hello: 'uTLS Chrome ClientHello' },
  { key: 'firefox', label: 'Firefox', hello: 'uTLS Firefox ClientHello' },
  { key: 'safari', label: 'Safari', hello: 'uTLS Safari (macOS) ClientHello' },
  { key: 'ios', label: 'iOS', hello: 'uTLS iOS Safari ClientHello' },
  { key: 'edge', label: 'Edge', hello: 'uTLS Chrome ClientHello (Edge is Chromium)' },
];

export const TLS_PROFILE_NOTE = 'Browser TLS profiles only run against the active customer\'s zones — they are for testing that customer\'s own Bot Management. They don\'t apply to HTTP/3.';

export function tlsProfileSelect(value) {
  const sel = h('select', { 'aria-label': 'TLS fingerprint', title: TLS_PROFILE_NOTE },
    TLS_PROFILES.map((p) => h('option', { value: p.key, title: p.hello }, p.key === 'go' ? 'Go (default)' : p.label + ' ClientHello')));
  sel.value = value && TLS_PROFILES.some((p) => p.key === value) ? value : 'go';
  return sel;
}
