// Core helpers. SECURITY: response data (headers, bodies, titles) is
// untrusted. Never assign it via innerHTML — `h()` only creates text nodes.

// ---------- backend API (Wails bindings or local HTTP bridge) ----------
const bridgeToken = () => document.querySelector('meta[name="bridge-token"]')?.content;

function wailsApp() {
  return window.go && window.go.app && window.go.app.App;
}

async function waitForBackend() {
  if (bridgeToken()) return;
  for (let i = 0; i < 100 && !wailsApp(); i++) await new Promise((r) => setTimeout(r, 30));
}

export async function call(method, ...args) {
  await waitForBackend();
  const w = wailsApp();
  if (w && w[method]) return w[method](...args);
  const token = bridgeToken();
  if (!token) throw new Error('backend not available');
  const r = await fetch('/api/' + method, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Bridge-Token': token },
    body: JSON.stringify(args),
  });
  const text = await r.text();
  let j;
  try { j = JSON.parse(text); } catch { throw new Error(text || r.statusText); }
  if (!r.ok) throw new Error(j.error || r.statusText);
  return j.result;
}

export const api = new Proxy({}, { get: (_, name) => (...args) => call(name, ...args) });

// ---------- DOM ----------
const SVG_NS = 'http://www.w3.org/2000/svg';

/** h('div.class#id', {attrs/on*}, ...children) — children: Node | string | number | array | null */
export function h(sel, attrs, ...children) {
  if (attrs == null || typeof attrs !== 'object' || attrs instanceof Node || Array.isArray(attrs)) {
    if (attrs !== undefined && attrs !== null) children.unshift(attrs);
    attrs = {};
  }
  const m = sel.match(/^([a-z0-9]+)?((?:[.#][\w-]+)*)$/i);
  const tag = (m && m[1]) || 'div';
  const el = document.createElement(tag);
  if (m && m[2]) {
    for (const part of m[2].match(/[.#][\w-]+/g)) {
      if (part[0] === '.') el.classList.add(part.slice(1));
      else el.id = part.slice(1);
    }
  }
  for (const [k, v] of Object.entries(attrs)) {
    if (v == null || v === false) continue;
    if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2).toLowerCase(), v);
    else if (k === 'class') el.className += (el.className ? ' ' : '') + v;
    else if (k === 'style' && typeof v === 'object') Object.assign(el.style, v);
    else if (k === 'value') el.value = v;
    else if (k === 'checked' || k === 'disabled' || k === 'selected') el[k] = !!v;
    else if (k === 'dataset') Object.assign(el.dataset, v);
    else el.setAttribute(k, v === true ? '' : String(v));
  }
  append(el, children);
  return el;
}

export function append(el, children) {
  for (const c of children.flat(Infinity)) {
    if (c == null || c === false || c === '') continue;
    el.appendChild(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

export function clear(el) {
  while (el.firstChild) el.removeChild(el.firstChild);
  return el;
}

export function mount(el, ...children) {
  clear(el);
  return append(el, children);
}

// ---------- icons (stroke paths, 24x24) ----------
const ICONS = {
  send: 'M22 2 11 13M22 2l-7 20-4-9-9-4z',
  lock: 'M5 11h14v10H5zM8 11V7a4 4 0 0 1 8 0v4',
  globe: 'M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20zM2 12h20M12 2a15 15 0 0 1 0 20M12 2a15 15 0 0 0 0 20',
  shield: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z',
  split: 'M16 3h5v5M8 3H3v5M21 3l-7 7M3 3l7 7M12 22v-8',
  route: 'M6 19a2 2 0 1 0 0-4 2 2 0 0 0 0 4zM18 9a2 2 0 1 0 0-4 2 2 0 0 0 0 4zM6 15V9a4 4 0 0 1 4-4h6M18 9v6a4 4 0 0 1-4 4H8',
  list: 'M9 6h12M9 12h12M9 18h12M4 6h.01M4 12h.01M4 18h.01',
  clock: 'M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20zM12 6v6l4 2',
  bot: 'M12 8V4H8M4 8h16v12H4zM2 14h2M20 14h2M9 13v2M15 13v2',
  copy: 'M9 9h11v11H9zM5 15H4V4h11v1',
  trash: 'M3 6h18M8 6V4h8v2M6 6l1 14h10l1-14',
  play: 'M6 4l14 8-14 8z',
  plus: 'M12 5v14M5 12h14',
  x: 'M18 6 6 18M6 6l12 12',
  alert: 'M12 9v4M12 17h.01M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z',
  info: 'M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20zM12 16v-4M12 8h.01',
  check: 'M20 6 9 17l-5-5',
  terminal: 'M4 17l6-6-6-6M12 19h8',
  sun: 'M12 17a5 5 0 1 0 0-10 5 5 0 0 0 0 10zM12 1v2M12 21v2M4.2 4.2l1.4 1.4M18.4 18.4l1.4 1.4M1 12h2M21 12h2M4.2 19.8l1.4-1.4M18.4 5.6l1.4-1.4',
  moon: 'M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z',
  edit: 'M12 20h9M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4z',
  external: 'M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6M15 3h6v6M10 14 21 3',
  cloud: 'M18 10h-1.3A8 8 0 1 0 9 20h9a5 5 0 0 0 0-10z',
  save: 'M19 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11l5 5v11a2 2 0 0 1-2 2zM17 21v-8H7v8M7 3v5h8',
  flask: 'M9 3h6M10 3v6L4 19a1 1 0 0 0 1 2h14a1 1 0 0 0 1-2L14 9V3',
  users: 'M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2M9 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM23 21v-2a4 4 0 0 0-3-3.87M16 3.13a4 4 0 0 1 0 7.75',
  target: 'M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20zM12 18a6 6 0 1 0 0-12 6 6 0 0 0 0 12zM12 14a2 2 0 1 0 0-4 2 2 0 0 0 0 4z',
  radar: 'M19.07 4.93A10 10 0 1 0 22 12M12 12l7-7M12 12a3 3 0 1 0 0-6',
  search: 'M11 19a8 8 0 1 0 0-16 8 8 0 0 0 0 16zM21 21l-4.35-4.35',
};

export function icon(name, cls) {
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '2');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  svg.setAttribute('aria-hidden', 'true');
  if (cls) svg.setAttribute('class', cls);
  const p = document.createElementNS(SVG_NS, 'path');
  p.setAttribute('d', ICONS[name] || ICONS.info);
  svg.appendChild(p);
  return svg;
}

// ---------- utils ----------
export const fmtMs = (v) => (v == null ? '—' : v < 10 ? v.toFixed(1) : Math.round(v).toString());
export const fmtBytes = (n) => (n == null ? '—' : n < 1024 ? n + ' B' : n < 1048576 ? (n / 1024).toFixed(1) + ' KB' : (n / 1048576).toFixed(2) + ' MB');
export const statusClass = (s) => 's' + (s ? Math.floor(s / 100) : 0);

export function timeAgo(iso) {
  const d = (Date.now() - new Date(iso).getTime()) / 1000;
  if (d < 45) return 'just now';
  if (d < 3600) return Math.round(d / 60) + 'm ago';
  if (d < 86400) return Math.round(d / 3600) + 'h ago';
  return new Date(iso).toLocaleString();
}

export async function copy(text, what = 'Copied') {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    const ta = h('textarea', { style: { position: 'fixed', opacity: 0 } }, text);
    document.body.appendChild(ta);
    ta.select();
    document.execCommand('copy');
    ta.remove();
  }
  toast(what, 'ok');
}

export function copyBtn(getText, title = 'Copy') {
  return h('button.ghost.icon.copy-btn', { title, onclick: (e) => { e.stopPropagation(); copy(typeof getText === 'function' ? getText() : getText); } }, icon('copy'));
}

export function toast(msg, kind = 'info', onclick) {
  const t = h('div.toast.' + kind, { onclick }, msg);
  document.getElementById('toasts').appendChild(t);
  setTimeout(() => t.remove(), kind === 'claude' ? 8000 : 2600);
}

export function modal(title, content, buttons = []) {
  const root = document.getElementById('modal-root');
  const close = () => clear(root);
  const back = h('div.modal-backdrop', { onclick: (e) => { if (e.target === back) close(); } },
    h('div.modal', { role: 'dialog', 'aria-label': title },
      h('header', title, h('button.ghost.icon', { onclick: close, title: 'Close' }, icon('x'))),
      h('div.content', content),
      buttons.length ? h('footer', buttons.map((b) => h('button' + (b.primary ? '.primary' : ''), { onclick: () => b.onclick(close) }, b.label))) : null,
    ));
  mount(root, back);
  const first = back.querySelector('input, textarea, select');
  if (first) first.focus();
  const onKey = (e) => { if (e.key === 'Escape') { close(); document.removeEventListener('keydown', onKey); } };
  document.addEventListener('keydown', onKey);
  return close;
}

export function loading(text = 'Working…') {
  return h('div.loading', h('span.spinner'), text);
}

export function errorBox(err) {
  return h('div.banner.bad', icon('alert'), h('div', h('h3', 'Error'), h('p', String(err && err.message ? err.message : err))));
}

export function store(key, val) {
  try {
    if (val === undefined) return JSON.parse(localStorage.getItem('wr.' + key) || 'null');
    localStorage.setItem('wr.' + key, JSON.stringify(val));
  } catch { return null; }
}

// toggle chip group: returns {el, get()}
export function chipToggles(options, selected, { single = false } = {}) {
  const sel = new Set(selected);
  const el = h('div.chips');
  const render = () => {
    clear(el);
    for (const o of options) {
      const key = typeof o === 'string' ? o : o.key;
      const label = typeof o === 'string' ? o : o.label;
      el.appendChild(h('span.chip.toggle' + (sel.has(key) ? '.on' : ''), {
        role: 'checkbox', 'aria-checked': sel.has(key) ? 'true' : 'false', tabindex: 0, title: o.title || '',
        onclick: () => {
          if (single) { sel.clear(); sel.add(key); } else if (sel.has(key)) sel.delete(key); else sel.add(key);
          render();
        },
        onkeydown: (e) => { if (e.key === ' ' || e.key === 'Enter') { e.preventDefault(); e.target.click(); } },
      }, label));
    }
  };
  render();
  return { el, get: () => options.map((o) => (typeof o === 'string' ? o : o.key)).filter((k) => sel.has(k)), set: (v) => { sel.clear(); v.forEach((k) => sel.add(k)); render(); } };
}

export function field(label, input) {
  return h('label.field', h('span', label), input);
}

export function tabs(defs, initial) {
  // defs: [{key,label,count,render:()=>Node}]
  const bar = h('div.tabs', { role: 'tablist' });
  const body = h('div');
  let active = initial || (defs[0] && defs[0].key);
  const show = (key) => {
    active = key;
    clear(bar);
    for (const d of defs) {
      bar.appendChild(h('button.tab' + (d.key === active ? '.active' : ''), { role: 'tab', 'aria-selected': d.key === active ? 'true' : 'false', onclick: () => show(d.key) },
        d.label, d.count != null ? h('span.count', ' ' + d.count) : null));
    }
    const d = defs.find((x) => x.key === key) || defs[0];
    mount(body, d ? d.render() : null);
  };
  show(active);
  return h('div.panel', bar, body);
}

// ---------- tiny event bus for cross-view navigation ----------
export const bus = new EventTarget();
export const emit = (type, detail) => bus.dispatchEvent(new CustomEvent(type, { detail }));
export const on = (type, fn) => bus.addEventListener(type, (e) => fn(e.detail));
export const go = (view, prefill) => emit('navigate', { view, prefill });
