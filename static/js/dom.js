// Building blocks of the page: elements, icons, number and time formats, the
// hover text and small shared pieces. Text always goes in as text, never as
// HTML, so a hostile name in a log line stays plain text.

const SVG = 'http://www.w3.org/2000/svg';
export const $ = (q, r = document) => r.querySelector(q);

function listen(el, on) {
  // one listener per kind of event; morph() swaps the function behind it
  el._on ||= {};
  for (const [e, f] of Object.entries(on)) {
    if (!(e in el._on)) el.addEventListener(e, (ev) => el._on[e]?.(ev));
    el._on[e] = f;
  }
}
export function fill(el, p, kids) {
  for (const [k, v] of Object.entries(p || {})) {
    if (v == null || v === false) continue;
    if (k === 'on') listen(el, v);
    else if (k === 'css') for (const [n, x] of Object.entries(v)) el.style.setProperty(n, x);
    else el.setAttribute(k, v === true ? '' : v);
  }
  el.append(...flat(kids));
  return el;
}
const flat = (kids) => kids.flat(9).filter((x) => x != null && x !== false && x !== '').map((x) => (x instanceof Node ? x : String(x)));
export const h = (tag, p, ...kids) => fill(document.createElement(tag), p, kids);
export const s = (tag, p, ...kids) => fill(document.createElementNS(SVG, tag), p, kids);

// Give an element new contents while touching only what differs: the scroll
// position, the keyboard focus and a text selection survive a live update.
// keep(el) in the new contents stands for an element that looks after itself
// (a graph, the map): it stays exactly where it is.
export const keep = (el) => { const c = document.createComment(''); c._el = el; kept = true; return c; };
let kept = false;
function real(n) {
  if (n._el) return n._el;
  if (kept && n.nodeType === 1) { const w = document.createTreeWalker(n, NodeFilter.SHOW_COMMENT), all = []; while (w.nextNode()) if (w.currentNode._el) all.push(w.currentNode); for (const c of all) c.replaceWith(c._el); }
  return n;
}
export function morph(to, ...kids) {
  const next = flat(kids).map((k) => (k instanceof Node ? k : document.createTextNode(k)));
  let keyed = null;
  next.forEach((n, i) => {
    let o = to.childNodes[i];
    if (n._el) { if (o !== n._el) to.insertBefore(n._el, o || null); return; }
    const key = n.nodeType === 1 && n.getAttribute('data-key');
    if (key && o && o.getAttribute?.('data-key') !== key) {
      keyed ||= new Map([...to.children].filter((c) => c.hasAttribute('data-key')).map((c) => [c.getAttribute('data-key'), c]));
      const found = keyed.get(key);
      to.insertBefore(found || real(n), o);
      if (!found) return;
      o = found;
    }
    if (!o) to.append(real(n)); else if (o !== n) patch(o, n);
  });
  while (to.childNodes.length > next.length) to.lastChild.remove();
  return to;
}
function patch(o, n) {
  if (o.nodeType !== n.nodeType || o.nodeName !== n.nodeName || o._self) { o.replaceWith(real(n)); return; }
  if (o.nodeType === 3) { if (o.data !== n.data) o.data = n.data; return; }
  if (o.style.cssText !== n.style.cssText) o.style.cssText = n.style.cssText;
  for (const a of n.attributes) if (a.name !== 'style' && o.getAttribute(a.name) !== a.value) o.setAttribute(a.name, a.value);
  for (const a of [...o.attributes]) if (a.name !== 'style' && !n.hasAttribute(a.name)) o.removeAttribute(a.name);
  if (n._on || o._on) { for (const e in o._on || {}) if (!n._on?.[e]) o._on[e] = null; if (n._on) listen(o, n._on); }
  morph(o, ...n.childNodes);
  if (o.nodeName === 'SELECT' && o !== document.activeElement) { const v = [...n.options].find((x) => x.hasAttribute('selected')); if (v && o.value !== v.value) o.value = v.value; }
}

// ---------- icons (drawn on a 24 × 24 grid) ----------
const ICON = {
  settings: 'M4 7h9M19 7h1M16 4.5a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5zM4 17h1M11 17h9M8 14.5a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5z',
  edit: 'M4 20l1-4.5L16 4.5a2.1 2.1 0 0 1 3 0l.5.5a2.1 2.1 0 0 1 0 3L8.5 19zM13.5 7l3.5 3.5', copy: 'M9 9h11v11H9zM5 15H4V4h11v1',
  bell: 'M6 15V10a6 6 0 0 1 12 0v5l2 2H4zM10 20h4', belloff: 'M4 4l16 16M8.5 5.1A6 6 0 0 1 18 10v3.5M6 9.5V15l-2 2h13M10 20h4', watch: 'M6 15V10a6 6 0 0 1 12 0v5l2 2H4zM10 20h4M2 8.5c0-2 1-4 3-5M22 8.5c0-2-1-4-3-5',
  lock: 'M5 11h14v9H5zM8 11V8a4 4 0 0 1 8 0v3', unlock: 'M5 11h14v9H5zM8 11V8a4 4 0 0 1 7.5-2', pause: 'M8 5v14M16 5v14', play: 'M6.5 4l12 8-12 8z', down: 'M12 4v11M7 11l5 5 5-5M5 20h14',
  sun: 'M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM12 2v3M12 19v3M2 12h3M19 12h3M5 5l2 2M17 17l2 2M19 5l-2 2M7 17l-2 2',
  full: 'M4 9V4h5M20 9V4h-5M4 15v5h5M20 15v5h-5', close: 'M6 6l12 12M18 6L6 18', plus: 'M12 5v14M5 12h14', minus: 'M5 12h14', undo: 'M8 4L4 8l4 4M4 8h10a6 6 0 0 1 0 12h-3',
  alert: 'M12 4l9 16H3zM12 10v4M12 17h.01', ok: 'M5 12l5 5 9-10', info: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 11v5M12 8h.01', month: 'M4 6.5h16v14H4zM4 10.5h16M8 3.5v4M16 3.5v4',
  signout: 'M13 4H5v16h8M10 12h10M16.5 8.5L20 12l-3.5 3.5',
  list: 'M4 6l1.5 1.5L8 5M11.5 6.5H20M4 12l1.5 1.5L8 11M11.5 12.5H20M4 18l1.5 1.5L8 17M11.5 18.5H20',
  search: 'M10.5 3.5a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM15.5 15.5l5 5', left: 'M15 6l-6 6 6 6', right: 'M9 6l6 6-6 6', bin: 'M5 7h14M9 7V4h6v3M7 7l1 13h8l1-13', hide: 'M4 4l16 16M10 6c5-1 9 3 11 6-1 1-2 3-4 4M7 7c-2 1-4 3-5 5 2 3 6 7 11 6',
};
export const icon = (n, size = 20) => s('svg', { viewBox: '0 0 24 24', width: size, height: size, class: 'ic', 'aria-hidden': 'true' }, s('path', { d: ICON[n] }));

// ---------- numbers and times ----------
const L = 'en-GB', nf = new Intl.NumberFormat(L), DAY = 864e5;
export const num = (n) => nf.format(Math.round(Number(n) || 0));
export const compact = (n) => (n >= 1e6 ? (n / 1e6).toFixed(n < 1e7 ? 1 : 0) + 'M' : n >= 1e4 ? (n / 1e3).toFixed(n < 1e5 ? 1 : 0) + 'k' : num(n));
export function bytes(b) {
  b = Number(b) || 0;
  const u = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  let i = 0;
  while (b >= 999.5 && i < u.length - 1) { b /= 1000; i++; }
  return (i && b < 100 ? b.toFixed(1) : b.toFixed(0)) + ' ' + u[i];
}
export function bps(b) {
  b = Number(b) || 0;
  if (b >= 1e9) return (b / 1e9).toFixed(b >= 1e10 ? 1 : 2) + ' Gbps';
  if (b >= 999.5e3) return (b / 1e6).toFixed(b >= 99.95e6 ? 0 : 1) + ' Mbps';
  if (b >= 999.5) return (b / 1e3).toFixed(0) + ' kbps';
  return b.toFixed(0) + ' bps';
}
export const ms = (v) => v.toFixed(v < 100 ? 1 : 0) + ' ms';
export const pct = (v) => v.toFixed(v > 0 && v < 10 ? 1 : 0) + '%';
export const UNIT = { bps, bytes, ms, pct, n: (v) => (Number.isInteger(v) ? num(v) : v < 1 ? String(+v.toFixed(2)) : v.toFixed(1)) };
const tf = (o) => { const f = new Intl.DateTimeFormat(L, { hourCycle: 'h23', ...o }); return (t) => f.format(t); };
export const clock = tf({ hour: '2-digit', minute: '2-digit', second: '2-digit' });
export const hm = tf({ hour: '2-digit', minute: '2-digit' });
export const date = tf({ day: 'numeric', month: 'short', year: 'numeric' });
export const dayMonth = tf({ day: 'numeric', month: 'short' });
export const monthName = tf({ month: 'long', year: 'numeric' });
export const monthShort = tf({ month: 'short', year: '2-digit' });
export const when = tf({ day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' });
const dayTime = tf({ day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' });
export const at = (t) => (new Date(t).toDateString() === new Date().toDateString() ? hm(t) : Date.now() - t < 300 * DAY ? dayTime(t) : date(t)); // short: today only the time
export function ago(t) {
  if (!t) return 'never';
  const x = Math.max(0, (Date.now() - t) / 1000);
  if (x < 60) return Math.round(x) + ' s ago';
  if (x < 3600) return Math.round(x / 60) + ' min ago';
  if (x < 86400) return Math.round(x / 3600) + ' h ago';
  const d = Math.round(x / 86400);
  return d + (d === 1 ? ' day ago' : ' days ago');
}
export const span = (sec) => (sec >= 86400 ? plural(Math.floor(sec / 86400), 'day') + ' ' : '') + Math.floor((sec % 86400) / 3600) + ' h';
export const plural = (n, one, many = one + 's') => num(n) + ' ' + (n === 1 ? one : many);
export const cap = (t) => { t = String(t || ''); return t && t[0].toUpperCase() + t.slice(1); };
export const time = (t, f = ago) => h('span', { title: when(t) }, f(t)); // short on the page, exact when hovered

// ---------- the hover text ----------
const tip = h('div', { class: 'tip', role: 'status', hidden: true });
document.body.append(tip);
let tipAt = [0, 0];
export function showTip(x, y, ...rows) {
  tipAt = [x, y];
  morph(tip, rows.flat().filter(Boolean).map((r) => (r instanceof Node && r.nodeName === 'DIV' ? r : h('div', {}, r))));
  tip.hidden = false;
  const w = tip.offsetWidth, t = tip.offsetHeight;
  tip.style.transform = `translate(${Math.max(6, x + 16 + w > innerWidth ? x - w - 12 : x + 16)}px,${Math.max(6, y + t + 20 > innerHeight ? y - t - 12 : y + 16)}px)`;
}
export const retip = (...rows) => { if (!tip.hidden) showTip(...tipAt, ...rows); };
export const hideTip = () => { tip.hidden = true; };
export const tipHome = (el) => el.append(tip); // a window over the page needs the hover text inside it

const spoken = h('div', { class: 'sr', 'aria-live': 'polite' });
document.body.append(spoken);
export const say = (t) => { spoken.textContent = t; }; // for screen readers

// ---------- small shared pieces ----------
export const key = (color, cls = '') => h('i', { class: 'key ' + cls, css: { background: color } });
export const legend = (list) => h('div', { class: 'legend' }, list.map(([c, t, cls]) => h('span', {}, key(c, cls), t)));
export const state = (tone, ...text) => h('span', { class: 'state ' + tone }, tone ? icon(tone === 'ok' ? 'ok' : 'alert', 14) : null, h('span', {}, text));
export const act = (a, text) => h('span', { class: 'act ' + a }, icon(a === 'block' ? 'close' : a === 'warn' ? 'alert' : 'ok', 14), text || { block: 'Blocked', pass: 'Allowed', warn: 'Not blocked' }[a]);
export const SEV = { High: ['bad', 'High'], Med: ['warn', 'Medium'], Low: ['', 'Low'] };
export const sev = (v) => (SEV[v] ? state(...SEV[v]) : v || '');
export const tag = (tone, ...text) => h('span', { class: 'tag ' + tone }, text);
export const note = (...t) => h('p', { class: 'note' }, t);
export const empty = (...t) => h('p', { class: 'empty' }, t);
export const reading = (t = 'Loading…') => h('p', { class: 'empty reads', role: 'status' }, t); // with a moving line: it is still coming
export const callout = (tone, title, ...text) => h('div', { class: 'callout ' + tone, role: tone === 'bad' ? 'alert' : null }, h('b', {}, title), text.length ? h('span', {}, text) : null);
export const kv = (rows) => h('dl', { class: 'kv' }, rows.filter(Boolean).map(([k, ...v]) => h('div', {}, h('dt', {}, k), h('dd', {}, v))));
export const link = (text, fn, p = {}) => h('button', { type: 'button', class: 'link', ...p, on: { click: fn } }, text);
export const btn = (text, fn, p = {}) => h('button', { type: 'button', ...p, class: 'btn ' + (p.class || ''), on: { click: fn } }, p.ic ? icon(p.ic, 16) : null, text);
export const iconBtn = (ic, label, fn, ...extra) => h('button', { type: 'button', class: 'iconb', 'aria-label': label, title: label, on: { click: fn } }, icon(ic), extra);
export const web = (url, ...text) => (/^https:\/\//.test(url || '') ? h('a', { class: 'link', href: url, target: '_blank', rel: 'noopener noreferrer' }, text) : text);
export const meter = (label, v, text, tone = '') => h('div', { class: 'meter ' + tone }, h('span', {}, label), h('i', { css: { '--w': Math.min(100, Math.max(0, v)).toFixed(1) + '%' } }), h('b', {}, text));

// cols: ['Name', '#Right-aligned', …]; a row is a list of cells
export const table = (cols, rows, cls = '') => h('table', { class: cls },
  h('thead', {}, h('tr', {}, cols.map((c) => h('th', { class: c[0] === '#' ? 'n' : null }, c.replace('#', ''))))),
  h('tbody', {}, rows.map((r) => h('tr', { 'data-key': r.key, class: r.cls }, (r.cells || r).map((c, i) => h('td', { class: cols[i][0] === '#' ? 'n' : null }, c))))));

// rows: [name, value, small text]
export function barList(rows, fmt, cls = '') {
  const m = Math.max(...rows.map((r) => r[1]), 1e-9);
  return h('ul', { class: 'barlist ' + cls }, rows.map(([t, v, sub]) => h('li', {}, h('span', { class: 'bl-t' }, t, sub ? h('small', {}, sub) : null), h('b', {}, fmt(v)), h('i', { css: { '--w': (v / m * 100).toFixed(1) + '%' } }))));
}
// one item of a list: a title with small text on the left, a state on the right
export const row = (tone, title, sub, right, rsub, p = {}) => h('li', { class: tone, ...p }, h('div', {}, h('b', {}, title), sub ? h('small', {}, sub) : null), right || rsub ? h('div', { class: 'r' }, right, rsub ? h('small', {}, rsub) : null) : null);

export function seg(label, opts, on, fn) {
  const el = h('div', { class: 'seg', role: 'group', 'aria-label': label });
  el.set = (v) => { for (const b of el.children) b.setAttribute('aria-pressed', String(b.value === v)); };
  el.append(...opts.map(([v, t, title]) => h('button', { type: 'button', value: v, title, on: { click: () => { el.set(v); fn(v); } } }, t)));
  el.set(on);
  return el;
}
// a list to choose from whose options change while the page runs
export function pick(label, fn) {
  const el = h('select', { 'aria-label': label, title: label, on: { change: () => fn(el.value) } });
  let sig = '';
  el.fill = (opts, v) => {
    const now = JSON.stringify([opts, v]);
    if (now === sig) return;
    sig = now;
    el.replaceChildren(...opts.map(([o, t]) => h('option', { value: o }, t)));
    el.value = v;
  };
  return el;
}
export const check = (label, on, fn, p = {}) => h('label', { class: 'check', title: p.title }, h('input', { type: 'checkbox', name: p.name, checked: on, on: { change: (e) => fn?.(e.target.checked) } }), h('span', {}, label));

// what this browser remembers for itself; the layout is kept on the server
export const store = {
  get: (k, d) => { try { return JSON.parse(localStorage.getItem('fwdash.' + k)) ?? d; } catch { return d; } },
  set: (k, v) => { try { localStorage.setItem('fwdash.' + k, JSON.stringify(v)); } catch { /* private window */ } },
};
