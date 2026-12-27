// What you can set about a card: its name, how it looks and what it shows. The
// settings are kept in fwdash per page and card, so every browser shows the same.
// A panel says in opts what it can do; each card reads its settings from there,
// and a value it does not know counts as the default.
import { h, btn, seg, pick, check, icon, say } from './dom.js';
import { cardSet, saveCard, periodOf, RANGES } from './state.js';
import { beside } from './sheet.js';

// speed-2 is the second card of the kind speed on a page
export const kindOf = (id) => id.split('-')[0];
const cap = (t) => t[0].toUpperCase() + t.slice(1);
const PERIOD = { k: 'period', label: 'Period', type: 'pick', def: '', of: [['', 'As the page'], ...Object.entries(RANGES).map(([k, t]) => [k, k === 'live' ? 'Always live' : 'Always the ' + t])] };
const TINTS = [['', 'None'], ['blue', 'Blue'], ['teal', 'Teal'], ['violet', 'Violet'], ['pink', 'Pink']];
const LOOK = [{ k: 'size', label: 'Text size', type: 'seg', def: 'm', of: [['s', 'Small'], ['m', 'Normal'], ['l', 'Large']] }, { k: 'tint', label: 'Background', type: 'tint', def: '', of: TINTS }];
const optsOf = (p) => [...(p.opts || []), ...(p.period ? [PERIOD] : []), ...LOOK];
const all = (o) => o.def ?? o.of.map(([v]) => v), start = (o) => (o.type === 'many' ? all(o) : o.type === 'check' ? !!o.def : o.def);

function valid(o, v) {
  if (o.type === 'check') return typeof v === 'boolean' ? v : !!o.def;
  if (o.type === 'num') return Number.isFinite(v) ? Math.max(o.min, Math.min(o.max, v)) : o.def;
  if (o.type === 'many') { const l = Array.isArray(v) ? o.of.map(([x]) => x).filter((x) => v.includes(x)) : all(o); return l.length >= (o.least || 0) ? l : all(o); }
  if (typeof o.of === 'function') return typeof v === 'string' && v ? v : o.def; // a list that is only known while the page runs
  return o.of.some(([x]) => x === v) ? v : o.def;
}
// for opts: the parts a card shows, and from which value it turns red
export const showing = (...of) => ({ k: 'show', label: 'Show', type: 'many', least: 1, of });
export const limit = (k, label, def) => ({ k, label, type: 'num', min: 20, max: 100, unit: '%', def });
export const sigOf = (set) => JSON.stringify(Object.entries(set).sort(([a], [b]) => (a < b ? -1 : 1)));

// what one card goes by; without a page (a window over it) nothing is kept
export function options(p, page, id) {
  const by = new Map(optsOf(p).map((o) => [o.k, o])), raw = { ...(page ? cardSet(page, id) : null) };
  const me = {
    id, key: page + ' ' + id, sig: sigOf(raw), get: (k) => valid(by.get(k), raw[k]),
    // chosen in the card itself: kept like a setting, and the card goes on as it is
    put(k, v) {
      if (JSON.stringify(v) === JSON.stringify(start(by.get(k)))) delete raw[k]; else raw[k] = v;
      me.sig = sigOf(raw);
      if (page) saveCard(page, id, { ...raw }).catch((e) => say('Not saved: ' + e.message));
    },
  };
  const auto = p.named?.(me) || p.title, n = id.split('-')[1];
  me.auto = n && auto === p.title ? `${auto} ${n}` : auto;
  me.title = (typeof raw.name === 'string' && raw.name.trim()) || me.auto;
  me.view = periodOf(p.period ? me.get('period') : '');
  return me;
}

// ---------- the panel with the settings, beside the page ----------
let now = null; // { win, end, grid, id, sync }
export const closeEdit = () => { if (!now) return false; const { win, end } = now; end(); win.close(); return true; };
// the card you edit moves out from under the panel
export function followCard() {
  if (!now) return;
  const { win, grid, id } = now, host = grid.root.parentElement, it = grid.items.find((i) => i.id === id);
  if (!it) { closeEdit(); return; }
  for (const [k, el] of grid.els) el.classList.toggle('edited', k === id);
  const edge = win.el.getBoundingClientRect(), phone = innerWidth <= 700, p = grid.px(it), x = host.offsetLeft + p.x, free = innerWidth - edge.width - 20;
  const by = phone || grid.one ? 0 : Math.round(Math.max(0, Math.min(x + p.w - free, x - 20)));
  host.style.transform = by ? `translateX(-${by}px)` : '';
  document.documentElement.style.setProperty('--beside', phone ? '0px' : Math.max(0, Math.round(host.offsetLeft + host.offsetWidth - free)) + 'px');
  now.sync();
}
addEventListener('resize', followCard);

function control(o, card, set) {
  const get = () => card().get(o.k);
  if (o.type === 'check') { const c = check(o.label, get(), (v) => set(o.k, v)); return { el: c, sync: () => { c.firstChild.checked = get(); } }; }
  const box = (...kids) => h('div', { class: 'cset', role: 'group', 'aria-label': o.label }, h('h3', {}, o.label), kids, o.hint ? h('small', {}, o.hint) : null);
  if (o.type === 'num') {
    const out = h('b', {}), r = h('input', { type: 'range', min: o.min, max: o.max, step: o.step || 1, 'aria-label': o.label, on: { input: () => { out.textContent = r.value + (o.unit || ''); set(o.k, +r.value); } } });
    return { el: box(h('div', { class: 'slide' }, r, out)), sync: () => { const v = get(); if (document.activeElement !== r) r.value = v; out.textContent = v + (o.unit || ''); } };
  }
  if (o.type === 'many') {
    const boxes = o.of.map(([v, t]) => { const c = check(t, false, (on) => { const l = get(); set(o.k, o.of.map(([x]) => x).filter((x) => (x === v ? on : l.includes(x)))); }); c.v = v; return c; });
    return { el: box(h('div', { class: 'ticks' }, boxes)), sync: () => { const l = get(); for (const c of boxes) { c.firstChild.checked = l.includes(c.v); c.firstChild.disabled = l.length <= (o.least || 0) && l.includes(c.v); } } }; // the last one stays
  }
  if (o.type === 'pick') {
    const s = pick(o.label, (v) => set(o.k, v)), list = () => { const l = typeof o.of === 'function' ? o.of() : o.of, v = get(); return l.some(([x]) => x === v) ? l : [...l, [v, v]]; };
    return { el: box(s), sync: () => s.fill(list(), get()) };
  }
  const s = seg(o.label, o.of, get(), (v) => set(o.k, v));
  if (o.type === 'tint') { s.className = 'tints'; for (const b of s.children) { b.title = b.textContent; if (b.value) { b.dataset.tint = b.value; b.setAttribute('aria-label', b.textContent); b.textContent = ''; } } }
  return { el: box(s), sync: () => s.set(get()) };
}

export function editCard(grid, id) {
  if (now?.id === id && now.grid === grid) return;
  const p = grid.panels[kindOf(id)], card = () => options(p, grid.page, id), msg = h('span', { class: 'muted', role: 'status' });
  const told = (q) => q.then(() => { msg.textContent = 'Saved'; setTimeout(() => { if (msg.textContent === 'Saved') msg.textContent = ''; }, 1500); }, (e) => { msg.textContent = 'Not saved: ' + e.message; });
  const set = (k, v) => { const o = optsOf(p).find((x) => x.k === k), raw = { ...cardSet(grid.page, id) }; if (v === '' || (o && JSON.stringify(v) === JSON.stringify(start(o)))) delete raw[k]; else raw[k] = v; told(grid.setCard(id, raw, k)); };
  const name = h('input', { type: 'text', maxlength: 40, autocomplete: 'off', 'aria-label': 'Name', on: { input: () => set('name', name.value.trim() ? name.value : '') } });
  const parts = optsOf(p).map((o) => control(o, card, set)), back = btn('Default settings', () => told(grid.setCard(id, null, 'reset')));
  const body = [h('div', { class: 'cset' }, h('h3', {}, 'Name'), name), parts.map((x) => x.el), h('div', { class: 'acts2' }, btn('Duplicate', () => { const to = grid.copy(id); if (to) editCard(grid, to); }, { ic: 'copy' }), back, msg)].flat();
  const sync = () => { const c = card(); name.placeholder = c.auto; if (document.activeElement !== name) name.value = cardSet(grid.page, id).name || ''; for (const x of parts) x.sync(); back.disabled = !Object.keys(cardSet(grid.page, id)).length; now?.win.title(c.title, p.title === c.title ? 'Settings of this card' : 'Settings of this card, ' + p.title); };
  if (now) { now.win.body.replaceChildren(...body); now.win.body.scrollTop = 0; } else {
    const me = {}, host = grid.root.parentElement; // the panel stays while you go from card to card
    const end = me.end = () => {
      if (now !== me) return;
      now = null;
      host.style.removeProperty('transform'); document.documentElement.style.removeProperty('--beside');
      for (const el of me.grid.els.values()) el.classList.remove('edited');
      me.grid.els.get(me.id)?.querySelector('.cover')?.focus({ preventScroll: true });
    };
    me.win = beside('', '', { onwidth: followCard, onclose: end });
    me.win.body.append(...body); now = me;
  }
  Object.assign(now, { grid, id, sync });
  followCard();
  grid.els.get(id)?.scrollIntoView({ block: innerWidth <= 700 ? 'start' : 'nearest', behavior: 'smooth' });
  say('Settings of ' + card().title);
}
