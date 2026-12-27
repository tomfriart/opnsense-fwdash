// Windows over the page: a drawer at the side and the full view. The browser's
// own dialog keeps the focus inside, closes with Escape and gives it back.
import { h, icon, btn, store, tipHome, hideTip, morph } from './dom.js';

const open = [];
export function sheet(cls, title, { sub = '', onclose = () => {}, leave = () => true, tools = null } = {}) { // leave() says whether the user may close it now
  const head = h('h2', {}, title), small = h('small', {}, sub), body = h('div', { class: 'sheet-body' });
  const el = h('dialog', { class: cls, 'aria-label': title }, h('header', { class: 'p-head' }, h('div', { class: 'grow1' }, head, small), tools, h('button', { type: 'button', class: 'iconb', 'aria-label': 'Close', title: 'Close', on: { click: () => { if (leave()) el.close(); } } }, icon('close'))), body);
  let from = null;
  el.addEventListener('pointerdown', (e) => { from = e.target; });
  el.addEventListener('click', (e) => { if (e.target === el && from === el && leave()) el.close(); });
  el.addEventListener('cancel', (e) => { if (e.target === el && !leave()) e.preventDefault(); }); // beside it, not a drag that ends there
  el.addEventListener('keydown', (e) => { const m = e.key === 'Escape' && el.querySelector('details.menu[open]'); if (m) { e.preventDefault(); e.stopPropagation(); m.open = false; } });
  el.addEventListener('close', () => { open.splice(open.indexOf(me), 1); hideTip(); tipHome(open.at(-1)?.el || document.body); el.remove(); onclose(); });
  const me = { el, body, close: () => el.close(), title: (t, u) => { head.textContent = t; if (u != null) morph(small, u); el.setAttribute('aria-label', t); } };
  open.push(me);
  document.body.append(el);
  el.showModal();
  hideTip(); tipHome(el);
  return me;
}

// the left edge of the drawer: pull it to make the drawer wider or narrower. Each browser remembers its own width
const USUAL = 480, LEAST = 360, FREE = 64; // FREE: what stays visible of the page beside it, to click on
function edge(el, { key = 'drawer', usual = USUAL, least = LEAST, onset = () => {} } = {}) {
  const most = () => Math.max(least, document.documentElement.clientWidth - FREE), now = () => Math.round(el.getBoundingClientRect().width);
  const bar = h('div', { class: 'edge', role: 'separator', tabindex: 0, 'aria-orientation': 'vertical', 'aria-label': 'Width of this panel', title: 'Drag to make it wider or narrower. Double-click for the usual width.' });
  const tell = () => { for (const [k, v] of [['min', least], ['max', most()], ['now', now()]]) bar.setAttribute('aria-value' + k, v); };
  const set = (w, keep) => { w = Math.round(Math.max(least, Math.min(most(), w))); el.style.setProperty('--side', w + 'px'); tell(); onset(); if (keep) store.set(key, w); };
  bar.addEventListener('pointerdown', (e) => {
    if (e.button) return;
    e.preventDefault();
    const { left, right, width } = el.getBoundingClientRect(), off = e.clientX - left;
    let x = e.clientX, raf = 0;
    const move = (ev) => { x = ev.clientX; raf ||= requestAnimationFrame(() => { raf = 0; set(right - x + off); }); };
    const up = (ev) => {
      cancelAnimationFrame(raf);
      bar.removeEventListener('pointermove', move); bar.removeEventListener('pointerup', up); bar.removeEventListener('pointercancel', up);
      bar.classList.remove('held');
      if (ev.type === 'pointercancel') set(width); else if (ev.clientX !== e.clientX) set(right - ev.clientX + off, true);
    };
    bar.setPointerCapture(e.pointerId); bar.classList.add('held');
    bar.addEventListener('pointermove', move); bar.addEventListener('pointerup', up); bar.addEventListener('pointercancel', up);
  });
  bar.addEventListener('dblclick', () => set(usual, true));
  bar.addEventListener('focus', tell);
  bar.addEventListener('keydown', (e) => {
    const w = { ArrowLeft: now() + 40, ArrowRight: now() - 40, Home: least, End: most() }[e.key];
    if (w) { e.preventDefault(); set(w, true); }
  });
  const w = store.get(key, usual);
  el.style.setProperty('--side', (w >= least ? w : usual) + 'px');
  el.append(bar); tell();
}

let side = null;
// one drawer at a time: a link inside it shows the next thing in the same drawer
export function drawer(title, sub, ...body) {
  if (side?.el.open) { side.title(title, sub); side.body.replaceChildren(...[body].flat(5).filter(Boolean)); side.body.scrollTop = 0; side.gone?.(); side.gone = null; } else {
    const me = side = sheet('drawer', title, { sub, onclose: () => { me.gone?.(); if (side === me) side = null; } });
    edge(side.el);
    side.body.append(...[body].flat(5).filter(Boolean));
  }
  return side;
}
export const closeDrawer = () => side?.close();

// a panel beside the page, for settings: the page stays visible and in use, so you see what changes
export function beside(title, sub, { onclose = () => {}, onwidth = () => {} } = {}) {
  const head = h('h2', {}, title), small = h('small', {}, sub), body = h('div', { class: 'sheet-body' });
  const el = h('dialog', { class: 'drawer beside', 'aria-label': title }, h('header', { class: 'p-head' }, h('div', { class: 'grow1' }, head, small), h('button', { type: 'button', class: 'iconb', 'aria-label': 'Close', title: 'Close', on: { click: () => el.close() } }, icon('close'))), body);
  el.addEventListener('keydown', (e) => { if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); el.close(); } });
  el.addEventListener('close', () => { el.remove(); onclose(); });
  document.body.append(el);
  el.show();
  edge(el, { key: 'cardset', usual: 400, least: 320, onset: onwidth });
  return { el, body, close: () => el.close(), title: (t, u) => { head.textContent = t; small.textContent = u; el.setAttribute('aria-label', t); } };
}

// a message under a form
export function message() {
  const el = h('div', { class: 'msg', role: 'status' });
  el.show = (ok, ...text) => { el.className = 'msg ' + (ok ? 'ok' : 'bad'); el.replaceChildren(icon(ok ? 'ok' : 'alert', 16), h('span', {}, text)); };
  return el;
}
// a button that asks once more before it does something that cannot be undone
export function sure(text, question, yes, fn) {
  const box = h('span', { class: 'sure' }), first = () => box.replaceChildren(btn(text, ask));
  const ask = () => { box.replaceChildren(h('b', {}, question), btn(yes, async () => { try { await fn(); first(); } catch (e) { box.replaceChildren('Not done: ' + e.message); } }, { class: 'danger' }), btn('Cancel', first)); box.querySelector('button').focus(); };
  first();
  return box;
}
