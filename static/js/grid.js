// The movable layout: a page of 48 columns where panels push each other aside.
// Unlock it, then drag, resize, add and take off panels, with the mouse, a finger
// or the keyboard, and set up each card (cards.js). The layout is saved in fwdash,
// so every browser shows the same.
import { h, icon, btn, say } from './dom.js';
import { S, savePrefs, saveCard, cardSet, onEvent, drawNow } from './state.js';
import { kindOf, options, sigOf } from './cards.js';

const COLS = 48, ROW = 16.5, GAP = 14, NARROW = 820, LOW = 8, HIGH = 240, MOST = 60;
const clamp = (v, a, b) => Math.max(a, Math.min(b, v)), same = (a, b) => ['x', 'y', 'w', 'h'].every((k) => a[k] === b[k]);
// panels.js and layouts from before December 2026 count in 12 columns, with rows four times as high
const fine = (items, cols = 12) => items.map(({ id, x, y, w, h: t }) => { const k = COLS / cols; return { id, x: x * k, y: y * k, w: w * k, h: t * k }; });
const hits = (a, b) => a.id !== b.id && a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h;
// put panels where they fit: the fixed one stays, the others move up or down as little as possible
export function settle(items, fixed) {
  const placed = fixed ? [fixed] : [], free = (it, y) => y >= 0 && !placed.some((p) => hits({ ...it, y }, p));
  for (const o of items.filter((i) => i.id !== fixed?.id).sort((a, b) => a.y - b.y || a.x - b.x)) {
    const it = { ...o };
    if (!free(it, it.y)) { let y = it.y - 1; while (y >= 0 && !free(it, y)) y--; if (y < 0) { y = it.y + 1; while (!free(it, y)) y++; } it.y = y; }
    while (free(it, it.y - 1)) it.y--;
    placed.push(it);
  }
  return placed;
}
export const unlocked = () => document.documentElement.classList.contains('unlocked');

export class Grid {
  // page: its name on the server; home: the default layout; panels: every panel there is
  constructor({ page, home, panels, build, onedit, onchange = () => {} }) {
    Object.assign(this, { page, panels, build, onedit, onchange, home: fine(home), undoList: [], els: new Map(), tops: new Map(), W: 0, saving: 0 });
    this.ghost = h('div', { class: 'ghost', hidden: true });
    this.guides = h('div', { class: 'guides', 'aria-hidden': 'true' });
    this.root = h('div', { class: 'grid' }, this.ghost, this.guides);
    this.read();
    this.sizes = new ResizeObserver(() => { const w = this.root.clientWidth; if (w && w !== this.W) { this.W = w; this.render(true); this.onchange(); } });
    this.sizes.observe(this.root);
    this.off = onEvent((kinds) => {
      if (!kinds.includes('prefs') || this.held) return;
      // someone changed the layout in another browser
      if (!unlocked() && !this.saving && JSON.stringify(this.stored()) !== this.sig) { this.read(); this.render(); }
      this.fresh();
    });
  }
  close() { this.sizes.disconnect(); this.off(); if (this.saving) this.save(true); }
  stored() { return S.more.prefs?.layout?.[this.page] || null; }
  // a card whose settings changed, here or in another browser, is built again
  fresh() {
    let any = false;
    for (const i of this.items) {
      const el = this.els.get(i.id);
      if (!el || el.card.sig === sigOf(cardSet(this.page, i.id))) continue;
      const to = this.make(i), at = document.activeElement, was = el.contains(at) && ['cover', 'ed', 'rm'].find((c) => at.classList.contains(c));
      to.style.cssText = el.style.cssText; to.className = el.className;
      el.replaceWith(to); this.els.set(i.id, to); drawNow(to); any = true;
      if (was) to.querySelector('.' + was).focus({ preventScroll: true });
    }
    if (any) this.onchange();
  }
  read() {
    const l = this.stored();
    this.sig = JSON.stringify(l); this.atHome = !l;
    this.items = settle((l?.items ? fine(l.items, l.cols) : this.home).filter((i) => this.panels[kindOf(i.id)]));
    this.order = l?.order?.length ? l.order : null;
  }
  save(now) {
    clearTimeout(this.saving);
    const l = this.atHome ? null : { cols: COLS, items: this.items.map(({ id, x, y, w, h: t }) => ({ id, x, y, w, h: t })), ...(this.order ? { order: this.order.filter((id) => this.items.some((i) => i.id === id)) } : {}) };
    const send = () => { this.saving = 0; this.sig = JSON.stringify(l); savePrefs({ layout: { ...S.more.prefs?.layout, [this.page]: l } }, { layout: { [this.page]: l } }).then(() => this.onsaved?.(''), (e) => this.onsaved?.(e.message)); };
    if (now) send(); else this.saving = setTimeout(send, 500);
  }
  get col() { return (this.W + GAP) / COLS; }
  get least() { return clamp(Math.ceil((240 + GAP) / this.col), LOW, COLS); } // the narrowest a panel can be made: wide enough to read
  // whole pixels, so text stays sharp and every gap is the same
  px(i) { const c = this.col, x = Math.round(i.x * c), y = Math.round(i.y * ROW); return { x, y, w: Math.round((i.x + i.w) * c) - GAP - x, h: Math.round((i.y + i.h) * ROW) - GAP - y }; }
  place(el, p) { el.style.transform = `translate(${p.x.toFixed(1)}px,${p.y.toFixed(1)}px)`; el.style.width = p.w.toFixed(1) + 'px'; el.style.height = p.h.toFixed(1) + 'px'; }
  sorted(one) { const at = (i) => { const n = this.order.indexOf(i.id); return n < 0 ? 999 : n; }; return [...this.items].sort((a, b) => (one && this.order ? at(a) - at(b) : 0) || a.y - b.y || a.x - b.x); }
  get one() { return this.W < NARROW; } // a phone: one column
  title(id) { return options(this.panels[kindOf(id)], this.page, id).title; }
  render(still) {
    if (!this.W) return;
    this.root.classList.toggle('still', !!still);
    const one = this.one;
    this.root.classList.toggle('one', one);
    this.root.style.setProperty('--col', this.col + 'px');
    let y = 0, end = 0;
    for (const i of this.sorted(one)) {
      let el = this.els.get(i.id);
      if (!el) { el = this.make(i); this.els.set(i.id, el); this.root.append(el); }
      const p = this.px(i);
      if (one) { p.x = 0; p.w = this.W; p.y = y; if (kindOf(i.id) === 'map') p.h = Math.min(p.h, this.W * 0.5 + 110); this.tops.set(i.id, { y, h: p.h }); y += p.h + GAP; }
      if (el !== this.held) this.place(el, p);
      if (this.pulling) el.num.textContent = `${i.w} wide, ${i.h} high`;
      end = Math.max(end, p.y + p.h);
    }
    for (const [id, el] of this.els) if (!this.items.some((i) => i.id === id)) { el.remove(); this.els.delete(id); }
    this.root.style.height = end + (unlocked() ? 120 : 0) + 'px';
    if (still) requestAnimationFrame(() => requestAnimationFrame(() => this.root.classList.remove('still')));
  }
  // thin lines where the sides of this panel are level with those of another
  lines(t, sides) {
    const out = [], c = this.col;
    for (const s of sides) {
      const up = s === 'l' || s === 'r', at = { l: t.x, r: t.x + t.w, t: t.y, b: t.y + t.h }[s];
      const level = this.items.filter((o) => o.id !== t.id && (up ? o.x === at || o.x + o.w === at : o.y === at || o.y + o.h === at));
      if (!level.length || !at || (up && at === COLS)) continue;
      const all = [t, ...level].map((o) => this.px(o)), a = Math.min(...all.map((p) => (up ? p.y : p.x))), z = Math.max(...all.map((p) => (up ? p.y + p.h : p.x + p.w))), q = Math.round(at * (up ? c : ROW)) - GAP / 2 - 1;
      out.push(h('i', { css: up ? { left: q + 'px', top: a + 'px', width: '2px', height: z - a + 'px' } : { left: a + 'px', top: q + 'px', width: z - a + 'px', height: '2px' } }));
    }
    this.guides.replaceChildren(...out);
  }
  make(i) {
    const t = this.title(i.id), el = this.build(i.id, [h('button', { type: 'button', class: 'iconb ed', 'aria-label': 'Settings of ' + t, title: 'Settings of this card', on: { click: () => this.onedit(i.id) } }, icon('edit', 18)),
      h('button', { type: 'button', class: 'iconb rm', 'aria-label': 'Take ' + t + ' off this page', title: 'Take off this page', on: { click: () => this.remove(i.id) } }, icon('close', 18))], this.page);
    el.append(h('div', { class: 'cover', tabindex: 0, role: 'button', 'aria-label': `Move ${t}. Arrow keys move it, with Shift they resize it, Enter opens its settings, Delete takes it off.` }), ...['l', 'r', 'b', 'c'].map((s) => h('div', { class: 'pull', 'data-pull': s, 'aria-hidden': 'true' })), el.num = h('span', { class: 'size', 'aria-hidden': 'true' }));
    el.addEventListener('pointerdown', (e) => this.down(e, i.id, el));
    el.addEventListener('keydown', (e) => this.keydown(e, i.id));
    return el;
  }
  // cards: this step also changes settings, so Undo puts those back as well
  remember(items = this.items, order = this.order, cards = false) { this.last = null; this.undoList.push(JSON.stringify([items, order, !!this.atHome, cards ? S.more.prefs?.cards?.[this.page] || {} : null])); if (this.undoList.length > 50) this.undoList.shift(); this.atHome = false; }
  // arrow keys pressed one after the other are one step for Undo
  nudge(what, cards) { const t = performance.now(), home = this.atHome; if (this.last?.what !== what || t - this.last.t > 1200) this.remember(this.items, this.order, cards); if (cards) this.atHome = home; this.last = { what, t }; }
  commit(items) {
    this.items = settle(items); this.save(); this.render();
    for (const id in S.more.prefs?.cards?.[this.page]) if (id !== kindOf(id) && !this.items.some((i) => i.id === id)) this.keep(id, null); // a copy leaves nothing behind
    this.onchange();
  }
  undo() {
    const u = this.undoList.pop(); this.last = null;
    if (!u) return;
    const [items, order, home, cards] = JSON.parse(u), were = S.more.prefs?.cards?.[this.page] || {};
    if (cards) for (const id of new Set([...Object.keys(cards), ...Object.keys(were)])) if (sigOf(cards[id] || {}) !== sigOf(were[id] || {})) this.keep(id, cards[id]);
    this.order = order; this.atHome = home; this.commit(items);
  }
  keep(id, set) { const q = saveCard(this.page, id, set); q.catch((e) => this.onsaved?.(e.message)); return q; }
  // the settings of one card; what: which one changed, so that a slider is one step for Undo
  setCard(id, set, what) { this.nudge(id + ' ' + what, true); const q = this.keep(id, set); this.onchange(); return q; }
  // a second card of the same kind with the same settings: beside it where there is room, else below it
  copy(id) {
    if (this.items.length >= MOST) { say('This page is full'); return ''; }
    const kind = kindOf(id), from = this.items.find((i) => i.id === id), set = { ...cardSet(this.page, id) };
    let n = 2;
    while (this.items.some((i) => i.id === `${kind}-${n}`)) n++;
    const to = `${kind}-${n}`, room = [{ ...from, id: to, x: from.x + from.w }, { ...from, id: to, x: from.x - from.w }].find((t) => t.x >= 0 && t.x + t.w <= COLS && !this.items.some((o) => hits(t, o)));
    this.remember(this.items, this.order, true);
    if (set.name) set.name = `${set.name.replace(/ \d+$/, '').slice(0, 37)} ${n}`;
    if (Object.keys(set).length || cardSet(this.page, to)) this.keep(to, set);
    if (this.order) { this.order = this.sorted(true).map((i) => i.id); this.order.splice(this.order.indexOf(id) + 1, 0, to); }
    this.commit(settle(this.items, room || { ...from, id: to, y: from.y + from.h }));
    say(this.title(to) + ' added');
    return to;
  }
  reset() { this.remember(this.items, this.order, true); this.order = null; this.atHome = true; this.commit(this.home); }
  remove(id) { const t = this.title(id); this.remember(this.items, this.order, true); this.commit(this.items.filter((i) => i.id !== id)); say(t + ' taken off'); }
  add(id) { // where you are looking
    this.remember();
    const p = this.panels[id], y = Math.max(0, Math.floor((scrollY - this.root.offsetTop) / ROW) + 1);
    if (this.one && this.order) this.order = [id, ...this.order.filter((q) => q !== id)];
    this.commit(settle(this.items, { ...fine([{ id, x: 0, y: 0, w: p.w, h: p.h }])[0], y }));
    const el = this.els.get(id);
    el.querySelector('.cover').focus({ preventScroll: true });
    el.scrollIntoView({ block: 'nearest' });
  }
  down(e, id, el) {
    const part = e.target.matches('.cover') ? 'm' : e.target.dataset.pull; // m: move; else the side that is pulled, c is the corner
    if (!unlocked() || e.button || !part || this.held) return;
    e.preventDefault();
    const start = this.items.find((i) => i.id === id), base = this.items.map((i) => ({ ...i })), order0 = this.order, p0 = this.px(start), one = this.one;
    const r = el.getBoundingClientRect(), R0 = this.root.getBoundingClientRect(), dx = e.clientX - r.left, dy = e.clientY - r.top, x0 = e.clientX - R0.left, y0 = e.clientY - R0.top;
    // the sides of the other panels; those above or below this one move along when its lower side is pulled
    const others = base.filter((i) => i.id !== id), beside = others.filter((i) => i.x >= start.x + start.w || start.x >= i.x + i.w);
    const sides = (l, a, b) => l.flatMap((i) => [i[a], i[a] + i[b]]), xs = sides(others, 'x', 'w'), ys = sides(others, 'y', 'h'), low = sides(beside, 'y', 'h');
    // how far the nearest of those is, when it is close enough to stick to; else null
    const near = (v, list, pull) => { const q = list.reduce((a, b) => (Math.abs(b - v) < Math.abs(a - v) ? b : a), Infinity) - v; return Math.abs(q) <= pull ? q : null; };
    const snap = (v, list, pull) => Math.round(v + (near(v, list, pull) ?? 0));
    let mx = e.clientX, my = e.clientY, target = null, raf = 0, moved = false;
    if (one) { p0.x = 0; p0.w = this.W; p0.y = r.top - R0.top; p0.h = r.height; }
    this.held = el; el.classList.add('held'); e.target.setPointerCapture(e.pointerId); this.ghost.hidden = false; this.place(this.ghost, p0);
    if (part !== 'm') { this.pulling = true; this.root.classList.add('pulling'); this.render(); }
    const scrollNear = (top) => { const d = my > innerHeight - (one ? 110 : 60) ? 14 : my < top && scrollY > 0 ? -14 : 0; if (d) { scrollBy(0, d); raf = requestAnimationFrame(step); } };
    const step = () => {
      raf = 0;
      const R = this.root.getBoundingClientRect(), c = this.col, t = { ...start };
      if (part !== 'm') {
        const px = mx - R.left - x0, py = my - R.top - y0, p = { ...p0 }, end = start.x + start.w, least = Math.min(this.least, start.w);
        if (part === 'l') { const d = Math.min(px, p0.w - 160); p.x += d; p.w -= d; t.x = clamp(snap(start.x + px / c, xs, 0.75), 0, end - least); t.w = end - t.x; }
        if (part === 'r' || part === 'c') { p.w = Math.max(160, p0.w + px); t.w = clamp(snap(end + px / c, xs, 0.75) - start.x, least, COLS - start.x); }
        if (part === 'b' || part === 'c') { p.h = Math.max(90, p0.h + py); t.h = clamp(snap(start.y + start.h + py / ROW, low, 0.9) - start.y, LOW, HIGH); }
        this.place(el, p);
      } else {
        const x = mx - R.left - dx, y = my - R.top - dy;
        this.place(el, { ...p0, x: one ? 0 : x, y });
        if (one) { // one column: the panel takes the place under the finger; the wide layout stays as it is
          const mid = y + p0.h / 2, was = this.sorted(true).map((i) => i.id), rest = was.filter((q) => q !== id);
          let n = rest.findIndex((q) => { const o = this.tops.get(q); return mid < o.y + o.h / 2; });
          if (n < 0) n = rest.length;
          rest.splice(n, 0, id);
          if (rest.join() !== was.join()) { this.order = rest; moved = true; this.render(); this.place(this.ghost, { ...p0, y: this.tops.get(id).y }); }
          scrollNear(230);
          return;
        }
        const l = near(x / c, xs, 0.75), q = near(x / c + t.w, xs, 0.75); // whichever side is closest to a neighbour's
        t.x = clamp(Math.round(x / c + (l !== null && (q === null || Math.abs(l) <= Math.abs(q)) ? l : q ?? 0)), 0, COLS - t.w); t.y = Math.max(0, snap(y / ROW, ys, 2));
      }
      if (!target || !same(t, target)) { target = t; moved = !same(t, start); this.items = settle(base, t); this.render(); this.place(this.ghost, this.px(t)); this.lines(t, { m: 'lrt', c: 'rb' }[part] || part); }
      scrollNear(90);
    };
    const move = (ev) => { mx = ev.clientX; my = ev.clientY; raf ||= requestAnimationFrame(step); };
    const up = (ev) => {
      cancelAnimationFrame(raf);
      el.removeEventListener('pointermove', move); el.removeEventListener('pointerup', up); el.removeEventListener('pointercancel', up);
      this.held = null; this.ghost.hidden = true; el.classList.remove('held'); this.pulling = false; this.root.classList.remove('pulling'); this.guides.replaceChildren();
      if (moved && ev.type === 'pointerup') { this.remember(base, order0); this.commit(this.items); } else { this.items = base; this.order = order0; this.render(); }
      this.fresh(); // what changed elsewhere in the meantime
      if (!moved && ev.type === 'pointerup' && part === 'm' && Math.abs(ev.clientX - e.clientX) + Math.abs(ev.clientY - e.clientY) < 6) this.onedit(id); // a click
    };
    el.addEventListener('pointermove', move); el.addEventListener('pointerup', up); el.addEventListener('pointercancel', up);
  }
  keydown(e, id) {
    if (!unlocked() || !e.target.matches('.cover')) return;
    if (e.key === 'Delete' || e.key === 'Backspace') { e.preventDefault(); this.remove(id); return; }
    if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); this.onedit(id); return; }
    const d = { ArrowLeft: [-1, 0], ArrowRight: [1, 0], ArrowUp: [0, -1], ArrowDown: [0, 1] }[e.key];
    if (!d) return;
    e.preventDefault();
    if (this.one) {
      const o = this.sorted(true).map((q) => q.id), n = o.indexOf(id), to = n + d[1];
      if (!d[1] || to < 0 || to >= o.length) return;
      this.remember();
      o.splice(n, 1); o.splice(to, 0, id); this.order = o;
      this.commit(this.items); this.els.get(id).scrollIntoView({ block: 'center' });
      say(`${this.title(id)}: place ${to + 1} of ${o.length}`);
      return;
    }
    const i = { ...this.items.find((q) => q.id === id) };
    if (e.shiftKey) { i.w = clamp(i.w + d[0], Math.min(this.least, i.w), COLS - i.x); i.h = clamp(i.h + d[1], LOW, HIGH); }
    else if (d[1]) { // past the next panel in this direction
      const o = this.items.filter((q) => q.id !== id && q.x < i.x + i.w && i.x < q.x + q.w && (d[1] > 0 ? q.y >= i.y + i.h : q.y < i.y)).sort((a, b) => (d[1] > 0 ? a.y - b.y : b.y - a.y))[0];
      if (!o) return;
      i.y = d[1] > 0 ? o.y + o.h - i.h + Math.max(0, i.h - o.h) : o.y;
    } else i.x = clamp(i.x + d[0], 0, COLS - i.w);
    this.nudge(id + e.shiftKey); this.commit(settle(this.items, i));
    this.els.get(id).scrollIntoView({ block: 'nearest' });
    say(`${this.title(id)}: column ${i.x + 1}, ${i.w} wide, ${i.h} high`);
  }
}

// the Unlock button and the tray with the panels that are not on this page
export function layoutTools(grid, panels, { closeEdit = () => false } = {}) {
  const root = document.documentElement, list = h('div', { class: 'tray-list' }), msg = h('span', { class: 'muted' });
  const undo = btn('Undo', () => grid().undo(), { ic: 'undo' }), tray = h('div', { class: 'tray', hidden: true });
  const button = h('button', { type: 'button', class: 'btn lockb', 'aria-pressed': 'false', on: { click: () => set(!unlocked()) } });
  function refresh() {
    if (!unlocked()) return;
    const off = Object.keys(panels).filter((id) => !grid().items.some((i) => kindOf(i.id) === id));
    list.replaceChildren(...(off.length ? off.map((id) => h('button', { type: 'button', class: 'chip', on: { click: () => grid().add(id) } }, icon('plus', 16), panels[id].title)) : [h('span', { class: 'muted' }, 'Every panel is on this page.')]));
    undo.disabled = !grid().undoList.length;
    grid().onsaved = (err) => { msg.textContent = err ? 'Not saved: ' + err : 'Saved'; if (!err) setTimeout(() => { msg.textContent = ''; }, 1500); };
  }
  function set(v) {
    if (!v) closeEdit();
    root.classList.toggle('unlocked', v);
    label(v);
    tray.hidden = !v;
    refresh(); grid().render();
    say(v ? 'Layout unlocked' : 'Layout locked');
  }
  function label(v) {
    button.setAttribute('aria-pressed', String(v)); button.title = v ? 'Keep it like this' : 'Move, resize and set up the cards, add them and take them off';
    button.setAttribute('aria-label', v ? 'Lock the layout' : 'Unlock the layout');
    button.replaceChildren(icon(v ? 'lock' : 'unlock', 18), h('span', {}, v ? 'Lock' : 'Unlock'));
  }
  label(false);
  tray.append(h('div', { class: 'tray-in' }, h('div', { class: 'tray-top' }, h('b', {}, 'Drag cards where you want them and pull a side to resize them. Click one for its settings.'), msg, h('span', { class: 'gap' }), undo, btn('Default layout', () => grid().reset())), list));
  addEventListener('keydown', (e) => { if (e.key === 'Escape' && unlocked() && !document.querySelector('dialog:modal') && !closeEdit()) set(false); });
  return { button, tray, refresh, set };
}
