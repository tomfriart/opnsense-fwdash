// The world map: countries coloured by traffic, blocked countries in a calmer colour
// with soft stripes, grey ones without traffic, dots for blocked connections and
// threats, live a pulsing one for each new block. Ctrl + scroll zooms at the pointer, drag to
// move, pinch on a touch screen, + − 0 on the keyboard; plain scrolling keeps
// scrolling the page.
import { h, s, icon, hideTip, showTip, retip, compact } from './dom.js';

let world = null; // the shapes, drawn beforehand by go/mapgen
export const loadWorld = () => (world ||= fetch('geo/world.json').then((r) => { if (!r.ok) throw new Error('The map could not be loaded'); return r.json(); }).catch((e) => { world = null; throw e; }));
const WARN = 'M0 -1.15L1.05 .7H-1.05Z', MARK = 'M-.1 -.55H.1L.07 .12H-.07ZM0 .28A.11 .11 0 1 0 0 .5A.11 .11 0 1 0 0 .28Z';
const limit = (v, lo, hi) => Math.min(Math.max(lo, v), hi);
let count = 0;
// the marks on blocked countries, chosen in the settings: name, size of the pattern and its shape
export const MARKS = { lines: ['Lines', 12, 'M6 0V12'], fine: ['Fine lines', 8, 'M4 0V8'], wide: ['Wide bands', 30, 'M15 0V30'], light: ['Light lines', 11, 'M5.5 0V11'], dots: ['Dots', 9, 'M4.5 2.9A1.6 1.6 0 1 0 4.5 6.1A1.6 1.6 0 1 0 4.5 2.9Z'] };
export const markOf = (prefs) => (MARKS[prefs?.mapMarks] ? prefs.mapMarks : 'lines');
export const markPatterns = (id, mark, scale) => [[id, 'hatch'], [id + 'q', 'hatch grey']].map(([i, cls]) => s('pattern', { id: i, width: MARKS[mark][1], height: MARKS[mark][1], patternUnits: 'userSpaceOnUse', patternTransform: turned(scale) }, s('path', { d: MARKS[mark][2], class: cls })));
const turned = (scale) => `rotate(45) scale(${scale.toFixed(4)})`;

// get() gives { share:{cc: 0…1}, blocked:Set, selected, marks, outline:{cc: 'high'|'med'}, dots:[{k:'b'|'t', cc, x, y, n, r, sev, loc, data}], labels }
// tip(target) gives the hover rows, click(target) acts; a target is { cc } or { dot }
export function worldMap({ get, tip, click, max = 12, onzoom = () => {}, view0 = null }) {
  const id = 'stripes' + ++count, paths = new Map();
  const land = s('g', { class: 'land' }), stripes = s('path', { fill: `url(#${id})`, class: 'nohit' }), quiet = s('path', { fill: `url(#${id}q)`, class: 'quiet nohit' }), picked = s('path', { class: 'picked nohit' }), outline = s('g', { class: 'outline nohit' }), dots = s('g', { class: 'dots' }), labels = s('g', { class: 'nohit' });
  const pulses = h('div', { class: 'pulses', 'aria-hidden': 'true' }); // a layer of its own: a flash does not redraw the countries
  const defs = s('defs', {});
  const svg = s('svg', { class: 'world', viewBox: '0 0 1000 500', role: 'img', tabindex: 0, 'aria-label': 'World map with traffic and blocked countries. Plus, minus and 0 zoom.' }, defs, land, quiet, stripes, picked, outline, dots, labels);
  let W = 1000, H = 500, view = [0, 0, 1000, 500], shapes = null, proj = null, px = 1, k = 1, over = null, hintT = 0, moved = false;
  const spots = new Map();

  function show(x, y, z) {
    k = limit(z, 1, max);
    const w = W / k, t = H / k;
    view = [limit(x, 0, W - w), limit(y, 0, H - t), w, t];
    svg.setAttribute('viewBox', view.map((v) => v.toFixed(2)).join(' '));
    for (const p of defs.children) p.setAttribute('patternTransform', turned(1 / k)); // the marks keep their size
    box.classList.toggle('zoomed', k > 1.001);
    level.textContent = k > 1.001 ? (k < 10 ? k.toFixed(1) : Math.round(k)) + '×' : '';
    plus.disabled = k >= max - 0.001; minus.disabled = all.disabled = k <= 1.001;
    unit(); onzoom(k, view); putSpots(spots.values());
    mark();
  }
  // --u: map units in one screen pixel, so dots, lines and texts keep their size on screen
  function unit() {
    const r = svg.getBoundingClientRect();
    if (r.width) { px = Math.max(view[2] / r.width, view[3] / r.height); svg.style.setProperty('--u', px); }
  }
  // the live dots keep their place on earth: the country's centre, zoomed in the town
  function putSpots(list) {
    if (!shapes || !spots.size) return;
    const m = svg.getScreenCTM(), r = box.getBoundingClientRect();
    if (m) for (const p of list) {
      const at = p.ll && (k >= 2.5 || !shapes[p.cc]) ? box.place(...p.ll) : box.centre(p.cc), q = new DOMPoint(...at).matrixTransform(m);
      p.el.style.left = (q.x - r.left).toFixed(1) + 'px'; p.el.style.top = (q.y - r.top).toFixed(1) + 'px';
    }
  }
  const point = (x, y) => { const p = new DOMPoint(x, y).matrixTransform(svg.getScreenCTM().inverse()); return [p.x, p.y]; };
  const zoom = (f, cx = view[0] + view[2] / 2, cy = view[1] + view[3] / 2) => { const z = limit(k * f, 1, max), q = k / z; show(cx - (cx - view[0]) * q, cy - (cy - view[1]) * q, z); };
  const button = (ic, label, fn) => h('button', { type: 'button', class: 'iconb', 'aria-label': label, title: label, on: { click: fn } }, icon(ic, 18));
  const plus = button('plus', 'Zoom in', () => zoom(1.6)), minus = button('minus', 'Zoom out', () => zoom(1 / 1.6)), all = button('full', 'Show the whole map', () => show(0, 0, 1)), level = h('span', { class: 'zoomlevel' });
  const hint = h('div', { class: 'zoomhint', hidden: true }, (/Mac/.test(navigator.platform) ? 'Hold Cmd' : 'Hold Ctrl') + ' and scroll to zoom');
  const box = h('div', { class: 'mapbox', 'data-empty': 'Loading the map…' }, svg, pulses, h('div', { class: 'zoom', role: 'group', 'aria-label': 'Map zoom' }, plus, minus, all, level), hint);
  box._self = true;

  // ---------- pointer and keys ----------
  svg.addEventListener('wheel', (e) => {
    if (!e.ctrlKey && !e.metaKey) { hint.hidden = false; clearTimeout(hintT); hintT = setTimeout(() => { hint.hidden = true; }, 1200); return; }
    e.preventDefault(); hint.hidden = true; hideTip();
    zoom(Math.exp(-e.deltaY * (e.deltaMode === 1 ? 0.05 : 0.0025)), ...point(e.clientX, e.clientY));
  }, { passive: false });
  svg.addEventListener('keydown', (e) => {
    const f = { '+': 1.6, '=': 1.6, '-': 1 / 1.6 }[e.key];
    if (e.ctrlKey || e.metaKey || (!f && e.key !== '0')) return;
    e.preventDefault();
    if (f) zoom(f); else show(0, 0, 1);
  });
  const target = (el) => { const d = el.closest?.('[data-i]'); if (d) return { dot: drawn[+d.dataset.i] }; const cc = el.dataset?.cc; return cc ? { cc } : null; };
  const fingers = new Map();
  let grab = null, pinch = null;
  svg.addEventListener('pointerdown', (e) => {
    if (e.button > 0) return;
    fingers.set(e.pointerId, [e.clientX, e.clientY]); moved = false;
    if (fingers.size === 2) { const [p, q] = [...fingers.values()]; pinch = { d: Math.hypot(p[0] - q[0], p[1] - q[1]), k }; grab = null; moved = true; }
    else if (k > 1.001) grab = { at: [e.clientX, e.clientY], p: point(e.clientX, e.clientY) };
  });
  svg.addEventListener('pointermove', (e) => {
    if (fingers.has(e.pointerId)) fingers.set(e.pointerId, [e.clientX, e.clientY]);
    if (pinch && fingers.size === 2) { const [p, q] = [...fingers.values()]; zoom(pinch.k * Math.hypot(p[0] - q[0], p[1] - q[1]) / pinch.d / k, ...point((p[0] + q[0]) / 2, (p[1] + q[1]) / 2)); return; }
    if (grab) {
      if (!moved && Math.hypot(e.clientX - grab.at[0], e.clientY - grab.at[1]) < 4) return;
      if (!moved) { moved = true; svg.setPointerCapture(e.pointerId); hideTip(); }
      const [x, y] = point(e.clientX, e.clientY);
      show(view[0] - x + grab.p[0], view[1] - y + grab.p[1], k);
      return;
    }
    over = target(e.target);
    const rows = over && tip(over);
    if (rows) showTip(e.clientX, e.clientY, ...rows); else hideTip();
  });
  const release = (e) => { fingers.delete(e.pointerId); if (fingers.size < 2) pinch = null; grab = null; };
  svg.addEventListener('pointerup', release); svg.addEventListener('pointercancel', release);
  svg.addEventListener('pointerleave', () => { over = null; if (!grab) hideTip(); });
  svg.addEventListener('click', (e) => { if (moved) { moved = false; return; } const t = target(e.target); if (t) { hideTip(); click(t); } });
  svg.addEventListener('dblclick', (e) => zoom(e.shiftKey ? 0.5 : 2, ...point(e.clientX, e.clientY)));

  // ---------- drawing ----------
  let drawn = [], data = null, frame = 0, sig = '', blockedSig = '', quietSig = '', outSig = '';
  function countries() {
    const mark = data.marks || 'lines';
    if (box.dataset.marks !== mark) { box.dataset.marks = mark; defs.replaceChildren(...markPatterns(id, mark, 1 / k)); }
    for (const [cc, p] of paths) {
      const t = data.share[cc] ? (25 + 75 * data.share[cc]).toFixed(0) + '%' : '0%', cls = data.blocked.has(cc) ? 'no' : '';
      if (p.t !== t) { p.t = t; p.style.setProperty('--t', t); }
      if (p.c !== cls) { p.c = cls; p.setAttribute('class', cls); }
    }
    const no = [...data.blocked].filter((cc) => shapes[cc]), busy = no.filter((cc) => data.share[cc] > 0), idle = no.filter((cc) => !(data.share[cc] > 0)), b = busy.join(), q = idle.join();
    const put = (el, list) => el.setAttribute('d', list.map((cc) => shapes[cc].d).join('') || 'M0 0');
    if (b !== blockedSig) { blockedSig = b; put(stripes, busy); }
    if (q !== quietSig) { quietSig = q; put(quiet, idle); }
    box.classList.toggle('few', no.length > paths.size / 2); // few are allowed: those are blue, also without traffic
    const sel = (data.selected && shapes[data.selected]?.d) || 'M0 0'; // shapes[''] is land without a code
    if (picked.getAttribute('d') !== sel) picked.setAttribute('d', sel);
    const o = JSON.stringify(data.outline || {});
    if (o !== outSig) { outSig = o; outline.replaceChildren(...Object.entries(data.outline || {}).filter(([cc]) => shapes[cc]).map(([cc, lv]) => s('path', { d: shapes[cc].d, class: lv }))); }
  }
  function mark() { frame ||= requestAnimationFrame(() => { frame = 0; if (data) marks(); }); }
  function marks() {
    const list = data.dots(k, view), now = JSON.stringify([list.map((d) => [d.k, d.x, d.y, d.n, d.r, d.sev]), data.labels]);
    drawn = list;
    if (now !== sig) {
      sig = now;
      dots.replaceChildren(...list.map((d, i) => (d.k === 't'
        ? s('g', { class: 'threat ' + d.sev, 'data-i': i, css: { '--x': d.x, '--y': d.y, '--r': d.r.toFixed(1) } }, d.sev === 'high' ? s('circle', { r: 1.25, class: 'halo' }) : null, s('path', { d: WARN, class: 'sign' }), s('path', { d: MARK, class: 'mark' }))
        : s('circle', { cx: d.x.toFixed(1), cy: d.y.toFixed(1), class: 'dot', 'data-i': i, css: { '--r': d.r.toFixed(1) } }))));
    }
    // the numbers, biggest first: right of the dot, else left, and left out when they would cover something
    const m = innerWidth < 700 ? 0.7 : 1, boxes = list.map((d) => [d.x / px - d.r * m, d.y / px - d.r * m, 2 * d.r * m, 2 * d.r * m]), texts = [], end = (view[0] + view[2]) / px;
    const hit = (b, skip) => boxes.some((c, i) => i !== skip && b[0] < c[0] + c[2] && b[0] + b[2] > c[0] && b[1] < c[1] + c[3] && b[1] + b[3] > c[1]);
    if (data.labels) list.map((d, i) => [d, i]).filter(([d]) => d.k === 'b').sort((a, b) => b[0].n - a[0].n).slice(0, Math.round(10 * k)).forEach(([d, i]) => {
      const t = compact(d.n), w = t.length * 7 * m + 6, x = d.x / px, y = d.y / px, r = d.r * m;
      for (const left of [false, true]) {
        const b = [left ? x - r - 3 - w : x + r + 3, y - 7, w, 14];
        if ((!left && b[0] + w > end) || hit(b, i)) continue;
        boxes.push(b);
        texts.push(s('text', { x: d.x.toFixed(1), y: d.y.toFixed(1), class: 'dlab' + (left ? ' left' : ''), css: { '--r': (d.r * m).toFixed(1) } }, t));
        return;
      }
    });
    labels.replaceChildren(...texts);
  }
  box.draw = () => { if (!shapes) return; data = get(); if (box.playing) data = { ...data, dots: () => [], labels: false }; countries(); marks(); box.retip(); };
  box.retip = () => { const r = over && !moved && !grab && tip(over); if (r) retip(...r); }; // what is under the pointer, as it is now
  // the projection (Miller, as in go/mapgen) of a place on earth
  const miller = (lat) => 1.25 * Math.log(Math.tan(Math.PI / 4 + 0.4 * lat * Math.PI / 180));
  box.place = (lat, lon) => [((lon - proj.lonLeft + 720) % 360) / 360 * W, (miller(proj.latTop) - miller(lat)) / (2 * Math.PI) * W];
  box.centre = (cc) => shapes?.[cc] && [shapes[cc].x, shapes[cc].y];
  // live: a dot where a connection was just blocked (amber: a threat). It pulses and is
  // bright with every new one, then fades, and goes 12 seconds after the last
  box.flash = (cc, ll, cls, { life = 12e3, size = 1 } = {}) => {
    if (!shapes || document.hidden || (!shapes[cc] && !ll)) return;
    const key = cls + cc + (ll || ''), now = Date.now();
    let p = spots.get(key);
    if (!p) {
      if (spots.size >= (box.playing ? 200 : 60)) return;
      spots.set(key, p = { cc, ll: ll?.length === 2 ? ll : null, el: h('i', { class: 'spot ' + cls }), last: 0 });
      pulses.append(p.el);
      putSpots([p]);
    }
    clearTimeout(p.t);
    p.t = setTimeout(() => { spots.delete(key); p.el.animate({ opacity: 0 }, 400).finished.then(() => p.el.remove(), () => p.el.remove()); }, life);
    p.el.style.scale = size;
    if (now - p.last > 400) {
      p.last = now; p.el.replaceChildren(h('i', { class: 'pulse' }));
      p.fade?.cancel();
      p.fade = p.el.animate([{ opacity: 1 }, { opacity: 1, offset: 0.12 }, { opacity: 0.25 }], { duration: life, fill: 'forwards' });
    }
  };
  box.still = () => { for (const p of spots.values()) clearTimeout(p.t); spots.clear(); pulses.replaceChildren(); };
  // while the past is played back (replay.js) only its own dots are there
  box.playing = false;
  box.film = (on) => { box.playing = on; box.classList.toggle('filming', on); box.still(); box.draw(); };
  box.view = () => ({ x: view[0], y: view[1], k });
  new ResizeObserver(() => { unit(); mark(); putSpots(spots.values()); }).observe(svg);
  loadWorld().then((w) => {
    shapes = w.shapes; proj = w; W = w.w; H = w.h;
    for (const [cc, c] of Object.entries(shapes)) { const p = s('path', { d: c.d, 'data-cc': cc || null }); if (cc) paths.set(cc, p); land.append(p); }
    delete box.dataset.empty;
    show(view0?.x || 0, view0?.y || 0, view0?.k || 1);
    box.draw();
  }).catch((e) => { box.dataset.empty = e.message; });
  show(0, 0, 1);
  return box;
}
