// The graphs: lines, stacked areas and bars over time, and the flow diagram.
// One vertical axis, a legend, the values under the pointer; in the full view a
// drag (or a click on a bar) zooms in on that period.
import { h, s, morph, key, UNIT, hm, dayMonth, monthShort, when, showTip, hideTip } from './dom.js';

const nice = (v) => { if (!(v > 0)) return 1; const p = 10 ** Math.floor(Math.log10(v)); return [1, 1.5, 2, 3, 4, 5, 6, 8, 10].find((m) => m * p >= v * 0.999) * p; };
// into how many parts an axis up to max is cut, so that every line has a round number
const PARTS = { 1: [5, 2], 1.5: [3, 3], 2: [4, 2], 3: [3, 3], 4: [4, 2], 5: [5, 1], 6: [3, 3], 8: [4, 2], 10: [5, 2] };
const partsOf = (max, H) => { const p = PARTS[+(max / 10 ** Math.floor(Math.log10(max) + 1e-9)).toPrecision(2)] || [4, 2]; return H > 200 ? p[0] : H > 90 ? p[1] : 1; };
const MIN = 6e4, HOUR = 36e5, DAY = 864e5;
const STEPS = [MIN, 2 * MIN, 5 * MIN, 10 * MIN, 15 * MIN, 30 * MIN, HOUR, 2 * HOUR, 3 * HOUR, 6 * HOUR, 12 * HOUR, DAY, 2 * DAY, 7 * DAY, 14 * DAY, 30 * DAY, 61 * DAY];

function timeTicks(t0, t1, width, rolling) {
  if (rolling) { // the last minutes: count back from now
    const n = width > 330 ? 3 : 2, all = (t1 - t0) / MIN;
    if (all < 1) return [[t1, 'now']];
    return Array.from({ length: n + 1 }, (_, i) => { const m = Math.round(all * (1 - i / n)); return [t1 - m * MIN < t0 ? t0 : t1 - m * MIN, m ? `-${m} min` : 'now']; });
  }
  const step = STEPS.find((x) => (t1 - t0) / x <= width / 74) || 122 * DAY, out = [];
  let t = new Date(t0).setHours(0, 0, 0, 0);
  while (t < t0) t += step;
  for (; t <= t1; t += step) { const d = new Date(t); out.push([t, step >= DAY ? (step > 20 * DAY ? monthShort(t) : dayMonth(t)) : d.getHours() || d.getMinutes() ? hm(t) : dayMonth(t)]); }
  return out;
}

// get() gives what to draw: { t:[…], step, series:[{name, color, v:[…], line, muted}], kind:'line'|'area'|'bar',
// unit, fill, log, rolling, max, marks:[{from, to, text}] }, or a text when there is nothing to draw
export function chart(get, { label = 'Graph', onzoom = null, compact = false, left = 24 } = {}) {
  const svg = s('svg', { role: 'img', 'aria-label': label, class: 'plot' }), box = h('div', { class: 'chart' }, svg);
  box._self = true;
  const g = s('g', {}), cross = s('line', { class: 'cross', visibility: 'hidden' }), sel = s('rect', { class: 'sel', visibility: 'hidden' });
  svg.append(g, sel, cross);
  let W = 0, H = 0, c = null, L = 44, X = null, down = null;
  const T = 8, R = 6, B = compact ? 4 : 18;

  function scale() {
    const bars = c.kind !== 'line', n = c.t.length;
    let top = c.max || 0;
    if (!c.max) for (let i = 0; i < n; i++) { let sum = 0; for (const q of c.series) { const v = q.v[i] || 0; if (bars && !q.line) sum += v; else if (v > top) top = v; } if (sum > top) top = sum; }
    if (c.log) { // one band per factor 10, so a burst and normal traffic both show
      const all = c.series.flatMap((q) => q.v).filter((v) => v > 0).sort((a, b) => a - b), mid = all[all.length >> 1] || 0;
      if (mid && top > 20 * mid) {
        const hi = Math.ceil(Math.log10(top * 1.02)), lo = Math.max(3, Math.min(hi - 3, Math.floor(Math.log10(mid)) - 1));
        const ticks = Array.from({ length: hi - lo + 1 }, (_, i) => 10 ** (lo + i));
        return { log: true, ticks, y: (v) => T + (H - T - B) * (1 - (v <= 10 ** lo ? 0 : (Math.log10(v) - lo) / (hi - lo))) };
      }
    }
    const max = c.max || nice(top * 1.04), parts = compact ? 1 : partsOf(max, H);
    return { ticks: Array.from({ length: parts + 1 }, (_, i) => max * i / parts), y: (v) => T + (H - T - B) * (1 - Math.min(v, max) / max) };
  }
  function draw() {
    const d = get();
    if (typeof d === 'string') { c = null; morph(g); svg.classList.add('off'); if (box.dataset.empty !== d) box.dataset.empty = d; cross.setAttribute('visibility', 'hidden'); return; }
    delete box.dataset.empty; svg.classList.remove('off');
    c = d;
    if (W < 60 || H < 30) return;
    const fmt = UNIT[c.unit || 'n'], y = scale(), n = c.t.length, bar = c.kind === 'bar', out = [];
    const texts = y.ticks.map((v) => (v ? fmt(v).replace(/\.0+(?=\D|$)/, '') : '0'));
    L = Math.max(left, Math.max(...texts.map((t) => t.length)) * 6.3 + 10);
    const t0 = c.from ?? c.t[0], t1 = Math.max(c.to ?? c.t[n - 1] + (bar ? c.step : 0), t0 + 1);
    X = (t) => L + (W - L - R) * (t - t0) / (t1 - t0);
    X.back = (x) => t0 + (x - L) / (W - L - R) * (t1 - t0);
    y.ticks.forEach((v, i) => out.push(s('line', { x1: L, x2: W - R, y1: y.y(v).toFixed(1), y2: y.y(v).toFixed(1), class: i ? 'grid' : 'axis' }), s('text', { x: L - 6, y: (y.y(v) + 4).toFixed(1), class: 'tick end' }, texts[i])));
    for (const m of c.marks || []) out.push(s('rect', { x: X(m.from).toFixed(1), y: T, width: Math.max(2, X(m.to) - X(m.from)).toFixed(1), height: H - T - B, class: 'gone' }));
    const base = y.y(0), acc = new Float64Array(n);
    if (bar) {
      const slot = (W - L - R) * c.step / (t1 - t0), w = Math.min(28, Math.max(1, slot - (slot > 5 ? 2 : slot > 3 ? 1 : 0))), fills = c.series.filter((q) => !q.line);
      fills.forEach((q, k) => {
        let p = '';
        for (let i = 0; i < n; i++) {
          const v = q.v[i] || 0;
          if (!v) continue;
          const y1 = y.y(acc[i] + v), y0 = y.y(acc[i]) - (acc[i] ? 1.5 : 0), x = X(c.t[i]) + (slot - w) / 2, last = !fills.slice(k + 1).some((z) => z.v[i]), r = last ? Math.min(3, w / 2, Math.max(0, y0 - y1)) : 0;
          if (y0 - y1 > 0.2) p += `M${x.toFixed(1)} ${y0.toFixed(1)}V${(y1 + r).toFixed(1)}${r ? `Q${x.toFixed(1)} ${y1.toFixed(1)} ${(x + r).toFixed(1)} ${y1.toFixed(1)}` : ''}H${(x + w - r).toFixed(1)}${r ? `Q${(x + w).toFixed(1)} ${y1.toFixed(1)} ${(x + w).toFixed(1)} ${(y1 + r).toFixed(1)}` : ''}V${y0.toFixed(1)}Z`;
          acc[i] += v;
        }
        out.push(s('path', { d: p || 'M0 0', class: 'bar', css: { fill: q.color } }));
      });
    } else if (c.kind === 'area') {
      for (const q of c.series.filter((z) => !z.line)) {
        const lo = [], hi = [];
        for (let i = 0; i < n; i++) { const x = X(c.t[i]).toFixed(1); lo.push(x + ' ' + y.y(acc[i]).toFixed(1)); acc[i] += q.v[i] || 0; hi.push(x + ' ' + y.y(acc[i]).toFixed(1)); }
        out.push(s('path', { d: 'M' + hi.join('L') + 'L' + lo.reverse().join('L') + 'Z', class: 'stack', css: { fill: q.color } }));
      }
    }
    for (const q of c.series) {
      if (c.kind !== 'line' && !q.line) continue;
      let p = '', open = false, first = 0, areas = '';
      const mid = bar ? c.step / 2 : 0;
      for (let i = 0; i <= n; i++) {
        const v = i < n ? q.v[i] : null, gap = i && i < n && c.step && c.t[i] - c.t[i - 1] > 4 * c.step;
        if (open && (v == null || gap)) { if (c.fill && !q.line) areas += `${p.slice(first)}L${X(c.t[i - 1] + mid).toFixed(1)} ${base}L${X(c.t[q.at] + mid).toFixed(1)} ${base}Z`; open = false; }
        if (v == null) continue;
        if (!open) { first = p.length; q.at = i; }
        p += (open ? 'L' : 'M') + X(c.t[i] + mid).toFixed(1) + ' ' + y.y(v).toFixed(1);
        open = true;
      }
      if (areas) out.push(s('path', { d: areas, class: 'area', css: { fill: q.color } }));
      out.push(s('path', { d: p || 'M0 0', class: 'line' + (q.line ? ' dash' : ''), css: { stroke: q.color } }));
    }
    if (!compact) for (const [t, text] of timeTicks(t0, t1, W - L - R, c.rolling)) { const x = X(t); out.push(s('text', { x: x.toFixed(1), y: H - 4, class: 'tick ' + (x > W - 34 ? 'end' : x < L + 18 ? '' : 'mid') }, text)); }
    if (y.log) out.push(s('text', { x: W - R, y: T + 3, class: 'tick end' }, 'log scale'));
    svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
    morph(g, out);
  }
  const index = (clientX) => {
    const x = X.back(clientX - svg.getBoundingClientRect().left) - (c.kind === 'bar' ? c.step / 2 : 0);
    let a = 0, b = c.t.length - 1;
    while (b - a > 1) { const m = (a + b) >> 1; if (c.t[m] > x) b = m; else a = m; }
    return Math.abs(c.t[b] - x) < Math.abs(c.t[a] - x) ? b : a;
  };
  const set = (el, p) => { for (const k in p) el.setAttribute(k, p[k]); };
  svg.addEventListener('pointermove', (e) => {
    if (!c || !X || !c.t.length) return;
    const i = index(e.clientX), mid = c.kind === 'bar' ? c.step / 2 : 0, x = X(c.t[i] + mid), fmt = UNIT[c.unit || 'n'];
    set(cross, { x1: x, x2: x, y1: T, y2: H - B, visibility: 'visible' });
    if (down != null) { const a = Math.min(down, i), b = Math.max(down, i), x0 = X(c.t[a]), x1 = X(c.t[b] + (mid ? c.step : 0)); set(sel, { x: x0, y: T, width: Math.max(1, x1 - x0), height: H - T - B, visibility: a === b ? 'hidden' : 'visible' }); }
    const rows = c.series.filter((q) => q.v[i] != null && (q.v[i] || c.series.length < 4)), stacked = c.kind !== 'line' ? c.series.filter((q) => !q.line) : [];
    const gone = (c.marks || []).find((m) => c.t[i] >= m.from && c.t[i] < m.to);
    showTip(e.clientX, e.clientY, h('div', { class: 'tip-t' }, when(c.t[i]).replace(/:\d\d$/, (x2) => (c.step < MIN ? x2 : '')), stacked.length > 1 ? ', ' + fmt(stacked.reduce((a, q) => a + (q.v[i] || 0), 0)) + ' in total' : ''),
      gone ? gone.text : null, rows.length ? rows.map((q) => h('div', { class: 'tip-r' }, h('span', {}, key(q.color), q.name), h('b', {}, fmt(q.v[i]) + (c.suffix || '')))) : 'Nothing');
  });
  const leave = () => { set(cross, { visibility: 'hidden' }); set(sel, { visibility: 'hidden' }); down = null; hideTip(); };
  svg.addEventListener('pointerleave', leave);
  if (onzoom) {
    svg.classList.add('zoomable');
    svg.addEventListener('pointerdown', (e) => { if (c && !e.button && e.pointerType === 'mouse') { down = index(e.clientX); e.preventDefault(); } });
    svg.addEventListener('pointerup', (e) => {
      if (down == null || !c) return;
      const i = index(e.clientX), a = Math.min(down, i), b = Math.max(down, i), bar = c.kind === 'bar';
      leave();
      if (a === b && !bar) return; // a click on a line only shows its values
      const from = c.t[a], to = Math.min(c.t[b] + c.step, Date.now());
      if (to - from >= MIN) onzoom(from, to);
    });
  }
  new ResizeObserver(([e]) => { W = Math.round(e.contentRect.width); H = Math.round(e.contentRect.height); draw(); }).observe(box);
  box.draw = draw;
  return box;
}

// a very small graph for in a table
export function spark(v) {
  if (!v || v.length < 2) return null;
  const m = Math.max(...v) || 1;
  return s('svg', { class: 'spark', viewBox: '0 0 100 20', preserveAspectRatio: 'none', 'aria-hidden': 'true' }, s('path', { d: v.map((x, i) => (i ? 'L' : 'M') + (i / (v.length - 1) * 100).toFixed(1) + ' ' + (19 - x / m * 18).toFixed(1)).join('') }));
}

// ---------- colours that stay with a device while it is among the biggest ----------
const slots = new Map();
export function colours(ids) {
  const used = new Set(), out = {}, rest = [];
  for (const id of ids) { const n = slots.get(id); if (n && !used.has(n)) { used.add(n); out[id] = n; } else rest.push(id); }
  for (const id of rest) { let n = 1; while (used.has(n)) n++; if (n > 5) break; used.add(n); slots.set(id, n); out[id] = n; }
  return (id) => (out[id] ? `var(--s${out[id]})` : 'var(--other)');
}

// ---------- who talks to whom: devices left, the internet right ----------
const cut = (t, px) => { const n = Math.floor(px / 6.7); return t.length > n ? t.slice(0, Math.max(1, n - 1)) + '…' : t; };
// get() gives { left:[{id, name, sub, color}], right:[{id, name, sub}], links:[{from, to, v}] } or a text
export function flows(get, onpick) {
  const svg = s('svg', { class: 'plot', role: 'img', 'aria-label': 'Who talks to whom: devices on the left, destinations on the right' }), box = h('div', { class: 'chart' }, svg);
  let W = 0, H = 0;
  // thin streams lie closer together than their names are high: n.c is the middle of the
  // name, moved down where it would cover the one above, and up again at the bottom
  function apart(list) {
    const half = (n) => (n.sub && n.h > 21 ? 15 : 7.5);
    let edge = -99;
    for (const n of list) { n.c = Math.max(n.y + n.h / 2, edge + half(n)); edge = n.c + half(n); }
    edge = H;
    for (const n of list.slice().reverse()) { n.c = Math.min(n.c, edge - half(n)); edge = n.c - half(n); }
  }
  function draw() {
    const d = get();
    if (typeof d === 'string') { box.dataset.empty = d; svg.replaceChildren(); return; }
    delete box.dataset.empty;
    if (W < 200 || H < 80) return;
    const side = Math.min(190, W * 0.31), xl = side, xr = W - side, total = d.links.reduce((a, l) => a + l.v, 0) || 1;
    const room = (n) => (H - Math.min(10, 60 / n) * (n - 1)) / total;
    const k = Math.min(room(d.left.length), room(d.right.length));
    const lay = (list, side_) => { const sum = {}; for (const l of d.links) sum[l[side_]] = (sum[l[side_]] || 0) + l.v; const gap = list.length > 1 ? (H - total * k) / (list.length - 1) : 0; let y = 0; for (const n of list) { n.h = (sum[n.id] || 0) * k; n.y = n.o = y; n.v = sum[n.id] || 0; y += n.h + gap; } apart(list); return new Map(list.map((n) => [n.id, n])); };
    const l = lay(d.left, 'from'), r = lay(d.right, 'to'), g = [], fmt = UNIT.bps;
    for (const q of d.links) {
      const a = l.get(q.from), b = r.get(q.to), t = Math.max(0.6, q.v * k), y0 = a.o, y1 = b.o, m = (xl + xr) / 2;
      a.o += q.v * k; b.o += q.v * k;
      g.push(s('path', { class: 'ribbon', css: { fill: a.color }, d: `M${xl + 8} ${y0.toFixed(1)}C${m} ${y0.toFixed(1)} ${m} ${y1.toFixed(1)} ${xr - 8} ${y1.toFixed(1)}V${(y1 + t).toFixed(1)}C${m} ${(y1 + t).toFixed(1)} ${m} ${(y0 + t).toFixed(1)} ${xl + 8} ${(y0 + t).toFixed(1)}Z`, on: { pointermove: (e) => showTip(e.clientX, e.clientY, `${a.name} and ${b.name}`, b.sub, h('b', {}, fmt(q.v))), pointerleave: hideTip } }));
    }
    const side_ = (n, x, tx, cls, color) => {
      const y = n.c, two = n.sub && n.h > 21, name = cut(n.name, side - 14);
      const node = s('g', { class: 'fnode' + (n.id[0] === '_' ? '' : ' go'), 'data-ip': n.id[0] === '_' ? null : n.id, tabindex: n.id[0] === '_' ? null : 0, role: n.id[0] === '_' ? null : 'button', on: { pointermove: (e) => showTip(e.clientX, e.clientY, h('b', {}, n.name), n.sub, fmt(n.v)), pointerleave: hideTip, keydown: (e) => { if (e.key === 'Enter' && n.id[0] !== '_') onpick(n.id); } } },
        s('rect', { x, y: n.y.toFixed(1), width: 6, height: Math.max(1, n.h).toFixed(1), rx: 2, class: 'node', css: color ? { fill: color } : null }),
        s('text', { x: tx, y: (y + (two ? -2 : 4)).toFixed(1), class: 'lab ' + cls }, name), two ? s('text', { x: tx, y: (y + 13).toFixed(1), class: 'tick ' + cls }, cut(n.sub, side - 10)) : null);
      g.push(node);
    };
    for (const n of d.left) side_(n, xl, xl - 8, 'end', n.color);
    for (const n of d.right) side_(n, xr - 6, xr + 8, '');
    svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
    morph(svg, g);
  }
  new ResizeObserver(([e]) => { W = Math.round(e.contentRect.width); H = Math.round(e.contentRect.height); draw(); }).observe(box);
  box.draw = draw;
  return box;
}
