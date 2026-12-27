// The full view: any panel over the whole window, with its own period, filters,
// longer lists, sorting, pages and exports. The server describes the contents
// (/api/panel); this draws them and keeps them live.
import { h, morph, keep, num, bytes, clock, when, plural, UNIT, icon, state, act, sev, tag, note, empty, reading, seg, legend, key, btn, store, hideTip } from './dom.js';
import { S, api, onEvent, cname, nameOf, flashOn } from './state.js';
import { chart, spark, colours } from './charts.js';
import { worldMap, markOf } from './map.js';
import { replay } from './replay.js';
import { sheet } from './sheet.js';
import { PANELS } from './panels.js';
import { options } from './cards.js';
import { geoRuleRows } from './panels-traffic.js';

const RANGES = [['15m', 'Live'], ['1h', '1 h'], ['24h', '24 h'], ['7d', '7 d'], ['30d', '30 d'], ['1y', '1 y'], ['month', 'This month'], ['lastmonth', 'Last month'], ['custom', 'Dates…']];
const TITLES = { overview: 'Overview', map: 'Traffic by country', fwlog: 'Firewall log', tops: 'Most blocked', traffic: 'Traffic per device', threats: 'Threats', rules: 'Rule usage', crowdsec: 'CrowdSec', zenarmor: 'Zenarmor', devices: 'Devices', wireguard: 'WireGuard', exposure: 'Open to the internet', security: 'Logins and certificates', datause: 'Data used', services: 'Services', quality: 'Connection quality', opnsense: 'OPNsense status', flows: 'Who talks to whom' };
const NOW_ONLY = new Set(['exposure', 'security', 'crowdsec', 'zenarmor', 'wireguard', 'services', 'opnsense']), SIZES = [50, 100, 250, 500, 1000];
// which live events change which panel
const ON = {
  overview: ['fw', 'alerts', 'kpi', 'traffic', 'health'], map: ['fw', 'alerts', 'geo', 'blocked'], fwlog: ['fw'], tops: ['fw'], traffic: ['traffic', 'clients'], threats: ['alerts', 'muted', 'pinned'], rules: ['fw', 'rules'],
  devices: ['devices', 'clients', 'names'], exposure: ['exposure'], security: ['logins', 'certs'], crowdsec: ['crowdsec'], zenarmor: ['zenarmor'], wireguard: ['wg'], services: ['services'],
  datause: ['clients', 'limits'], quality: ['health'], opnsense: ['firmware', 'audit', 'selfaudit', 'config', 'ifhealth', 'health'], flows: ['clients', 'fw'],
};
// the server's colours, as this page's colours
const COLOR = { '#2dd4bf': 'var(--allow)', '#f43f5e': 'var(--block)', '#e11d48': 'var(--block)', '#fbbf24': 'var(--warn)', '#d97706': 'var(--warn)', '#38bdf8': 'var(--s1)', '#fb923c': 'var(--s2)', '#94a3b8': 'var(--other)', '#64748b': 'var(--other)' };
const INK = { 'var(--block)': 'bad', 'var(--warn)': 'warn', 'var(--allow)': 'ok' };

let V = null, pushed = false, timer = 0, soonT = 0, seq = 0, last = 0, busy = false, again = false;
const live = () => V && (V.range === '15m' || (V.data && !V.data.ranged));

export function openFull(id, opts = {}) {
  const p = PANELS[id];
  if (!p.full) { openTile(id, false, opts.card); return; }
  open(p.full, { ...start(p.full), ...opts });
}
// a panel without a report: the tile itself, large
function openTile(id, fromHash, card = options(PANELS[id], '', id)) {
  const win = sheet('full solo', card.title, { onclose: () => { if (V?.win === win) { V = null; leave(); } } }), body = h('div', { class: 'p-body' });
  V = { id, tile: true, win };
  win.body.append(h('section', { class: 'panel' }, body));
  PANELS[id].build(body, card);
  if (!fromHash) hash(true);
}
// where the last full view was, when this panel can show that period
function start(id) {
  if (NOW_ONLY.has(id)) return { range: '15m' };
  const s = store.get('maxRange', null), first = id === 'datause' ? 'month' : S.range === 'live' ? (['fwlog', 'threats', 'flows'].includes(id) ? '1h' : '24h') : S.range;
  if (!s?.range || !RANGES.some(([k]) => k === s.range) || (s.range === 'custom' && !(s.from < s.to))) return { range: first };
  if (id === 'datause' && (s.range === '15m' || s.range === '1h')) return { range: 'month' }; // counted per day
  return { range: s.range, from: s.from || 0, to: s.to || 0 };
}
const remember = () => { if (!NOW_ONLY.has(V.id)) store.set('maxRange', { range: V.range, from: V.from, to: V.to }); };

function open(id, o = {}) {
  let win = V && !V.tile ? V.win : null;
  const fresh = !win;
  if (V?.tile) V.win.close();
  if (fresh) win = sheet('full', TITLES[id], { tools: h('div', { class: 'tools' }), onclose: close });
  V = { id, win, range: NOW_ONLY.has(id) ? '15m' : o.range || '24h', from: o.from || 0, to: o.to || 0, f: { ...(id === 'map' ? store.get('mapShow', {}) : {}), ...(o.f || {}) }, table: o.table || '', sort: o.sort ?? -1, desc: !!o.desc, off: {}, limit: store.get('maxLimit', 100), data: null, view: null, parts: new Map(), bar: V?.bar, main: V?.main, tools: win.el.querySelector('.p-head .tools') };
  if (fresh) { V.bar = h('div', { class: 'fullbar' }); V.main = h('div', { class: 'fullmain' }); win.body.append(V.bar, V.main); }
  V.main.replaceChildren(reading()); V.bar.replaceChildren();
  win.title(TITLES[id], '');
  if (!o.fromHash) hash(fresh);
  load();
}
function close() { clearTimeout(timer); clearTimeout(soonT); soonT = 0; seq++; V = null; leave(); }
function leave() { if (location.hash.includes('max=')) { if (pushed) history.back(); else history.replaceState(null, '', location.pathname + location.search); } pushed = false; }

// ---------- the address bar: a link to this view, and the back button closes it ----------
function params(what) {
  const p = new URLSearchParams();
  if (what === 'load') p.set('id', V.id); else if (what === 'hash') p.set('max', V.id);
  if (V.tile) return p;
  p.set('range', V.range);
  if (V.range === 'custom') { p.set('from', V.from); p.set('to', V.to); }
  for (const [k, v] of Object.entries(V.f)) if (v) p.set(k, v);
  if (V.table) { p.set('table', V.table); if (V.sort >= 0) { p.set('sort', V.sort); if (V.desc) p.set('desc', '1'); } }
  if (what === 'load') { p.set('limit', V.limit); if (V.table && V.off[V.table]) p.set('offset', V.off[V.table]); }
  return p;
}
function hash(push) {
  const url = location.pathname + location.search + '#' + params('hash');
  if (push) { history.pushState({ full: true }, '', url); pushed = true; } else history.replaceState(history.state, '', url);
}
export function readHash() {
  const q = new URLSearchParams(location.hash.slice(1)), id = q.get('max');
  if (!TITLES[id] && !(PANELS[id] && !PANELS[id].full)) { if (V) { pushed = false; V.win.close(); } return; }
  if (!TITLES[id]) { if (V?.id !== id) openTile(id, true); return; }
  const f = {};
  for (const [k, v] of q) if (!['max', 'range', 'from', 'to', 'table', 'sort', 'desc'].includes(k)) f[k] = v;
  const r = q.get('range');
  open(id, { ...(RANGES.some(([k]) => k === r) ? { range: r, from: +q.get('from') || 0, to: +q.get('to') || 0 } : start(id)), f, table: q.get('table') || '', sort: q.has('sort') ? +q.get('sort') : -1, desc: q.get('desc') === '1', fromHash: true });
}
addEventListener('popstate', readHash);

// ---------- loading ----------
async function load(quiet) {
  if (!V || V.tile) return;
  if (quiet && busy) { again = true; return; }
  clearTimeout(timer);
  const my = ++seq, v = V;
  last = Date.now(); busy = true; again = false;
  if (!quiet) V.main.classList.add('busy');
  let d, err;
  try { d = await api('/api/panel?' + params('load')); } catch (e) { err = e; }
  if (my === seq) busy = false;
  if (my !== seq || V !== v) return;
  V.main.classList.remove('busy');
  if (err) { if (!quiet || !V.data) V.main.replaceChildren(h('div', { class: 'callout bad', role: 'alert' }, h('b', {}, 'This could not be loaded'), h('span', {}, err.message))); } else { V.data = d; draw(); }
  if (again) soon();
  // live views follow the stream (see soon); this is the fallback. Longer periods refresh slowly
  const every = live() ? 5e3 : ['1h', '24h'].includes(V.range) ? 60e3 : ['7d', 'month'].includes(V.range) ? 300e3 : 0;
  if (every) timer = setTimeout(function next() { if (V !== v) return; if (wait()) timer = setTimeout(next, 1000); else load(true); }, every);
}
const wait = () => document.hidden || V.paused || V.win.el.querySelector('details.menu[open], .world:active');
function soon() {
  if (soonT || !V || V.tile || !live() || V.paused) return;
  soonT = setTimeout(() => { soonT = 0; if (!V || V.tile || !live() || V.paused) return; if (wait()) soon(); else load(true); }, Math.max(700, last + (V.id === 'map' ? 2000 : 1000) - Date.now()));
}
onEvent((kinds) => { if (V?.id === 'map' && V.data && kinds.includes('prefs')) draw(); }); // other marks on the blocked countries
onEvent((kinds) => { if (V && !V.tile && kinds.some((k) => ON[V.id]?.includes(k))) soon(); });
const reload = () => { hash(false); load(); };
const setPeriod = (range, from = 0, to = 0) => { Object.assign(V, { range, from, to, off: {}, asking: false }); remember(); reload(); };

// ---------- drawing ----------
function cell(col, c) {
  if (!c) return '';
  const t = c.t ?? c.v ?? '';
  let x = t;
  if (c.k === 'ip' && c.v) x = h('button', { type: 'button', class: 'link addr', 'data-ip': c.v }, c.v);
  else if (c.k === 'act') x = c.v ? act(c.v === 'pass' ? 'pass' : 'block', { block: 'Blocked', pass: 'Allowed' }[t] || t) : '';
  else if (c.k === 'sev') x = sev(c.v);
  else if (c.k === 'time') x = c.v ? h('span', { title: when(c.v) }, V.data.ranged && V.data.to - V.data.from <= 6 * 36e5 ? clock(c.v) : when(c.v).replace(', 00:00:00', '')) : '';
  else if (c.k?.startsWith('tag-')) x = t === '' ? '' : tag({ red: 'bad', yel: 'warn', grn: 'ok' }[c.k.slice(4)] || '', t);
  return [x, c.s ? spark(c.s) : null, c.n ? h('small', {}, c.n) : null];
}
function tableOf(t) {
  const sortBy = (i) => { if (V.table === t.id && V.sort === i) V.desc = !V.desc; else Object.assign(V, { table: t.id, sort: i, desc: !!t.cols[i].num || t.cols[i].name === 'Time' }); V.off[t.id] = 0; reload(); };
  const page = (n) => { if (V.table !== t.id) Object.assign(V, { table: t.id, sort: t.sort, desc: t.desc }); V.off[t.id] = Math.max(0, (t.offset || 0) + n * V.limit); load(); };
  const to = t.offset + t.rows.length;
  return h('div', { class: 'ftable' },
    h('div', { class: 'scroll' }, h('table', {}, h('thead', {}, h('tr', {}, t.cols.map((c, i) => h('th', { class: c.num ? 'n' : null, 'aria-sort': t.sort === i ? (t.desc ? 'descending' : 'ascending') : null }, c.noSort ? c.name : h('button', { type: 'button', class: 'sort', on: { click: () => sortBy(i) } }, c.name, t.sort === i ? h('i', { class: t.desc ? 'desc' : 'asc' }) : null))))),
      h('tbody', {}, t.rows.map((r) => h('tr', {}, t.cols.map((c, i) => h('td', { class: c.num ? 'n' : null }, cell(c, r[i])))))))),
    t.rows.length ? null : empty(t.empty || 'Nothing in this period.'),
    t.total > t.rows.length || t.offset ? h('div', { class: 'pager' }, h('span', { class: 'muted' }, `${num(t.offset + 1)} to ${num(to)} of ${num(t.total)}`), btn('Previous', () => page(-1), { disabled: !t.offset }), btn('Next', () => page(1), { disabled: to >= t.total }),
      h('label', { class: 'muted' }, 'Rows ', h('select', { on: { change: (e) => { V.limit = +e.target.value; store.set('maxLimit', V.limit); V.off = {}; load(); } } }, SIZES.map((n) => h('option', { value: n, selected: n === V.limit }, String(n)))))) : null);
}
// more lines than colours: the small ones together, as "Other"
function series(c) {
  let l = c.series.map((q) => ({ ...q, v: c.unit === 'ms' ? q.v.map((v) => v || null) : q.v })); // no delay: not measured
  const plain = l.filter((q) => !q.color && !q.line);
  if (c.kind !== 'line' && plain.length > 5) {
    const rest = plain.slice(5), given = l.find((q) => q.color === '#64748b' && !q.line), v = c.t.map((_, i) => rest.reduce((a, q) => a + (q.v[i] || 0), given?.v[i] || 0));
    l = [...l.filter((q) => !rest.includes(q) && q !== given), { name: 'Other', color: '#64748b', v }];
  }
  const col = colours(l.filter((q) => q.ip && !q.color).slice(0, 5).map((q) => q.ip));
  let n = 0;
  for (const q of l) { if (q.color) q.color = COLOR[q.color] || q.color; else if (q.ip && c.kind !== 'line') q.color = col(q.ip); else { q.color = `var(--s${n % 5 + 1})`; if (c.kind === 'line' && n > 4) q.line = true; n++; } }
  return l;
}
function chartOf(c, i) {
  const k = 'c' + i + c.id;
  let p = V.parts.get(k);
  if (!p) V.parts.set(k, p = { c, el: chart(() => (p.c.t.length ? { ...p.c, series: p.s } : 'Nothing in this period.'), { label: TITLES[V.id], onzoom: c.zoom && V.data.ranged ? (from, to) => setPeriod('custom', from, to) : null }) });
  p.s = series(c);
  const one = c.kind === 'area' && p.s.filter((q) => !q.line).length === 1; // nothing to stack: lines
  if (one) for (const q of p.s) q.line = false;
  p.c = one ? { ...c, kind: 'line', fill: true } : c;
  p.el.draw();
  return h('div', { class: 'fchart' }, keep(p.el), p.s.length > 1 ? h('div', { class: 'legend' }, p.s.map((q) => (q.ip ? h('button', { type: 'button', class: 'plainb', 'data-ip': q.ip }, key(q.color), q.name) : h('span', {}, key(q.color, q.line ? 'dash' : ''), q.name)))) : null);
}
function mapOf(m, i) {
  const k = 'm' + i;
  let p = V.parts.get(k);
  const v = V, level = (d) => ({ High: 'high', Med: 'medium', Low: 'low' })[d], split = (by) => ['High', 'Med', 'Low'].filter((l) => by?.[l]).map((l) => `${num(by[l])} ${level(l)}`).join(', '), dot = (kind, cc) => (p.m.dots || []).find((d) => d.k === kind && !d.loc && d.cc === cc);
  const drill = (f, panel = 'fwlog') => { if (V.data.ranged) open(panel, { range: V.range, from: V.from || V.data.from, to: V.to || V.data.to, f }); };
  if (!p) {
    V.parts.set(k, p = { m });
    p.el = worldMap({
      max: 30, view0: store.mapView, onzoom: (_, w) => { store.mapView = { x: w[0], y: w[1], k: 1000 / w[2] }; },
      get() {
        const q = p.m, top = Math.log1p(Math.max(0, ...Object.values(q.values || {}))), share = {}, all = q.dots || [], loc = { b: all.some((d) => d.loc && d.k === 'b'), t: all.some((d) => d.loc && d.k === 't') }, on = { b: v.f.dots !== '0', t: v.f.threats !== '0' }, most = {};
        for (const [cc, n] of Object.entries(q.values || {})) if (n > 0 && top) share[cc] = Math.log1p(n) / top;
        for (const d of all) { const g = d.k + !!d.loc; most[g] = Math.max(most[g] || 1, d.n); }
        const outline = {};
        if (on.t) for (const d of all) if (d.k === 't' && !d.loc && d.sev && d.sev !== 'Low') outline[d.cc] = d.sev.toLowerCase();
        return { share, blocked: new Set((q.blocked || []).filter(Boolean)), outline, marks: markOf(S.more.prefs), labels: on.b && !live(),
          dots: (z) => all.filter((d) => on[d.k] && !(d.k === 'b' && live()) && (d.loc ? z >= 2 : z < 2 || !loc[d.k])).map((d) => { const x = Math.sqrt(d.n / most[d.k + !!d.loc]); return { k: d.k, cc: d.cc, x: d.x, y: d.y, n: d.n, sev: (d.sev || 'Low').toLowerCase(), r: d.k === 'b' ? (d.loc ? 2.5 : 3.5) + 9 * x : (d.loc ? 6 : 7) + (d.loc ? 5 : 7) * x, data: d }; }).sort((a, b) => (a.k === b.k ? ['low', 'med', 'high'].indexOf(a.sev) - ['low', 'med', 'high'].indexOf(b.sev) || b.n - a.n : a.k < b.k ? -1 : 1)) };
      },
      tip(t) {
        const d = t.dot?.data;
        if (!d) {
          const cc = t.cc, n = p.m.values?.[cc] || 0, b = dot('b', cc), w = dot('t', cc);
          return [h('div', { class: 'tip-t' }, h('b', {}, cname(cc)), h('span', { class: 'dim' }, ' ' + cc), (p.m.blocked || []).includes(cc) ? h('span', { class: 'tip-bad' }, ' Blocked') : null), p.m.metric === 'bytes' ? h('div', {}, h('b', {}, bytes(n)), ', ', h('b', {}, num(b?.n)), ' blocked') : h('div', {}, h('b', {}, num(n)), ' blocked'), w && v.f.threats !== '0' ? `${plural(w.n, 'threat')}: ${split(w.by)}` : null, geoRuleRows(cc), h('div', { class: 'dim' }, 'Click for its firewall log')];
        }
        const many = Object.keys(d.by || {}).length > 1;
        return [h('div', { class: 'tip-t' }, h('b', {}, d.city || cname(d.cc)), h('span', { class: 'dim' }, ' ' + (d.city ? cname(d.cc) : d.cc))), h('b', { class: d.k === 'b' ? 'tip-bad' : 'tip-warn' }, d.k === 'b' ? `${num(d.n)} blocked` : `${num(d.n)} ${!many && d.sev ? level(d.sev) + ' ' : ''}threat${d.n === 1 ? '' : 's'}`, d.ips ? ` from ${plural(d.ips, 'address', 'addresses')}` : ''), many ? split(d.by) : null,
          (d.top || []).map((x) => h('div', { class: 'tip-r' }, x.ip, h('b', {}, num(x.n)))), d.top?.length && d.ips > d.top.length ? h('div', { class: 'dim' }, `and ${num(d.ips - d.top.length)} more`) : null, h('div', { class: 'dim' }, (d.loc ? 'About where the address is registered. ' : '') + `Click for ${d.k === 'b' ? 'the firewall log' : 'the threats'}`)];
      },
      click(t) {
        const d = t.dot?.data, one = d?.ips === 1 && d.top?.[0]?.ip;
        if (!d) drill({ cc: t.cc });
        else if (d.k === 'b') drill({ cc: d.cc, ...(one ? { q: one } : {}) });
        else drill({ sev: { med: 'med', high: 'high' }[V.f.tsev] || 'all', ...(one ? { q: one } : {}) }, 'threats');
      },
    });
    flashOn(p.el, (cls) => !cls && V === v && live() && !V.paused && !p.el.playing && v.f.dots !== '0'); // threats have their sign
    const custom = () => V.range === 'custom' || V.from;
    p.film = replay(p.el, { query: () => (live() ? 'range=24h' : custom() ? `from=${V.from || V.data.from}&to=${V.to || V.data.to}` : 'range=' + V.range), warn: () => v.f.threats !== '0', label: () => 'Play back ' + (live() ? 'the last 24 hours' : custom() ? 'this period' : 'the ' + V.data.rangeText.replace(/^the /, '')) });
  }
  p.m = m; p.film.name(); if (!p.el.playing && (!live() || v.f.dots === '0')) p.el.still(); p.el.draw();
  const sign = (s, t) => h('span', {}, h('i', { class: 'signkey ' + s }), t);
  return h('div', { class: 'fmap' }, keep(p.el), h('div', { class: 'legend' }, h('span', {}, h('i', { class: 'ramp' }), m.label + ', little to much'), h('span', {}, h('i', { class: 'hatchkey', 'data-marks': markOf(S.more.prefs) }), 'Blocked by a GeoIP rule'), h('span', {}, key('var(--block)', 'round'), live() ? 'Just blocked' : 'Blocked connections'), sign('high', 'Threat: high'), sign('med', 'medium'), sign('low', 'low'), h('span', {}, 'Zoom in to see where the addresses are')));
}
const fig = (x) => h('div', { class: 'fig' }, h('span', {}, x.label), h('b', { class: (!/^0\b(?!\.)/.test(x.value) && INK[COLOR[x.color]]) || null }, x.value), x.sub ? h('small', {}, x.sub) : null);
const section = (x, i) => h('section', { class: 'fsec' + (x.half ? ' half' : ''), 'data-key': i + (x.title || '') },
  x.title ? h('div', { class: 'fhead' }, h('h3', {}, x.title), x.table ? h('a', { class: 'link', href: `/api/report?${file('csv')}&only=${encodeURIComponent(x.table.id)}`, download: '' }, 'CSV of this table') : null) : null,
  x.note ? h('p', { class: 'muted' }, x.note) : null, x.stats?.length ? h('div', { class: 'figs' }, x.stats.map(fig)) : null, x.chart ? chartOf(x.chart, i) : null, x.map ? mapOf(x.map, i) : null, x.table ? tableOf(x.table) : null);

const file = (format) => { const p = params('file'); p.set('panels', V.id); p.set('format', format); return p; };
function draw() {
  const d = V.data, day = (t) => when(t).replace(/:\d\d$/, '');
  V.win.title(TITLES[V.id], live() ? [state(V.paused ? 'warn' : 'ok', V.paused ? 'Paused' : 'Live'), `${d.ranged ? ' the last 15 minutes,' : ''} updated ${clock(d.made)}`] : `${d.rangeText[0].toUpperCase()}${d.rangeText.slice(1)}: ${day(d.from)} to ${day(d.to)}`);
  bar(d);
  morph(V.tools, live() ? btn(V.paused ? 'Continue' : 'Pause', () => { V.paused = !V.paused; if (V.paused) draw(); else load(true); }, { ic: V.paused ? 'play' : 'pause' }) : null,
    h('details', { class: 'menu' }, h('summary', { class: 'btn' }, icon('down', 16), 'Export'), h('div', {}, [['html', 'HTML', 'with graphs; print it to make a PDF'], ['csv', 'CSV', 'every table, for a spreadsheet'], ['txt', 'Text', 'columns in plain text']].map(([f, t, x]) => h('a', { href: '/api/report?' + file(f), download: '', on: { click: (e) => { e.currentTarget.closest('details').open = false; } } }, h('b', {}, t), h('small', {}, x))))));
  morph(V.main, d.stats?.length ? h('div', { class: 'figs' }, d.stats.map(fig)) : null, (d.notes || []).map((n) => h('p', { class: 'note' }, n)), h('div', { class: 'fsecs' }, d.sections.map(section)));
}
function bar(d) {
  const local = (t) => new Date(t - new Date(t).getTimezoneOffset() * 6e4).toISOString().slice(0, 16), custom = V.asking || V.range === 'custom', err = h('span', { class: 'state bad' });
  const v = V, set = (k, x) => { v.f[k] = x; v.off = {}; if (v.id === 'map') store.set('mapShow', { dots: v.f.dots, threats: v.f.threats, tsev: v.f.tsev }); };
  const period = !d.ranged ? h('span', { class: 'muted' }, 'This shows how things are now; it has no history.') : [
    h('div', { class: 'seg', role: 'group', 'aria-label': 'Period' }, RANGES.map(([k, l]) => h('button', { type: 'button', 'aria-pressed': String(custom ? k === 'custom' : k === V.range), on: { click: () => { if (k === 'custom') { V.asking = true; bar(V.data); V.bar.querySelector('form input').focus(); } else setPeriod(k); } } }, l))),
    custom ? h('form', { class: 'dates', on: { submit: (e) => { e.preventDefault(); const f = new FormData(e.target), a = new Date(f.get('from')).getTime(), b = new Date(f.get('to')).getTime(); if (a < b) setPeriod('custom', a, b); else V.bar.querySelector('.state.bad').textContent = 'The start must be before the end'; } } },
      h('label', {}, 'From ', h('input', { type: 'datetime-local', name: 'from', required: true, value: local(d.from) })), h('label', {}, 'to ', h('input', { type: 'datetime-local', name: 'to', required: true, value: local(d.to) })), h('button', { class: 'btn', type: 'submit' }, 'Show'), err) : null];
  morph(V.bar, period, (d.filters || []).map((f) => (f.type === 'check'
    ? h('label', { class: 'check', 'data-key': f.key }, h('input', { type: 'checkbox', checked: (V.f[f.key] ?? f.value) !== '0', on: { change: (e) => { set(f.key, e.target.checked ? '1' : '0'); hash(false); draw(); } } }), h('span', {}, f.label.replace(' (red dots)', '')))
    : f.type === 'select' ? h('label', { class: 'lab2', 'data-key': f.key }, f.label, h('select', { on: { change: (e) => { set(f.key, e.target.value); reload(); } } }, f.options.map(([o, l]) => h('option', { value: o, selected: o === f.value }, l))))
      : h('label', { class: 'lab2', 'data-key': f.key }, f.label, h('input', { type: 'search', value: f.value, placeholder: f.key === 'cc' ? 'Any' : 'Address, port, name', size: f.key === 'cc' ? 4 : 20, maxlength: f.key === 'cc' ? 2 : null, autocomplete: 'off', on: { input: (e) => { const x = e.target.value.trim(); clearTimeout(V.typing); V.typing = setTimeout(() => { if (V !== v) return; set(f.key, f.key === 'cc' ? x.toUpperCase() : x); reload(); }, 450); } } })))));
}
export const isFull = () => !!V;
