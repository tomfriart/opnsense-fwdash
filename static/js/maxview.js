// The big view: any panel full screen, with its own time range, filters,
// longer lists, sorting and paging, and exports. The server describes the
// panel (stats, charts, tables: /api/panel); this module draws any of them.
import { $, esc, num, fmtBps, fmtBytes, api } from './util.js';
import { S, LIVE, NAME } from './state.js';
import { closeBtn, showTip, hideTip } from './ui.js';

// dashboard card (its aria-label) -> panel
const CARDS = {
  'World map': 'map', 'Firewall log': 'fwlog', 'Traffic per client': 'traffic', Threats: 'threats',
  'Firewall rule usage': 'rules', CrowdSec: 'crowdsec', Zenarmor: 'zenarmor', Devices: 'devices', WireGuard: 'wireguard',
  'Exposed to the internet': 'exposure', Security: 'security', 'Data use this month': 'datause', 'OPNsense services': 'services',
  'Internet connection quality': 'quality', 'OPNsense status': 'opnsense', 'Traffic flows': 'flows',
};
const ICON = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M15 3h6v6M9 21H3v-6M21 3l-7 7M3 21l7-7"/></svg>';
export const maxBtn = (id, title) => `<button type="button" class="iconbtn maxbtn" data-max="${esc(id)}" aria-label="Open ${esc(title || 'this panel')} full screen" title="Full screen, more detail and export">${ICON}</button>`;

const RANGES = [['15m', 'Live'], ['1h', '1 h'], ['24h', '24 h'], ['7d', '7 d'], ['30d', '30 d'], ['1y', '1 y'], ['month', 'This month'], ['lastmonth', 'Last month'], ['custom', 'Custom…']];
const LIVE_ONLY = new Set(['crowdsec', 'zenarmor', 'wireguard', 'exposure', 'security', 'services', 'opnsense']);
const TITLES = { overview: 'Overview', map: 'Traffic by country', fwlog: 'Firewall log', tops: 'Top blocked', traffic: 'Traffic per client', threats: 'Threats · Suricata', rules: 'Firewall rules', crowdsec: 'CrowdSec', zenarmor: 'Zenarmor', devices: 'Devices', wireguard: 'WireGuard VPN', exposure: 'Exposed to the internet', security: 'Logins and certificates', datause: 'Data use', services: 'OPNsense services', quality: 'Connection quality', opnsense: 'OPNsense status', flows: 'Who talks to whom' };
const PAGE_SIZES = [50, 100, 250, 500, 1000];

// the open view: panel, range, filters, the sorted/paged table
let V = null;
// "Live": the last 15 minutes, redrawn every 5 seconds (panels without history: their current state)
const isLive = () => V && (V.range === '15m' || !V.data?.ranged);
let seq = 0, timer = null, pushed = false;

// --------------- buttons on the dashboard ---------------
function addButtons() {
  for (const [label, id] of Object.entries(CARDS)) {
    const card = document.querySelector(`section[aria-label="${CSS.escape(label)}"]`);
    const head = card?.querySelector(':scope > .head');
    if (!head || head.querySelector('.maxbtn')) continue;
    const span = document.createElement('span');
    span.className = 'maxwrap';
    span.innerHTML = maxBtn(id, TITLES[id]);
    head.appendChild(span.firstChild);
  }
}
addButtons();
document.addEventListener('click', (e) => {
  const b = e.target.closest('[data-max]');
  if (!b) return;
  e.preventDefault();
  openMax(b.dataset.max, startRange(b.dataset.max));
});
// the range picked last in any full view is where the next one opens, where that panel allows it
const RKEY = 'fwdash.maxRange';
function savedRange() { try { return JSON.parse(localStorage.getItem(RKEY) || 'null'); } catch (e) { return null; } }
function rememberRange() {
  if (V && !LIVE_ONLY.has(V.id)) localStorage.setItem(RKEY, JSON.stringify({ range: V.range, from: V.from, to: V.to }));
}
function startRange(id) {
  if (LIVE_ONLY.has(id)) return { range: '15m' };
  const s = savedRange();
  if (!s?.range || !RANGES.some(([k]) => k === s.range) || (s.range === 'custom' && !(s.from < s.to))) return { range: defaultRange(id) };
  // data use is counted per day: live or one hour would show today only
  if (id === 'datause' && (s.range === '15m' || s.range === '1h')) return { range: 'month' };
  return { range: s.range, from: s.from || 0, to: s.to || 0 };
}
function defaultRange(id) {
  if (LIVE_ONLY.has(id)) return '15m';
  if (id === 'datause') return 'month';
  if (id === 'quality') return S.gwRange || '24h';
  return S.range === 'live' ? (id === 'fwlog' || id === 'threats' || id === 'flows' ? '1h' : '24h') : S.range;
}

// --------------- overlay ---------------
const box = document.createElement('div');
box.id = 'maxv';
box.className = 'maxv';
box.hidden = true;
box.setAttribute('role', 'dialog');
box.setAttribute('aria-modal', 'true');
document.body.appendChild(box);

export function openMax(id, opts = {}) {
  if (!TITLES[id]) return;
  const fresh = !V;
  V = { id, range: opts.range || '24h', from: opts.from || 0, to: opts.to || 0, f: { ...(opts.f || {}) }, table: '', sort: -1, desc: false, off: {}, limit: +(localStorage.getItem('fwdash.maxLimit') || 100), data: null };
  if (LIVE_ONLY.has(id)) V.range = '15m';
  if (id === 'map') { const m = mapShow(); for (const k of ['dots', 'threats', 'tsev']) if (V.f[k] == null && m[k] != null) V.f[k] = m[k]; }
  drawn.clear(); lastBar = lastTools = '';
  if (fresh) { V.lastFocus = document.activeElement; document.body.classList.add('maxopen'); }
  box.hidden = false;
  box.innerHTML = `<div class="maxv-in"><div class="mhead"><div class="mtitle"><div class="muted small">fwdash · full view</div><h1>${esc(TITLES[id])}</h1><div class="muted small" id="mvRange"></div></div>
      <div class="mtools" id="mvTools"></div>${closeBtn.replace('data-close', 'data-mclose')}</div>
    <div class="mbar" id="mvBar"></div><div id="mvBody" class="mbody"><div class="muted">Loading…</div></div></div>`;
  box.querySelector('[data-mclose]').focus();
  writeHash(fresh && !opts.fromHash);
  load();
}
function closeMax(fromHistory) {
  if (!V) return;
  clearTimeout(timer); clearTimeout(soonT); soonT = 0;
  hideTip();
  const focus = V.lastFocus;
  V = null;
  box.hidden = true; box.innerHTML = '';
  document.body.classList.remove('maxopen');
  if (!fromHistory) {
    if (pushed) history.back(); else history.replaceState(null, '', location.pathname + location.search);
  }
  pushed = false;
  focus?.focus?.();
}
box.addEventListener('click', (e) => { if (e.target.closest('[data-mclose]')) closeMax(); });
// capture: runs before the drawer's own Escape handler closes it
document.addEventListener('keydown', (e) => {
  if (e.key !== 'Escape' || !V) return;
  if (!$('#drawer').hidden) return; // the drawer closes first
  if (document.querySelector('.mmenu:not([hidden])')) { document.querySelector('.mmenu').hidden = true; return; }
  closeMax();
}, true);

// --------------- address bar ---------------
function params(forExport) {
  const p = new URLSearchParams();
  if (!forExport) p.set('id', V.id);
  p.set('range', V.range);
  if (V.range === 'custom') { p.set('from', V.from); p.set('to', V.to); }
  for (const [k, v] of Object.entries(V.f)) if (v) p.set(k, v);
  if (V.table) { p.set('table', V.table); if (V.sort >= 0) { p.set('sort', V.sort); if (V.desc) p.set('desc', '1'); } }
  if (!forExport) {
    if (V.id === 'map' && document.querySelector('#map #mapC')) p.set('nomap', '1');
    p.set('limit', V.limit);
    if (V.table && V.off[V.table]) p.set('offset', V.off[V.table]);
  }
  return p;
}
// a new entry when the view opens, so the back button closes it
function writeHash(push) {
  const p = params(false);
  p.delete('limit'); p.delete('offset'); p.delete('nomap');
  p.set('max', V.id); p.delete('id');
  const url = location.pathname + location.search + '#' + p;
  if (push) { history.pushState({ max: true }, '', url); pushed = true; } else history.replaceState(history.state, '', url);
}
function readHash() {
  const h = new URLSearchParams(location.hash.slice(1));
  const id = h.get('max');
  if (!id || !TITLES[id]) { if (V) closeMax(true); return; }
  const f = {};
  for (const [k, v] of h) if (!['max', 'range', 'from', 'to', 'table', 'sort', 'desc'].includes(k)) f[k] = v;
  const last = V?.lastFocus;
  openMax(id, { range: h.get('range') || startRange(id).range, from: +h.get('from') || 0, to: +h.get('to') || 0, f, fromHash: true });
  if (last) V.lastFocus = last;
  if (h.get('table')) { V.table = h.get('table'); V.sort = h.has('sort') ? +h.get('sort') : -1; V.desc = h.get('desc') === '1'; load(); }
}
window.addEventListener('popstate', () => readHash());
if (location.hash.includes('max=')) setTimeout(readHash, 0);

// --------------- loading ---------------
async function load(quiet) {
  if (!V) return;
  if (quiet && inflight) { again = true; return; } // one refresh at a time; the next follows
  clearTimeout(timer);
  const my = ++seq, id = V.id;
  lastLoad = Date.now(); inflight = true; again = false;
  if (!quiet) $('#mvBody')?.classList.add('busy');
  let d;
  try { d = await api('/api/panel?' + params(false)); } catch (err) {
    if (my === seq) inflight = false;
    if (my !== seq || !V) return;
    $('#mvBody').classList.remove('busy');
    $('#mvBody').innerHTML = `<div class="status err">${esc(err.message)}</div>`;
    return;
  }
  if (my === seq) inflight = false;
  if (my !== seq || !V || V.id !== id) return;
  V.data = d;
  render(d, quiet);
  if (again) soon();
  // live: redrawn as the live stream brings news (see soon); this timer is the fallback.
  // Longer ranges refresh slowly.
  const every = isLive() ? 5e3 : ['1h', '24h'].includes(V.range) ? 60e3 : ['7d', 'month'].includes(V.range) ? 300e3 : 0;
  if (every) timer = setTimeout(function tick() { if (!V) return; if (busy()) { timer = setTimeout(tick, 1000); return; } load(true); }, every);
}
// wait while the page is hidden, the view is paused or the export menu is open
const busy = () => document.hidden || V.paused || box.querySelector('.mmenu:not([hidden]), .mmap.mdrag');
// which live events change which panel
const ON_EVENT = {
  overview: ['fw', 'alerts', 'kpi', 'traffic', 'health'], map: ['fw', 'alerts', 'geo', 'blocked'], fwlog: ['fw'], tops: ['fw'],
  traffic: ['traffic', 'clients'], threats: ['alerts', 'muted'], rules: ['fw', 'rules'], crowdsec: ['crowdsec'], zenarmor: ['zenarmor'],
  devices: ['devices', 'clients', 'names'], wireguard: ['wg'], exposure: ['exposure'], security: ['logins', 'certs'], datause: ['clients', 'limits'],
  services: ['services'], quality: ['health'], opnsense: ['firmware', 'audit', 'selfaudit', 'config', 'ifhealth', 'health'], flows: ['clients', 'fw'],
};
// firewall events reach the database within a second of the live event
const LIVE_DELAY = 700, LIVE_GAP = { map: 2000 };
let soonT = 0, lastLoad = 0, inflight = false, again = false;
function soon() {
  if (soonT || !V || !isLive() || V.paused) return;
  const wait = Math.max(LIVE_DELAY, lastLoad + (LIVE_GAP[V.id] || 1000) - Date.now());
  soonT = setTimeout(() => { soonT = 0; if (!V || !isLive() || V.paused) return; if (busy()) { soon(); return; } load(true); }, wait);
}
for (const ev of new Set(Object.values(ON_EVENT).flat())) LIVE.addEventListener(ev, () => { if (V && ON_EVENT[V.id]?.includes(ev)) soon(); });
function reload() { writeHash(false); load(); }

// --------------- drawing ---------------
const span = () => (V.data ? V.data.to - V.data.from : 0);
function fmtTime(ms) {
  if (!ms) return '';
  const d = new Date(ms);
  return span() > 6 * 36e5 || !V.data?.ranged ? d.toLocaleString([], { day: 'numeric', month: 'short', hour: '2-digit', hourCycle: 'h23', minute: '2-digit', second: '2-digit' }) : d.toLocaleTimeString([], { hourCycle: 'h23' });
}
function fmtUnit(v, unit) {
  if (unit === 'bps') return fmtBps(v);
  if (unit === 'bytes') return fmtBytes(v);
  if (unit === 'ms') return v.toFixed(v < 10 ? 1 : 0) + ' ms';
  if (unit === 'pct') return v.toFixed(1) + '%';
  return Number.isInteger(v) ? num(v) : v.toFixed(1);
}
function spark(v) {
  if (!v || v.length < 2) return '';
  const m = Math.max(...v) || 1;
  const pts = v.map((x, i) => `${(i / (v.length - 1) * 100).toFixed(1)},${(19 - x / m * 18).toFixed(1)}`).join(' ');
  return `<svg class="spark" viewBox="0 0 100 20" preserveAspectRatio="none" aria-hidden="true"><polyline points="${pts}" fill="none" stroke="#38bdf8" stroke-width="1.5" vector-effect="non-scaling-stroke"/></svg>`;
}
function cell(col, c) {
  const t = c.t ?? (c.k === 'time' ? fmtTime(c.v) : c.v ?? '');
  let h;
  if (c.k === 'ip' && c.v) h = `<button type="button" class="ipl" data-ip="${esc(c.v)}">${esc(c.v)}</button>`;
  else if (c.k === 'act') h = `<span class="act ${esc(c.v)}">${esc(String(t).toUpperCase())}</span>`;
  else if (c.k === 'sev') h = c.v ? `<span class="sev ${esc(c.v)}">${esc(c.v)}</span>` : '';
  else if (c.k?.startsWith('tag-')) h = `<span class="tag ${esc(c.k.slice(4))}">${esc(t)}</span>`;
  else if (c.k === 'time') h = `<span title="${esc(c.v ? new Date(c.v).toLocaleString([], { hourCycle: 'h23' }) : '')}">${esc(t)}</span>`;
  else h = esc(t);
  if (c.s) h += spark(c.s);
  if (c.n) h += `<div class="mn">${esc(c.n)}</div>`;
  const cls = [col.num ? 'num' : '', c.k === 'ip' || c.k === 'time' ? 'mono' : ''].filter(Boolean).join(' ');
  return `<td${cls ? ` class="${cls}"` : ''}>${h}</td>`;
}
function tableHTML(t) {
  const sorted = (i) => (t.sort === i ? (t.desc ? ' aria-sort="descending"' : ' aria-sort="ascending"') : '');
  const head = t.cols.map((c, i) => `<th class="${c.num ? 'num' : ''}"${sorted(i)}>${c.noSort ? esc(c.name) : `<button type="button" class="sortb" data-sort="${i}">${esc(c.name)}<span class="arr">${t.sort === i ? (t.desc ? '▼' : '▲') : ''}</span></button>`}</th>`).join('');
  const rows = t.rows.length ? t.rows.map((r) => `<tr>${t.cols.map((c, i) => cell(c, r[i] || {})).join('')}</tr>`).join('')
    : `<tr><td colspan="${t.cols.length}" class="empty">${esc(t.empty || 'Nothing in this range.')}</td></tr>`;
  const from = t.total ? t.offset + 1 : 0, to = t.offset + t.rows.length;
  const pager = t.total > t.rows.length || t.offset > 0 ? `<div class="mpager"><span class="muted small">Rows ${num(from)}–${num(to)} of ${num(t.total)}</span>
      <button type="button" class="btn small" data-page="-1"${t.offset ? '' : ' disabled'}>‹ Previous</button><button type="button" class="btn small" data-page="1"${to < t.total ? '' : ' disabled'}>Next ›</button>
      <label class="small muted">Rows per page <select data-limit>${PAGE_SIZES.map((n) => `<option${n === V.limit ? ' selected' : ''}>${n}</option>`).join('')}</select></label></div>`
    : (t.total ? `<div class="muted small mpager">${num(t.total)} row${t.total === 1 ? '' : 's'}</div>` : '');
  return `<div class="mtable" data-table="${esc(t.id)}"><div class="mtscroll"><table class="mt"><thead><tr>${head}</tr></thead><tbody>${rows}</tbody></table></div>${pager}</div>`;
}
function legendHTML(c) {
  return `<div class="chips mlegend">${c.series.map((s) => `<${s.ip ? `button type="button" data-open-ip="${esc(s.ip)}"` : 'span'} class="chip"${s.ip ? '' : ' style="cursor:default"'}><span class="sq" style="${s.line && c.kind !== 'line' ? `background:none;border-top:2px dashed ${s.color};height:0` : `background:${s.color}`}"></span>${esc(s.name)}</${s.ip ? 'button' : 'span'}>`).join('')}</div>`;
}
function sectionHTML(s, i) {
  let h = '';
  if (s.title) h += `<div class="mshead"><h2>${esc(s.title)}</h2>${s.table ? `<a class="linkbtn small" href="/api/report?${exportParams('csv')}&only=${encodeURIComponent(s.table.id)}" download>CSV of this table</a>` : ''}</div>`;
  if (s.note) h += `<div class="muted small">${esc(s.note)}</div>`;
  if (s.stats?.length) h += `<div class="mstats">${s.stats.map(statHTML).join('')}</div>`;
  if (s.chart && s.chart.t.length) {
    h += `<div class="mchart${s.chart.zoom ? ' zoomable' : ''}" data-chart="${i}">${s.chart.svg}<div class="mcursor" hidden></div><div class="hover mhov" hidden></div><div class="msel" hidden></div></div>${legendHTML(s.chart)}`;
  }
  if (s.map) h += mapHTML(s.map, i);
  if (s.table) h += tableHTML(s.table);
  return `<section class="msec${s.half ? ' half' : ''}">${h}</section>`;
}
const statHTML = (s) => `<div class="kpi"><div class="l">${esc(s.label)}</div><div class="v mv"${s.color ? ` style="color:${esc(s.color)}"` : ''}>${esc(s.value)}</div>${s.sub ? `<div class="s">${esc(s.sub)}</div>` : ''}</div>`;

// what each part of the body was drawn from: a live refresh redraws only what changed
const drawn = new Map();
let lastBar = '', lastTools = '';
// a part being used (pointer on a chart, a map being dragged, the keyboard focus) waits for the next refresh
const held = (el) => el.querySelector('.mchart:hover, .mdrag') || (el !== document.activeElement && el.contains(document.activeElement) && !el.querySelector('.mmap')?.contains(document.activeElement));
function render(d, quiet) {
  const body = $('#mvBody');
  const scroll = body.scrollTop;
  $('#mvRange').innerHTML = isLive() ? `<span class="mlive${V.paused ? ' off' : ''}"><i></i>${V.paused ? 'Paused' : 'Live'}</span> ${d.ranged ? 'last 15 minutes · ' : ''}updated ${esc(new Date(d.made).toLocaleTimeString([], { hourCycle: 'h23' }))}`
    : esc(`${d.rangeText} · ${new Date(d.from).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' })} – ${new Date(d.to).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' })}`);
  renderTools(d);
  renderBar(d);
  // the parts: stats, notes, sections (halves share a row)
  const parts = [];
  if (d.stats?.length) parts.push(['stats', `<div class="mstats">${d.stats.map(statHTML).join('')}</div>`]);
  if (d.notes?.length) parts.push(['notes', `<div class="mnotes">${d.notes.map((n) => `<div class="mnote small">${esc(n)}</div>`).join('')}</div>`]);
  let row = [], keys = [];
  const flush = () => { if (row.length) { parts.push(['r' + keys.join('.'), `<div class="mrow">${row.join('')}</div>`]); row = []; keys = []; } };
  d.sections.forEach((s, i) => { if (s.half) { row.push(sectionHTML(s, i)); keys.push(i); if (row.length === 2) flush(); } else { flush(); parts.push(['s' + i, sectionHTML(s, i)]); } });
  flush();
  const tag = ([k, h]) => h.replace(/^<(\w+)/, `<$1 data-k="${k}"`);
  const kids = [...body.children];
  if (quiet && kids.length === parts.length && kids.every((el, i) => el.dataset.k === parts[i][0])) {
    parts.forEach(([k, h], i) => {
      if (drawn.get(k) === h || held(kids[i])) return;
      const t = document.createElement('template');
      t.innerHTML = tag([k, h]);
      const n = t.content.firstElementChild;
      kids[i].replaceWith(n);
      drawn.set(k, h);
      wire(n, d);
    });
  } else {
    body.innerHTML = parts.map(tag).join('');
    drawn.clear();
    parts.forEach(([k, h]) => drawn.set(k, h));
    wire(body, d);
  }
  body.classList.remove('busy');
  if (quiet) body.scrollTop = scroll;
  body.querySelectorAll('.mmap').forEach((el) => paintMap(el, d.sections[+el.dataset.map].map));
}
function wire(el, d) {
  el.querySelectorAll('.mchart').forEach((c) => wireChart(c, d.sections[+c.dataset.chart].chart));
}
function exportParams(fmt) {
  const p = params(true);
  p.set('panels', V.id); p.set('format', fmt);
  return p.toString();
}
function renderTools() {
  const html = (isLive() ? `<button type="button" class="btn" id="mvPause" aria-pressed="${!!V.paused}">${V.paused ? 'Resume live' : 'Pause live'}</button>` : '') + `<div class="mexp"><button type="button" class="btn" id="mvExport" aria-haspopup="true" aria-expanded="false">Export ▾</button>
    <div class="mmenu" hidden role="menu">
      <a role="menuitem" href="/api/report?${exportParams('html')}" download>HTML report <span class="muted small">nice layout, prints well</span></a>
      <a role="menuitem" href="/api/report?${exportParams('csv')}" download>CSV <span class="muted small">every table; a .zip when there are several</span></a>
      <a role="menuitem" href="/api/report?${exportParams('txt')}" download>Plain text <span class="muted small">aligned columns</span></a>
    </div></div>`;
  if (html === lastTools) return; // an open menu stays open
  lastTools = html;
  $('#mvTools').innerHTML = html;
}
function renderBar(d) {
  const bar = $('#mvBar');
  const ranged = d.ranged;
  const toLocal = (ms) => { const t = new Date(ms - new Date(ms).getTimezoneOffset() * 6e4); return t.toISOString().slice(0, 16); };
  const rangeHTML = ranged ? `<div class="seg" role="group" aria-label="Time range" id="mvRanges">${RANGES.map(([k, l]) => `<button type="button" data-r="${k}"${V.range === k ? ' class="on"' : ''}>${l}</button>`).join('')}</div>
    <form class="mcustom" id="mvCustom"${V.range === 'custom' ? '' : ' hidden'}><label class="small muted">From <input type="datetime-local" name="from" required value="${toLocal(d.from)}"></label>
      <label class="small muted">To <input type="datetime-local" name="to" required value="${toLocal(d.to)}"></label><button class="btn" type="submit">Show</button></form>` : '<span class="muted small">This panel shows the current state; it has no history.</span>';
  const filters = (d.filters || []).map((f) => f.type === 'check'
    ? `<label class="small mchk"><input type="checkbox" data-fc="${esc(f.key)}"${(V.f[f.key] ?? f.value) !== '0' ? ' checked' : ''}> ${esc(f.label)}</label>`
    : f.type === 'select'
    ? `<label class="small muted">${esc(f.label)} <select data-f="${esc(f.key)}">${f.options.map(([v, l]) => `<option value="${esc(v)}"${v === f.value ? ' selected' : ''}>${esc(l)}</option>`).join('')}</select></label>`
    : `<label class="small muted">${esc(f.label)} <input type="search" data-f="${esc(f.key)}" value="${esc(f.value)}" placeholder="${f.key === 'cc' ? 'e.g. DE' : 'IP, port, name…'}" autocomplete="off"${f.key === 'cc' ? ' size="5" maxlength="2"' : ''}></label>`).join('');
  // keep the focus and the text being typed when the bar is redrawn
  const html = rangeHTML + (filters ? `<div class="mfilters">${filters}</div>` : '');
  if (html === lastBar) return; // unchanged: leave it, with what is being typed or picked
  lastBar = html;
  const act = document.activeElement, key = act?.dataset?.f, pos = act?.selectionStart;
  bar.innerHTML = rangeHTML + (filters ? `<div class="mfilters">${filters}</div>` : '');
  if (key) { const el = bar.querySelector(`[data-f="${CSS.escape(key)}"]`); el?.focus(); if (pos != null && el?.setSelectionRange) try { el.setSelectionRange(pos, pos); } catch (e) { /* select */ } }
}

// --------------- interaction ---------------
let typeT;
box.addEventListener('click', (e) => {
  if (!V) return;
  const r = e.target.closest('#mvRanges [data-r]');
  if (r) {
    if (r.dataset.r === 'custom') {
      $('#mvCustom').hidden = false;
      $('#mvRanges').querySelectorAll('button').forEach((b) => b.classList.toggle('on', b === r));
      $('#mvCustom').querySelector('input').focus();
      return;
    }
    V.range = r.dataset.r; V.off = {};
    rememberRange();
    reload();
    return;
  }
  if (e.target.closest('#mvPause')) { V.paused = !V.paused; if (V.paused) render(V.data, true); else load(true); return; }
  const ex = e.target.closest('#mvExport');
  if (ex) { const m = box.querySelector('.mmenu'); m.hidden = !m.hidden; ex.setAttribute('aria-expanded', String(!m.hidden)); return; }
  if (e.target.closest('.mmenu a')) { box.querySelector('.mmenu').hidden = true; return; }
  if (!e.target.closest('.mexp')) { const m = box.querySelector('.mmenu'); if (m) m.hidden = true; }
  const s = e.target.closest('[data-sort]');
  if (s) {
    const t = s.closest('[data-table]').dataset.table, i = +s.dataset.sort;
    if (V.table === t && V.sort === i) V.desc = !V.desc; else { V.table = t; V.sort = i; V.desc = s.closest('th').classList.contains('num'); }
    V.off[t] = 0;
    reload();
    return;
  }
  const pg = e.target.closest('[data-page]');
  if (pg) {
    const t = pg.closest('[data-table]').dataset.table;
    const tab = V.data.sections.find((x) => x.table?.id === t).table;
    if (V.table !== t) { V.table = t; V.sort = tab.sort; V.desc = tab.desc; }
    V.off[t] = Math.max(0, (tab.offset || 0) + +pg.dataset.page * V.limit);
    load();
    pg.closest('[data-table]').scrollIntoView({ block: 'start', behavior: 'smooth' });
    return;
  }
});
box.addEventListener('submit', (e) => {
  if (e.target.id !== 'mvCustom') return;
  e.preventDefault();
  const f = new FormData(e.target), from = new Date(f.get('from')).getTime(), to = new Date(f.get('to')).getTime();
  if (!(from < to)) { e.target.insertAdjacentHTML('beforeend', '<span class="status err small">The start must be before the end.</span>'); return; }
  V.range = 'custom'; V.from = from; V.to = to; V.off = {};
  rememberRange();
  reload();
});
box.addEventListener('change', (e) => {
  if (!V) return;
  if (e.target.matches('select[data-f]')) { V.f[e.target.dataset.f] = e.target.value; V.off = {}; if (V.id === 'map') saveMapShow(); reload(); }
  if (e.target.matches('[data-fc]')) { // map dots: switched here, no reload
    V.f[e.target.dataset.fc] = e.target.checked ? '1' : '0';
    saveMapShow();
    writeHash(false); renderTools();
    box.querySelectorAll('.mmap').forEach(toggles);
    return;
  }
  if (e.target.matches('[data-limit]')) { V.limit = +e.target.value; localStorage.setItem('fwdash.maxLimit', V.limit); V.off = {}; load(); }
});
box.addEventListener('input', (e) => {
  if (!V || !e.target.matches('input[data-f]')) return;
  clearTimeout(typeT);
  const k = e.target.dataset.f, v = e.target.value.trim();
  typeT = setTimeout(() => { if (!V) return; V.f[k] = v; V.off = {}; reload(); }, 450);
});

// charts: a line and the values under the pointer; drag (or click a bar) to zoom in
function wireChart(el, c) {
  const svg = mapSvg(el);
  if (!svg) return;
  const x0 = +svg.dataset.x0, x1 = +svg.dataset.x1, n = +svg.dataset.n;
  const vbW = svg.viewBox.baseVal.width || 1000;
  const at = (clientX) => {
    const r = svg.getBoundingClientRect();
    const px = (clientX - r.left) / r.width * vbW;
    return Math.max(0, Math.min(n - 1, Math.floor((px - x0) / ((x1 - x0) / n))));
  };
  const xOf = (i) => { const r = svg.getBoundingClientRect(); return ((x0 + (i + 0.5) * (x1 - x0) / n) / vbW) * r.width; };
  const cur = el.querySelector('.mcursor'), hov = el.querySelector('.mhov'), sel = el.querySelector('.msel');
  let down = null;
  const plotBox = () => { const k = svg.getBoundingClientRect().height / (svg.viewBox.baseVal.height || 240); return { top: 10 * k + 'px', height: 204 * k + 'px' }; };
  el.addEventListener('mousemove', (e) => {
    const i = at(e.clientX);
    Object.assign(cur.style, plotBox(), { left: xOf(i) + 'px', bottom: 'auto' }); cur.hidden = false;
    Object.assign(sel.style, plotBox(), { bottom: 'auto' });
    const rows = c.series.filter((s) => s.v[i]).map((s) => `<div class="r"><span><span style="color:${s.color}">■</span> ${esc(s.name)}</span><span class="mono">${fmtUnit(s.v[i], c.unit)}</span></div>`).join('');
    const stacked = c.kind !== 'line' ? c.series.filter((s) => !s.line).reduce((a, s) => a + (s.v[i] || 0), 0) : null;
    hov.hidden = false;
    hov.innerHTML = `<div class="mono muted">${esc(new Date(c.t[i]).toLocaleString([], { day: 'numeric', month: 'short', hour: '2-digit', hourCycle: 'h23', minute: '2-digit' }))}${stacked != null && c.series.length > 1 ? ' · ' + fmtUnit(stacked, c.unit) : ''}</div>${rows || '<div class="muted">nothing</div>'}`;
    const left = xOf(i) + 14, w = el.clientWidth;
    hov.style.left = (left + hov.offsetWidth > w ? xOf(i) - hov.offsetWidth - 14 : left) + 'px';
    if (down != null) {
      const a = Math.min(down, i), b = Math.max(down, i);
      const half = (x1 - x0) / n / vbW * svg.getBoundingClientRect().width / 2;
      sel.hidden = false; sel.style.left = (xOf(a) - half) + 'px'; sel.style.width = (xOf(b) - xOf(a) + 2 * half) + 'px';
      el.classList.add('mdrag');
    }
  });
  el.addEventListener('mouseleave', () => { cur.hidden = true; hov.hidden = true; sel.hidden = true; down = null; el.classList.remove('mdrag'); });
  if (!c.zoom || !V.data.ranged) return;
  el.addEventListener('mousedown', (e) => { if (e.button === 0) { down = at(e.clientX); e.preventDefault(); } });
  el.addEventListener('mouseup', (e) => {
    if (down == null) return;
    const i = at(e.clientX), a = Math.min(down, i), b = Math.max(down, i);
    down = null; sel.hidden = true; el.classList.remove('mdrag');
    if (a === b && c.kind !== 'bar') return; // a click on an area chart only shows values
    const from = c.t[a], to = Math.min(c.t[b] + c.step, Date.now());
    if (to - from < 60e3) return;
    V.range = 'custom'; V.from = from; V.to = to; V.off = {};
    rememberRange();
    reload();
  });
}

// --------------- the map: colours, dots for blocks and threats, zoom ---------------
const W = 1000, H = 470;
// threat levels, and a warning sign of radius 1 around 0,0 with its "!" (as in the report)
const SEVR = { Low: 1, Med: 2, High: 3 }, SEVC = { High: '#f97316', Med: '#f59e0b', Low: '#facc15' }, SEVW = { High: 'high', Med: 'medium', Low: 'low' };
const WARN = 'M0 -1.15L1.05 .7H-1.05Z', MARK = 'M-.1 -.55H.1L.07 .12H-.07ZM0 .28A.11 .11 0 1 0 0 .5A.11 .11 0 1 0 0 .28Z';
const oneLevel = (d) => d.loc || Object.keys(d.by || {}).length <= 1;
const sevSplit = (by) => ['High', 'Med', 'Low'].filter((l) => by?.[l]).map((l) => `<span style="color:${SEVC[l]}">${num(by[l])} ${SEVW[l]}</span>`).join(' · ');
const mapSvg = (el) => el.querySelector(':scope > svg'); // not the icon in the zoom buttons
function saveMapShow() { localStorage.setItem('fwdash.mapShow', JSON.stringify({ dots: V.f.dots, threats: V.f.threats, tsev: V.f.tsev })); }
function mapShow() { try { return JSON.parse(localStorage.getItem('fwdash.mapShow') || '{}'); } catch (e) { return {}; } }
const ZOOM_SVG = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 9V4h5M20 9V4h-5M4 15v5h5M20 15v5h-5"/></svg>';
function mapHTML(m, i) {
  const chip = (sq, t) => `<span class="chip" style="cursor:default"><span class="sq ${sq}"></span>${t}</span>`;
  return `<div class="mmap" data-map="${i}" tabindex="0" aria-label="World map. Plus and minus keys zoom">
      <div class="zoomctl" role="group" aria-label="Map zoom"><button type="button" data-z="in" aria-label="Zoom in" title="Zoom in">+</button><button type="button" data-z="out" aria-label="Zoom out" title="Zoom out">−</button><button type="button" data-z="reset" aria-label="Restore full map" title="Restore full map">${ZOOM_SVG}</button></div>
      <span class="zoomlvl"></span><div class="zoomhint" hidden>Hold Ctrl and scroll to zoom</div></div>
    <div class="chips mlegend"><span class="chip" style="cursor:default"><span class="sq" style="background:#38bdf8"></span>${esc(m.label)}</span>${chip('hatch', 'Blocked by a GeoIP rule')}${chip('dotb', 'Blocks')}${chip('dott high', 'Threat: high')}${chip('dott med', 'medium')}${chip('dott low', 'low')}
      <span class="muted small">Zoom in for where the addresses are · click a country or dot for its log</span></div>`;
}
// country shapes: the dashboard's map when it is there, else the server's drawing
let SHAPES = '';
function shapes() {
  if (!SHAPES) {
    const src = document.querySelectorAll('#map #mapC path[data-cc]');
    SHAPES = [...src].map((p) => `<path data-cc="${p.dataset.cc}" d="${p.getAttribute('d')}"/>`).join('');
  }
  return SHAPES;
}
function buildMap(el, m) {
  const own = shapes();
  let svg;
  if (own) {
    svg = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="World map"><defs><pattern id="mvh" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><rect width="2.2" height="6" fill="#f43f5e"/></pattern></defs><g class="mc">${own}</g><g class="mh"></g><g class="mto"></g><g class="md"></g><g class="mt"></g></svg>`;
  } else if (m.svg) { // its countries are already coloured and hatched; the dots are drawn here
    svg = m.svg.replace(/<title>[^<]*<\/title>/g, '').replace('</svg>', '<g class="mto"></g><g class="md"></g><g class="mt"></g></svg>').replace(/<circle[^>]*\/circle>/g, '');
  } else { el.insertAdjacentHTML('afterbegin', '<div class="empty">The map could not be drawn.</div>'); return; }
  el.insertAdjacentHTML('afterbegin', svg);
  el.querySelectorAll('svg > path[data-cc]').forEach((p) => p.classList.add('srv'));
  wireMap(el);
  zoomTo(el, V.mz || { x: 0, y: 0, k: 1 });
}
function paintMap(el, m) {
  if (!m) return;
  if (!mapSvg(el)) buildMap(el, m);
  const svg = mapSvg(el);
  if (!svg) return;
  el._m = m;
  // colours: log scale, like the report
  const max = Math.max(0, ...Object.values(m.values || {}));
  svg.querySelectorAll('.mc path[data-cc], svg > path[data-cc]').forEach((p) => {
    const v = m.values?.[p.dataset.cc] || 0;
    const on = v > 0 && max > 0;
    p.setAttribute('fill', on ? '#38bdf8' : '#94a3b8');
    p.setAttribute('fill-opacity', on ? (0.25 + 0.75 * Math.log1p(v) / Math.log1p(max)).toFixed(2) : '0.18');
  });
  const bl = (m.blocked || []).join();
  const mh = svg.querySelector('.mh');
  if (mh && el._bl !== bl) {
    el._bl = bl;
    const op = m.blocked.length > 60 ? 0.3 : 0.7; // an allow-list blocks most of the world: keep it light
    mh.innerHTML = (m.blocked || []).map((cc) => svg.querySelector(`.mc path[data-cc="${CSS.escape(cc)}"]`)).filter(Boolean)
      .map((p) => `<path d="${p.getAttribute('d')}" fill="url(#mvh)" opacity="${op}" pointer-events="none"/>`).join('');
  }
  // dots, biggest on top (the server sends them smallest first); threats above the blocks, the worst on top
  const dots = m.dots || [];
  const key = dots.map((d) => d.k + d.cc + d.n + (d.sev || '') + (d.loc ? d.x : '')).join();
  if (el._dk !== key) {
    el._dk = key;
    const top = {};
    for (const d of dots) { const g = d.k + (d.loc ? 'l' : 'c'); top[g] = Math.max(top[g] || 1, d.n); }
    const size = (d) => Math.sqrt(d.n / top[d.k + (d.loc ? 'l' : 'c')]);
    const idx = dots.map((d, i) => i);
    el.querySelector('.md').innerHTML = idx.filter((i) => dots[i].k === 'b').map((i) => {
      const d = dots[i];
      return `<circle class="d b ${d.loc ? 'loc' : 'cc'}" data-i="${i}" data-px="${((d.loc ? 3 : 4) + (d.loc ? 8 : 10) * size(d)).toFixed(1)}" cx="${d.x.toFixed(1)}" cy="${d.y.toFixed(1)}" r="1"/>`;
    }).join('');
    el.querySelector('.mt').innerHTML = idx.filter((i) => dots[i].k === 't')
      .sort((a, b) => (SEVR[dots[a].sev] || 0) - (SEVR[dots[b].sev] || 0) || dots[a].n - dots[b].n).map((i) => {
        const d = dots[i], s = (d.sev || 'Low').toLowerCase();
        return `<g class="d t ${s} ${d.loc ? 'loc' : 'cc'}" data-i="${i}" data-px="${((d.loc ? 6 : 7) + (d.loc ? 5 : 7) * size(d)).toFixed(1)}" data-x="${d.x.toFixed(1)}" data-y="${d.y.toFixed(1)}">${s === 'high' ? '<circle class="halo" r="1.2"/>' : ''}<path class="sign" d="${WARN}"/><path class="mark" d="${MARK}"/></g>`;
      }).join('');
    // countries with medium or high threats: outlined in the colour of the worst
    const mto = el.querySelector('.mto');
    if (mto) {
      mto.innerHTML = dots.filter((d) => d.k === 't' && !d.loc && d.sev && d.sev !== 'Low').map((d) => {
        const p = svg.querySelector(`path[data-cc="${CSS.escape(d.cc)}"]`);
        return p ? `<path class="${(d.sev || 'Low').toLowerCase()}" d="${p.getAttribute('d')}"/>` : '';
      }).join('');
    }
    el.classList.toggle('locb', dots.some((d) => d.loc && d.k === 'b'));
    el.classList.toggle('loct', dots.some((d) => d.loc && d.k === 't'));
    sizeDots(el);
  }
  toggles(el);
}
function toggles(el) {
  el.classList.toggle('nob', V.f.dots === '0');
  el.classList.toggle('not', V.f.threats === '0');
}
// dots keep their size on screen whatever the zoom
function sizeDots(el) {
  const svg = mapSvg(el);
  const z = V?.mz || { k: 1 };
  const unit = W / z.k / (svg.clientWidth || W); // map units per screen pixel
  el.querySelectorAll('circle.d').forEach((c) => c.setAttribute('r', (c.dataset.px * unit).toFixed(2)));
  el.querySelectorAll('g.d').forEach((g) => g.setAttribute('transform', `translate(${g.dataset.x} ${g.dataset.y}) scale(${(g.dataset.px * unit).toFixed(3)})`));
}
function zoomTo(el, z) {
  const svg = mapSvg(el);
  if (!svg) return;
  const k = Math.min(30, Math.max(1, z.k));
  const vw = W / k, vh = H / k;
  const x = Math.min(Math.max(0, z.x), W - vw), y = Math.min(Math.max(0, z.y), H - vh);
  V.mz = { x, y, k };
  svg.setAttribute('viewBox', `${x.toFixed(2)} ${y.toFixed(2)} ${vw.toFixed(2)} ${vh.toFixed(2)}`);
  svg.querySelector('pattern')?.setAttribute('patternTransform', `rotate(45) scale(${(1 / k).toFixed(4)})`);
  el.classList.toggle('zoomed', k > 1.001);
  el.classList.toggle('zin', k >= 2);
  el.querySelector('.zoomlvl').textContent = k > 1.001 ? k.toFixed(k < 10 ? 1 : 0) + '×' : '';
  el.querySelector('[data-z="in"]').disabled = k >= 29.999;
  el.querySelector('[data-z="out"]').disabled = el.querySelector('[data-z="reset"]').disabled = k <= 1.001;
  sizeDots(el);
}
// zoom by f, keeping the point at (fx, fy) (fractions of the box) still
function zoomAt(el, f, fx = 0.5, fy = 0.5) {
  const z = V.mz || { x: 0, y: 0, k: 1 };
  const k = Math.min(30, Math.max(1, z.k * f));
  const mx = z.x + fx * W / z.k, my = z.y + fy * H / z.k;
  zoomTo(el, { k, x: mx - fx * W / k, y: my - fy * H / k });
}
function dotTip(m, d) {
  const what = d.k === 'b' ? 'block' : 'threat';
  const place = d.city || NAME[d.cc] || d.cc;
  const rows = (d.top || []).map((x) => `<div class="tiprow"><span class="mono">${esc(x.ip)}</span><span class="mono muted">${num(x.n)}</span></div>`).join('');
  return `<b>${esc(place)}</b> <span class="muted">${esc(d.city ? (NAME[d.cc] || '') + ' ' + d.cc : d.cc)}</span>
    <div style="color:${d.k === 'b' ? '#fda4af' : SEVC[d.sev] || '#fcd34d'}">${num(d.n)} ${d.k === 't' && oneLevel(d) ? SEVW[d.sev] + ' ' : ''}${what}${d.n === 1 ? '' : 's'}${d.ips ? ` from ${num(d.ips)} address${d.ips === 1 ? '' : 'es'}` : ''}</div>${d.by && !oneLevel(d) ? `<div class="small">${sevSplit(d.by)}</div>` : ''}${rows}
    ${d.ips > (d.top || []).length ? `<div class="muted small">and ${num(d.ips - d.top.length)} more</div>` : ''}${d.loc ? '<div class="muted small">Approximate location (city level)</div>' : ''}
    <div class="muted small">Click for ${d.k === 'b' ? 'the firewall log' : 'the threats'}</div>`;
}
function countryTip(m, cc) {
  const dot = (k) => (m.dots || []).find((d) => d.k === k && !d.loc && d.cc === cc);
  const n = (k) => dot(k)?.n || 0;
  const v = m.values?.[cc] || 0;
  return `<b>${esc(NAME[cc] || cc)}</b> <span class="muted">${esc(cc)}</span>${(m.blocked || []).includes(cc) ? ' <span style="color:#fb7185">· blocked by GeoIP</span>' : ''}
    <div class="muted">${m.metric === 'bytes' ? fmtBytes(v) + ' traffic' : num(v) + ' blocks'}${m.metric === 'bytes' ? ` · <span style="${n('b') ? 'color:#fda4af' : ''}">${num(n('b'))} blocks</span>` : ''}</div>${n('t') && V.f.threats !== '0' ? `<div class="small">${num(n('t'))} threat${n('t') === 1 ? '' : 's'}: ${sevSplit(dot('t').by)}</div>` : ''}
    <div class="muted small">Click for its firewall log</div>`;
}
function drill(f, panel = 'fwlog') {
  if (!V.data.ranged) return;
  openMax(panel, { range: V.range, from: V.from || V.data.from, to: V.to || V.data.to, f });
}
function wireMap(el) {
  const svgBox = () => mapSvg(el).getBoundingClientRect();
  const hit = (t) => {
    const c = t.closest?.('.d');
    if (c) return { dot: el._m.dots[+c.dataset.i] };
    const p = t.closest?.('path[data-cc]');
    return p ? { cc: p.dataset.cc } : null;
  };
  el.addEventListener('mousemove', (e) => {
    if (el.classList.contains('mdrag')) return;
    const h = hit(e.target);
    if (!h || !el._m) { hideTip(); return; }
    showTip(e, h.dot ? dotTip(el._m, h.dot) : countryTip(el._m, h.cc));
  });
  el.addEventListener('mouseleave', hideTip);
  el.addEventListener('click', (e) => {
    const z = e.target.closest('[data-z]');
    if (z) { if (z.dataset.z === 'reset') zoomTo(el, { x: 0, y: 0, k: 1 }); else zoomAt(el, z.dataset.z === 'in' ? 1.6 : 1 / 1.6); return; }
    if (moved) { moved = false; return; } // the end of a drag, not a click
    const h = hit(e.target);
    if (!h) return;
    hideTip();
    if (h.cc) { drill({ cc: h.cc }); return; }
    const d = h.dot, one = d.ips === 1 && d.top?.[0]?.ip;
    if (d.k === 'b') drill({ cc: d.cc, ...(one ? { q: one } : {}) });
    else drill({ sev: { med: 'med', high: 'high' }[V.f.tsev] || 'all', ...(one ? { q: one } : {}) }, 'threats');
  });
  el.addEventListener('dblclick', (e) => {
    if (e.target.closest('.zoomctl')) return;
    const b = svgBox();
    zoomAt(el, e.shiftKey ? 1 / 2 : 2, (e.clientX - b.left) / b.width, (e.clientY - b.top) / b.height);
  });
  let hintT;
  el.addEventListener('wheel', (e) => {
    if (!e.ctrlKey && !e.metaKey) { // plain scrolling keeps scrolling the page
      const hint = el.querySelector('.zoomhint');
      hint.hidden = false; clearTimeout(hintT); hintT = setTimeout(() => { hint.hidden = true; }, 1200);
      return;
    }
    e.preventDefault();
    const b = svgBox();
    zoomAt(el, Math.exp(-e.deltaY * (e.deltaMode === 1 ? 0.05 : 0.0025)), (e.clientX - b.left) / b.width, (e.clientY - b.top) / b.height);
  }, { passive: false });
  // drag to pan when zoomed in; pinch on touch screens
  const ptrs = new Map();
  let drag = null, pinch = null, moved = false;
  el.addEventListener('pointerdown', (e) => {
    if (e.target.closest('.zoomctl') || e.button > 0) return;
    ptrs.set(e.pointerId, { x: e.clientX, y: e.clientY });
    moved = false;
    if (ptrs.size === 2) {
      const [a, c] = [...ptrs.values()];
      pinch = { d: Math.hypot(a.x - c.x, a.y - c.y), k: V.mz.k }; drag = null;
    } else if (V.mz.k > 1.001) drag = { x: e.clientX, y: e.clientY, vx: V.mz.x, vy: V.mz.y };
  });
  el.addEventListener('pointermove', (e) => {
    if (!ptrs.has(e.pointerId)) return;
    ptrs.set(e.pointerId, { x: e.clientX, y: e.clientY });
    const b = svgBox();
    if (pinch && ptrs.size === 2) {
      const [a, c] = [...ptrs.values()];
      zoomAt(el, pinch.k * Math.hypot(a.x - c.x, a.y - c.y) / pinch.d / V.mz.k, ((a.x + c.x) / 2 - b.left) / b.width, ((a.y + c.y) / 2 - b.top) / b.height);
      moved = true;
      return;
    }
    if (!drag) return;
    const dx = e.clientX - drag.x, dy = e.clientY - drag.y;
    if (!moved && Math.hypot(dx, dy) < 4) return;
    if (!moved) { el.setPointerCapture(e.pointerId); el.classList.add('mdrag'); hideTip(); }
    moved = true;
    zoomTo(el, { k: V.mz.k, x: drag.vx - dx / b.width * W / V.mz.k, y: drag.vy - dy / b.height * H / V.mz.k });
  });
  const end = (e) => {
    ptrs.delete(e.pointerId);
    if (ptrs.size < 2) pinch = null;
    if (!ptrs.size) { drag = null; el.classList.remove('mdrag'); }
  };
  el.addEventListener('pointerup', end);
  el.addEventListener('pointercancel', end);
  el.addEventListener('keydown', (e) => {
    if (e.key === '+' || e.key === '=') zoomAt(el, 1.6);
    else if (e.key === '-') zoomAt(el, 1 / 1.6);
    else if (e.key === '0') zoomTo(el, { x: 0, y: 0, k: 1 });
    else return;
    e.preventDefault();
  });
}
window.addEventListener('resize', () => { if (V) box.querySelectorAll('.mmap').forEach(sizeDots); });
