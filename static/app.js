'use strict';
// fwdash front end: one page, live over SSE from the fwdash backend.

const $ = (s) => document.querySelector(s);
const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const num = (n) => Number(n || 0).toLocaleString();
const PALETTE = ['#38bdf8', '#a78bfa', '#fb923c', '#34d399', '#f472b6', '#facc15', '#2dd4bf', '#c084fc'];
const OTHER = '#64748b';

function fmtBps(b) {
  b = Number(b) || 0;
  if (b >= 1e9) return (b / 1e9).toFixed(2) + ' Gbps';
  if (b >= 1e6) return (b / 1e6).toFixed(b >= 1e8 ? 0 : 1) + ' Mbps';
  if (b >= 1e3) return (b / 1e3).toFixed(0) + ' kbps';
  return b.toFixed(0) + ' bps';
}
function fmtBytes(b) {
  b = Number(b) || 0;
  const u = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  while (b >= 1000 && i < u.length - 1) { b /= 1000; i++; }
  return (i ? b.toFixed(b >= 100 ? 0 : 1) : b.toFixed(0)) + ' ' + u[i];
}
function hms(ts) { return new Date(ts).toLocaleTimeString([], { hour12: false }); }
function ago(ts) {
  if (!ts) return 'never';
  const s = Math.max(0, (Date.now() - ts) / 1000);
  if (s < 60) return Math.round(s) + ' s ago';
  if (s < 3600) return Math.round(s / 60) + ' min ago';
  if (s < 86400) return Math.round(s / 3600) + ' h ago';
  return Math.round(s / 86400) + ' d ago';
}
function secs(s) {
  if (s < 0) return 'never';
  if (s < 60) return s + ' s ago';
  if (s < 3600) return Math.round(s / 60) + ' min ago';
  if (s < 86400) return Math.round(s / 3600) + ' h ago';
  return Math.round(s / 86400) + ' d ago';
}
function niceMax(v) {
  if (v <= 0) return 1e6;
  const p = Math.pow(10, Math.floor(Math.log10(v)));
  for (const m of [1, 2, 2.5, 5, 10]) if (m * p >= v) return m * p;
  return 10 * p;
}
async function api(path, opts) {
  const r = await fetch(path, opts);
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || ('HTTP ' + r.status));
  return j;
}
const post = (path, body) => api(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body || {}) });

// ---------------- state ----------------
const S = {
  fw: [], alerts: [], kpi: {}, traffic: {}, talkers: [], clientSer: [], geo: [], blocked: {}, health: {},
  wg: [], devices: [], names: {}, streams: {}, sse: false,
  range: 'live', hist: null, tops: null, paused: false, frozen: null, newWhilePaused: 0,
  act: 'all', iface: '', search: '', cc: '', dir: 'down', chartIf: 'WAN', flowClient: '', showLow: false,
  recentPins: [], unread: 0, freshKeys: new Set(),
};
const ISO = {};   // numeric id -> [alpha2, name]
const NAME = {};  // alpha2 -> name
const MAP = { ready: false, paths: {}, hatch: {}, centers: {} };

// --------------- rendering scheduler ---------------
const dirty = new Set();
let rafPending = false;
function mark(...parts) {
  parts.forEach((p) => dirty.add(p));
  if (!rafPending) {
    rafPending = true;
    requestAnimationFrame(() => {
      rafPending = false;
      const d = [...dirty];
      dirty.clear();
      for (const p of d) try { R[p](); } catch (e) { console.error(p, e); }
    });
  }
}
const R = {};

// --------------- data helpers ---------------
const live = () => S.range === 'live';
const nameOf = (ip) => S.names[ip] || '';
const isPriv = (ip) => /^(10\.|127\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|f[cd]|fe80:|::1$)/i.test(ip || '');
function blockedCC(cc) {
  const b = S.blocked;
  if (!cc || cc === 'LAN' || !b || !b.mode) return false;
  const inList = (b.countries || []).includes(cc);
  return b.mode === 'allow' ? !inList : inList;
}
function geoRows() { return live() ? S.geo : (S.hist?.geo || []); }
function fwRows() { return live() ? (S.paused ? S.frozen : S.fw) : (S.hist?.fw || []); }
const pinnedHigh = () => (S.pinned || []).filter((p) => !p.hidden && !S.muted[p.sid]).length;
let alertRows = () => (live() ? S.alerts : (S.hist?.alerts || [])); // threats from the server: app3.js

// --------------- header / health / kpis ---------------
R.conn = () => {
  const el = $('#conn');
  const down = Object.entries(S.streams).filter(([, v]) => !v).map(([k]) => k);
  if (!S.sse) { el.className = 'pill bad'; el.textContent = 'Disconnected from fwdash'; return; }
  if (down.length) { el.className = 'pill bad'; el.textContent = 'OPNsense stream down: ' + down.join(', '); return; }
  el.className = 'pill ok';
  el.textContent = 'Connected to OPNsense' + (S.health.version ? ' · ' + S.health.version.replace('OPNsense ', '') : '');
};

R.health = () => {
  const h = S.health || {};
  const gws = (h.gateways || []).filter((g) => /wan/i.test(g.name) && g.delay >= 0);
  const wan = gws[0];
  const wanOk = wan ? wan.online : true;
  const meter = (pct) => `<span class="meter"><i style="width:${Math.min(100, Math.max(0, pct)).toFixed(0)}%"></i></span>`;
  $('#health').innerHTML = `
    <span><i class="dot" style="background:${wanOk ? '#2dd4bf' : '#f43f5e'};margin-right:8px"></i><span class="k">WAN</span> ${wan ? esc(wan.status || (wanOk ? 'Online' : 'Down')) : '—'}</span>
    ${wan ? `<span><span class="k">Gateway</span> <span class="mono">${wan.delay.toFixed(1)} ms</span> · <span class="mono">${wan.loss.toFixed(1)}%</span> loss <span class="muted small">(${esc(wan.name)})</span></span>` : ''}
    <span><span class="k">CPU</span>${meter(h.cpu || 0)}<span class="mono">${h.cpu ?? '—'}%</span></span>
    <span><span class="k">Memory</span>${meter(h.memPct || 0)}<span class="mono">${(h.memPct || 0).toFixed(0)}%</span></span>
    <span><span class="k">States</span> <span class="mono">${num(h.states)}</span></span>
    <span><span class="k">Load</span> <span class="mono">${esc(h.load || '—')}</span></span>
    <span><span class="k">Firewall uptime</span> ${esc(h.uptime || '—')}</span>
    ${(h.gateways || []).filter((g) => !g.online).map((g) => `<span class="tag red">${esc(g.name)} down</span>`).join(' ')}`;
};

R.kpis = () => {
  const tile = (l, v, s, color) => `<div class="kpi"><div class="l">${l}</div><div class="v"${color ? ` style="color:${color}"` : ''}>${v}</div><div class="s">${s}</div></div>`;
  const b = S.blocked || {};
  const bc = b.mode === 'allow' ? `<span style="font-size:20px">All except ${esc((b.countries || []).join(', '))}</span>` : (b.countries || []).length;
  const bs = b.mode ? `${b.mode === 'allow' ? 'allow-list' : 'block-list'} · ${num(b.hits)} packets blocked` : 'no GeoIP block rule found';
  let html;
  if (live()) {
    const k = S.kpi || {};
    const vs = k.blockAvg ? `usual ≈ ${num(k.blockAvg)}/min` : 'last 60 s';
    html = tile('Blocks / min', num(k.blocksMin), vs, '#fb7185')
      + tile('Passes / min', num(k.passesMin), 'logged rules only')
      + tile('Threats · last hour', num(k.threats1h), `${num(k.high1h)} high · ${num(k.low1h)} low not counted${pinnedHigh() > k.high1h ? ` · ${num(pinnedHigh())} high in 24 h` : ''}`, '#fbbf24')
      + tile('WAN in / out', `<span style="color:#38bdf8">${fmtBps(k.wanIn).split(' ')[0]}</span><span style="color:#64748b;font-weight:500"> / </span><span style="color:#fb923c">${fmtBps(k.wanOut).split(' ')[0]}</span>`, `${fmtBps(k.wanIn).split(' ')[1]} · in / out`)
      + tile('Blocked countries', bc, bs);
  } else {
    const k = S.hist?.kpi || {};
    const w = S.hist?.traffic?.WAN || [];
    const tin = w.reduce((a, x) => a + x.in * S.hist.bucket / 8, 0), tout = w.reduce((a, x) => a + x.out * S.hist.bucket / 8, 0);
    html = tile('Blocks', num(k.blocks), 'in selected range', '#fb7185')
      + tile('Passes', num(k.passes), 'logged rules only')
      + tile('Threats', num(k.threats), `${num(k.high)} high severity`, '#fbbf24')
      + tile('WAN data in / out', `<span style="color:#38bdf8">${fmtBytes(tin)}</span>`, `out ${fmtBytes(tout)}`)
      + tile('Blocked countries', bc, bs);
  }
  $('#kpis').innerHTML = html;
};

// --------------- world map ---------------
async function loadMap() {
  const [topo, iso] = await Promise.all([fetch('geo/countries-50m.json').then((r) => r.json()), fetch('geo/iso.json').then((r) => r.json())]);
  Object.assign(ISO, iso);
  for (const k in iso) NAME[iso[k][0]] = iso[k][1];
  const [sx, sy] = topo.transform.scale, [tx, ty] = topo.transform.translate;
  const arcs = topo.arcs.map((a) => { let x = 0, y = 0; return a.map(([dx, dy]) => { x += dx; y += dy; return [x * sx + tx, y * sy + ty]; }); });
  const W = 1000, H = 470;
  const P = ([lon, lat]) => [(lon + 180) / 360 * W, (84 - lat) / 142 * H];
  let svg = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="World map of traffic and blocked countries"><defs><pattern id="hatch" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><rect width="2.2" height="6" fill="#f43f5e"></rect></pattern></defs><g id="mapC">`;
  let hatch = '<g id="mapH">';
  for (const g of topo.objects.countries.geometries) {
    if (g.id === '010') continue; // Antarctica
    const cc = (iso[g.id] || [])[0];
    if (!cc) continue;
    const polys = g.type === 'Polygon' ? [g.arcs] : g.type === 'MultiPolygon' ? g.arcs : [];
    let d = '', best = null, bestA = -1;
    for (const poly of polys) {
      poly.forEach((ring, ri) => {
        const pts = [];
        ring.forEach((i, k) => { const a = i < 0 ? arcs[~i].slice().reverse() : arcs[i]; pts.push(...(k ? a.slice(1) : a)); });
        let prev = null, seg = '';
        let minx = 1e9, maxx = -1e9, miny = 1e9, maxy = -1e9;
        for (const p of pts) {
          const q = P(p);
          seg += (prev && Math.abs(q[0] - prev[0]) < 500 ? 'L' : 'M') + q[0].toFixed(1) + ',' + q[1].toFixed(1);
          prev = q;
          minx = Math.min(minx, q[0]); maxx = Math.max(maxx, q[0]); miny = Math.min(miny, q[1]); maxy = Math.max(maxy, q[1]);
        }
        d += seg + 'Z';
        const area = (maxx - minx) * (maxy - miny);
        if (ri === 0 && area > bestA && maxx - minx < 500) { bestA = area; best = [(minx + maxx) / 2, (miny + maxy) / 2]; }
      });
    }
    if (best) MAP.centers[cc] = [best[0] / W * 100, best[1] / H * 100];
    svg += `<path class="c" data-cc="${cc}" d="${d}" fill="#1e293b"></path>`;
    hatch += `<path class="h" data-cc="${cc}" d="${d}" fill="url(#hatch)" opacity="0"></path>`;
  }
  svg += '</g>' + hatch + '</g></svg><div id="bdots"></div><div id="pins"></div>';
  const el = $('#map');
  el.innerHTML = svg;
  el.querySelectorAll('#mapC path').forEach((p) => { MAP.paths[p.dataset.cc] = p; });
  el.querySelectorAll('#mapH path').forEach((p) => { MAP.hatch[p.dataset.cc] = p; });
  el.addEventListener('mousemove', (e) => { HOVER = { x: e.clientX, y: e.clientY }; refreshTip(); });
  el.addEventListener('mouseleave', () => { HOVER = null; hideTip(); });
  el.addEventListener('click', (e) => {
    const cc = e.target.dataset?.cc;
    if (!cc) return;
    S.cc = S.cc === cc ? '' : cc;
    mark('log', 'ccChip', 'map');
  });
  if (typeof initMapZoom === 'function') initMapZoom(W, H); // zoom is optional: never block the map
  MAP.ready = true;
  mark('map', 'countries');
}

R.map = () => {
  if (!MAP.ready) return;
  const rows = geoRows();
  let max = 0;
  const by = {};
  for (const g of rows) { by[g.cc] = g; max = Math.max(max, g.bytes || 0); }
  for (const cc in MAP.paths) {
    const g = by[cc];
    let fill = '#1e293b';
    if (g && g.bytes > 0 && max > 0) {
      const t = Math.sqrt(g.bytes / max);
      const a = [30, 41, 59], b = [56, 189, 248];
      fill = 'rgb(' + a.map((v, i) => Math.round(v + (b[i] - v) * (0.25 + 0.75 * t))).join(',') + ')';
    }
    MAP.paths[cc].setAttribute('fill', fill);
    MAP.paths[cc].classList.toggle('sel', S.cc === cc);
    MAP.hatch[cc].setAttribute('opacity', blockedCC(cc) ? (S.blocked.mode === 'allow' ? '0.35' : '0.8') : '0');
  }
  $('#mapTitle').textContent = live() ? 'Traffic by country · last 15 min' : 'Traffic by country · ' + rangeLabel();
  R.pins();
};

// history views (1 h / 24 h / 7 d): a red dot per country with blocks, bigger
// for more blocks, with the number next to it where there is room. The live
// view keeps only the short flashes of new blocks.
const compact = (n) => n >= 1e6 ? (n / 1e6).toFixed(n < 1e7 ? 1 : 0) + 'M' : n >= 1e3 ? (n / 1e3).toFixed(n < 1e4 ? 1 : 0) + 'k' : String(n);
let bdotsKey = '';
let HOVER = null; // last mouse position over the map
const ZOOM_PTS = 2; // from this zoom on, history views place blocked IPs at their approximate location
const ptKey = (p) => p.lat.toFixed(2) + ',' + p.lon.toFixed(2) + ',' + p.cc;
const ipRows = (list) => list.map((x) => `<div class="tiprow"><span class="mono">${esc(x.ip)}</span><span class="mono muted">${num(x.n)}</span></div>`).join('');
function mapTipHtml(t) {
  const pt = t.closest?.('.bdot[data-pt]');
  if (pt) {
    const p = (S.mapPts?.points || []).find((x) => ptKey(x) === pt.dataset.pt);
    if (!p) return '';
    const place = [p.city, p.region].filter(Boolean).join(', ');
    return `<b>${esc(place || NAME[p.cc] || p.cc)}</b> <span class="muted">${esc(place ? (NAME[p.cc] || p.cc) : '')} ${esc(p.cc)}</span>
      <div class="muted">${rangeLabel()}: <b style="color:#fda4af">${num(p.n)}</b> block${p.n === 1 ? '' : 's'} from ${num(p.ips)} IP${p.ips === 1 ? '' : 's'}</div>
      ${ipRows(p.top)}${p.ips > p.top.length ? `<div class="muted small">and ${num(p.ips - p.top.length)} more</div>` : ''}
      <div class="muted small">Approximate location (city level)</div>`;
  }
  const cc = t.dataset?.cc || t.closest?.('[data-cc]')?.dataset.cc;
  if (!cc || !MAP.paths[cc]) return '';
  const g = geoRows().find((x) => x.cc === cc) || {};
  const blk = blockedCC(cc);
  let ips = '';
  if (!live() && S.mapPts?.points) {
    const top = S.mapPts.points.filter((x) => x.cc === cc).flatMap((x) => x.top).sort((a, b) => b.n - a.n).slice(0, 3);
    if (top.length) ips = '<div class="muted small" style="margin-top:4px">Most blocked IPs</div>' + ipRows(top);
  }
  return `<b>${esc(NAME[cc] || cc)}</b> <span class="muted">${esc(cc)}</span>${blk ? ' <span style="color:#fb7185">· blocked</span>' : ''}
    <div class="muted">${live() ? 'Last 15 min' : 'Selected range'}: ${fmtBytes(g.bytes)} traffic · <span style="${g.blocks ? 'color:#fda4af' : ''}">${num(g.blocks)} blocks</span>${g.bps ? ' · now ' + fmtBps(g.bps) : ''}</div>
    ${blk && S.blocked.rules?.length ? `<div class="muted">Rule: ${esc(S.blocked.rules[0])}</div>` : ''}${ips}
    <div class="muted small">Click to filter the log and allow or block it</div>`;
}
// called on mouse moves and after every map redraw, so the text follows the live numbers
function refreshTip() {
  if (!HOVER) return;
  const t = document.elementFromPoint(HOVER.x, HOVER.y);
  const html = t && $('#map').contains(t) && !t.closest('.zoomctl,#geoEdit') ? mapTipHtml(t) : '';
  if (html) showTip({ clientX: HOVER.x, clientY: HOVER.y }, html); else hideTip();
}
function drawLocDots(el, W, H) {
  const all = S.mapPts?.points || [];
  const vis = [];
  for (const p of all) {
    const pos = mapPos([(p.lon + 180) / 360 * 100, (84 - p.lat) / 142 * 100]);
    if (pos) vis.push({ p, x: pos[0] / 100 * W, y: pos[1] / 100 * H });
  }
  const max = vis.reduce((m, o) => Math.max(m, o.p.n), 1);
  vis.forEach((o) => { o.d = 5 + 11 * Math.sqrt(o.p.n / max); });
  vis.sort((a, b) => a.p.n - b.p.n); // biggest on top
  let html = vis.map((o) => `<span class="bdot loc" data-cc="${esc(o.p.cc)}" data-pt="${ptKey(o.p)}" style="left:${o.x.toFixed(1)}px;top:${o.y.toFixed(1)}px;width:${o.d.toFixed(1)}px;height:${o.d.toFixed(1)}px"></span>`).join('');
  html += labels(vis.slice().reverse().slice(0, 60).map((o) => ({ ...o, n: o.p.n })), W, vis.map((o) => [o.x - o.d / 2, o.y - o.d / 2, o.d, o.d]));
  el.innerHTML = html;
  $('#lgBlocksT').textContent = S.mapPts?.ready === false ? 'Blocks (location data still downloading)' : 'Blocked IPs (approx. location)';
}
// number labels, biggest first: right of the dot, else left; skipped when it would cover a dot or another label
function labels(dots, W, boxes) {
  let html = '';
  const hit = (b, skip) => boxes.some((c, i) => i !== skip && b[0] < c[0] + c[2] && b[0] + b[2] > c[0] && b[1] < c[1] + c[3] && b[1] + b[3] > c[1]);
  dots.forEach((o) => {
    const t = compact(o.n), w = t.length * 6.6 + 6, h = 14;
    const self = boxes.findIndex((c) => Math.abs(c[0] + c[2] / 2 - o.x) < 0.01 && Math.abs(c[1] + c[3] / 2 - o.y) < 0.01);
    for (const lx of [o.x + o.d / 2 + 2, o.x - o.d / 2 - 2 - w]) {
      const b = [lx, o.y - h / 2, w, h];
      if (lx < 0 || lx + w > W || hit(b, self)) continue;
      boxes.push(b);
      html += `<span class="blab" style="left:${lx.toFixed(1)}px;top:${b[1].toFixed(1)}px">${t}</span>`;
      break;
    }
  });
  return html;
}
function drawBlockDots() {
  const el = $('#bdots'), box = $('#map');
  if (!el || !MAP.ready) return;
  $('#lgBlocks').hidden = live();
  $('#lgLive').hidden = !live();
  if (live()) { el.innerHTML = ''; bdotsKey = ''; return; }
  const rows = geoRows().filter((g) => g.blocks > 0 && MAP.centers[g.cc]).sort((a, b) => b.blocks - a.blocks);
  const W = box.clientWidth, H = box.clientHeight;
  const loc = typeof ZOOM === 'object' && ZOOM.k >= ZOOM_PTS && S.mapPts?.range === S.range;
  const key = [S.range, W, H, typeof ZOOM === 'object' ? [ZOOM.x, ZOOM.y, ZOOM.k].join() : '', loc ? 'loc' + S.mapPts.t : rows.map((g) => g.cc + g.blocks).join()].join('|');
  if (key === bdotsKey) return;
  bdotsKey = key;
  if (loc) { drawLocDots(el, W, H); return; }
  $('#lgBlocksT').textContent = 'Blocks (number) · zoom in for IP locations';
  const max = rows[0]?.blocks || 1;
  const dots = [];
  for (const g of rows) {
    const pos = mapPos(MAP.centers[g.cc]);
    if (pos) dots.push({ g, x: pos[0] / 100 * W, y: pos[1] / 100 * H, d: 6 + 12 * Math.sqrt(g.blocks / max) });
  }
  el.innerHTML = dots.map((o) => `<span class="bdot" data-cc="${esc(o.g.cc)}" style="left:${o.x.toFixed(1)}px;top:${o.y.toFixed(1)}px;width:${o.d.toFixed(1)}px;height:${o.d.toFixed(1)}px"></span>`).join('')
    + labels(dots.map((o) => ({ ...o, n: o.g.blocks })), W, dots.map((o) => [o.x - o.d / 2, o.y - o.d / 2, o.d, o.d]));
}

R.pins = () => {
  drawBlockDots();
  const el = $('#pins');
  if (!el) return;
  const now = Date.now();
  S.recentPins = S.recentPins.filter((p) => now - p.t < 12000);
  const seen = new Set();
  let html = '';
  // zoomed in: at the IP's approximate (city) location; else at the country's centre
  const loc = typeof ZOOM === 'object' && ZOOM.k >= ZOOM_PTS;
  for (const p of S.recentPins.slice().reverse()) {
    const at = loc && p.lat != null && p.lon != null;
    const key = (at ? p.lat.toFixed(2) + ',' + p.lon.toFixed(2) : p.cc) + p.color;
    if (seen.has(key) || (!at && !MAP.centers[p.cc])) continue;
    seen.add(key);
    const pos = mapPos(at ? [(p.lon + 180) / 360 * 100, (84 - p.lat) / 142 * 100] : MAP.centers[p.cc]);
    if (!pos) continue;
    const [x, y] = pos;
    html += `<span class="pin" style="left:${x}%;top:${y}%;background:${p.color}"></span><span class="ring" style="left:${x}%;top:${y}%;border-color:${p.color}"></span>`;
    if (seen.size > (loc ? 60 : 25)) break;
  }
  el.innerHTML = html;
  refreshTip();
};

R.countries = () => {
  const rows = geoRows();
  const tops = rows.filter((g) => g.bytes > 0).sort((a, b) => b.bytes - a.bytes).slice(0, 8);
  const max = tops[0]?.bytes || 1;
  const b = S.blocked || {};
  const blk = rows.filter((g) => g.blocks > 0).sort((a, c) => c.blocks - a.blocks).slice(0, 12);
  let blockedHtml;
  if (b.mode === 'allow') {
    blockedHtml = `<p class="small" style="margin:0 0 8px">Allow-list: inbound traffic on WAN is only allowed from
      ${(b.countries || []).map((c) => `<span class="cchip allow" data-cc="${esc(c)}"><span class="mono">${esc(c)}</span>${esc(NAME[c] || '')}</span>`).join(' ')}.
      Every other country is blocked.</p>
      <div class="muted small" style="margin-bottom:6px">Most blocked countries</div>`;
  } else if (b.mode === 'deny') {
    blockedHtml = '';
  } else {
    blockedHtml = '<p class="muted small">No enabled GeoIP block rule found in OPNsense.</p>';
  }
  const chips = (b.mode === 'deny' ? (b.countries || []).map((c) => ({ cc: c, blocks: (rows.find((g) => g.cc === c) || {}).blocks || 0 })) : blk)
    .map((g) => `<button type="button" class="cchip" data-cc="${esc(g.cc)}"><span class="mono" style="color:#fda4af">${esc(g.cc)}</span>${esc(NAME[g.cc] || '')} <span class="muted">${num(g.blocks)}</span></button>`).join('');
  $('#countries').innerHTML = `
    <div><h2 style="margin-bottom:10px">Top countries · ${live() ? 'last 15 min' : rangeLabel()}</h2>
    <div class="bars">${tops.length ? tops.map((g) => `<div class="bar"><span class="mono muted small">${esc(g.cc)}</span>
      <div><div>${esc(NAME[g.cc] || g.cc)}</div><div class="t"><i style="width:${(g.bytes / max * 100).toFixed(1)}%"></i></div></div>
      <span class="n">${fmtBytes(g.bytes)}</span></div>`).join('') : '<div class="empty">Collecting traffic data…</div>'}</div></div>
    <div style="border-top:1px solid var(--line);padding-top:12px">
      <h2 style="font-size:13px;color:#fb7185;margin-bottom:8px">Blocked countries</h2>
      ${blockedHtml}<div class="cchips">${chips || '<span class="muted small">No blocks from other countries yet.</span>'}</div>
      ${b.rules?.length ? `<p class="muted small" style="margin:10px 0 0">From alias <span class="mono">${esc((b.aliases || []).join(', '))}</span>, used by rule${b.rules.length > 1 ? 's' : ''} “${esc(b.rules.join('”, “'))}”. Refreshed every 5 min.</p>` : ''}
    </div>`;
};
$('#countries').addEventListener('click', (e) => {
  const c = e.target.closest('[data-cc]');
  if (c) { S.cc = S.cc === c.dataset.cc ? '' : c.dataset.cc; mark('log', 'ccChip', 'map'); }
});

// --------------- firewall log ---------------
function matchFw(e) {
  if (S.act !== 'all' && e.action !== S.act) return false;
  if (S.iface && e.iface !== S.iface) return false;
  if (S.cc && e.cc !== S.cc && e.srcCC !== S.cc) return false;
  if (S.search) {
    const q = S.search.toLowerCase();
    const hay = `${e.src} ${e.sport} ${e.dst} ${e.dport} ${e.rule} ${e.proto} ${e.iface} ${nameOf(e.src)} ${nameOf(e.dst)} ${e.cc}`.toLowerCase();
    if (!hay.includes(q)) return false;
  }
  return true;
}
const ipCell = (ip, port, cc) => `${cc && cc !== 'LAN' ? `<span class="cc">${esc(cc)}</span>` : ''}<button type="button" class="ipl" data-ip="${esc(ip)}">${esc(ip)}</button>${port ? `<span class="muted">:${port}</span>` : ''}${nameOf(ip) ? `<span class="nm">${esc(nameOf(ip))}</span>` : ''}`;

R.log = () => {
  const rows = (fwRows() || []).filter(matchFw);
  const show = rows.slice(-300).reverse();
  $('#logBody').innerHTML = show.length ? show.map((e) => {
    const srcCC = e.srcCC || (!isPriv(e.src) && e.cc !== 'LAN' ? e.cc : '');
    const fresh = live() && !S.paused && S.freshKeys.has(e.ts + e.src + e.sport) ? ' class="fresh"' : '';
    return `<tr${fresh}><td class="muted">${hms(e.ts)}</td><td><span class="act ${e.action}">${e.action.toUpperCase()}</span></td>
      <td>${esc(e.iface)}</td><td class="muted">${esc(e.dir)}</td><td>${esc(e.proto)}</td>
      <td>${ipCell(e.src, e.sport, srcCC)}</td><td>${ipCell(e.dst, e.dport, '')}</td><td class="rule" title="${esc(e.rule)}">${esc(e.rule)}</td></tr>`;
  }).join('') : `<tr><td colspan="8" class="empty">${(fwRows() || []).length ? 'No entries match the filters.' : 'Waiting for firewall log entries… (only rules with “Log” ticked appear)'}</td></tr>`;
  S.freshKeys.clear();
  let foot;
  if (!live()) foot = `History · ${rangeLabel()} · latest ${num((S.hist?.fw || []).length)} entries in range`;
  else if (S.paused) foot = `Paused · ${num(S.newWhilePaused)} new entries waiting`;
  else foot = `Live · ${num(rows.length)} of ${num(S.fw.length)} kept in memory match`;
  $('#logFoot').textContent = foot + ' · click an IP for details';
  // interface filter options
  const sel = $('#ifFilter');
  const ifs = [...new Set((fwRows() || []).map((e) => e.iface))].sort();
  const have = [...sel.options].map((o) => o.value).slice(1).join('|');
  if (have !== ifs.join('|')) {
    sel.innerHTML = '<option value="">All</option>' + ifs.map((i) => `<option${i === S.iface ? ' selected' : ''}>${esc(i)}</option>`).join('');
  }
};
R.ccChip = () => {
  $('#ccChip').innerHTML = S.cc ? `<button type="button" class="chip" id="ccClear">Country: ${esc(NAME[S.cc] || S.cc)} ✕</button>` : '';
};
$('#ccChip').addEventListener('click', () => { S.cc = ''; mark('log', 'ccChip', 'map'); });
$('#actFilter').addEventListener('click', (e) => {
  const b = e.target.closest('button'); if (!b) return;
  S.act = b.dataset.act;
  $('#actFilter').querySelectorAll('button').forEach((x) => x.classList.toggle('on', x === b));
  mark('log');
});
$('#ifFilter').addEventListener('change', (e) => { S.iface = e.target.value; mark('log'); });
let searchT;
$('#search').addEventListener('input', (e) => { clearTimeout(searchT); searchT = setTimeout(() => { S.search = e.target.value.trim(); mark('log'); }, 150); });
document.addEventListener('click', (e) => {
  const b = e.target.closest('.ipl,[data-open-ip]');
  if (b) openIP(b.dataset.ip || b.dataset.openIp);
});

// --------------- top blocked ---------------
R.tops = () => {
  const t = live() ? S.tops : S.hist;
  const lists = [
    ['Top blocked sources', t?.topSources || [], (i) => `<button type="button" class="ipl mono" data-ip="${esc(i.label)}">${esc(i.label)}</button>`, (i) => `${esc(i.sub || '')} ${esc(NAME[i.sub] || '')}`],
    ['Top targeted ports', t?.topPorts || [], (i) => `<span class="mono">${esc(i.label)}</span>`, (i) => `${esc(i.sub || '')} ${esc(PORTS[i.label] || '')}`],
    ['Top block rules hit', t?.topRules || [], (i) => `<span>${esc(i.label || '(no label)')}</span>`, (i) => esc(i.sub || '')],
  ];
  const span = live() ? 'last hour' : rangeLabel();
  $('#tops').innerHTML = lists.map(([title, items, lab, sub]) => {
    const max = items[0]?.n || 1;
    return `<div class="card"><h2>${title} · ${span}</h2><div class="bars">${items.length ? items.map((i) => `
      <div class="tl"><div style="min-width:0"><div class="lab">${lab(i)}<span class="sub">${sub(i)}</span></div>
      <div class="t"><i style="width:${(i.n / max * 100).toFixed(1)}%"></i></div></div><span class="n">${num(i.n)}</span></div>`).join('')
      : '<div class="empty">No blocks recorded yet.</div>'}</div></div>`;
  }).join('');
};
const PORTS = { 21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS', 80: 'HTTP', 110: 'POP3', 123: 'NTP', 135: 'RPC', 137: 'NetBIOS', 139: 'NetBIOS', 143: 'IMAP', 161: 'SNMP', 443: 'HTTPS', 445: 'SMB', 465: 'SMTPS', 587: 'Submission', 993: 'IMAPS', 1433: 'MSSQL', 1723: 'PPTP', 1900: 'SSDP', 2222: 'SSH alt', 3306: 'MySQL', 3389: 'RDP', 5060: 'SIP', 5432: 'Postgres', 5900: 'VNC', 6379: 'Redis', 8080: 'HTTP alt', 8443: 'HTTPS alt', 9200: 'Elastic', 11211: 'memcached', 27017: 'MongoDB' };

// --------------- traffic per client chart ---------------
function chartData() {
  const ser = live() ? S.clientSer : (S.hist?.clientSer || []);
  const key = S.dir;
  const ifIPs = S.chartIf && S.chartIf !== 'WAN' ? new Set(S.talkers.filter((t) => t.iface === S.chartIf).map((t) => t.ip)) : null;
  const tot = {};
  for (const s of ser) for (const ip in s[key]) if (!ifIPs || ifIPs.has(ip)) tot[ip] = (tot[ip] || 0) + s[key][ip];
  const top = Object.keys(tot).filter((ip) => ip !== 'other').sort((a, b) => tot[b] - tot[a]).slice(0, 6);
  const series = [...top, 'other'];
  const rows = ser.map((s) => {
    const v = {};
    let other = 0;
    for (const ip in s[key]) {
      if (ifIPs && !ifIPs.has(ip)) continue;
      if (top.includes(ip)) v[ip] = s[key][ip]; else other += s[key][ip];
    }
    v.other = other;
    return { ts: s.ts, v };
  });
  // interface total line
  const tr = live() ? (S.traffic[S.chartIf] || []) : (S.hist?.traffic?.[S.chartIf] || []);
  const lineKey = S.chartIf === 'WAN' ? (key === 'down' ? 'in' : 'out') : (key === 'down' ? 'out' : 'in');
  const line = tr.map((x) => ({ ts: x.ts, v: x[lineKey] }));
  return { series, rows, line };
}
function colorOf(series, ip) { return ip === 'other' ? OTHER : PALETTE[series.indexOf(ip) % PALETTE.length]; }

R.chart = () => {
  const { series, rows, line } = chartData();
  const el = $('#chart');
  $('#chartTitle').textContent = 'Traffic per client · ' + (live() ? 'last 15 min' : rangeLabel());
  if (rows.length < 2 && line.length < 2) { el.innerHTML = '<div class="empty">Collecting traffic samples… (top talkers update every ~7 s)</div>'; $('#chartLegend').innerHTML = ''; return; }
  const t0 = Math.min(rows[0]?.ts ?? Infinity, line[0]?.ts ?? Infinity);
  const t1 = Math.max(rows[rows.length - 1]?.ts ?? 0, line[line.length - 1]?.ts ?? 0);
  const span = Math.max(1, t1 - t0);
  let max = 0;
  for (const r of rows) max = Math.max(max, series.reduce((a, s) => a + (r.v[s] || 0), 0));
  for (const p of line) max = Math.max(max, p.v);
  max = niceMax(max * 1.05);
  const X = (ts) => ((ts - t0) / span * 800).toFixed(1);
  const Y = (v) => (200 - v / max * 200).toFixed(1);
  let paths = '';
  const acc = rows.map(() => 0);
  for (const s of series) {
    const lo = acc.slice();
    rows.forEach((r, i) => { acc[i] += r.v[s] || 0; });
    if (!rows.some((r) => r.v[s])) continue;
    let d = 'M' + rows.map((r, i) => X(r.ts) + ',' + Y(acc[i])).join('L');
    for (let i = rows.length - 1; i >= 0; i--) d += 'L' + X(rows[i].ts) + ',' + Y(lo[i]);
    paths += `<path d="${d}Z" fill="${colorOf(series, s)}" fill-opacity=".8"></path>`;
  }
  const lineD = line.length > 1 ? `<path d="M${line.map((p) => X(p.ts) + ',' + Y(p.v)).join('L')}" fill="none" stroke="#e5e7eb" stroke-width="1.5" stroke-dasharray="4 3" vector-effect="non-scaling-stroke"></path>` : '';
  const ticks = [1, 0.75, 0.5, 0.25, 0].map((f) => fmtBps(max * f));
  const xl = [0, 1 / 3, 2 / 3, 1].map((f) => (span > 20 * 864e5 ? new Date(t0 + span * f).toLocaleDateString([], { day: 'numeric', month: 'short' }) : new Date(t0 + span * f).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', ...(span > 864e5 ? { day: 'numeric', month: 'short' } : {}) })));
  el.innerHTML = `<div class="yax">${ticks.map((t) => `<span>${t}</span>`).join('')}</div>
    <div class="plot"><svg viewBox="0 0 800 200" preserveAspectRatio="none" role="img" aria-label="Stacked chart of traffic per client">
      <g stroke="#1f2937" stroke-width="1">${[0, 50, 100, 150].map((y) => `<line x1="0" y1="${y}" x2="800" y2="${y}" vector-effect="non-scaling-stroke"></line>`).join('')}</g>
      ${paths}${lineD}<line id="cursor" x1="0" y1="0" x2="0" y2="200" stroke="#e5e7eb" stroke-dasharray="3 3" vector-effect="non-scaling-stroke" visibility="hidden"></line></svg>
      <div class="xax">${xl.map((t) => `<span>${t}</span>`).join('')}</div><div class="hover" id="chartHover" hidden></div></div>`;
  const last = rows[rows.length - 1]?.v || {};
  $('#chartLegend').innerHTML = series.filter((s) => rows.some((r) => r.v[s])).map((s) => `<button type="button" class="chip" ${s !== 'other' ? `data-open-ip="${esc(s)}"` : ''}><span class="sq" style="background:${colorOf(series, s)}"></span>${esc(s === 'other' ? 'Other clients' : (nameOf(s) || s))} ${s !== 'other' && nameOf(s) ? `<span class="mono muted">${esc(s)}</span>` : ''} <span class="mono">${fmtBps(last[s] || 0)}</span></button>`).join('')
    + `<span class="chip" style="cursor:default"><span class="sq" style="background:none;border-top:2px dashed #e5e7eb;height:0"></span>${esc(S.chartIf)} total</span>`;
  const plot = el.querySelector('.plot');
  plot.addEventListener('mousemove', (e) => {
    const r = plot.getBoundingClientRect();
    const fx = (e.clientX - r.left) / r.width;
    const ts = t0 + fx * span;
    let best = rows[0], bd = Infinity;
    for (const row of rows) { const d = Math.abs(row.ts - ts); if (d < bd) { bd = d; best = row; } }
    if (!best) return;
    const cur = el.querySelector('#cursor');
    cur.setAttribute('x1', X(best.ts)); cur.setAttribute('x2', X(best.ts)); cur.setAttribute('visibility', 'visible');
    const total = series.reduce((a, s) => a + (best.v[s] || 0), 0);
    const hv = el.querySelector('#chartHover');
    hv.hidden = false;
    hv.innerHTML = `<div class="mono muted">${hms(best.ts)} · ${fmtBps(total)}</div>` + series.filter((s) => best.v[s]).map((s) => `<div class="r"><span><span style="color:${colorOf(series, s)}">■</span> ${esc(s === 'other' ? 'Other' : (nameOf(s) || s))}</span><span class="mono">${fmtBps(best.v[s])}</span></div>`).join('');
    const left = (e.clientX - r.left) + 16;
    hv.style.left = (left + 190 > r.width ? left - 210 : left) + 'px';
  });
  plot.addEventListener('mouseleave', () => { el.querySelector('#chartHover').hidden = true; el.querySelector('#cursor').setAttribute('visibility', 'hidden'); });
  // interface select
  const sel = $('#chartIf');
  const ifs = Object.keys(live() ? S.traffic : (S.hist?.traffic || {})).sort((a, b) => (a === 'WAN' ? -1 : b === 'WAN' ? 1 : a.localeCompare(b)));
  if ([...sel.options].map((o) => o.value).join('|') !== ifs.join('|')) sel.innerHTML = ifs.map((i) => `<option${i === S.chartIf ? ' selected' : ''}>${esc(i)}</option>`).join('');
};
$('#dirSeg').addEventListener('click', (e) => {
  const b = e.target.closest('button'); if (!b) return;
  S.dir = b.dataset.dir;
  $('#dirSeg').querySelectorAll('button').forEach((x) => x.classList.toggle('on', x === b));
  mark('chart');
});
$('#chartIf').addEventListener('change', (e) => { S.chartIf = e.target.value; mark('chart'); });

// --------------- threats ---------------
R.threats = () => {
  const all = alertRows().filter((a) => !S.muted[a.sid]);
  const mutedN = Object.keys(S.muted).length;
  const list = all.filter((a) => S.showLow || a.sev !== 'Low').slice(-60).reverse();
  const low = all.filter((a) => a.sev === 'Low').length;
  $('#threatSum').textContent = `${num(all.length - low)} medium/high · ${num(low)} low ${S.showLow ? 'shown' : 'hidden'} · ${live() ? 'recent' : rangeLabel()}`;
  $('#mutedLink').hidden = !mutedN; $('#mutedLink').textContent = `${mutedN} muted signature${mutedN > 1 ? 's' : ''}`;
  $('#threats').innerHTML = list.length ? list.map((a) => `<div class="th"><span class="sev ${a.sev}">${a.sev}</span><div style="min-width:0;flex:1">
      <button type="button" class="mute" data-mute="${a.sid}" data-sig="${esc(a.sig)}" title="Hide this signature everywhere (it is still recorded)">Mute</button>
      <div class="sig" title="${esc(a.sig)}">${esc(a.sig)}</div>
      <div class="meta">${hms(a.ts)} · ${a.cc && a.cc !== 'LAN' ? esc(a.cc) + ' ' : ''}<button type="button" class="ipl" data-ip="${esc(a.src)}">${esc(a.src)}</button>${a.sport ? ':' + a.sport : ''}${nameOf(a.src) ? ' <span class="nm">' + esc(nameOf(a.src)) + '</span>' : ''} → <button type="button" class="ipl" data-ip="${esc(a.dst)}">${esc(a.dst)}</button>${a.dport ? ':' + a.dport : ''}${nameOf(a.dst) ? ' <span class="nm">' + esc(nameOf(a.dst)) + '</span>' : ''} · ${esc(a.action)}</div></div></div>`).join('')
    : `<div class="empty">${all.length ? 'Only low-severity alerts. Tick “Show low” to see them.' : 'No Suricata alerts.'}</div>`;
};
$('#showLow').addEventListener('change', (e) => { S.showLow = e.target.checked; mark('threats'); });

// --------------- sankey ---------------
R.sankey = () => {
  const el = $('#sankey');
  const sel = $('#flowClient');
  const clients = S.talkers.slice(0, 40);
  const opts = '<option value="">All clients</option>' + clients.map((t) => `<option value="${esc(t.ip)}"${t.ip === S.flowClient ? ' selected' : ''}>${esc(nameOf(t.ip) || t.ip)} · ${esc(t.ip)}</option>`).join('');
  if (sel.dataset.sig !== opts) { sel.innerHTML = opts; sel.dataset.sig = opts; }
  const fwSet = new Set(S.fwIPs || []);
  let talkers = S.talkers.map((t) => S.hideFw ? { ...t, peers: (t.peers || []).filter((p) => !fwSet.has(p.addr)) } : t).filter((t) => t.peers?.length);
  if (S.flowClient) talkers = talkers.filter((t) => t.ip === S.flowClient);
  if (!talkers.length) { el.innerHTML = '<div class="empty">Waiting for top-talker data…</div>'; return; }
  const ctot = (t) => t.peers.reduce((a, p) => a + p.bps, 0);
  talkers.sort((a, b) => ctot(b) - ctot(a));
  const leftN = S.flowClient ? 1 : 5;
  const left = talkers.slice(0, leftN).map((t) => ({ id: t.ip, label: nameOf(t.ip) || t.ip, sub: nameOf(t.ip) ? t.ip : (t.iface || 'LAN'), peers: t.peers }));
  const restL = talkers.slice(leftN);
  if (restL.length) left.push({ id: '_other', label: 'Other clients', sub: restL.length + ' hosts', peers: restL.flatMap((t) => t.peers) });
  const remote = {};
  const meta = {};
  for (const n of left) for (const p of n.peers) { remote[p.addr] = (remote[p.addr] || 0) + p.bps; meta[p.addr] = p; }
  const rightIds = Object.keys(remote).sort((a, b) => remote[b] - remote[a]).slice(0, S.flowClient ? 8 : 6);
  const rset = new Set(rightIds);
  const right = rightIds.map((a) => {
    const m = meta[a];
    const nm = nameOf(a);
    const host = m.domain || m.host;
    if (m.cc === 'LAN') return { id: a, label: a, sub: nm || 'LAN' };
    return { id: a, label: host || a, sub: [host ? a : '', m.cc, m.org].filter(Boolean).join(' · '), mono: !host };
  });
  const otherR = Object.keys(remote).length - rightIds.length;
  if (otherR > 0) right.push({ id: '_other', label: 'Other', sub: otherR + ' remote IPs' });
  const flows = [];
  for (const [li, n] of left.entries()) {
    const agg = {};
    for (const p of n.peers) { const k = rset.has(p.addr) ? p.addr : '_other'; agg[k] = (agg[k] || 0) + p.bps; }
    for (const k in agg) flows.push({ li, ri: right.findIndex((r) => r.id === k), v: agg[k] });
  }
  const lv = left.map((_, i) => flows.filter((f) => f.li === i).reduce((a, f) => a + f.v, 0));
  const rv = right.map((_, i) => flows.filter((f) => f.ri === i).reduce((a, f) => a + f.v, 0));
  const total = lv.reduce((a, b) => a + b, 0) || 1;
  // Draw at real pixel size (no scaling) so text stays readable, and give
  // every node a minimum slot tall enough for its two label lines.
  const W = Math.max(900, el.clientWidth || 1000);
  const LABEL_L = 250, LABEL_R = 340, nw = 10;
  const x0 = LABEL_L, x1 = W - LABEL_R;
  const BAND = 280;               // total band thickness per side, in px
  const SLOT = 38, GAP = 10;      // minimum room per node for its labels
  const k = BAND / total;
  const place = (vals) => {
    let y = 4;
    return vals.map((v) => {
      const h = Math.max(3, v * k);
      const slot = Math.max(h, SLOT);
      const o = { y: y + (slot - h) / 2, h, cy: y + slot / 2 };
      y += slot + GAP;
      return o;
    });
  };
  const lp = place(lv), rp = place(rv);
  const height = Math.max(lp.at(-1).cy + SLOT / 2, rp.at(-1).cy + SLOT / 2) + 6;
  const fit = (s, px, charW) => { s = String(s); const n = Math.max(4, Math.floor(px / charW)); return s.length > n ? s.slice(0, n - 1) + '…' : s; };
  const rightPx = LABEL_R - nw - 16, leftPx = LABEL_L - 16;
  const lo = lp.map((p) => p.y), ro = rp.map((p) => p.y);
  let svg = '';
  flows.sort((a, b) => a.li - b.li || a.ri - b.ri);
  for (const f of flows) {
    const hl = lp[f.li].h * (f.v / (lv[f.li] || 1)), hr = rp[f.ri].h * (f.v / (rv[f.ri] || 1));
    const ya = lo[f.li] + hl / 2, yb = ro[f.ri] + hr / 2;
    lo[f.li] += hl; ro[f.ri] += hr;
    const cx = (x0 + nw + x1) / 2;
    const col = left[f.li].id === '_other' ? OTHER : PALETTE[f.li % PALETTE.length];
    svg += `<path d="M${x0 + nw},${ya.toFixed(1)}C${cx},${ya.toFixed(1)} ${cx},${yb.toFixed(1)} ${x1},${yb.toFixed(1)}" fill="none" stroke="${col}" stroke-opacity=".38" stroke-width="${Math.max(1, (hl + hr) / 2).toFixed(1)}"><title>${esc(left[f.li].label)} ↔ ${esc(right[f.ri].label)}: ${fmtBps(f.v)}</title></path>`;
  }
  left.forEach((n, i) => {
    const p = lp[i], col = n.id === '_other' ? OTHER : PALETTE[i % PALETTE.length], cy = p.cy;
    const sub = `${n.sub} · ${fmtBps(lv[i])}`;
    svg += `<g><title>${esc(n.label)} · ${esc(sub)}</title><rect x="${x0}" y="${p.y.toFixed(1)}" width="${nw}" height="${p.h.toFixed(1)}" rx="2" fill="${col}"></rect>
      <text x="${x0 - 10}" y="${(cy - 3).toFixed(0)}" text-anchor="end" fill="#e5e7eb" font-size="13" font-weight="600">${esc(fit(n.label, leftPx, 7.6))}</text>
      <text x="${x0 - 10}" y="${(cy + 13).toFixed(0)}" text-anchor="end" fill="#94a3b8" font-size="11" font-family="JetBrains Mono,monospace">${esc(fit(sub, leftPx, 6.8))}</text></g>`;
  });
  right.forEach((n, i) => {
    const p = rp[i], cy = p.cy;
    const sub = `${n.sub} · ${fmtBps(rv[i])}`;
    svg += `<g><title>${esc(n.label)} · ${esc(sub)}</title><rect x="${x1}" y="${p.y.toFixed(1)}" width="${nw}" height="${p.h.toFixed(1)}" rx="2" fill="#cbd5e1"></rect>
      <text x="${x1 + nw + 10}" y="${(cy - 3).toFixed(0)}" fill="#e5e7eb" font-size="13" font-weight="600"${n.mono ? ' font-family="JetBrains Mono,monospace"' : ''}>${esc(fit(n.label, rightPx, n.mono ? 7.9 : 7.4))}</text>
      <text x="${x1 + nw + 10}" y="${(cy + 13).toFixed(0)}" fill="#94a3b8" font-size="11">${esc(fit(sub, rightPx, 6.3))}</text></g>`;
  });
  el.innerHTML = `<svg width="${W}" height="${height.toFixed(0)}" viewBox="0 0 ${W} ${height.toFixed(0)}" role="img" aria-label="Flow diagram of LAN clients and the remote IPs they talk to">${svg}</svg>`;
};
$('#flowClient').addEventListener('change', (e) => { S.flowClient = e.target.value; mark('sankey'); });
let resizeT;
window.addEventListener('resize', () => { clearTimeout(resizeT); resizeT = setTimeout(() => mark('sankey', 'chart', 'pins'), 200); });

// --------------- devices / wg ---------------
R.devices = () => {
  const d = S.devices || [];
  const online = d.filter((x) => x.online).length;
  $('#devTitle').textContent = `Devices · ${online} online of ${d.length}`;
  $('#devBody').innerHTML = d.length ? d.map((x) => `<tr data-open-ip="${esc(x.ip)}">
    <td><span class="on-dot" style="background:${x.online ? '#2dd4bf' : '#475569'}" title="${x.online ? 'online' : 'offline'}"></span><b style="font-weight:500">${esc(nameOf(x.ip) || x.name || 'unknown')}</b>${x.new ? '<span class="new">NEW</span>' : ''}</td>
    <td class="mono">${esc(x.ip)}</td><td>${esc(x.vendor || '—')}</td><td>${esc(x.iface)}</td>
    <td class="mono">${x.down + x.up > 0 ? fmtBps(x.down + x.up) : '<span class="muted">—</span>'}</td>
    <td class="muted">${x.firstSeen > 1 ? ago(x.firstSeen) : 'before fwdash'}</td></tr>`).join('') : '<tr><td colspan="6" class="empty">Loading devices…</td></tr>';
};
R.wg = () => {
  const w = S.wg || [];
  $('#wg').innerHTML = w.length ? w.map((p) => {
    const on = p.hsAge >= 0 && p.hsAge < 180;
    return `<div class="wgp"><span class="dot" style="background:${on ? '#2dd4bf' : '#475569'}"></span>
      <div style="min-width:0"><div style="font-size:13px;font-weight:500">${esc(p.name)} <span class="muted" style="font-weight:400">· ${esc(p.tunnel)}</span></div>
      <div class="m">${esc(p.endpoint || 'no endpoint')} · handshake ${secs(p.hsAge)}</div></div>
      <span class="mono small" style="text-align:right;color:var(--soft)">↓ ${fmtBytes(p.rx)}<br>↑ ${fmtBytes(p.tx)}</span>${typeof wgBell === 'function' ? wgBell(p) : ''}</div>`;
  }).join('') : '<div class="empty">No WireGuard peers.</div>';
};

// --------------- tooltip ---------------
function showTip(e, html) {
  const t = $('#tip');
  t.innerHTML = html; t.hidden = false;
  const x = Math.min(e.clientX + 14, window.innerWidth - t.offsetWidth - 8);
  const y = Math.min(e.clientY + 14, window.innerHeight - t.offsetHeight - 8);
  t.style.left = x + 'px'; t.style.top = y + 'px';
}
function hideTip() { $('#tip').hidden = true; }

// --------------- drawers ---------------
let lastFocus = null;
function openDrawer(html) {
  lastFocus = document.activeElement;
  $('#drawerBody').innerHTML = html;
  $('#drawer').hidden = false; $('#scrim').hidden = false;
  $('#drawer').querySelector('button,input,a')?.focus();
}
function closeDrawer() {
  $('#drawer').hidden = true; $('#scrim').hidden = true;
  lastFocus?.focus?.();
}
$('#scrim').addEventListener('click', closeDrawer);
document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && !$('#drawer').hidden) closeDrawer(); });
const closeBtn = '<button type="button" class="iconbtn" data-close aria-label="Close" style="width:40px;height:40px"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M6 6l12 12M18 6L6 18"/></svg></button>';
$('#drawer').addEventListener('click', (e) => { if (e.target.closest('[data-close]')) closeDrawer(); });

async function openIP(ip) {
  openDrawer(`<div class="head"><div><div class="muted small">IP details</div><h1 class="mono" style="font-size:22px;font-weight:500">${esc(ip)}</h1></div>${closeBtn}</div><div class="muted">Loading…</div>`);
  let d;
  try { d = await api('/api/ip?ip=' + encodeURIComponent(ip)); } catch (err) {
    $('#drawerBody').insertAdjacentHTML('beforeend', `<div class="status err">${esc(err.message)}</div>`); return;
  }
  renderIP(d);
}
function renderIP(d, msg) {
  const g = d.geo || {};
  const priv = g.private;
  const maxH = Math.max(1, ...(d.hourly || [0]));
  const tags = [
    d.blocklisted ? '<span class="tag red">On fwdash_blocklist</span>' : '',
    !priv && d.geoBlocked ? `<span class="tag red">Blocked by GeoIP rule</span>` : '',
    d.threats24h ? `<span class="tag yel">${num(d.threats24h)} threat alert${d.threats24h > 1 ? 's' : ''} · 24 h</span>` : '',
    `<span class="tag gry">${priv ? 'Local network' : 'External'}</span>`,
  ].join('');
  openDrawer(`
    <div class="head"><div><div class="muted small">IP details</div><h1 class="mono" style="font-size:22px;font-weight:500">${esc(d.ip)}</h1></div>${closeBtn}</div>
    <div class="tags">${tags}</div>
    <dl>
      ${priv ? `<dt>Device name</dt><dd><form id="nameForm" style="display:flex;gap:6px"><input type="text" id="nameIn" value="${esc(nameOf(d.ip))}" placeholder="e.g. Living room TV" maxlength="64" aria-label="Device name"><button class="btn" type="submit">Save</button></form></dd>` : ''}
      <dt>Country</dt><dd>${priv ? 'Local network' : esc((NAME[g.cc] || '?') + ' (' + (g.cc || '?') + ')')}</dd>
      <dt>Reverse DNS</dt><dd class="mono">${esc(d.rdns || 'no PTR record')}</dd>
      ${priv ? '' : `<dt>Network owner</dt><dd>${esc(g.org || '?')}${g.asn ? ' · AS' + g.asn : ''}</dd>`}
      <dt>First seen</dt><dd>${d.firstSeen ? ago(d.firstSeen) + ' <span class="muted small">(' + new Date(d.firstSeen).toLocaleString() + ')</span>' : 'not in history'}</dd>
      <dt>Last seen</dt><dd>${d.lastSeen ? ago(d.lastSeen) : '—'}</dd>
    </dl>
    <div class="mini"><div><span class="muted small">Blocks · 24 h</span><b style="color:#fb7185">${num(d.blocks24h)}</b></div>
      <div><span class="muted small">Passes · 24 h</span><b>${num(d.passes24h)}</b></div>
      <div><span class="muted small">Threats · 24 h</span><b style="color:#fbbf24">${num(d.threats24h)}</b></div></div>
    <div><h2 style="margin-bottom:8px;font-size:14px">Blocks per hour from this IP · last 24 h</h2>
      <div class="hbars">${(d.hourly || []).map((n) => `<span style="height:${(n / maxH * 100).toFixed(0)}%" title="${n}"></span>`).join('')}</div>
      <div class="xax mono muted small" style="display:flex;justify-content:space-between;margin-top:4px"><span>−24 h</span><span>−12 h</span><span>now</span></div></div>
    ${d.ports?.length ? `<div><h2 style="margin-bottom:8px;font-size:14px">Ports it tried</h2><div class="chips">${d.ports.map((p) => `<span class="chip mono" style="cursor:default">${esc(p.label)}${PORTS[p.label] ? ' ' + PORTS[p.label] : ''} · ${num(p.n)}</span>`).join('')}</div></div>` : ''}
    <div><h2 style="margin-bottom:4px;font-size:14px">Recent events</h2>
      ${(d.events || []).length ? d.events.map((e) => `<div class="ev"><span class="mono muted">${hms(e.ts)}</span><span class="k ${e.kind}">${e.kind}</span><span>${esc(e.text)}</span></div>`).join('') : '<div class="empty">Nothing in the stored history.</div>'}</div>
    <div class="actions">
      ${priv ? '' : `<button type="button" class="btn danger" id="blockBtn">${d.blocklisted ? 'Remove from blocklist' : 'Block this IP'}</button>`}
      <button type="button" class="btn" id="filterBtn">Filter log to this IP</button>
      <button type="button" class="btn" id="copyBtn">Copy IP</button>
    </div>
    ${d.blocklistError && !priv ? `<div class="status err">Blocklist unavailable: ${esc(d.blocklistError)}</div>` : ''}
    <div id="ipMsg">${msg || ''}</div>`);
  $('#filterBtn').onclick = () => { S.search = d.ip; $('#search').value = d.ip; mark('log'); closeDrawer(); document.querySelector('.log').scrollIntoView({ behavior: 'smooth', block: 'center' }); };
  $('#copyBtn').onclick = () => navigator.clipboard?.writeText(d.ip).then(() => { $('#ipMsg').innerHTML = '<div class="status ok">Copied.</div>'; });
  const nf = $('#nameForm');
  if (nf) nf.onsubmit = async (e) => {
    e.preventDefault();
    try { await post('/api/name', { ip: d.ip, name: $('#nameIn').value }); $('#ipMsg').innerHTML = '<div class="status ok">Name saved.</div>'; }
    catch (err) { $('#ipMsg').innerHTML = `<div class="status err">${esc(err.message)}</div>`; }
  };
  const bb = $('#blockBtn');
  if (bb) bb.onclick = () => {
    const remove = d.blocklisted;
    const box = document.createElement('div');
    box.className = 'confirm';
    box.innerHTML = `<div role="alertdialog" aria-label="Confirm"><h2 style="font-size:16px">${remove ? 'Unblock' : 'Block'} ${esc(d.ip)}?</h2>
      <p class="small" style="margin:0;color:var(--soft);line-height:1.5">${remove ? 'This removes the IP from the alias <span class="mono">fwdash_blocklist</span> on OPNsense and applies the change.' : 'This adds the IP to the alias <span class="mono">fwdash_blocklist</span> on OPNsense and applies it. Your rule that uses this alias then drops its traffic. You can undo it here or in OPNsense.'}</p>
      <div class="actions" style="justify-content:flex-end"><button type="button" class="btn" data-x>Cancel</button><button type="button" class="btn danger" data-ok>${remove ? 'Unblock' : 'Block IP'}</button></div></div>`;
    $('#drawerBody').appendChild(box);
    box.querySelector('[data-ok]').focus();
    box.querySelector('[data-x]').onclick = () => box.remove();
    box.querySelector('[data-ok]').onclick = async () => {
      box.querySelectorAll('button').forEach((b) => { b.disabled = true; });
      try {
        await post('/api/block', { ip: d.ip, remove });
        d.blocklisted = !remove;
        renderIP(d, `<div class="status ok">${remove ? 'Removed from' : 'Added to'} alias <span class="mono">fwdash_blocklist</span> and applied on OPNsense.</div>`);
      } catch (err) {
        box.remove();
        $('#ipMsg').innerHTML = `<div class="status err">${esc(err.message)}</div>`;
      }
    };
  };
}

// --------------- notifications ---------------
const NCOLOR = { dns_bypass: '#fbbf24', new_behaviour: '#fbbf24', zenarmor_threat: '#fb7185', zenarmor_down: '#f43f5e', threat_high: '#fb7185', new_device: '#fbbf24', client_bw: '#38bdf8', wan_down: '#f43f5e', block_spike: '#fb923c', wg_offline: '#64748b', new_country: '#fbbf24', config_change: '#a78bfa', config_drift: '#f43f5e', conn_lost: '#f43f5e', firmware_update: '#2dd4bf', crowdsec_ban: '#fb7185', weekly_summary: '#38bdf8', login_failed: '#f43f5e', login_success: '#64748b', cert_expiry: '#fbbf24', service_down: '#f43f5e', dhcp_pool: '#fb923c', data_limit: '#38bdf8', custom_rule: '#a78bfa' };
const DAYS = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
function noteHTML(n) {
  return `<div class="note"><span class="dot" style="background:${NCOLOR[n.kind] || '#64748b'}"></span><div style="flex:1;min-width:0">
    <div style="font-size:13px;font-weight:500">${esc(n.title)}</div><div class="small muted" style="white-space:pre-line">${esc(n.body)}</div>
    <div class="mono small muted" style="margin-top:4px" title="${esc(new Date(n.ts).toLocaleString())}">${ago(n.ts)} · ${esc(n.sent)}</div></div>
    <button type="button" class="ndel" data-del="${n.id}" aria-label="Delete this notification" title="Delete">×</button></div>`;
}
async function openNotify() {
  S.unread = 0; localStorage.setItem('fwdash.seen', String(Date.now())); mark('bell');
  openDrawer(`<div class="head"><h1>Notifications</h1>${closeBtn}</div><div class="muted">Loading…</div>`);
  let d;
  try { d = await api('/api/notify'); } catch (err) { $('#drawerBody').insertAdjacentHTML('beforeend', `<div class="status err">${esc(err.message)}</div>`); return; }
  const c = d.settings;
  const order = ['threat_high', 'new_device', 'new_country', 'new_behaviour', 'dns_bypass', 'client_bw', 'wan_down', 'block_spike', 'wg_offline', 'crowdsec_ban', 'zenarmor_threat', 'zenarmor_down', 'config_change', 'config_drift', 'conn_lost', 'firmware_update', 'weekly_summary', 'login_failed', 'login_success', 'cert_expiry', 'service_down', 'dhcp_pool', 'data_limit', 'custom_rule'];
  openDrawer(`<div class="head"><h1>Notifications</h1>${closeBtn}</div>
    <section><div class="head" style="margin-bottom:8px"><h2 style="font-size:14px">Recent · <span id="nTotal">${num(d.total)}</span> stored</h2>
        <button type="button" class="btn" id="nClear"${d.total ? '' : ' hidden'}>Clear all</button></div>
      <div class="bars" id="nList">${d.recent.length ? d.recent.map(noteHTML).join('') : '<div class="empty">Nothing yet.</div>'}</div>
      <button type="button" class="btn" id="nMore" style="margin-top:8px;width:100%"${d.total > d.recent.length ? '' : ' hidden'}>Show older</button>
    </section>
    <form id="nForm" class="form" style="border-top:1px solid var(--line);padding-top:16px">
      <h2 style="font-size:14px">Send to</h2>
      <label>ntfy topic URL<input type="text" name="ntfyUrl" value="${esc(c.ntfyUrl || '')}" placeholder="https://ntfy.sh/your-secret-topic" autocomplete="off"></label>
      <label>Telegram bot token (optional)<input type="text" name="tgToken" value="${esc(c.tgToken)}" placeholder="123456:ABC…" autocomplete="off"></label>
      <label>Telegram chat ID<input type="text" name="tgChat" value="${esc(c.tgChat)}" placeholder="e.g. 123456789"></label>
      <label>Discord webhook URL (optional)<input type="text" name="discordUrl" value="${esc(c.discordUrl || '')}" placeholder="https://discord.com/api/webhooks/…" autocomplete="off"><span class="muted small">In Discord: channel settings → Integrations → Webhooks → New Webhook → Copy Webhook URL</span></label>
      <h2 style="font-size:14px;margin-top:8px">Notify me when</h2>
      ${order.map((k) => `<label class="rule"><input type="checkbox" name="r_${k}"${c.rules?.[k] ? ' checked' : ''}><span>${esc(d.titles[k])}${k === 'client_bw' ? ` <span class="muted small">(over <input type="number" name="bwMbps" min="1" value="${c.bwMbps}" style="width:70px;min-height:28px"> Mbps for <input type="number" name="bwMinutes" min="1" value="${c.bwMinutes}" style="width:56px;min-height:28px"> min)</span>` : ''}${k === 'wg_offline' ? ` <span class="muted small">(no handshake for <input type="number" name="wgMinutes" min="1" value="${c.wgMinutes}" style="width:56px;min-height:28px"> min)</span>` : ''}${k === 'block_spike' ? ` <span class="muted small">(more than <input type="number" name="spikeTimes" min="1.5" step="0.5" value="${c.spikeTimes}" style="width:56px;min-height:28px">× usual)</span>` : ''}${k === 'cert_expiry' ? ` <span class="muted small">(<input type="number" name="certDays" min="1" max="365" value="${c.certDays || 14}" style="width:64px;min-height:28px"> days before)</span>` : ''}${k === 'custom_rule' ? ` <button type="button" class="linkbtn small" id="editRules">Edit my alert rules</button>` : ''}${k === 'new_country' ? ` <span class="muted small">(<select name="newCountryScope" style="min-height:28px"><option value="iot"${c.newCountryScope !== 'all' ? ' selected' : ''}>IoT network only</option><option value="all"${c.newCountryScope === 'all' ? ' selected' : ''}>all devices</option></select>)</span>` : ''}${k === 'new_behaviour' ? ' <span class="muted small">(same devices as the new-country alert; after 3 days of learning)</span>' : ''}${k === 'login_success' ? ` <span class="muted small">(<select name="loginMode" style="min-height:28px"><option value="unusual"${c.loginMode !== 'all' ? ' selected' : ''}>only unusual ones</option><option value="all"${c.loginMode === 'all' ? ' selected' : ''}>every login</option></select>)</span>` : ''}${k === 'weekly_summary' ? ` <span class="muted small">(every <select name="weeklyDay" style="min-height:28px">${DAYS.map((d, i) => `<option value="${i}"${i === c.weeklyDay ? ' selected' : ''}>${d}</option>`).join('')}</select> at <input type="number" name="weeklyHour" min="0" max="23" value="${c.weeklyHour}" style="width:56px;min-height:28px">:00)</span>` : ''}</span></label>`).join('')}
      <label class="rule"><input type="checkbox" name="quietOn"${c.quietOff ? '' : ' checked'}><span>Quiet hours: don’t push from <input type="time" name="quietFrom" value="${esc(c.quietFrom || '23:00')}" style="min-height:28px;width:112px"> to <input type="time" name="quietTo" value="${esc(c.quietTo || '07:00')}" style="min-height:28px"> <span class="muted small">(they are still listed here; urgent alerts such as WAN down are always pushed)</span></span></label>
      <label style="flex-direction:row;align-items:center;gap:8px">Keep notifications for <input type="number" name="keepDays" min="1" max="365" value="${c.keepDays || 7}" style="width:80px"> days</label>
      <div class="actions"><button type="submit" class="btn" style="background:#0369a1;border-color:#0369a1">Save</button><button type="button" class="btn" id="nTest">Send test notification</button><button type="button" class="btn" id="nTestThreat" title="An urgent sample of the high-severity threat alert">Test threat alert</button><button type="button" class="btn" id="nTestZen" title="An urgent sample of the Zenarmor threat alert">Test Zenarmor alert</button><button type="button" class="btn" id="nTestFw" title="A sample of the OPNsense update alert">Test update alert</button><button type="button" class="btn" id="nSum">Preview weekly summary</button></div>
      <pre id="sumOut" class="sumout" hidden></pre>
      <div id="nMsg"></div>
    </form>`);
  const f = $('#nForm');
  const syncQuiet = () => { const on = f.quietOn.checked; f.quietFrom.disabled = !on; f.quietTo.disabled = !on; };
  f.quietOn.addEventListener('change', syncQuiet); syncQuiet();
  let total = d.total, oldest = d.recent.at(-1)?.id || 0;
  const setTotal = (t) => { total = t; $('#nTotal').textContent = num(t); $('#nClear').hidden = !t; if (!t) $('#nList').innerHTML = '<div class="empty">Nothing yet.</div>'; };
  $('#nMore').onclick = async () => {
    try {
      const r = await api('/api/notify/list?limit=30&before=' + oldest);
      $('#nList').insertAdjacentHTML('beforeend', r.items.map(noteHTML).join(''));
      if (r.items.length) oldest = r.items.at(-1).id;
      setTotal(r.total);
      $('#nMore').hidden = r.items.length < 30 || $('#nList').querySelectorAll('.note').length >= r.total;
    } catch (err) { $('#nMore').textContent = 'Failed: ' + err.message; }
  };
  $('#nList').onclick = async (e) => {
    const b = e.target.closest('[data-del]'); if (!b) return;
    b.disabled = true;
    try { const r = await post('/api/notify/delete', { id: +b.dataset.del }); b.closest('.note').remove(); setTotal(r.total); }
    catch (err) { b.disabled = false; }
  };
  $('#nClear').onclick = () => {
    if ($('#nClearOk')) return;
    $('#nClear').insertAdjacentHTML('afterend', '<span id="nClearAsk" class="small" style="display:flex;gap:6px;align-items:center">Delete all? <button type="button" class="btn danger" id="nClearOk">Delete</button><button type="button" class="btn" id="nClearNo">Cancel</button></span>');
    $('#nClear').hidden = true;
    $('#nClearNo').onclick = () => { $('#nClearAsk').remove(); $('#nClear').hidden = false; };
    $('#nClearOk').onclick = async () => {
      try { await post('/api/notify/delete', { all: true }); $('#nClearAsk').remove(); setTotal(0); $('#nMore').hidden = true; }
      catch (err) { $('#nClearAsk').textContent = 'Failed: ' + err.message; }
    };
  };
  f.onsubmit = async (e) => {
    e.preventDefault();
    const fd = new FormData(f);
    const body = { ntfyUrl: fd.get('ntfyUrl').trim(), tgToken: fd.get('tgToken').trim(), tgChat: fd.get('tgChat').trim(), discordUrl: fd.get('discordUrl').trim(),
      rules: Object.fromEntries(order.map((k) => [k, fd.get('r_' + k) === 'on'])),
      bwMbps: +fd.get('bwMbps'), bwMinutes: +fd.get('bwMinutes'), wgMinutes: +fd.get('wgMinutes'), spikeTimes: +fd.get('spikeTimes'),
      newCountryScope: fd.get('newCountryScope'), loginMode: fd.get('loginMode') || 'unusual', weeklyDay: +fd.get('weeklyDay'), weeklyHour: +fd.get('weeklyHour'),
      quietFrom: f.quietFrom.value.trim(), quietTo: f.quietTo.value.trim(), quietOff: fd.get('quietOn') !== 'on', keepDays: +fd.get('keepDays'), certDays: +fd.get('certDays') || 14 };
    try { await post('/api/notify', body); $('#nMsg').innerHTML = '<div class="status ok">Saved.</div>'; }
    catch (err) { $('#nMsg').innerHTML = `<div class="status err">${esc(err.message)}</div>`; }
  };
  $('#nSum').onclick = async () => {
    const out = $('#sumOut');
    try {
      const s = await api('/api/summary?range=7d');
      out.hidden = false; out.textContent = s.title + '\n\n' + s.body;
      if (!$('#nSumSend')) { $('#nSum').insertAdjacentHTML('afterend', '<button type="button" class="btn" id="nSumSend">Send it now</button>');
        $('#nSumSend').onclick = async () => { try { const r = await post('/api/summary?range=7d'); $('#nMsg').innerHTML = r.sent === 'not sent' ? '<div class="status err">Not sent: save an ntfy URL, Telegram details or a Discord webhook first.</div>' : `<div class="status ok">Summary sent via ${esc(r.sent)}.</div>`; } catch (err) { $('#nMsg').innerHTML = `<div class="status err">${esc(err.message)}</div>`; } }; }
    } catch (err) { $('#nMsg').innerHTML = `<div class="status err">${esc(err.message)}</div>`; }
  };
  $('#nTestThreat').onclick = () => $('#nTest').onclick(null, '?kind=threat');
  $('#nTestZen').onclick = () => $('#nTest').onclick(null, '?kind=zenarmor');
  $('#nTestFw').onclick = () => $('#nTest').onclick(null, '?kind=firmware');
  $('#nTest').onclick = async (_e, q = '') => {
    try { const r = await post('/api/notify/test' + q); $('#nMsg').innerHTML = r.sent === 'not sent' ? '<div class="status err">Not sent: save an ntfy URL, Telegram details or a Discord webhook first.</div>' : `<div class="status ok">Sent via ${esc(r.sent)}.</div>`; }
    catch (err) { $('#nMsg').innerHTML = `<div class="status err">${esc(err.message)}</div>`; }
  };
}
$('#bell').addEventListener('click', openNotify);
R.bell = () => { const b = $('#bellCount'); b.hidden = !S.unread; b.textContent = S.unread > 99 ? '99+' : S.unread; };

// --------------- range / pause ---------------
function rangeLabel() { return { '1h': 'last hour', '24h': 'last 24 h', '7d': 'last 7 days', '30d': 'last 30 days', '1y': 'last year' }[S.range] || 'live'; }
async function loadHistory(quiet) {
  if (live()) { S.hist = null; if (typeof loadThreats === 'function') loadThreats(); renderAll(); return; }
  if (!quiet) $('#rangeNote').textContent = 'Loading history…';
  const range = S.range;
  let h;
  try { h = await api('/api/history?range=' + range); } catch (err) { if (!quiet) $('#rangeNote').textContent = 'History failed: ' + err.message; return; }
  if (range !== S.range) return; // the user picked another range meanwhile
  S.hist = h;
  renderAll();
  loadMapPts(range);
}
async function loadMapPts(range) {
  try {
    const r = await api('/api/map/blocks?range=' + range);
    if (range !== S.range) return;
    S.mapPts = { ...r, range, t: Date.now() };
    mark('pins');
  } catch (e) { /* the country dots still work */ }
}
// history views refresh every minute, so the dots and the hover text stay current
setInterval(() => { if (!live() && !document.hidden) loadHistory(true); }, 60000);
async function loadTops() {
  try { S.tops = await api('/api/history?range=1h&only=tops'); if (live()) mark('tops'); } catch (e) { /* retry later */ }
}
$('#ranges').addEventListener('click', (e) => {
  const b = e.target.closest('button'); if (!b) return;
  S.range = b.dataset.range;
  $('#ranges').querySelectorAll('button').forEach((x) => x.classList.toggle('on', x === b));
  $('#pause').hidden = !live();
  loadHistory();
});
$('#pause').addEventListener('click', () => {
  S.paused = !S.paused;
  S.frozen = S.paused ? S.fw.slice() : null;
  S.newWhilePaused = 0;
  $('#pause').textContent = S.paused ? 'Resume live' : 'Pause live';
  mark('log');
});
R.note = () => {
  $('#rangeNote').textContent = live() ? (S.lastData ? 'Updated ' + ago(S.lastData) : '') : (S.hist?.longFrom ? `History · ${rangeLabel()} · hourly totals since ${new Date(S.hist.longFrom).toLocaleDateString()}; the log and threats show the last 7 days` : `History · ${rangeLabel()} · stored ${S.hist ? 'up to 7 days' : ''}`);
};
function renderAll() { mark('kpis', 'map', 'countries', 'log', 'tops', 'chart', 'threats', 'sankey', 'note', 'ccChip'); }

// --------------- live stream ---------------
function connect() {
  const es = new EventSource('/api/live');
  es.onopen = () => { S.sse = true; mark('conn'); };
  es.onerror = () => { S.sse = false; mark('conn'); };
  const on = (ev, fn) => es.addEventListener(ev, (m) => { S.lastData = Date.now(); fn(JSON.parse(m.data)); });
  on('fw', (rows) => {
    for (const e of rows) {
      S.fw.push(e);
      S.freshKeys.add(e.ts + e.src + e.sport);
      if (e.action === 'block' && e.cc && e.cc !== 'LAN') S.recentPins.push({ cc: e.cc, lat: e.lat, lon: e.lon, color: '#fb7185', t: Date.now() });
    }
    if (S.fw.length > 1000) S.fw.splice(0, S.fw.length - 1000);
    if (S.paused) S.newWhilePaused += rows.length;
    if (live()) mark('log', 'pins');
  });
  on('alerts', (rows) => {
    S.alerts.push(...rows);
    if (S.alerts.length > 200) S.alerts.splice(0, S.alerts.length - 200);
    for (const a of rows) if (a.sev !== 'Low' && a.cc && a.cc !== 'LAN') S.recentPins.push({ cc: a.cc, lat: a.lat, lon: a.lon, color: '#fbbf24', t: Date.now() });
    if (rows.some((a) => a.sev === 'High') && typeof loadPinned === 'function') setTimeout(loadPinned, 1500);
    if (live()) mark('threats', 'pins');
  });
  on('kpi', (k) => { S.kpi = k; if (k.streams) S.streams = k.streams; if (live()) mark('kpis', 'note'); mark('conn'); });
  on('traffic', (m) => {
    for (const k in m) { (S.traffic[k] ||= []).push(m[k]); if (S.traffic[k].length > 450) S.traffic[k].shift(); }
  });
  on('clients', (c) => {
    S.talkers = c.talkers || [];
    S.clientSer.push(c.sample);
    if (S.clientSer.length > 150) S.clientSer.shift();
    if (live()) mark('chart', 'sankey');
    mark('devices');
  });
  on('geo', (g) => { S.geo = g; if (live()) mark('map', 'countries'); });
  on('blocked', (b) => { S.blocked = b; mark('map', 'countries', 'kpis'); });
  on('health', (h) => { S.health = h; mark('health', 'conn'); });
  on('wg', (w) => { S.wg = w; mark('wg'); });
  on('devices', (d) => { S.devices = d; mark('devices'); });
  on('names', (n) => { S.names = n; mark('log', 'devices', 'chart', 'sankey'); });
  on('notify', () => { S.unread++; mark('bell'); });
  for (const [ev, fn] of Object.entries(EXTRA_EVENTS)) on(ev, fn);
}

async function boot() {
  loadMap().catch((e) => { $('#map').innerHTML = `<div class="status err">Map failed to load: ${esc(e.message)}</div>`; });
  try {
    const s = await api('/api/state');
    Object.assign(S, {
      fw: s.fw || [], alerts: s.alerts || [], kpi: s.kpi || {}, traffic: s.traffic || {}, talkers: s.talkers || [],
      clientSer: s.clientSer || [], geo: s.geo || [], blocked: s.blocked || {}, health: s.health || {}, wg: s.wg || [],
      devices: s.devices || [], names: s.names || {}, streams: s.streams || {}, lastData: Date.now(),
    });
    extraState(s);
  } catch (e) {
    $('#conn').className = 'pill bad'; $('#conn').textContent = 'Cannot reach fwdash backend';
  }
  try {
    const n = await api('/api/notify');
    const seen = +(localStorage.getItem('fwdash.seen') || 0);
    S.unread = (n.recent || []).filter((x) => x.ts > seen).length;
  } catch (e) { /* ignore */ }
  mark('health', 'wg', 'devices', 'bell', 'conn', ...EXTRA_PARTS);
  extraBoot();
  renderAll();
  connect();
  loadTops();
  setInterval(loadTops, 30000);
  setInterval(() => { if (live()) mark('note', 'pins'); }, 1000);
  setInterval(() => { if (live()) mark('chart'); }, 4000);
}
window.addEventListener('DOMContentLoaded', boot);
