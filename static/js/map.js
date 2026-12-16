// The world map: country colours, blocked countries, live pins, history dots,
// the tooltip, zoom, the GeoIP box for a selected country, and the country lists.
import { $, esc, num, fmtBps, fmtBytes, post } from './util.js';
import { S, ISO, NAME, MAP, R, mark, live, blockedCC, geoRulesFor, geoRows, rangeLabel } from './state.js';
import { showTip, hideTip, msg, confirmBox } from './ui.js';

// --------------- world map ---------------
export async function loadMap() {
  const [topo, iso] = await Promise.all([fetch('geo/countries-50m.json').then((r) => r.json()), fetch('geo/iso.json').then((r) => r.json())]);
  Object.assign(ISO, iso);
  for (const k in iso) NAME[iso[k][0]] = iso[k][1];
  const [sx, sy] = topo.transform.scale, [tx, ty] = topo.transform.translate;
  const arcs = topo.arcs.map((a) => { let x = 0, y = 0; return a.map(([dx, dy]) => { x += dx; y += dy; return [x * sx + tx, y * sy + ty]; }); });
  const W = 1000, H = 470;
  const P = ([lon, lat]) => [(lon + 180) / 360 * W, (84 - lat) / 142 * H];
  let svg = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="World map of traffic and blocked countries"><defs><pattern id="hatch" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><rect width="2.2" height="6" fill="#f43f5e"></rect></pattern></defs><g id="mapC">`;
  let hatch = '<g id="mapH">';
  const shapes = {};
  for (const g of topo.objects.countries.geometries) {
    if (g.id === '010') continue; // Antarctica
    const cc = (iso[g.id] || [])[0];
    if (!cc) continue;
    const polys = g.type === 'Polygon' ? [g.arcs] : g.type === 'MultiPolygon' ? g.arcs : [];
    // a country can come as several shapes (Australia and its island
    // territories): they become one path, centred on the largest part
    const sh = shapes[cc] || (shapes[cc] = { d: '', best: null, bestA: -1 });
    let { d, best, bestA } = sh;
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
    Object.assign(sh, { d, best, bestA });
  }
  for (const [cc, { d, best }] of Object.entries(shapes)) {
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
  initMapZoom(W, H);
  MAP.ready = true;
  mark('map', 'countries');
}

R.map = () => {
  paintMap();
  geoBox();
};
function paintMap() {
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
}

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
    ${geoRulesFor(cc).map((r) => `<div class="muted small"><span style="color:${r.action === 'pass' ? '#5eead4' : '#fda4af'}">${esc(r.text)}</span> · ${esc(r.desc || '(no description)')} <span class="muted">(${esc(r.iface)})</span></div>`).join('')}${(S.blocked?.exceptions || []).filter((e) => e.cc === cc).map((e) => `<div class="small"><span style="color:#fbbf24">allowed anyway:</span> <span class="mono">${esc(e.ip)}</span> · ${esc(e.rule || '(no description)')}${e.ports ? ' · port ' + esc(e.ports) : ''}${e.alias ? ` <span class="muted">(alias ${esc(e.alias)})</span>` : ''}</div>`).join('')}${ips}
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
  const loc = ZOOM.k >= ZOOM_PTS && S.mapPts?.range === S.range;
  const key = [S.range, W, H, [ZOOM.x, ZOOM.y, ZOOM.k].join(), loc ? 'loc' + S.mapPts.t : rows.map((g) => g.cc + g.blocks).join()].join('|');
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
  const loc = ZOOM.k >= ZOOM_PTS;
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


// --------------- GeoIP allow/block for the selected country (overlay on the map) ---------------
let geoKey = '';
function geoBox() {
  const cc = S.cc, bl = S.blocked || {};
  const usable = cc && bl.mode && (bl.aliases || []).length === 1;
  const blocked = usable && blockedCC(cc);
  const key = usable ? `${cc}|${blocked}|${(bl.countries || []).length}` : '';
  if (key === geoKey) return; // only rebuild when the selection or its status changes, so a open confirmation survives live updates
  geoKey = key;
  $('#geoEdit')?.remove();
  if (!usable) return;
  const lastAllowed = bl.mode === 'allow' && !blocked && (bl.countries || []).length <= 1;
  const name = NAME[cc] || cc;
  $('#map').insertAdjacentHTML('beforeend', `<div class="geoedit geofloat" id="geoEdit" role="region" aria-label="GeoIP for ${esc(name)}">
    <div style="display:flex;gap:8px;align-items:center"><b>${esc(name)}</b><span class="tag ${blocked ? 'red' : 'grn'}">${blocked ? 'blocked' : 'allowed'}</span>
      <button type="button" class="iconbtn" id="geoClose" aria-label="Deselect country" style="margin-left:auto;width:28px;height:28px">×</button></div>
    <div class="small muted" style="margin:4px 0 8px">Inbound traffic from here is ${blocked ? 'blocked' : 'allowed'} by your GeoIP rule.</div>
    ${lastAllowed ? '<div class="muted small">This is the only allowed country, so it cannot be removed.</div>' : `<button type="button" class="btn${blocked ? '' : ' danger'}" id="geoBtn">${blocked ? 'Allow' : 'Block'} ${esc(name)}</button>`}<div id="geoMsg"></div></div>`);
  $('#geoClose').onclick = () => { S.cc = ''; mark('log', 'ccChip', 'map'); };
  const btn = $('#geoBtn');
  if (btn) btn.onclick = async () => {
    const ok = await confirmBox($('#geoEdit'), `${blocked ? 'Allow' : 'Block'} inbound traffic from ${name}?`,
      `This ${bl.mode === 'allow' ? (blocked ? 'adds' : 'removes') : (blocked ? 'removes' : 'adds')} <span class="mono">${esc(cc)}</span> ${bl.mode === 'allow' ? (blocked ? 'to' : 'from') : (blocked ? 'from' : 'to')} the alias <span class="mono">${esc(bl.aliases[0])}</span> on OPNsense and applies it. It affects every rule that uses this alias${bl.rules?.length ? ': ' + esc(bl.rules.join(', ')) : ''}.`,
      blocked ? 'Allow' : 'Block', !blocked);
    if (!ok) return;
    btn.disabled = true;
    try { await post('/api/geoip', { cc, block: !blocked }); msg($('#geoMsg'), true, 'Saved and applied. The map updates in a moment.'); }
    catch (err) { btn.disabled = false; msg($('#geoMsg'), false, err.message); }
  };
}

R.countries = () => {
  const rows = geoRows();
  const tops = rows.filter((g) => g.bytes > 0).sort((a, b) => b.bytes - a.bytes).slice(0, 8);
  const max = tops[0]?.bytes || 1;
  const b = S.blocked || {};
  const partial = (b.geoRules || []).filter((r) => !r.full);
  const exc = b.exceptions || [];
  const excHtml = exc.length ? `<div class="muted small" style="margin:8px 0 6px">Exceptions: allowed from a blocked country by a rule above the GeoIP block</div>
      <div class="cchips" style="margin-bottom:10px">${exc.map((e) => `<button type="button" class="cchip exc" data-cc="${esc(e.cc)}" title="${esc(NAME[e.cc] || e.cc)} · allowed by “${esc(e.rule || '(no description)')}”${e.ports ? ' · port ' + esc(e.ports) : ''}"><span class="mono">${esc(e.cc)}</span><span class="mono">${esc(e.ip)}</span></button>`).join('')}</div>` : '';
  const blk = rows.filter((g) => g.blocks > 0).sort((a, c) => c.blocks - a.blocks).slice(0, 12);
  let blockedHtml;
  if (b.mode === 'allow') {
    blockedHtml = `<p class="small" style="margin:0 0 8px">Allow-list: inbound traffic on WAN is only allowed from
      ${(b.countries || []).map((c) => `<span class="cchip allow" data-cc="${esc(c)}"><span class="mono">${esc(c)}</span>${esc(NAME[c] || '')}</span>`).join(' ')}.
      Every other country is blocked.</p>`;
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
      ${blockedHtml}${excHtml}${b.mode === 'allow' ? '<div class="muted small" style="margin-bottom:6px">Most blocked countries</div>' : ''}<div class="cchips">${chips || '<span class="muted small">No blocks from other countries yet.</span>'}</div>
      ${b.rules?.length ? `<p class="muted small" style="margin:10px 0 0">From alias${(b.aliases || []).length > 1 ? 'es' : ''} <span class="mono">${esc((b.aliases || []).join(', '))}</span>, used by rule${b.rules.length > 1 ? 's' : ''} “${esc(b.rules.join('”, “'))}”. Refreshed every 5 min.</p>` : ''}
      ${partial.length ? `<h2 style="font-size:13px;margin:12px 0 6px">Other GeoIP rules</h2>${partial.map((r) => `<div class="small" style="margin-bottom:4px"><span style="color:${r.action === 'pass' ? '#5eead4' : '#fda4af'}">${esc(r.action)}</span>${r.side === 'destination' ? ' to' : ' from'} ${r.inverted ? 'all except ' : ''}<span class="mono">${esc(r.countries.join(', '))}</span>${r.ports ? ' · port ' + esc(r.ports) : ''} · ${esc(r.desc || '(no description)')} <span class="muted">(${esc(r.iface)})</span></div>`).join('')}<p class="muted small" style="margin:4px 0 0">These limit some ports or directions only, so the map does not hatch them. Hover a country to see every rule for it.</p>` : ''}
    </div>`;
};
$('#countries').addEventListener('click', (e) => {
  const c = e.target.closest('[data-cc]');
  if (c) { S.cc = S.cc === c.dataset.cc ? '' : c.dataset.cc; mark('log', 'ccChip', 'map'); }
});

// --------------- map zoom: Ctrl+wheel / pinch, drag to pan, buttons ---------------
const ZOOM = { W: 1000, H: 470, x: 0, y: 0, k: 1, max: 30 };
// pin positions are stored as % of the full map; convert to % of the current view
function mapPos([px, py]) {
  const sx = px / 100 * ZOOM.W, sy = py / 100 * ZOOM.H;
  const vw = ZOOM.W / ZOOM.k, vh = ZOOM.H / ZOOM.k;
  const x = (sx - ZOOM.x) / vw * 100, y = (sy - ZOOM.y) / vh * 100;
  return x < 0 || x > 100 || y < 0 || y > 100 ? null : [x, y];
}
function applyZoom() {
  const vw = ZOOM.W / ZOOM.k, vh = ZOOM.H / ZOOM.k;
  ZOOM.x = Math.min(Math.max(0, ZOOM.x), ZOOM.W - vw);
  ZOOM.y = Math.min(Math.max(0, ZOOM.y), ZOOM.H - vh);
  const svg = $('#map svg');
  svg.setAttribute('viewBox', `${ZOOM.x.toFixed(2)} ${ZOOM.y.toFixed(2)} ${vw.toFixed(2)} ${vh.toFixed(2)}`);
  // keep the hatch stripes the same size on screen
  svg.querySelector('#hatch').setAttribute('patternTransform', `rotate(45) scale(${(1 / ZOOM.k).toFixed(4)})`);
  $('#map').classList.toggle('zoomed', ZOOM.k > 1.001);
  $('#zoomLevel').textContent = ZOOM.k > 1.001 ? ZOOM.k.toFixed(ZOOM.k < 10 ? 1 : 0) + '×' : '';
  $('#zoomIn').disabled = ZOOM.k >= ZOOM.max - 0.001;
  $('#zoomOut').disabled = $('#zoomReset').disabled = ZOOM.k <= 1.001;
  R.pins();
}
// zoom by factor f keeping the map point under (fx, fy) (fractions of the box) still
function zoomAt(f, fx = 0.5, fy = 0.5) {
  const k = Math.min(ZOOM.max, Math.max(1, ZOOM.k * f));
  if (k === ZOOM.k) return;
  const vw = ZOOM.W / ZOOM.k, vh = ZOOM.H / ZOOM.k;
  const mx = ZOOM.x + fx * vw, my = ZOOM.y + fy * vh;
  ZOOM.k = k;
  ZOOM.x = mx - fx * ZOOM.W / k;
  ZOOM.y = my - fy * ZOOM.H / k;
  applyZoom();
}
function initMapZoom(W, H) {
  Object.assign(ZOOM, { W, H, x: 0, y: 0, k: 1 });
  const el = $('#map');
  el.insertAdjacentHTML('beforeend', `<div class="zoomctl" role="group" aria-label="Map zoom">
      <button type="button" id="zoomIn" aria-label="Zoom in" title="Zoom in">+</button>
      <button type="button" id="zoomOut" aria-label="Zoom out" title="Zoom out">−</button>
      <button type="button" id="zoomReset" aria-label="Restore full map" title="Restore full map"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 9V4h5M20 9V4h-5M4 15v5h5M20 15v5h-5"/></svg></button>
    </div><span id="zoomLevel" class="zoomlvl"></span><div id="zoomHint" class="zoomhint" hidden>Hold Ctrl and scroll to zoom</div>`);
  $('#zoomIn').onclick = () => zoomAt(1.6);
  $('#zoomOut').onclick = () => zoomAt(1 / 1.6);
  $('#zoomReset').onclick = () => { ZOOM.k = 1; ZOOM.x = ZOOM.y = 0; applyZoom(); };
  const box = () => el.querySelector('svg').getBoundingClientRect();

  let hintT;
  el.addEventListener('wheel', (e) => {
    if (!e.ctrlKey && !e.metaKey) { // normal scrolling keeps scrolling the page
      $('#zoomHint').hidden = false; clearTimeout(hintT); hintT = setTimeout(() => { $('#zoomHint').hidden = true; }, 1200);
      return;
    }
    e.preventDefault();
    const b = box();
    zoomAt(Math.exp(-e.deltaY * (e.deltaMode === 1 ? 0.05 : 0.0025)), (e.clientX - b.left) / b.width, (e.clientY - b.top) / b.height);
  }, { passive: false });

  // drag to pan (when zoomed), two-finger pinch on touch screens
  const ptrs = new Map();
  let drag = null, moved = false, pinch = null;
  el.addEventListener('pointerdown', (e) => {
    if (e.target.closest('.zoomctl')) return;
    ptrs.set(e.pointerId, { x: e.clientX, y: e.clientY });
    moved = false;
    if (ptrs.size === 2) {
      const [a, c] = [...ptrs.values()];
      pinch = { d: Math.hypot(a.x - c.x, a.y - c.y), k: ZOOM.k };
      drag = null;
    } else if (ZOOM.k > 1.001) {
      drag = { x: e.clientX, y: e.clientY, vx: ZOOM.x, vy: ZOOM.y };
    }
  });
  el.addEventListener('pointermove', (e) => {
    if (!ptrs.has(e.pointerId)) return;
    ptrs.set(e.pointerId, { x: e.clientX, y: e.clientY });
    const b = box();
    if (pinch && ptrs.size === 2) {
      const [a, c] = [...ptrs.values()];
      const d = Math.hypot(a.x - c.x, a.y - c.y);
      zoomAt(pinch.k * d / pinch.d / ZOOM.k, ((a.x + c.x) / 2 - b.left) / b.width, ((a.y + c.y) / 2 - b.top) / b.height);
      moved = true;
      return;
    }
    if (!drag) return;
    const dx = e.clientX - drag.x, dy = e.clientY - drag.y;
    if (!moved && Math.hypot(dx, dy) < 4) return;
    if (!moved) { el.setPointerCapture(e.pointerId); hideTip(); }
    moved = true;
    ZOOM.x = drag.vx - dx / b.width * ZOOM.W / ZOOM.k;
    ZOOM.y = drag.vy - dy / b.height * ZOOM.H / ZOOM.k;
    applyZoom();
  });
  const end = (e) => {
    ptrs.delete(e.pointerId);
    if (ptrs.size < 2) pinch = null;
    if (!ptrs.size) drag = null;
  };
  el.addEventListener('pointerup', end);
  el.addEventListener('pointercancel', end);
  // a drag must not also count as a click on a country
  el.addEventListener('click', (e) => { if (moved) { e.stopPropagation(); moved = false; } }, true);
  // keyboard: + / - / 0 while the map has focus
  el.tabIndex = 0;
  el.addEventListener('keydown', (e) => {
    if (e.key === '+' || e.key === '=') { zoomAt(1.6); e.preventDefault(); }
    else if (e.key === '-') { zoomAt(1 / 1.6); e.preventDefault(); }
    else if (e.key === '0') { $('#zoomReset').click(); e.preventDefault(); }
  });
  applyZoom();
}
