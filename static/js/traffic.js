// Traffic per client, the flow diagram and the gateway quality chart.
// --------------- traffic per client chart ---------------
import { $, esc, PALETTE, OTHER, fmtBps, hms, niceMax, api } from './util.js';
import { S, R, mark, live, nameOf, rangeLabel } from './state.js';
function chartData() {
  const ser = live() ? S.clientSer : (S.hist?.clientSer || []);
  // on WAN only what went to or came from the internet; old samples without it use the total
  const net = S.chartIf === 'WAN';
  const val = (s) => (net && s[S.dir === 'down' ? 'netDown' : 'netUp']) || s[S.dir] || {};
  const ifIPs = S.chartIf && S.chartIf !== 'WAN' ? new Set(S.talkers.filter((t) => t.iface === S.chartIf).map((t) => t.ip)) : null;
  const tot = {};
  for (const s of ser) { const m = val(s); for (const ip in m) if (!ifIPs || ifIPs.has(ip)) tot[ip] = (tot[ip] || 0) + m[ip]; }
  const top = Object.keys(tot).filter((ip) => ip !== 'other').sort((a, b) => tot[b] - tot[a]).slice(0, 6);
  const series = [...top, 'other'];
  const rows = ser.map((s) => {
    const v = {};
    let other = 0;
    const m = val(s);
    for (const ip in m) {
      if (ifIPs && !ifIPs.has(ip)) continue;
      if (top.includes(ip)) v[ip] = m[ip]; else other += m[ip];
    }
    v.other = other;
    return { ts: s.ts, v };
  });
  // interface total line
  const tr = live() ? (S.traffic[S.chartIf] || []) : (S.hist?.traffic?.[S.chartIf] || []);
  const lineKey = S.chartIf === 'WAN' ? (S.dir === 'down' ? 'in' : 'out') : (S.dir === 'down' ? 'out' : 'in');
  const line = tr.map((x) => ({ ts: x.ts, v: x[lineKey] }));
  return { series, rows, line };
}
function colorOf(series, ip) { return ip === 'other' ? OTHER : PALETTE[series.indexOf(ip) % PALETTE.length]; }

// averages per step: the interface counters come every 2 s and the clients
// every ~7 s, so raw samples are needles; per step they show what was used
export function avgSteps(pts, step) {
  const m = new Map();
  for (const p of pts) {
    const k = Math.floor(p.ts / step);
    let b = m.get(k);
    if (!b) m.set(k, (b = { ts: k * step + step / 2, n: 0, v: {} }));
    b.n++;
    for (const key in p.v) b.v[key] = (b.v[key] || 0) + p.v[key];
  }
  return [...m.values()].sort((a, b) => a.ts - b.ts).map((b) => {
    for (const key in b.v) b.v[key] /= b.n;
    return { ts: b.ts, v: b.v };
  });
}
// the y axis: straight, or logarithmic (one band per factor 10) when the top
// is over 20x the usual total, so a burst and normal traffic both show
export function yScale(totals) {
  let top = 0;
  for (const v of totals) if (v > top) top = v;
  const pos = totals.filter((v) => v > 0).sort((a, b) => a - b);
  const mid = pos.length ? pos[Math.floor(pos.length / 2)] : 0;
  if (!(mid > 0 && top > 20 * mid)) {
    const max = niceMax(top * 1.05) || 1;
    return { log: false, Y: (v) => 200 - Math.min(v, max) / max * 200, ticks: [1, 0.75, 0.5, 0.25, 0].map((f) => [200 - f * 200, max * f]) };
  }
  const hi = Math.ceil(Math.log10(top * 1.05));
  const lo = Math.max(3, Math.min(hi - 3, Math.floor(Math.log10(mid)) - 1)); // at least 1 kbps, at least 3 bands
  const Y = (v) => (v <= 10 ** lo ? 200 : 200 - (Math.log10(v) - lo) / (hi - lo) * 200);
  const ticks = [];
  for (let e = hi; e >= lo; e--) ticks.push([Y(10 ** e), 10 ** e]);
  return { log: true, Y, ticks };
}
R.chart = () => {
  const { series, rows: raw, line: rawLine } = chartData();
  const spanRaw = Math.max(raw[raw.length - 1]?.ts ?? 0, rawLine[rawLine.length - 1]?.ts ?? 0) - Math.min(raw[0]?.ts ?? Infinity, rawLine[0]?.ts ?? Infinity);
  const step = Math.max(30e3, (spanRaw > 0 ? spanRaw : 0) / 90);
  const rows = avgSteps(raw, step);
  const line = avgSteps(rawLine.map((p) => ({ ts: p.ts, v: { t: p.v } })), step).map((p) => ({ ts: p.ts, v: p.v.t }));
  const el = $('#chart');
  $('#chartTitle').textContent = 'Traffic per client · ' + (live() ? 'last 15 min' : rangeLabel());
  if (rows.length < 2 && line.length < 2) { el.innerHTML = '<div class="empty">Collecting traffic samples… (top talkers update every ~7 s)</div>'; $('#chartLegend').innerHTML = ''; return; }
  const t0 = Math.min(rows[0]?.ts ?? Infinity, line[0]?.ts ?? Infinity);
  const t1 = Math.max(rows[rows.length - 1]?.ts ?? 0, line[line.length - 1]?.ts ?? 0);
  const span = Math.max(1, t1 - t0);
  const sc = yScale(rows.map((r) => series.reduce((a, k) => a + (r.v[k] || 0), 0)).concat(line.map((p) => p.v)));
  const X = (ts) => ((ts - t0) / span * 800).toFixed(1);
  const Y = (v) => sc.Y(v).toFixed(1);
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

  const xl = [0, 1 / 3, 2 / 3, 1].map((f) => (span > 20 * 864e5 ? new Date(t0 + span * f).toLocaleDateString([], { day: 'numeric', month: 'short' }) : new Date(t0 + span * f).toLocaleTimeString([], { hour: '2-digit', hourCycle: 'h23', minute: '2-digit', ...(span > 864e5 ? { day: 'numeric', month: 'short' } : {}) })));
  // labels sit at their gridline: 214 px of plot for 200 units
  el.innerHTML = `<div class="yax${sc.log ? ' log' : ''}" title="${sc.log ? 'Logarithmic scale: each band is 10 times the one below, so short bursts and normal traffic both show' : ''}">${sc.ticks.map(([y, v]) => `<span style="top:${(y * 214 / 200).toFixed(1)}px">${fmtBps(v)}</span>`).join('')}${sc.log ? '<em>log scale</em>' : ''}</div>
    <div class="plot"><svg viewBox="0 0 800 200" preserveAspectRatio="none" role="img" aria-label="Stacked chart of traffic per client">
      <g stroke="#1f2937" stroke-width="1">${sc.ticks.map(([y]) => `<line x1="0" y1="${y.toFixed(1)}" x2="800" y2="${y.toFixed(1)}" vector-effect="non-scaling-stroke"></line>`).join('')}</g>
      ${paths}${lineD}<line id="cursor" x1="0" y1="0" x2="0" y2="200" stroke="#e5e7eb" stroke-dasharray="3 3" vector-effect="non-scaling-stroke" visibility="hidden"></line></svg>
      <div class="xax">${xl.map((t) => `<span>${t}</span>`).join('')}</div><div class="hover" id="chartHover" hidden></div></div>`;
  const last = raw[raw.length - 1]?.v || {};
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
// --------------- hide firewall traffic in the flow diagram ---------------
$('#hideFw').addEventListener('change', (e) => {
  S.hideFw = e.target.checked;
  localStorage.setItem('fwdash.hideFw', S.hideFw ? '1' : '0');
  mark('sankey');
});

// --------------- gateway history ---------------
export async function loadGW() {
  try { S.gw = await api('/api/gw?range=' + S.gwRange); mark('gw'); } catch (e) { $('#gwChart').innerHTML = `<div class="status err">${esc(e.message)}</div>`; }
}
$('#gwRange').addEventListener('click', (e) => {
  const b = e.target.closest('button'); if (!b) return;
  S.gwRange = b.dataset.r;
  $('#gwRange').querySelectorAll('button').forEach((x) => x.classList.toggle('on', x === b));
  loadGW();
});
$('#gwSel').addEventListener('change', (e) => { S.gwName = e.target.value; mark('gw'); });
R.gw = () => {
  const g = S.gw;
  const el = $('#gwChart');
  if (!g) { el.innerHTML = '<div class="empty">Loading…</div>'; return; }
  const names = Object.keys(g.series).filter((n) => g.series[n].some((p) => p.delay != null)).sort((a, b) => (/wan/i.test(b) - /wan/i.test(a)) || a.localeCompare(b));
  const opts = names.map((n) => `<option value="${esc(n)}"${n === S.gwName ? ' selected' : ''}>${esc(n)}</option>`).join('');
  const sel = $('#gwSel');
  if (sel.dataset.sig !== opts) { sel.innerHTML = opts; sel.dataset.sig = opts; }
  if (!names.includes(S.gwName)) S.gwName = names[0] || '';
  sel.value = S.gwName;
  const pts = g.series[S.gwName] || [];
  if (pts.length < 2) { el.innerHTML = '<div class="empty">Collecting data… the first points appear after a few minutes.</div>'; $('#gwSum').innerHTML = ''; return; }
  const W = Math.max(600, el.clientWidth || 800), H = 220, L = 52, Rr = 44, T = 10, B = 24;
  const t1 = Date.now();
  // start the axis where data begins, so a fresh install is not squashed into the right edge
  const t0 = Math.max(g.from, Math.min(pts[0].ts, t1 - 15 * 60e3));
  const x = (t) => L + (t - t0) / (t1 - t0) * (W - L - Rr);
  const delays = pts.map((p) => p.delay).filter((v) => v != null);
  const dMax = niceMax(Math.max(5, ...delays) * 1.15);
  const yD = (v) => T + (1 - v / dMax) * (H - T - B);
  const yL = (v) => T + (1 - Math.min(v, 100) / 100) * (H - T - B);
  let line = '', path = '';
  const bw = Math.max(1.5, (W - L - Rr) * (g.bucket * 1000) / (t1 - t0));
  let lossBars = '', downBars = '';
  for (const p of pts) {
    if (p.down > 0) downBars += `<rect x="${x(p.ts).toFixed(1)}" y="${T}" width="${bw.toFixed(1)}" height="${H - T - B}" fill="#f43f5e" opacity=".18"><title>${esc(new Date(p.ts).toLocaleString([], { hourCycle: 'h23' }))}: gateway down</title></rect>`;
    if (p.loss > 0.05) lossBars += `<rect x="${x(p.ts).toFixed(1)}" y="${yL(p.loss).toFixed(1)}" width="${bw.toFixed(1)}" height="${(H - B - yL(p.loss)).toFixed(1)}" fill="#fb7185" opacity=".75"><title>${esc(new Date(p.ts).toLocaleString([], { hourCycle: 'h23' }))}: ${p.loss.toFixed(1)}% loss</title></rect>`;
    if (p.delay == null) { line += path ? `<path d="${path}" fill="none" stroke="#38bdf8" stroke-width="1.6"/>` : ''; path = ''; continue; }
    path += `${path ? 'L' : 'M'}${(x(p.ts) + bw / 2).toFixed(1)},${yD(p.delay).toFixed(1)}`;
  }
  if (path) line += `<path d="${path}" fill="none" stroke="#38bdf8" stroke-width="1.6"/>`;
  let axes = '';
  for (let i = 0; i <= 4; i++) {
    const v = dMax * i / 4, y = yD(v);
    axes += `<line x1="${L}" x2="${W - Rr}" y1="${y}" y2="${y}" stroke="#1e293b"/><text x="${L - 6}" y="${y + 4}" text-anchor="end" fill="#64748b" font-size="11">${v.toFixed(v < 10 ? 1 : 0)} ms</text>`;
    axes += `<text x="${W - Rr + 6}" y="${y + 4}" fill="#9f5868" font-size="11">${25 * i}%</text>`;
  }
  const fmtT = (t) => S.gwRange === '7d' ? new Date(t).toLocaleDateString([], { weekday: 'short', day: 'numeric' }) : new Date(t).toLocaleTimeString([], { hour: '2-digit', hourCycle: 'h23', minute: '2-digit' });
  for (let i = 0; i <= 4; i++) { const t = t0 + (t1 - t0) * i / 4; axes += `<text x="${x(t)}" y="${H - 6}" text-anchor="${i === 0 ? 'start' : i === 4 ? 'end' : 'middle'}" fill="#64748b" font-size="11">${fmtT(t)}</text>`; }
  el.innerHTML = `<svg width="${W}" height="${H}" viewBox="0 0 ${W} ${H}" role="img" aria-label="Latency and packet loss for ${esc(S.gwName)}">${axes}${downBars}${lossBars}${line}</svg>`;
  const sorted = delays.slice().sort((a, b) => a - b);
  const pct = (q) => sorted[Math.min(sorted.length - 1, Math.floor(q * sorted.length))];
  const lossAvg = pts.reduce((a, p) => a + (p.loss || 0), 0) / pts.length;
  const downMin = pts.filter((p) => p.down > 0).length * g.bucket / 60;
  $('#gwSum').innerHTML = `<span class="chip"><i class="sw" style="background:#38bdf8;height:3px"></i>Latency · median ${pct(0.5).toFixed(1)} ms · 95% ${pct(0.95).toFixed(1)} ms</span>
    <span class="chip"><i class="sw" style="background:#fb7185"></i>Packet loss · average ${lossAvg.toFixed(2)}%</span>
    <span class="chip"><i class="sw" style="background:#f43f5e;opacity:.4"></i>Down · ${downMin ? '~' + Math.round(downMin) + ' min' : 'never'}</span>`;
};

// redraw what depends on the page width
let resizeT;
window.addEventListener('resize', () => { clearTimeout(resizeT); resizeT = setTimeout(() => mark('sankey', 'chart', 'gw', 'pins'), 200); });
