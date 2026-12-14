// The connection pill, the firewall health strip and the KPI tiles.
import { $, esc, num, fmtBps, fmtBytes } from './util.js';
import { S, R, live } from './state.js';
import { pinnedHigh } from './threats.js';
import { maxBtn } from './maxview.js';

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
    ${(h.gateways || []).filter((g) => !g.online).map((g) => `<span class="tag red">${esc(g.name)} down</span>`).join(' ')}
    <span class="stripmax">${maxBtn('overview', 'Overview')}</span>`;
};

// A small area graph of one WAN direction. Each graph has its own scale (upload
// is often a hundredth of download); the peak is in the tooltip.
const SPARK_W = 120, SPARK_H = 22, SPARK_PTS = 90;
function spark(samples, key, color, fmtPeak) {
  if (samples.length < 2) return '';
  // keep the peaks when there are more samples than points
  const step = Math.ceil(samples.length / SPARK_PTS);
  const v = [];
  for (let i = 0; i < samples.length; i += step) {
    let m = 0;
    for (let j = i; j < Math.min(i + step, samples.length); j++) m = Math.max(m, samples[j][key] || 0);
    v.push(m);
  }
  const max = Math.max(...v);
  if (v.length < 2) return '';
  const x = (i) => (i / (v.length - 1)) * SPARK_W;
  const y = (n) => SPARK_H - 1 - (max ? (n / max) * (SPARK_H - 2) : 0);
  const line = v.map((n, i) => `${x(i).toFixed(1)},${y(n).toFixed(1)}`).join(' ');
  return `<svg class="spark" viewBox="0 0 ${SPARK_W} ${SPARK_H}" preserveAspectRatio="none" aria-hidden="true"><title>peak ${esc(fmtPeak(max))}</title>`
    + `<polygon points="0,${SPARK_H} ${line} ${SPARK_W},${SPARK_H}" fill="${color}" fill-opacity=".18"/>`
    + `<polyline points="${line}" fill="none" stroke="${color}" stroke-width="1.5" vector-effect="non-scaling-stroke"/></svg>`;
}

// Download and upload each with its own unit ("524 Mbps" next to "953 kbps",
// never both under one unit) and a graph of the same samples.
const updown = (down, up, samples = [], fmtPeak = fmtBps) => {
  const part = (arrow, color, text, key) => {
    const [n, unit] = text.split(' ');
    return `<div class="ud" style="color:${color}"><span>${arrow} ${n} <span class="u">${unit}</span></span>${spark(samples, key, color, fmtPeak)}</div>`;
  };
  return part('↓', '#38bdf8', down, 'in') + part('↑', '#fb923c', up, 'out');
};

R.kpis = () => {
  const tile = (l, v, s, color, cls = '') => `<div class="kpi"><div class="l">${l}</div><div class="v${cls}"${color ? ` style="color:${color}"` : ''}>${v}</div><div class="s">${s}</div></div>`;
  const b = S.blocked || {};
  const bc = b.mode === 'allow' ? `<span style="font-size:20px">All except ${esc((b.countries || []).join(', '))}</span>` : (b.countries || []).length;
  const bs = b.mode ? `${b.mode === 'allow' ? 'allow-list' : 'block-list'} · <span title="OPNsense's counter for the GeoIP alias: it starts again when the alias is reloaded">${num(b.hits)} packets blocked since the list was loaded</span>` : 'no GeoIP block rule found';
  let html;
  if (live()) {
    const k = S.kpi || {};
    const vs = k.blockAvg ? `usual ≈ ${num(k.blockAvg)}/min` : 'last 60 s';
    html = tile('Blocks / min', num(k.blocksMin), vs, '#fb7185')
      + tile('Passes / min', num(k.passesMin), 'logged rules only')
      + tile('Threats · last hour', num(k.threats1h), `${num(k.high1h)} high · ${num(k.low1h)} low not counted${pinnedHigh() > k.high1h ? ` · ${num(pinnedHigh())} high in 24 h` : ''}`, '#fbbf24')
      + tile('Internet now', updown(fmtBps(k.wanIn), fmtBps(k.wanOut), S.traffic.WAN || []), 'now (6 s) · graph: last 15 min', '', ' two')
      + tile('Blocked countries', bc, bs);
  } else {
    const k = S.hist?.kpi || {};
    const w = S.hist?.traffic?.WAN || [];
    const tin = w.reduce((a, x) => a + x.in * S.hist.bucket / 8, 0), tout = w.reduce((a, x) => a + x.out * S.hist.bucket / 8, 0);
    html = tile('Blocks', num(k.blocks), 'in selected range', '#fb7185')
      + tile('Passes', num(k.passes), 'logged rules only')
      + tile('Threats', num(k.threats), `${num(k.high)} high severity`, '#fbbf24')
      + tile('Internet data', updown(fmtBytes(tin), fmtBytes(tout), w), 'total · graph: speed over the range', '', ' two')
      + tile('Blocked countries', bc, bs);
  }
  $('#kpis').innerHTML = html;
};
