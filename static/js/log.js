// The firewall log with its filters, the top-blocked lists and the CSV export.
// --------------- firewall log ---------------
import { $, esc, num, hms, PORTS } from './util.js';
import { S, NAME, R, mark, live, nameOf, isPriv, fwRows, rangeLabel } from './state.js';
import { openDrawer, closeBtn } from './ui.js';
import { openIP } from './ipinfo.js';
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
    return `<tr${fresh}><td class="muted">${hms(e.ts)}</td><td><span class="act ${esc(e.action)}">${esc(e.action.toUpperCase())}</span></td>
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

// --------------- CSV export ---------------
$('#exportBtn').addEventListener('click', () => {
  const r = live() ? '1h' : ['1h', '24h', '7d'].includes(S.range) ? S.range : '7d'; // detail is kept 7 days
  const filt = [S.act !== 'all' ? (S.act === 'block' ? 'blocked only' : 'passed only') : '', S.iface ? 'interface ' + S.iface : '', S.search ? '“' + S.search + '”' : ''].filter(Boolean).join(', ');
  openDrawer(`<div class="head"><h1>Export CSV</h1>${closeBtn}</div>
    <form id="xForm" class="form">
      <fieldset class="radios"><legend>What</legend>
        <label><input type="radio" name="kind" value="fw" checked> Firewall log${filt ? ` <span class="muted small">(uses the log filter: ${esc(filt)})</span>` : ''}</label>
        <label><input type="radio" name="kind" value="alerts"> Suricata alerts</label>
        <label><input type="radio" name="kind" value="clients"> Data use per device, per minute</label>
        <label><input type="radio" name="kind" value="peers"> Device → destination, per minute</label>
        <label><input type="radio" name="kind" value="traffic"> Interface traffic, per minute</label>
      </fieldset>
      <fieldset class="radios"><legend>Period</legend>
        ${['1h', '24h', '7d'].map((x) => `<label><input type="radio" name="range" value="${x}"${x === r ? ' checked' : ''}> ${{ '1h': 'Last hour', '24h': 'Last 24 hours', '7d': 'Last 7 days' }[x]}</label>`).join('')}
      </fieldset>
      <div class="actions"><button type="submit" class="btn" style="background:#0369a1;border-color:#0369a1">Download</button></div>
      <p class="muted small" style="margin:0">Times are in the firewall’s local time. Big ranges can take a few seconds.</p>
    </form>`);
  $('#xForm').onsubmit = (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const p = new URLSearchParams({ kind: fd.get('kind'), range: fd.get('range') });
    if (fd.get('kind') === 'fw') { if (S.act !== 'all') p.set('action', S.act); if (S.iface) p.set('iface', S.iface); if (S.search) p.set('q', S.search); }
    const a = document.createElement('a');
    a.href = '/api/export?' + p; a.download = ''; document.body.appendChild(a); a.click(); a.remove();
  };
});
