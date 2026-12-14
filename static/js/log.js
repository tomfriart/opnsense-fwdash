// The firewall log with its filters and the top-blocked lists.
// --------------- firewall log ---------------
import { $, esc, num, hms, PORTS } from './util.js';
import { S, NAME, R, mark, live, nameOf, isPriv, fwRows, rangeLabel } from './state.js';
import { maxBtn } from './maxview.js';
import { openIP } from './ipinfo.js';
// a pass from or to one of OPNsense's own addresses: fwdash reading the API,
// the firewall's own outbound traffic. Blocks always show.
const ownPass = (e) => e.action === 'pass' && (S.fwIPs.includes(e.src) || S.fwIPs.includes(e.dst));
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
  const all = (fwRows() || []).filter(matchFw);
  const rows = S.hideOwn ? all.filter((e) => !ownPass(e)) : all;
  const hidden = all.length - rows.length;
  const show = rows.slice(-300).reverse();
  $('#logBody').innerHTML = show.length ? show.map((e) => {
    const srcCC = e.srcCC || (!isPriv(e.src) && e.cc !== 'LAN' ? e.cc : '');
    const fresh = live() && !S.paused && S.freshKeys.has(e.ts + e.src + e.sport) ? ' class="fresh"' : '';
    return `<tr${fresh}><td class="muted">${hms(e.ts)}</td><td><span class="act ${esc(e.action)}">${esc(e.action.toUpperCase())}</span></td>
      <td>${esc(e.iface)}</td><td class="muted">${esc(e.dir)}</td><td>${esc(e.proto)}</td>
      <td>${ipCell(e.src, e.sport, srcCC)}</td><td>${ipCell(e.dst, e.dport, '')}</td><td class="rule" title="${esc(e.rule)}">${esc(e.rule)}</td></tr>`;
  }).join('') : `<tr><td colspan="8" class="empty">${hidden ? `Only OPNsense's own passes match (${num(hidden)}). Untick “Hide OPNsense's own passes” to see them.` : (fwRows() || []).length ? 'No entries match the filters.' : 'Waiting for firewall log entries… (only rules with “Log” ticked appear)'}</td></tr>`;
  S.freshKeys.clear();
  let foot;
  if (!live()) foot = `History · ${rangeLabel()} · latest ${num((S.hist?.fw || []).length)} entries in range`;
  else if (S.paused) foot = `Paused · ${num(S.newWhilePaused)} new entries waiting`;
  else foot = `Live · ${num(rows.length)} of ${num(S.fw.length)} kept in memory match`;
  $('#logFoot').textContent = foot + (hidden ? ` · ${num(hidden)} of OPNsense's own passes hidden` : '') + ' · click an IP for details';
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
$('#hideOwn').checked = S.hideOwn;
$('#hideOwn').addEventListener('change', (e) => {
  S.hideOwn = e.target.checked;
  localStorage.setItem('fwdash.hideOwn', S.hideOwn ? '1' : '0');
  mark('log');
});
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
  $('#tops').innerHTML = lists.map(([title, items, lab, sub], li) => {
    const max = items[0]?.n || 1;
    return `<div class="card"><div class="head"><h2>${title} · ${span}</h2>${li === 0 ? maxBtn('tops', 'Top blocked') : ''}</div><div class="bars">${items.length ? items.map((i) => `
      <div class="tl"><div style="min-width:0"><div class="lab">${lab(i)}<span class="sub">${sub(i)}</span></div>
      <div class="t"><i style="width:${(i.n / max * 100).toFixed(1)}%"></i></div></div><span class="n">${num(i.n)}</span></div>`).join('')
      : '<div class="empty">No blocks recorded yet.</div>'}</div></div>`;
  }).join('');
};
