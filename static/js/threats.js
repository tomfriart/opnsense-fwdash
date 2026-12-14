// Suricata threats: high alerts pinned for 24 h, the list and exact counts
// from the server, and muted signatures.
import { $, esc, num, hms, api, post } from './util.js';
import { S, R, mark, live, nameOf, rangeLabel } from './state.js';
import { openDrawer, closeBtn } from './ui.js';
export const pinnedHigh = () => (S.pinned || []).filter((p) => !p.hidden && !S.muted[p.sid]).length;
export async function loadPinned() {
  try { const r = await fetch('/api/alerts/high'); if (r.ok) S.pinned = await r.json(); } catch (e) { /* keep the last list */ }
  mark('threats', 'kpis');
}
const alertKey = (a) => `${a.ts}|${a.sid}|${a.src}|${a.sport || 0}`;
const SEV = { High: 3, Med: 2, Low: 1 };
const muteBtn = (a) => `<button type="button" class="mute" data-mute="${esc(a.sid)}" data-sig="${esc(a.sig)}" title="Hide this signature everywhere (it is still recorded)">Mute</button>`;
const ipBtn = (ip, port) => `<button type="button" class="ipl" data-ip="${esc(ip)}">${esc(ip)}</button>${port ? ':' + port : ''}${nameOf(ip) ? ' <span class="nm">' + esc(nameOf(ip)) + '</span>' : ''}`;
// the source: the real sender behind our own proxy, with the way it came in (a group shows no port: it varies)
const fromHTML = (a, port = true) => (a.real ? `${ipBtn(a.real)} <span class="nm">via ${esc(a.via || a.src)}</span>` : ipBtn(a.src, port && a.sport));
const toHTML = (a) => ipBtn(a.dst, a.dport);
const ccHTML = (a) => (a.cc && a.cc !== 'LAN' ? esc(a.cc) + ' ' : '');
function threatRow(a, pin) {
  const btn = pin
    ? `<button type="button" class="mute" data-hide="${esc(pin.id)}" data-on="${pin.hidden ? 0 : 1}" title="${pin.hidden ? 'Show it in the pinned list again' : 'Hide this alert (it is still recorded)'}">${pin.hidden ? 'Unhide' : 'Hide'}</button>`
    : muteBtn(a);
  const when = pin ? new Date(a.ts).toLocaleString([], { weekday: 'short', hour: '2-digit', hourCycle: 'h23', minute: '2-digit' }) : hms(a.ts);
  return `<div class="th${pin ? ' pinned' : ''}${pin && pin.hidden ? ' hid' : ''}"><span class="sev ${esc(a.sev)}">${esc(a.sev)}</span><div style="min-width:0;flex:1">
      ${btn}
      <div class="sig" title="${esc(a.sig)}">${esc(a.sig)}</div>
      <div class="meta">${when} · ${ccHTML(a)}${fromHTML(a)} → ${toHTML(a)} · ${esc(a.action)}</div></div></div>`;
}
// one group per sender (newest first): its count, its most severe alert, and its signatures
function bySender(list) {
  const m = new Map();
  for (const a of list) {
    const k = a.real || a.src;
    let g = m.get(k);
    if (!g) m.set(k, (g = { key: k, n: 0, last: a, top: a, sigs: new Map(), dsts: new Set() }));
    g.n++;
    g.dsts.add(a.dst);
    if ((SEV[a.sev] || 0) > (SEV[g.top.sev] || 0)) g.top = a;
    const s = g.sigs.get(a.sid);
    if (s) s.n++; else g.sigs.set(a.sid, { a, n: 1 });
  }
  return [...m.values()];
}
function groupRow(g) {
  if (g.n === 1) return threatRow(g.top);
  const a = g.top, sigs = [...g.sigs.values()], open = S.openSenders.has(g.key);
  const btn = sigs.length === 1 ? muteBtn(a)
    : `<button type="button" class="mute grpbtn" data-grp="${esc(g.key)}" aria-expanded="${open}">${open ? 'Less' : 'Details'}</button>`;
  const list = open ? `<div class="sigs">${sigs.map((s) => `<div class="sigrow"><span class="sev ${esc(s.a.sev)}">${esc(s.a.sev)}</span><span class="n">${num(s.n)}×</span><span class="sig" title="${esc(s.a.sig)}">${esc(s.a.sig)}</span>${muteBtn(s.a)}</div>`).join('')}</div>` : '';
  return `<div class="th grp"><span class="sev ${esc(a.sev)}">${esc(a.sev)}</span><div style="min-width:0;flex:1">
      ${btn}
      <div class="sig" title="${esc(a.sig)}">${esc(a.sig)}</div>
      <div class="meta"><b>${num(g.n)} alerts</b>${sigs.length > 1 ? ` · ${sigs.length} signatures` : ''} · last ${hms(g.last.ts)} · ${ccHTML(a)}${fromHTML(a, false)} → ${g.dsts.size > 1 ? `${g.dsts.size} addresses` : toHTML(a)} · ${esc(a.action)}</div>${list}</div></div>`;
}
// only low alerts: their signatures with counts, so the panel still says what Suricata saw
function lowSummary(all) {
  const m = new Map();
  for (const a of all) { const g = m.get(a.sid); if (g) g.n++; else m.set(a.sid, { a, n: 1, src: new Set() }); m.get(a.sid).src.add(a.real || a.src); }
  const top = [...m.values()].sort((x, y) => y.n - x.n);
  return `<div class="lowsum"><div class="muted small">Nothing high or medium. Low-severity alerts, most frequent first:</div>
    ${top.slice(0, 6).map((g) => `<div class="sigrow"><span class="sev Low">Low</span><span class="n">${num(g.n)}×</span><span class="sig" title="${esc(g.a.sig)}">${esc(g.a.sig)}</span><span class="muted small">${g.src.size > 1 ? num(g.src.size) + ' senders' : esc(g.a.real || g.a.src)}</span></div>`).join('')}
    ${top.length > 6 ? `<div class="muted small">and ${num(top.length - 6)} more signatures</div>` : ''}
    <button type="button" class="linkbtn small" id="showLowBtn">Show each low alert</button></div>`;
}
R.threats = () => {
  const pins = S.pinned.filter((p) => !S.muted[p.sid]);
  const hiddenN = pins.filter((p) => p.hidden).length;
  const shownPins = pins.filter((p) => S.showHidden || !p.hidden);
  const pinKeys = new Set(pins.map(alertKey));
  const all = alertRows().filter((a) => !S.muted[a.sid]);
  const rest = all.filter((a) => !pinKeys.has(alertKey(a)));
  const list = bySender(rest.filter((a) => S.showLow || a.sev !== 'Low').reverse()).slice(0, 60);
  const c = threatCounts();
  const mutedN = Object.keys(S.muted).length;
  $('#threatSum').textContent = `${live() ? 'Last hour' : rangeLabel()[0].toUpperCase() + rangeLabel().slice(1)}: ${num(c.High)} high · ${num(c.Med)} medium · ${num(c.Low)} low ${S.showLow ? 'shown' : 'hidden'}`;
  $('#mutedLink').hidden = !mutedN; $('#mutedLink').textContent = `${mutedN} muted signature${mutedN > 1 ? 's' : ''}`;
  $('#showHiddenL').hidden = !hiddenN && !S.showHidden;
  $('#showHiddenN').textContent = hiddenN;
  const pinHTML = shownPins.length ? `<div class="pinhead small">High severity · last 24 h</div>${shownPins.map((p) => threatRow(p, p)).join('')}${list.length ? '<div class="pinhead small">Recent</div>' : ''}` : '';
  $('#threats').innerHTML = pinHTML + (list.length ? list.map(groupRow).join('')
    : (shownPins.length ? '' : all.length ? lowSummary(all) : '<div class="empty">No Suricata alerts.</div>'));
};

document.addEventListener('click', (e) => { if (e.target.id === 'showLowBtn') $('#showLow').click(); });
// --------------- threats come from the server: exact counts, and noise can't push real alerts out ---------------
export async function loadThreats() {
  const asked = Date.now();
  try { S.threatSet = { ...(await api('/api/threats?range=live')), asked }; } catch (e) { /* keep the last set */ }
  mark('threats');
}
// live: the server's last hour plus alerts that arrived since, without duplicates
function liveAlerts() {
  const cut = Date.now() - 3600e3;
  const base = (S.threatSet?.alerts || []).filter((a) => a.ts >= cut);
  const seen = new Set(base.map(alertKey));
  const extra = S.alerts.filter((a) => a.ts >= cut && !seen.has(alertKey(a)));
  return base.concat(extra).sort((x, y) => x.ts - y.ts);
}
function threatCounts() {
  const c = { High: 0, Med: 0, Low: 0 };
  if (!live()) return Object.assign(c, S.hist?.alertCounts || {});
  Object.assign(c, S.threatSet?.counts || {});
  const seen = new Set((S.threatSet?.alerts || []).map(alertKey));
  // alerts carry the time they happened, so go by when they arrived here
  const asked = S.threatSet?.asked || 0;
  for (const a of S.alerts) if (a.rx > asked && !seen.has(alertKey(a)) && !S.muted[a.sid]) c[a.sev in c ? a.sev : 'Low']++;
  return c;
}
const alertRows = () => (live() ? liveAlerts() : (S.hist?.alerts || []));
export function startThreats() {
  loadThreats();
  setInterval(() => { if (live()) loadThreats(); }, 30000);
  loadPinned();
  setInterval(loadPinned, 60000);
}
$('#showLow').addEventListener('change', (e) => { S.showLow = e.target.checked; mark('threats'); });
$('#showHidden').addEventListener('change', (e) => { S.showHidden = e.target.checked; mark('threats'); });
// mute a signature, or hide / unhide a pinned alert
$('#threats').addEventListener('click', async (e) => {
  const g = e.target.closest('[data-grp]');
  if (g) {
    if (!S.openSenders.delete(g.dataset.grp)) S.openSenders.add(g.dataset.grp);
    mark('threats');
    return;
  }
  const m = e.target.closest('[data-mute]');
  if (m) {
    m.disabled = true;
    try { await post('/api/mute', { sid: +m.dataset.mute, sig: m.dataset.sig, mute: true }); }
    catch (err) { m.disabled = false; m.textContent = 'Failed'; }
    return;
  }
  const b = e.target.closest('[data-hide]');
  if (!b) return;
  b.disabled = true;
  try { await post('/api/alerts/hide', { id: b.dataset.hide, hide: b.dataset.on === '1' }); await loadPinned(); }
  catch (err) { b.disabled = false; b.textContent = 'Failed'; }
});

// --------------- muted signatures ---------------
$('#mutedLink').addEventListener('click', openMuted);
function openMuted() {
  const list = Object.entries(S.muted);
  openDrawer(`<div class="head"><h1>Muted signatures</h1>${closeBtn}</div>
    <p class="muted small" style="margin:0;line-height:1.5">Muted alerts are still stored. They are hidden from the threats list, left out of the threat counts and never trigger a notification.</p>
    <div class="bars">${list.length ? list.map(([sid, sig]) => `<div class="note"><div style="flex:1;min-width:0"><div style="font-size:13px">${esc(sig || 'Signature ' + sid)}</div><div class="mono small muted">SID ${esc(sid)}</div></div>
      <button type="button" class="btn" data-unmute="${esc(sid)}">Unmute</button></div>`).join('') : '<div class="empty">Nothing muted.</div>'}</div>`);
  $('#drawerBody').onclick = async (e) => {
    const b = e.target.closest('[data-unmute]');
    if (!b) return;
    b.disabled = true;
    try { await post('/api/mute', { sid: +b.dataset.unmute, mute: false }); delete S.muted[b.dataset.unmute]; openMuted(); }
    catch (err) { b.disabled = false; }
  };
}
