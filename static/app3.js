'use strict';
// Third batch: exposure, live connections, logins, certificates, custom alert
// rules, pause internet, CrowdSec unban, GeoIP editing, services, network
// health, config diff, monthly data, layout. Shares globals with app.js/app2.js.

S.more = { exposure: [], logins: [], certs: [], services: [], ifHealth: [], pools: [], temps: [], paused: {}, customRules: [], limits: {} };
S.month = null; S.monthData = null;

EXTRA_PARTS.push('zen', 'exposure', 'security', 'services', 'net', 'month', 'devices');
Object.assign(EXTRA_EVENTS, {
  zenarmor: (z) => { S.zen = z || {}; mark('zen'); },
  exposure: (v) => { S.more.exposure = v || []; mark('exposure'); },
  logins: (v) => { S.more.logins = v || []; mark('security'); },
  certs: (v) => { S.more.certs = v || []; mark('security'); },
  services: (v) => { S.more.services = v || []; mark('services'); },
  ifhealth: (v) => { Object.assign(S.more, { ifHealth: v.ifs || [], pools: v.pools || [], temps: v.temps || [] }); mark('net'); },
  paused: (v) => { S.more.paused = v || {}; mark('devices'); },
  customRules: (v) => { S.more.customRules = v || []; },
  limits: (v) => { S.more.limits = v || {}; loadMonth(); },
  wgQuiet: (v) => { S.more.wgQuiet = v || {}; mark('wg'); },
  watch: (v) => { S.more.watch = v || {}; mark('devices'); },
  schedules: (v) => { Object.assign(S.more, { schedules: v.schedules || [], schedOn: v.on || {}, schedSkip: v.skip || {} }); mark('devices'); refreshSchedBox(); },
});
const extraState2 = extraState;
extraState = (s) => { extraState2(s); S.zen = s.zenarmor || {}; Object.assign(S.more, s.more || {}); S.more.paused ||= {}; S.more.limits ||= {}; S.more.watch ||= {}; S.more.schedules ||= []; S.more.schedOn ||= {}; S.more.schedSkip ||= {}; };
const extraBoot2 = extraBoot;
extraBoot = () => { extraBoot2(); loadMonth(); setInterval(loadMonth, 5 * 60000); applyLayout(); };

const daysLeft = (ms) => Math.floor((ms - Date.now()) / 864e5);
const msg = (el, ok, text) => { el.innerHTML = `<div class="status ${ok ? 'ok' : 'err'}">${esc(text)}</div>`; };
// a small inline "are you sure" box; resolves true when confirmed
function confirmBox(anchor, title, text, okLabel, danger = true) {
  return new Promise((resolve) => {
    anchor.querySelector('.iconfirm')?.remove();
    const box = document.createElement('div');
    box.className = 'iconfirm';
    box.innerHTML = `<div role="alertdialog" aria-label="${esc(title)}"><h2 style="font-size:15px">${esc(title)}</h2>
      <p class="small" style="margin:0;color:var(--soft);line-height:1.55">${text}</p>
      <div class="actions" style="justify-content:flex-end"><button type="button" class="btn" data-x>Cancel</button><button type="button" class="btn${danger ? ' danger' : ''}" data-ok>${esc(okLabel)}</button></div></div>`;
    anchor.appendChild(box);
    box.querySelector('[data-ok]').focus();
    box.querySelector('[data-x]').onclick = () => { box.remove(); resolve(false); };
    box.querySelector('[data-ok]').onclick = () => { box.remove(); resolve(true); };
  });
}

// --------------- 1. exposure ---------------
R.exposure = () => {
  const list = (S.more.exposure || []).filter((e) => e.enabled);
  const off = (S.more.exposure || []).length - list.length;
  $('#exposure').innerHTML = list.length ? `<table class="rules"><thead><tr><th>What</th><th>Port</th><th>Goes to</th><th>Allowed from</th><th class="num">Open now</th><th class="num">Blocked<br>24 h</th></tr></thead><tbody>
    ${list.map((e) => `<tr><td><span class="tag ${e.kind === 'forward' ? 'yel' : 'gry'}">${e.kind === 'forward' ? 'Port forward' : 'WAN rule'}</span> ${esc(e.desc || '(no description)')}<div class="muted small">${esc(e.iface)}</div></td>
      <td class="mono">${esc(e.proto || 'any')}/${esc(e.port || 'any')}</td>
      <td class="mono">${e.target ? `<button type="button" class="ipl" data-ip="${esc(e.target)}">${esc(e.target)}</button>${e.tport ? ':' + esc(e.tport) : ''}${nameOf(e.target) ? `<div class="nm small">${esc(nameOf(e.target))}</div>` : ''}` : '<span class="muted">this firewall</span>'}</td>
      <td>${esc(e.source)}${e.geo ? `<div class="small" style="color:${e.geo.startsWith('before') ? '#fbbf24' : 'var(--soft)'}">GeoIP: ${esc(e.geo)}</div>` : ''}</td>
      <td class="num mono">${e.kind === 'forward' ? num(e.states) : '<span class="muted" title="OPNsense counts packets for rules">' + num(e.packets) + ' pkts</span>'}</td>
      <td class="num mono">${e.blocked ? `<span style="color:#fb7185">${num(e.blocked)}</span>` : '0'}</td></tr>`).join('')}</tbody></table>
    <p class="muted small" style="margin:8px 0 0;line-height:1.5">${off ? num(off) + ' disabled forwards and rules are not shown. ' : ''}A forward on an internal interface (LAN, a VPN tunnel) is not reachable from the open internet.</p>`
    : '<div class="empty">Nothing is exposed: no enabled port forwards or inbound WAN pass rules.</div>';
};

// --------------- 4 + 5. logins and certificates ---------------
R.security = () => {
  const ls = S.more.logins || [];
  const real = ls.filter((l) => !l.fallback);
  const fails = real.filter((l) => !l.ok);
  $('#logins').innerHTML = (fails.length ? `<div class="status err" style="margin-bottom:8px">${num(fails.length)} failed login${fails.length > 1 ? 's' : ''} in the recent log</div>` : '') +
    (real.length ? `<div class="logins">${real.slice(0, 10).map((l) => `<div class="ev"><span class="mono muted" title="${esc(new Date(l.ts).toLocaleString())}">${ago(l.ts)}</span><span class="k ${l.ok ? 'PASS' : 'BLOCK'}">${l.ok ? 'OK' : 'FAIL'}</span><span>${esc(l.user)} · ${esc(l.service)} · <span class="mono">${esc(l.from)}</span></span></div>`).join('')}</div>`
      : '<div class="empty">No logins in the recent log.</div>') +
    (ls.length > real.length ? `<p class="muted small" style="margin:6px 0 0">${num(ls.length - real.length)} TOTP-first attempts that were followed by a normal login are hidden.</p>` : '');
  const cs = S.more.certs || [];
  $('#certs').innerHTML = cs.length ? cs.map((c) => {
    const d = daysLeft(c.expires);
    const cls = d < 0 ? 'red' : d < 14 ? 'red' : d < 30 ? 'yel' : 'grn';
    const when = d < 0 ? `expired ${new Date(c.expires).toLocaleDateString()}` : `${d} days left`;
    return `<div class="cert"><div style="min-width:0;flex:1"><div class="cname" title="${esc(c.cn)}">${esc(c.name)}</div>
      <div class="muted small">${c.acme ? (c.autoOn ? 'ACME auto-renew' : 'ACME, auto-renew off') : 'manual'}${c.renewOk === false ? ' · <b style="color:#fb7185">last renewal failed</b>' : c.renewOk ? ' · last renewal OK' : ''}${d < -30 ? ' · still referenced somewhere' : ''}</div></div>
      <span class="tag ${cls}">${when}</span></div>`;
  }).join('') : '<div class="empty">No certificates in use.</div>';
};

// --------------- 10. services ---------------
R.services = () => {
  const sv = S.more.services || [];
  const down = sv.filter((s) => !s.running);
  $('#svcSum').innerHTML = sv.length ? (down.length ? `<span class="tag red">${down.length} stopped</span>` : '<span class="tag grn">all running</span>') : '';
  $('#services').innerHTML = sv.length ? sv.map((s) => `<div class="svc"><span class="dot" style="background:${s.running ? '#2dd4bf' : '#f43f5e'}"></span>
      <div style="min-width:0;flex:1"><div style="font-size:13px">${esc(s.desc || s.name)}</div><div class="mono small muted">${esc(s.id)}</div></div>
      ${s.locked ? '<span class="muted small" title="OPNsense manages this service itself">system</span>' : `<button type="button" class="btn small" data-svc="${esc(s.name)}" data-id="${esc(s.id)}" data-act="${s.running ? 'restart' : 'start'}">${s.running ? 'Restart' : 'Start'}</button>`}</div>`).join('')
    : '<div class="empty">Loading…</div>';
};
$('#services').addEventListener('click', async (e) => {
  const b = e.target.closest('[data-svc]'); if (!b) return;
  const card = b.closest('.svc');
  const ok = await confirmBox(card, `${b.dataset.act === 'restart' ? 'Restart' : 'Start'} ${b.dataset.svc}?`, 'This runs on OPNsense right away. A restart briefly interrupts the service (for example DNS for a few seconds when restarting Unbound).', b.dataset.act === 'restart' ? 'Restart' : 'Start', false);
  if (!ok) return;
  b.disabled = true; b.textContent = 'Working…';
  try { await post('/api/service', { name: b.dataset.svc, id: b.dataset.id, action: b.dataset.act }); b.textContent = 'Done'; }
  catch (err) { b.disabled = false; b.textContent = 'Failed'; card.insertAdjacentHTML('beforeend', `<div class="status err small">${esc(err.message)}</div>`); }
});

// --------------- 11. network health (in the OPNsense card) ---------------
R.net = () => {
  const m = S.more;
  const pools = (m.pools || []).map((p) => { const pct = p.size ? p.used / p.size * 100 : 0; return `<div class="pool"><span>${esc(p.name)}</span><div class="rbar"><span style="width:${pct.toFixed(1)}%;background:${pct >= 90 ? '#f43f5e' : pct >= 75 ? '#fbbf24' : '#38bdf8'}"></span></div><span class="mono small">${p.used}/${p.size}</span></div>`; }).join('');
  const ifs = (m.ifHealth || []).map((i) => {
    const bad = i.dInErrors + i.dOutErrors > 0;
    return `<div class="ifrow"><span>${esc(i.name)} <span class="mono small muted">${esc(i.device)}</span></span><span class="mono small" title="Since boot: ${num(i.inErrors)} in / ${num(i.outErrors)} out errors, ${num(i.drops)} drops">${bad ? `<b style="color:#fb7185">${num(i.dInErrors + i.dOutErrors)} err</b>` : '0 err'} · ${num(i.dDrops)} drops <span class="muted">/ ${i.span >= 3500 ? 'h' : Math.max(1, Math.round(i.span / 60)) + ' min'}</span></span></div>`;
  }).join('');
  const temps = (m.temps || []).map((t) => `<span class="chip" style="cursor:default">${esc(t.name)} · <b class="mono">${t.c.toFixed(1)} °C</b></span>`).join('');
  $('#netHealth').innerHTML = (pools ? `<h2 style="font-size:13px;margin:6px 0">DHCP pools</h2>${pools}` : '') +
    (ifs ? `<h2 style="font-size:13px;margin:12px 0 6px">Interfaces · errors and drops, last hour</h2>${ifs}` : '') +
    (temps ? `<h2 style="font-size:13px;margin:12px 0 6px">Temperature</h2><div class="chips">${temps}</div>` : '');
};

// --------------- 12. config diff ---------------
const renderOpn2 = R.opn;
R.opn = () => {
  renderOpn2();
  $('#cfgList').querySelectorAll('.ev').forEach((el, i) => { const c = S.configs[i]; if (c?.id) { el.dataset.cfg = c.id; el.classList.add('clickable'); el.tabIndex = 0; } });
};
$('#cfgList').addEventListener('click', (e) => { const el = e.target.closest('[data-cfg]'); if (el) openDiff(el.dataset.cfg); });
$('#cfgList').addEventListener('keydown', (e) => { const el = e.target.closest('[data-cfg]'); if (el && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); openDiff(el.dataset.cfg); } });
async function openDiff(id) {
  const c = (S.configs || []).find((x) => x.id === id) || {};
  openDrawer(`<div class="head"><div><div class="muted small">Configuration change · ${esc(c.ts ? new Date(c.ts).toLocaleString() : '')}</div><h1 style="font-size:18px;overflow-wrap:anywhere">${esc(c.desc || id)}</h1><div class="muted small">by ${esc(c.user || '?')}</div></div>${closeBtn}</div><div class="muted" id="diffWait">Comparing with the previous version… this takes about 10 seconds.</div>`);
  let d;
  try { d = await api('/api/config/diff?id=' + encodeURIComponent(id)); } catch (err) { $('#drawerBody').insertAdjacentHTML('beforeend', `<div class="status err">${esc(err.message)}</div>`); return; }
  const body = d.lines.length ? `<pre class="diff">${d.lines.filter((l) => !/^(---|\+\+\+) /.test(l)).map((l) => `<span class="${l[0] === '+' ? 'add' : l[0] === '-' ? 'del' : l.startsWith('@@') ? 'hunk' : ''}">${esc(l)}</span>`).join('\n')}</pre>
    <p class="muted small" style="margin:0">Green lines were added, red lines removed. Passwords, keys and certificates are hidden.</p>` : `<div class="empty">${esc(d.note || 'No differences.')}</div>`;
  $('#diffWait')?.remove();
  $('#drawerBody').insertAdjacentHTML('beforeend', body);
}

// --------------- 13. monthly data ---------------
// local month, like the server (toISOString would give the UTC month for the first hours of a month)
const thisMonth = () => { const d = new Date(); return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}`; };
async function loadMonth() {
  try { S.monthData = await api('/api/monthly' + (S.month ? '?month=' + S.month : '')); mark('month'); } catch (e) { /* retry later */ }
}
const shiftMonth = (n) => { const [y, m] = (S.monthData?.month || thisMonth()).split('-').map(Number); const d = new Date(y, m - 1 + n, 1); S.month = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}`; loadMonth(); };
$('#monthPrev').onclick = () => shiftMonth(-1);
$('#monthNext').onclick = () => shiftMonth(1);
R.month = () => {
  const d = S.monthData;
  if (!d) return;
  const [y, m] = d.month.split('-').map(Number);
  const label = new Date(y, m - 1, 1).toLocaleDateString([], { month: 'long', year: 'numeric' });
  const isNow = d.month === thisMonth();
  $('#monthTitle').textContent = 'Data use · ' + label;
  $('#monthNext').disabled = isNow;
  const tot = d.rows.reduce((a, r) => a + r.down + r.up, 0);
  $('#monthSum').textContent = `${fmtBytes(tot)} in total across ${d.rows.length} devices${d.since ? ' · counted since ' + new Date(d.since).toLocaleDateString() : ''}. Limits apply to download + upload and reset on the 1st.`;
  const limits = S.more.limits || {};
  $('#monthBody').innerHTML = d.rows.length ? d.rows.map((r) => {
    const t = r.down + r.up, lim = limits[r.ip] || 0, pct = lim ? t / (lim * 1e9) * 100 : 0;
    return `<tr><td><button type="button" class="ipl" data-ip="${esc(r.ip)}" style="text-decoration:none">${esc(nameOf(r.ip) || r.name || r.ip)}</button><div class="mono small muted">${esc(r.ip)}</div></td>
      <td class="num mono">${fmtBytes(r.down)}</td><td class="num mono">${fmtBytes(r.up)}</td><td class="num mono"><b>${fmtBytes(t)}</b></td>
      <td><div style="display:flex;align-items:center;gap:8px">${lim ? `<div class="rbar" style="flex:1;margin:0;min-width:60px"><span style="width:${Math.min(100, pct).toFixed(1)}%;background:${pct >= 100 ? '#f43f5e' : pct >= 80 ? '#fbbf24' : '#38bdf8'}"></span></div><span class="mono small">${pct.toFixed(0)}% of ${lim} GB</span>` : '<span class="muted small">none</span>'}
        ${isNow ? `<button type="button" class="linkbtn small" data-limit="${esc(r.ip)}" data-cur="${lim}">${lim ? 'Change' : 'Set'}</button>` : ''}</div></td></tr>`;
  }).join('') : '<tr><td colspan="5" class="empty">No data for this month.</td></tr>';
};
$('#monthBody').addEventListener('click', (e) => {
  const b = e.target.closest('[data-limit]'); if (!b) return;
  const cell = b.parentElement;
  cell.innerHTML = `<form class="limform" style="display:flex;gap:6px;align-items:center"><input type="number" min="0" step="1" value="${b.dataset.cur !== '0' ? b.dataset.cur : ''}" placeholder="GB" style="width:80px;min-height:30px" aria-label="Monthly limit in GB"> GB
    <button class="btn small" type="submit">Save</button><span class="muted small">0 or empty removes it</span></form>`;
  const f = cell.querySelector('form'); f.querySelector('input').focus();
  f.onsubmit = async (ev) => { ev.preventDefault(); try { await post('/api/limit', { ip: b.dataset.limit, gb: +f.querySelector('input').value || 0 }); } catch (err) { cell.insertAdjacentHTML('beforeend', `<div class="status err small">${esc(err.message)}</div>`); } };
});

// --------------- 8. CrowdSec unban ---------------
const renderCS2 = R.crowdsec;
R.crowdsec = () => {
  renderCS2();
  const bans = S.crowdsec?.bans || [];
  $('#crowdsec').querySelectorAll('.th').forEach((el, i) => {
    const b = bans[i]; if (!b?.id) return;
    el.insertAdjacentHTML('beforeend', `<button type="button" class="btn small" data-unban="${b.id}" data-ip="${esc(b.ip)}" style="align-self:center">Unban</button>`);
  });
};
$('#crowdsec').addEventListener('click', async (e) => {
  const b = e.target.closest('[data-unban]'); if (!b) return;
  e.stopPropagation();
  const ok = await confirmBox(b.closest('.th').parentElement, `Unban ${b.dataset.ip}?`, 'This deletes the CrowdSec decision, so this IP can reach you again until CrowdSec bans it anew. To block it permanently instead, use “Block this IP” in its details.', 'Unban');
  if (!ok) return;
  b.disabled = true;
  try { const r = await post('/api/crowdsec/unban', { id: +b.dataset.unban }); b.textContent = r.ok ? 'Unbanned' : r.result; }
  catch (err) { b.disabled = false; b.textContent = 'Failed'; }
});

// --------------- 9. GeoIP allow/block for the selected country (overlay on the map) ---------------
let geoKey = '';
const renderMap3 = R.map;
R.map = () => {
  renderMap3();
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
};

// --------------- 2 + 7. device: live connections and pause ---------------
const renderDevice2 = renderDevice;
renderDevice = (d, ipd, m) => {
  renderDevice2(d, ipd, m);
  const ip = d.ip;
  const until = S.more.paused?.[ip];
  const paused = until !== undefined;
  const html = `<div class="pausebox" id="pauseBox"><h2 style="margin-bottom:6px;font-size:14px">Internet access</h2>
      ${paused ? `<div class="status err" style="margin-bottom:8px">Paused ${until ? 'until ' + new Date(until).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : 'until you resume it'}. The local network still works.</div>
        <button type="button" class="btn" id="resumeBtn">Resume internet</button>`
      : `<div class="small muted" style="margin-bottom:8px">Block this device from the internet for a while. It can still reach your local network.</div>
        <div class="chips">${[[30, '30 min'], [60, '1 hour'], [180, '3 hours'], [0, 'Until I resume']].map(([v, l]) => `<button type="button" class="btn" data-pause="${v}">${l}</button>`).join('')}</div>`}
      <div id="pauseMsg"></div></div>
    <div><div class="head" style="margin-bottom:6px"><h2 style="font-size:14px">Live connections</h2><button type="button" class="btn small" id="connBtn">Show</button></div><div id="conns"></div></div>`;
  $('#drawerBody .actions').insertAdjacentHTML('beforebegin', html);
  $('#connBtn').onclick = () => loadConns(ip);
  $('#resumeBtn')?.addEventListener('click', () => doPause(ip, 0, true));
  $('#pauseBox').querySelectorAll('[data-pause]').forEach((b) => { b.onclick = () => doPause(ip, +b.dataset.pause, false); });
};
// first use: create the alias and rule on OPNsense after the user agrees
async function ensurePauseSetup(box, msgEl, okLabel) {
  const st = await api('/api/pause/setup');
  if (st.ready) return true;
  const ok = await confirmBox(box, 'Set up pausing on OPNsense?', `The first time, fwdash adds to OPNsense:<br>• alias <span class="mono">fwdash_paused</span> (the paused devices, empty for now)<br>• alias <span class="mono">fwdash_lan_nets</span> (your private networks)<br>• one rule at the top of <b>${esc(st.ifNames.join(', '))}</b>: block traffic from <span class="mono">fwdash_paused</span> to anything outside your private networks<br><br>Applying the rules also applies any other unapplied firewall changes you may have pending in OPNsense. You can delete the rule and aliases any time.`, okLabel);
  if (!ok) return false;
  msg(msgEl, true, 'Setting up…');
  await post('/api/pause/setup');
  return true;
}
async function doPause(ip, minutes, resume) {
  try {
    if (!resume && !(await ensurePauseSetup($('#pauseBox'), $('#pauseMsg'), 'Set up and pause'))) return;
    await post('/api/pause', { ip, minutes, resume });
    S.more.paused = { ...S.more.paused };
    if (resume) delete S.more.paused[ip]; else S.more.paused[ip] = minutes ? Date.now() + minutes * 60000 : 0;
    openIP(ip);
  } catch (err) { msg($('#pauseMsg'), false, err.message); }
}
async function loadConns(ip) {
  const el = $('#conns');
  el.innerHTML = '<div class="muted small">Loading…</div>';
  let d;
  try { d = await api('/api/conns?ip=' + encodeURIComponent(ip)); } catch (err) { msg(el, false, err.message); return; }
  $('#connBtn').textContent = 'Refresh';
  el.innerHTML = d.conns.length ? `<div class="muted small" style="margin-bottom:6px">${num(d.conns.length)} open connections, biggest first. Closing one makes the device reconnect if it still needs it.</div>
    <table class="mini-t conns">${d.conns.slice(0, 80).map((c) => {
      const out = c.src === ip, remote = out ? c.dst : c.src, rport = out ? c.dport : c.sport;
      return `<tr><td><span class="muted small">${out ? '→' : '←'} ${esc(c.proto)}</span> <button type="button" class="ipl" data-ip="${esc(remote)}">${esc(c.host || remote)}</button>${rport ? '<span class="muted">:' + esc(rport) + '</span>' : ''}
        <div class="muted small">${c.host ? esc(remote) + ' · ' : ''}${c.cc ? esc(c.cc) + ' ' : ''}${esc(c.org || nameOf(remote) || '')} · ${esc(c.state)} · ${esc(c.age)}</div></td>
        <td class="num mono small">${fmtBytes(c.bytesIn + c.bytesOut)}</td>
        <td><button type="button" class="btn small" data-kill="${esc(c.id)}" title="Close this connection">Close</button></td></tr>`;
    }).join('')}</table>` : '<div class="empty">No open connections.</div>';
  el.querySelectorAll('[data-kill]').forEach((b) => { b.onclick = async () => {
    b.disabled = true;
    try { await post('/api/conns/kill', { id: b.dataset.kill }); b.closest('tr').style.opacity = '.35'; b.textContent = 'Closed'; }
    catch (err) { b.disabled = false; b.textContent = 'Failed'; }
  }; });
}
// paused tag in the devices table
const renderDevices2 = R.devices;
R.devices = () => {
  renderDevices2();
  const p = S.more.paused || {};
  $('#devBody').querySelectorAll('tr[data-open-ip]').forEach((tr) => {
    if (tr.dataset.openIp in p) tr.cells[0].insertAdjacentHTML('beforeend', '<span class="new paused">PAUSED</span>');
    else if (tr.dataset.openIp in (S.more.schedOn || {})) tr.cells[0].insertAdjacentHTML('beforeend', `<span class="new paused" title="Paused by a schedule until ${esc(hm(S.more.schedOn[tr.dataset.openIp]))}">SCHEDULED</span>`);
    const dev = (S.devices || []).find((x) => x.ip === tr.dataset.openIp);
    if (dev && (S.more.watch || {})[dev.mac]) tr.cells[0].insertAdjacentHTML('beforeend', `<span class="watched" title="Watched: you get a notification when it goes offline or comes back">${BELL_ON}</span>`);
  });
};

// --------------- 6. custom alert rules ---------------
document.addEventListener('click', (e) => { if (e.target.id === 'editRules') { e.preventDefault(); openRules(); } });
async function openRules() {
  let rules = [];
  try { rules = (await api('/api/rules/custom')) || []; } catch (e) { /* show empty */ }
  const row = (r = {}) => `<fieldset class="crule"><legend><input type="checkbox" name="enabled"${r.enabled !== false ? ' checked' : ''} aria-label="Enabled"> <input type="text" name="name" value="${esc(r.name || '')}" placeholder="Rule name, e.g. IoT talks to China" maxlength="80" style="width:min(320px,60vw)"></legend>
      <input type="hidden" name="id" value="${esc(r.id || '')}">
      <div class="crgrid">
        <label>Watch<select name="on"><option value="fw"${r.on !== 'flow' ? ' selected' : ''}>Firewall log</option><option value="flow"${r.on === 'flow' ? ' selected' : ''}>Live device traffic</option></select></label>
        <label>From (IP or network)<input type="text" name="src" value="${esc(r.src || '')}" placeholder="e.g. 192.168.70.0/24"></label>
        <label>To (IP or network)<input type="text" name="dst" value="${esc(r.dst || '')}" placeholder="any"></label>
        <label>Country (remote)<input type="text" name="cc" value="${esc(r.cc || '')}" placeholder="e.g. CN" maxlength="2" style="text-transform:uppercase"></label>
        <label class="fwonly">Port<input type="number" name="port" min="0" max="65535" value="${r.port || ''}" placeholder="any"></label>
        <label class="fwonly">Action<select name="action">${['any', 'block', 'pass'].map((x) => `<option${(r.action || 'any') === x ? ' selected' : ''}>${x}</option>`).join('')}</select></label>
        <label class="fwonly">Interface<input type="text" name="iface" value="${esc(r.iface || '')}" placeholder="e.g. WAN"></label>
        <label style="flex-direction:row;align-items:center;gap:6px"><input type="checkbox" name="urgent"${r.urgent ? ' checked' : ''}> urgent (ignores quiet hours)</label>
      </div><button type="button" class="linkbtn small" data-del-rule>Delete this rule</button></fieldset>`;
  openDrawer(`<div class="head"><h1>My alert rules</h1>${closeBtn}</div>
    <p class="muted small" style="margin:0;line-height:1.55">A rule sends a notification when traffic matches <b>all</b> its filled-in conditions. <b>Firewall log</b> sees connections of rules that have logging on (all blocks, some passes). <b>Live device traffic</b> sees what devices are talking to right now, without ports. Each rule notifies at most once per 30 minutes.</p>
    <form id="rForm" class="form"><div id="rList">${rules.map(row).join('')}</div>
      <div class="actions"><button type="button" class="btn" id="rAdd">Add a rule</button><button type="submit" class="btn" style="background:#0369a1;border-color:#0369a1">Save rules</button></div><div id="rMsg"></div></form>`);
  const sync = () => $('#rList').querySelectorAll('.crule').forEach((f) => { const fw = f.querySelector('[name=on]').value === 'fw'; f.querySelectorAll('.fwonly').forEach((x) => { x.hidden = !fw; }); });
  sync();
  $('#rList').addEventListener('change', sync);
  $('#rAdd').onclick = () => { $('#rList').insertAdjacentHTML('beforeend', row()); sync(); $('#rList').lastElementChild.querySelector('[name=name]').focus(); };
  $('#rList').addEventListener('click', (e) => { if (e.target.closest('[data-del-rule]')) e.target.closest('.crule').remove(); });
  $('#rForm').onsubmit = async (e) => {
    e.preventDefault();
    const list = [...$('#rList').querySelectorAll('.crule')].map((f) => {
      const v = (n) => f.querySelector(`[name=${n}]`);
      return { id: v('id').value, name: v('name').value, enabled: v('enabled').checked, on: v('on').value, src: v('src').value.trim(), dst: v('dst').value.trim(),
        cc: v('cc').value.trim().toUpperCase(), port: +v('port').value || 0, action: v('action').value, iface: v('iface').value.trim(), urgent: v('urgent').checked };
    });
    try { await post('/api/rules/custom', list); msg($('#rMsg'), true, `Saved ${list.length} rule${list.length === 1 ? '' : 's'}.`); }
    catch (err) { msg($('#rMsg'), false, err.message); }
  };
}

// --------------- 14. layout: show/hide, collapse, reorder ---------------
const LAYOUT_KEY = 'fwdash.layout';
function units() {
  // top-level blocks of the page; each gets a stable id from its first card's label
  return [...document.querySelector('.page').children].filter((el) => !el.matches('header, footer'))
    .map((el) => { const cards = el.matches('section') ? [el] : [...el.querySelectorAll(':scope > section')]; el.dataset.unit ||= cards.map((c) => c.getAttribute('aria-label')).join(' + '); return { el, id: el.dataset.unit, cards }; });
}
const getLayout = () => { try { return JSON.parse(localStorage.getItem(LAYOUT_KEY)) || {}; } catch (e) { return {}; } };
function applyLayout() {
  const L = getLayout(), us = units(), page = document.querySelector('.page'), footer = page.querySelector('footer');
  const order = (L.order || []).filter((id) => us.some((u) => u.id === id));
  for (const u of us) if (!order.includes(u.id)) order.splice(us.indexOf(u), 0, u.id); // new sections keep their default spot
  for (const id of order) page.insertBefore(us.find((u) => u.id === id).el, footer);
  for (const u of us) for (const c of u.cards) {
    const label = c.getAttribute('aria-label');
    c.hidden = (L.hidden || []).includes(label);
    c.classList.toggle('collapsed', (L.collapsed || []).includes(label));
    if (c.classList.contains('card') && !c.querySelector(':scope > .head .collapse')) {
      const head = c.querySelector(':scope > .head');
      head?.insertAdjacentHTML('beforeend', '<button type="button" class="iconbtn collapse" aria-label="Collapse or expand this section" title="Collapse / expand"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M6 9l6 6 6-6"/></svg></button>');
    }
  }
  mark('chart', 'sankey', 'gw');
}
function saveLayout(L) { localStorage.setItem(LAYOUT_KEY, JSON.stringify(L)); applyLayout(); }
document.addEventListener('click', (e) => {
  const b = e.target.closest('.collapse'); if (!b) return;
  const label = b.closest('section').getAttribute('aria-label'), L = getLayout();
  const set = new Set(L.collapsed || []); set.has(label) ? set.delete(label) : set.add(label);
  saveLayout({ ...L, collapsed: [...set] });
});
$('#layoutBtn').addEventListener('click', openLayout);
function openLayout() {
  const L = getLayout(), us = units();
  openDrawer(`<div class="head"><h1>Layout</h1>${closeBtn}</div>
    <p class="muted small" style="margin:0;line-height:1.5">Show, hide and reorder sections. Collapse a section with the arrow in its header. Saved in this browser only.</p>
    <ol class="layout">${us.map((u, i) => `<li data-id="${esc(u.id)}"><div class="lbtns"><button type="button" class="iconbtn" data-mv="-1" aria-label="Move up"${i ? '' : ' disabled'}>↑</button><button type="button" class="iconbtn" data-mv="1" aria-label="Move down"${i < us.length - 1 ? '' : ' disabled'}>↓</button></div>
      <div>${u.cards.map((c) => { const l = c.getAttribute('aria-label'); return `<label class="rule"><input type="checkbox" data-card="${esc(l)}"${(L.hidden || []).includes(l) ? '' : ' checked'}> ${esc(l)}</label>`; }).join('')}</div></li>`).join('')}</ol>
    <div class="actions"><button type="button" class="btn" id="layoutReset">Reset to default</button></div>`);
  const body = $('#drawerBody');
  body.onchange = (e) => {
    const l = e.target.dataset.card; if (!l) return;
    const cur = getLayout(), set = new Set(cur.hidden || []);
    e.target.checked ? set.delete(l) : set.add(l);
    saveLayout({ ...cur, hidden: [...set] });
  };
  body.onclick = (e) => {
    if (e.target.id === 'layoutReset') { localStorage.removeItem(LAYOUT_KEY); location.reload(); return; }
    const b = e.target.closest('[data-mv]'); if (!b) return;
    const ids = units().map((u) => u.id), id = b.closest('li').dataset.id, i = ids.indexOf(id), j = i + +b.dataset.mv;
    if (j < 0 || j >= ids.length) return;
    [ids[i], ids[j]] = [ids[j], ids[i]];
    saveLayout({ ...getLayout(), order: ids });
    openLayout();
    $('#drawerBody').querySelector(`li[data-id="${CSS.escape(id)}"] [data-mv="${b.dataset.mv}"]`)?.focus();
  };
}

// --------------- WireGuard: offline alert per peer ---------------
const BELL_ON = '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M6 8a6 6 0 0 1 12 0c0 7 3 9 3 9H3s3-2 3-9"/><path d="M10.3 21a1.94 1.94 0 0 0 3.4 0"/></svg>';
const BELL_OFF = '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M8.7 3A6 6 0 0 1 18 8a21.3 21.3 0 0 0 .6 5"/><path d="M17 17H3s3-2 3-9a4.67 4.67 0 0 1 .3-1.7"/><path d="M10.3 21a1.94 1.94 0 0 0 3.4 0"/><path d="m2 2 20 20"/></svg>';
function wgBell(p) {
  const quiet = !!(S.more.wgQuiet || {})[p.tunnel + '/' + p.name];
  const label = quiet ? `No alert when ${p.name} goes offline. Click to turn it on.` : `Alert when ${p.name} goes offline. Click to turn it off (for phones and laptops).`;
  return `<button type="button" class="iconbtn wgbell${quiet ? ' off' : ''}" data-wgq="${esc(p.tunnel)}" data-wgn="${esc(p.name)}" aria-pressed="${!quiet}" aria-label="${esc(label)}" title="${esc(label)}">${quiet ? BELL_OFF : BELL_ON}</button>`;
}
$('#wg').addEventListener('click', async (e) => {
  const b = e.target.closest('[data-wgq]'); if (!b) return;
  const key = b.dataset.wgq + '/' + b.dataset.wgn, quiet = !(S.more.wgQuiet || {})[key];
  b.disabled = true;
  try {
    await post('/api/wg/quiet', { tunnel: b.dataset.wgq, name: b.dataset.wgn, quiet });
    S.more.wgQuiet = { ...S.more.wgQuiet }; if (quiet) S.more.wgQuiet[key] = true; else delete S.more.wgQuiet[key];
    mark('wg');
  } catch (err) { b.disabled = false; b.title = err.message; }
});

// --------------- Zenarmor ---------------
R.zen = () => {
  const z = S.zen || {}, el = $('#zenarmor');
  if (!z.updated) { el.innerHTML = '<div class="empty">Waiting for Zenarmor data…</div>'; return; }
  if (!z.installed) { $('#zenCard').hidden = true; return; } // plugin not on this firewall
  const ok = z.engine && !z.bypass;
  $('#zenState').innerHTML = (ok ? '<span class="tag grn">filtering</span>' : z.bypass ? '<span class="tag red">bypass</span>' : '<span class="tag red">engine stopped</span>')
    + (z.mode ? ` <span class="tag gry">${esc(z.mode)} mode</span>` : '') + (z.version ? ` <span class="muted small">v${esc(z.version)}</span>` : '');
  const list = (title, items, fmt, danger) => {
    const max = Math.max(1, ...items.map((i) => i.n));
    return `<div><h2 style="font-size:13px;margin:0 0 8px">${title}</h2><div class="bars">${items.length ? items.map((i) => `
      <div class="tl"><div style="min-width:0"><div class="lab"><span${danger && danger(i.label) ? ' style="color:#fb7185"' : ''}>${esc(i.label)}</span></div>
      <div class="t"><i style="width:${(i.n / max * 100).toFixed(1)}%"></i></div></div><span class="n">${fmt(i.n)}</span></div>`).join('') : '<div class="empty">Nothing.</div>'}</div></div>`;
  };
  const bad = (l) => /malware|virus|phish|botnet|command|spyware|ransom|crypto|exploit|trojan|fraud|compromis|hacking/i.test(l);
  const host = (i) => ({ ...i, label: nameOf(i.label) ? nameOf(i.label) + ' · ' + i.label : i.label });
  el.innerHTML = `
    <div class="zen">
      <div><div class="mini" style="grid-template-columns:repeat(2,minmax(0,1fr))">
        <div><span class="muted small">Threats detected</span><b style="color:#fbbf24">${num(z.threats)}</b></div>
        <div><span class="muted small">Threats blocked</span><b style="color:#fb7185">${num(z.blocked)}</b></div>
        <div><span class="muted small">Active devices</span><b>${num(z.devices)}</b></div>
        <div><span class="muted small">Threat intel</span><b style="font-size:15px;padding-top:4px">${z.cti ? '<span style="color:#2dd4bf">online</span> <span class="muted small">' + num(z.ctiMs) + ' ms</span>' : '<span style="color:#fb7185">offline</span>'}</b></div>
      </div>
      <p class="muted small" style="margin:10px 0 0;line-height:1.5">Reporting database: ${z.database ? esc(z.dbName || 'running') : '<b style="color:#fb7185">not running</b>'}. Interfaces: ${esc((z.ifaces || []).join(', ') || '—')}.<br>Counts cover the period of the Zenarmor dashboard. Details per device are in OPNsense → Zenarmor → Reports.</p></div>
      ${list('Threat categories', z.threatCats || [], num, bad)}
      ${list('Top applications', z.apps || [], fmtBytes)}
      ${list('Top local hosts', (z.hosts || []).map(host), fmtBytes)}
    </div>`;
};

// --------------- watched devices and pause schedules ---------------
const WEEK = [[1, 'Mon'], [2, 'Tue'], [3, 'Wed'], [4, 'Thu'], [5, 'Fri'], [6, 'Sat'], [0, 'Sun']];
const hm = (ms) => new Date(ms).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
function dayText(days) {
  const set = new Set(days), order = WEEK.map(([d]) => d);
  if (set.size === 7) return 'Every day';
  const key = order.filter((d) => set.has(d)).join(',');
  if (key === '1,2,3,4,5') return 'Mon–Fri';
  if (key === '6,0') return 'Weekend';
  if (key === '1,2,3,4,0') return 'School nights (Sun–Thu)';
  return WEEK.filter(([d]) => set.has(d)).map(([, l]) => l).join(', ');
}
let schedDev = null; // { ip, mac } of the open device drawer
const renderDevice3 = renderDevice;
renderDevice = (d, ipd, m) => {
  renderDevice3(d, ipd, m);
  const mac = d.device?.mac;
  schedDev = mac ? { ip: d.ip, mac } : null;
  if (!mac) return;
  $('#pauseBox').insertAdjacentHTML('afterend', `<div class="pausebox" id="schedBox"></div>
    <label class="watchline"><input type="checkbox" id="watchIn"${(S.more.watch || {})[mac] ? ' checked' : ''}> Notify me when this device goes offline or comes back
      <span class="muted small">noticed after 3 to 20 minutes, when OPNsense forgets the device</span></label><div id="watchMsg"></div>`);
  $('#watchIn').onchange = async (e) => {
    const on = e.target.checked;
    try {
      await post('/api/watch', { mac, watch: on });
      S.more.watch = { ...S.more.watch }; if (on) S.more.watch[mac] = true; else delete S.more.watch[mac];
      msg($('#watchMsg'), true, on ? 'Watching. Check that "A watched device goes offline or comes back" is on in the notification settings.' : 'No longer watched.');
      mark('devices');
    } catch (err) { e.target.checked = !on; msg($('#watchMsg'), false, err.message); }
  };
  refreshSchedBox();
};
function refreshSchedBox() {
  const box = $('#schedBox'); if (!box || !schedDev) return;
  const { ip, mac } = schedDev, now = Date.now();
  const mine = (S.more.schedules || []).filter((s) => s.mac === mac);
  const onUntil = (S.more.schedOn || {})[ip];
  const skipping = mine.find((s) => (S.more.schedSkip || {})[s.id] > now);
  const active = onUntil && mine.length;
  box.innerHTML = `<h2 style="margin-bottom:6px;font-size:14px">Pause schedule</h2>
    ${active ? `<div class="status err" style="margin-bottom:8px">Paused by schedule until ${esc(hm(onUntil))}.</div>` : ''}
    ${skipping ? `<div class="status ok" style="margin-bottom:8px">Internet allowed until ${esc(hm(S.more.schedSkip[skipping.id]))}, then the schedule continues as usual.</div>` : ''}
    ${mine.length ? mine.map((s) => {
      const live = (S.more.schedSkip || {})[s.id] > now;
      return `<div class="schedrow${s.enabled ? '' : ' off'}"><div><b style="font-weight:500">${esc(dayText(s.days))}</b> <span class="mono">${esc(s.from)}–${esc(s.to)}</span>
        ${s.to < s.from ? '<span class="muted small">(next morning)</span>' : ''}</div>
        <div class="acts">${active && !live && s.enabled ? `<button type="button" class="btn small" data-skip="${esc(s.id)}">Allow until ${esc(hm(onUntil))}</button>` : ''}
        ${live ? `<button type="button" class="btn small" data-unskip="${esc(s.id)}">Pause again</button>` : ''}
        <label class="small"><input type="checkbox" data-en="${esc(s.id)}"${s.enabled ? ' checked' : ''}> on</label>
        <button type="button" class="linkbtn small" data-del="${esc(s.id)}">Delete</button></div></div>`;
    }).join('') : '<div class="small muted" style="margin-bottom:8px">No internet for this device at set times, every week. The local network keeps working.</div>'}
    <form id="schedForm" class="schedform">
      <div class="chips">${WEEK.map(([d, l]) => `<label class="daychip"><input type="checkbox" name="d" value="${d}"${d >= 1 && d <= 4 || d === 0 ? ' checked' : ''}><span>${l}</span></label>`).join('')}</div>
      <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">From <input type="time" name="from" value="21:00" required> to <input type="time" name="to" value="07:00" required>
        <button type="submit" class="btn">Add schedule</button></div>
    </form><div id="schedMsg"></div>`;
  const send = async (body, okText) => {
    try { await post('/api/schedules', body); if (okText) msg($('#schedMsg'), true, okText); }
    catch (err) { msg($('#schedMsg'), false, err.message); }
  };
  $('#schedForm').onsubmit = async (e) => {
    e.preventDefault();
    const f = e.target, days = [...f.querySelectorAll('[name=d]:checked')].map((x) => +x.value);
    if (!days.length) { msg($('#schedMsg'), false, 'Pick at least one day.'); return; }
    if (f.from.value === f.to.value) { msg($('#schedMsg'), false, 'Start and end must differ.'); return; }
    try { if (!(await ensurePauseSetup(box, $('#schedMsg'), 'Set up and save'))) return; }
    catch (err) { msg($('#schedMsg'), false, err.message); return; }
    send({ mac, ip, days, from: f.from.value, to: f.to.value, enabled: true }, 'Schedule saved.');
  };
  box.querySelectorAll('[data-del]').forEach((b) => { b.onclick = () => send({ id: b.dataset.del, delete: true }); });
  box.querySelectorAll('[data-skip]').forEach((b) => { b.onclick = () => send({ id: b.dataset.skip, skip: true }); });
  box.querySelectorAll('[data-unskip]').forEach((b) => { b.onclick = () => send({ id: b.dataset.unskip, skip: false }); });
  box.querySelectorAll('[data-en]').forEach((c) => { c.onchange = () => {
    const s = mine.find((x) => x.id === c.dataset.en);
    send({ ...s, enabled: c.checked });
  }; });
}

// --------------- DNS bypass, top domains, new behaviour (devices) ---------------
Object.assign(EXTRA_EVENTS, { dnsBypass: (l) => { S.dnsBypass = l || []; mark('devices'); } });
const extraState3 = extraState;
extraState = (s) => { extraState3(s); S.dnsBypass = s.dnsBypass || []; };
const renderDevices4 = R.devices;
R.devices = () => {
  renderDevices4();
  const own = new Set((S.dnsBypass || []).filter((x) => !x.redirected).map((x) => x.ip));
  $('#devBody').querySelectorAll('tr[data-open-ip]').forEach((tr) => {
    if (own.has(tr.dataset.openIp)) tr.cells[0].insertAdjacentHTML('beforeend', '<span class="new dnsown" title="Asks an outside DNS server directly, past your firewall’s DNS. Open the device for details.">OWN DNS</span>');
  });
};
const renderDevice4 = renderDevice;
renderDevice = (d, ipd, m) => {
  renderDevice4(d, ipd, m);
  const anchor = [...$('#drawerBody').querySelectorAll('h2')].find((h) => h.textContent.startsWith('Countries it talks to'))?.parentElement;
  if (!anchor) return;
  const byp = d.dnsBypass || [], dom = d.domains || {}, nb = d.newBehaviour || [];
  const dnsHTML = byp.length
    ? byp.map((x) => `<div class="ev"><span class="tag ${x.redirected ? 'gry' : 'yel'}">${x.redirected ? 'redirected' : 'bypass'}</span><span><span class="mono">${esc(x.resolver)}</span>${x.name ? ' · ' + esc(x.name) : ''} · port ${esc(x.port)}</span><span class="muted small">last ${ago(x.last)}</span></div>`).join('')
      + `<div class="muted small" style="margin-top:6px;line-height:1.5">${byp.some((x) => !x.redirected) ? 'This device asks an outside DNS server directly, so your DNS filtering does not see those lookups. Browsers and phones do this with “secure DNS” or “private relay”; it can be turned off on the device, or blocked with a firewall rule for ports 53 and 853.' : 'A NAT rule on your firewall sends these lookups to your own DNS anyway.'}</div>`
    : '<div class="muted small">Uses your firewall’s DNS only (checked every minute in the connection table).</div>';
  let domHTML;
  if (!dom.source) {
    domHTML = '<div class="muted small" style="line-height:1.5">To see the domains this device looks up, connect AdGuard Home: set <span class="mono">ADGUARD_URL</span>, <span class="mono">ADGUARD_USER</span> and <span class="mono">ADGUARD_PASSWORD</span> in docker-compose.yml.</div>';
  } else {
    const top = dom.top || [], fresh = dom.newToday || [];
    domHTML = (top.length ? `<table class="mini-t">${top.map((x) => `<tr><td class="mono small" style="overflow-wrap:anywhere">${esc(x.domain)}</td><td class="num mono">${num(x.n)}</td><td>${x.blocked ? `<span class="tag red" title="Blocked by AdGuard Home">${num(x.blocked)} blocked</span>` : ''}</td></tr>`).join('')}</table>` : '<div class="empty">No lookups recorded yet.</div>')
      + `<h2 style="margin:12px 0 6px;font-size:13px">New today · ${num(fresh.length)}</h2>`
      + (dom.learning ? '<div class="muted small">Collecting a first day of lookups to compare with.</div>'
        : fresh.length ? `<div class="chips">${fresh.map((x) => `<span class="chip" style="cursor:default" title="first asked ${esc(new Date(x.first).toLocaleTimeString())}"><span class="mono small">${esc(x.domain)}</span>${x.blocked ? ' <span class="tag red">blocked</span>' : ''}</span>`).join('')}</div>` : '<div class="muted small">Nothing new today.</div>');
  }
  const nbHTML = nb.length
    ? nb.map((x) => `<div class="ev"><span class="tag yel">${x.kind === 'asn' ? 'network' : 'service'}</span><span>${esc(x.label)}</span><span class="muted small">${ago(x.first)}</span></div>`).join('')
    : '<div class="muted small">Nothing new in the last 7 days. A network or service port this device never used before shows up here, after 3 days of learning.</div>';
  anchor.insertAdjacentHTML('beforebegin', `
    <div><h2 style="margin-bottom:6px;font-size:14px">DNS</h2>${dnsHTML}</div>
    <div><h2 style="margin-bottom:6px;font-size:14px">Top domains · 7 days${dom.source ? ' <span class="muted small" style="font-weight:400">from ' + esc(dom.source) + '</span>' : ''}</h2>${domHTML}</div>
    <div><h2 style="margin-bottom:6px;font-size:14px">New behaviour · 7 days</h2>${nbHTML}</div>`);
};

// --------------- high-severity alerts stay pinned for 24 h until hidden ---------------
S.pinned = [];
S.showHidden = false;
async function loadPinned() {
  try { const r = await fetch('/api/alerts/high'); if (r.ok) S.pinned = await r.json(); } catch (e) { /* keep the last list */ }
  mark('threats', 'kpis');
}
const alertKey = (a) => `${a.ts}|${a.sid}|${a.src}|${a.sport || 0}`;
function threatRow(a, pin) {
  const btn = pin
    ? `<button type="button" class="mute" data-hide="${esc(pin.id)}" data-on="${pin.hidden ? 0 : 1}" title="${pin.hidden ? 'Show it in the pinned list again' : 'Hide this alert (it is still recorded)'}">${pin.hidden ? 'Unhide' : 'Hide'}</button>`
    : `<button type="button" class="mute" data-mute="${a.sid}" data-sig="${esc(a.sig)}" title="Hide this signature everywhere (it is still recorded)">Mute</button>`;
  const when = pin ? new Date(a.ts).toLocaleString([], { weekday: 'short', hour: '2-digit', minute: '2-digit' }) : hms(a.ts);
  return `<div class="th${pin ? ' pinned' : ''}${pin && pin.hidden ? ' hid' : ''}"><span class="sev ${a.sev}">${a.sev}</span><div style="min-width:0;flex:1">
      ${btn}
      <div class="sig" title="${esc(a.sig)}">${esc(a.sig)}</div>
      <div class="meta">${when} · ${a.cc && a.cc !== 'LAN' ? esc(a.cc) + ' ' : ''}<button type="button" class="ipl" data-ip="${esc(a.src)}">${esc(a.src)}</button>${a.sport ? ':' + a.sport : ''}${nameOf(a.src) ? ' <span class="nm">' + esc(nameOf(a.src)) + '</span>' : ''} → <button type="button" class="ipl" data-ip="${esc(a.dst)}">${esc(a.dst)}</button>${a.dport ? ':' + a.dport : ''}${nameOf(a.dst) ? ' <span class="nm">' + esc(nameOf(a.dst)) + '</span>' : ''} · ${esc(a.action)}</div></div></div>`;
}
R.threats = () => {
  const pins = S.pinned.filter((p) => !S.muted[p.sid]);
  const hiddenN = pins.filter((p) => p.hidden).length;
  const shownPins = pins.filter((p) => S.showHidden || !p.hidden);
  const pinKeys = new Set(pins.map(alertKey));
  const all = alertRows().filter((a) => !S.muted[a.sid]);
  const rest = all.filter((a) => !pinKeys.has(alertKey(a)));
  const list = rest.filter((a) => S.showLow || a.sev !== 'Low').slice(-60).reverse();
  const c = threatCounts();
  const mutedN = Object.keys(S.muted).length;
  $('#threatSum').textContent = `${live() ? 'Last hour' : rangeLabel()[0].toUpperCase() + rangeLabel().slice(1)}: ${num(c.High)} high · ${num(c.Med)} medium · ${num(c.Low)} low ${S.showLow ? 'shown' : 'hidden'}`;
  $('#mutedLink').hidden = !mutedN; $('#mutedLink').textContent = `${mutedN} muted signature${mutedN > 1 ? 's' : ''}`;
  $('#showHiddenL').hidden = !hiddenN && !S.showHidden;
  $('#showHiddenN').textContent = hiddenN;
  const pinHTML = shownPins.length ? `<div class="pinhead small">High severity · last 24 h</div>${shownPins.map((p) => threatRow(p, p)).join('')}${list.length ? '<div class="pinhead small">Recent</div>' : ''}` : '';
  $('#threats').innerHTML = pinHTML + (list.length ? list.map((a) => threatRow(a)).join('')
    : (shownPins.length ? '' : `<div class="empty">${all.length ? 'Only low-severity alerts. Tick “Show low” to see them.' : 'No Suricata alerts.'}</div>`));
};

// --------------- threats come from the server: exact counts, and noise can't push real alerts out ---------------
S.threatSet = null;
async function loadThreats() {
  try { S.threatSet = await api('/api/threats?range=live'); } catch (e) { /* keep the last set */ }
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
  const to = S.threatSet?.to || 0;
  for (const a of S.alerts) if (a.ts > to && !seen.has(alertKey(a)) && !S.muted[a.sid]) c[a.sev in c ? a.sev : 'Low']++;
  return c;
}
alertRows = () => (live() ? liveAlerts() : (S.hist?.alerts || []));
loadThreats();
setInterval(() => { if (live()) loadThreats(); }, 30000);
$('#showHidden').addEventListener('change', (e) => { S.showHidden = e.target.checked; mark('threats'); });
$('#threats').addEventListener('click', async (e) => {
  const b = e.target.closest('[data-hide]');
  if (!b) return;
  b.disabled = true;
  try { await post('/api/alerts/hide', { id: b.dataset.hide, hide: b.dataset.on === '1' }); await loadPinned(); }
  catch (err) { b.disabled = false; b.textContent = 'Failed'; }
});
Object.assign(EXTRA_EVENTS, {
  pinned: () => loadPinned(),
  muted: ((prev) => (m) => { prev(m); loadPinned(); if (typeof loadThreats === 'function') loadThreats(); })(EXTRA_EVENTS.muted),
});
loadPinned();
setInterval(loadPinned, 60000);

// --------------- compare stored configuration versions ---------------
const cmpWhen = (ts) => new Date(ts).toLocaleString([], { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit' });
async function openCompare() {
  openDrawer(`<div class="head"><div><div class="muted small">OPNsense configuration</div><h1 style="font-size:18px">Compare versions</h1></div>${closeBtn}</div><div id="cmpBody" class="muted">Loading…</div>`);
  let snaps;
  try { snaps = await api('/api/config/snapshots'); } catch (e) { $('#cmpBody').innerHTML = `<div class="status err">${esc(e.message)}</div>`; return; }
  if (snaps.length < 2) {
    $('#cmpBody').innerHTML = `<div class="empty">fwdash keeps a copy each time the configuration changes. ${snaps.length ? 'There is one copy so far' : 'There are no copies yet'}, and comparing needs two.</div>`;
    return;
  }
  const opt = (s) => `<option value="${s.ts}">${esc(cmpWhen(s.ts))}${s.user ? ' · ' + esc(s.user.split('@')[0]) : ''}${s.desc ? ' · ' + esc(s.desc) : ''}</option>`;
  const opts = snaps.map(opt).join('');
  $('#cmpBody').outerHTML = `<div class="cmpctl"><label class="small muted">From<select id="cmpFrom">${opts}</select></label><label class="small muted">To<select id="cmpTo">${opts}</select></label></div>
    <div id="cmpOut"></div>
    <p class="muted small" style="margin:0;line-height:1.5">fwdash keeps a copy each time the configuration changes, for up to 400 days. Passwords, keys and certificates are not stored; a changed one shows as “(secret) changed”.</p>`;
  const dayAgo = snaps.find((s) => s.ts <= snaps[0].ts - 864e5) || snaps[snaps.length - 1];
  $('#cmpFrom').value = String(dayAgo.ts === snaps[0].ts ? snaps[1].ts : dayAgo.ts);
  $('#cmpTo').value = String(snaps[0].ts);
  $('#cmpFrom').onchange = $('#cmpTo').onchange = runCompare;
  runCompare();
}
function cmpRow(c) {
  const sign = c.kind === 'add' ? '+' : c.kind === 'del' ? '−' : '~';
  const what = `${c.item ? '<b>' + esc(c.item) + '</b>' : ''}${c.item && c.field ? ' · ' : ''}${esc(c.field || '')}`;
  let tail = '';
  if (c.kind === 'add') tail = ' <span class="muted">added</span>';
  else if (c.kind === 'del') tail = ' <span class="muted">removed</span>';
  else if (!c.old && !c.new) tail = ' <span class="muted">changed</span>';
  const vals = c.kind === 'mod' && (c.old || c.new) ? `<div class="mono small"><span class="o">${esc(c.old || '(empty)')}</span> → <span class="n">${esc(c.new || '(empty)')}</span></div>` : '';
  return `<div class="cmprow ${c.kind}"><span class="k">${sign}</span><div style="min-width:0;overflow-wrap:anywhere">${what}${tail}${vals}</div></div>`;
}
async function runCompare() {
  let from = +$('#cmpFrom').value, to = +$('#cmpTo').value;
  if (from > to) [from, to] = [to, from];
  const out = $('#cmpOut');
  if (from === to) { out.innerHTML = '<div class="empty">Pick two different versions.</div>'; return; }
  out.innerHTML = '<div class="muted small">Comparing…</div>';
  let d;
  try { d = await api(`/api/config/compare?from=${from}&to=${to}`); } catch (e) { out.innerHTML = `<div class="status err">${esc(e.message)}</div>`; return; }
  if (!d.changes.length) { out.innerHTML = '<div class="empty">No differences.</div>'; return; }
  const groups = new Map();
  for (const c of d.changes) { if (!groups.has(c.section)) groups.set(c.section, { imp: c.important, list: [] }); groups.get(c.section).list.push(c); }
  out.innerHTML = `<div class="muted small">${num(d.total)} change${d.total > 1 ? 's' : ''} between ${esc(cmpWhen(from))} and ${esc(cmpWhen(to))}${d.total > d.changes.length ? ` · first ${num(d.changes.length)} shown` : ''}</div>`
    + [...groups].map(([sec, g]) => `<div class="cmpsec"><h2>${esc(sec)} <span class="muted small" style="font-weight:400">${g.list.length}</span>${g.imp ? ' <span class="tag red">watched</span>' : ''}</h2>
      ${g.list.slice(0, 200).map(cmpRow).join('')}${g.list.length > 200 ? `<div class="muted small">… ${g.list.length - 200} more</div>` : ''}</div>`).join('');
}
$('#cfgCompare').addEventListener('click', openCompare);
