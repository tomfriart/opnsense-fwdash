'use strict';
// Second batch of features: CrowdSec, rule usage, OPNsense status and
// config changes, gateway history, device details, muted signatures,
// CSV export, and phone install. Shares globals with app.js.

Object.assign(S, { crowdsec: {}, rules: [], firmware: {}, configs: [], muted: {}, fwIPs: [], dnsClients: [],
  ruleFilter: 'all', gwRange: '24h', gwName: '', gw: null,
  hideFw: localStorage.getItem('fwdash.hideFw') !== '0' });

const EXTRA_PARTS = ['rules', 'crowdsec', 'opn'];
const EXTRA_EVENTS = {
  crowdsec: (c) => { S.crowdsec = c; mark('crowdsec'); },
  rules: (r) => { S.rules = r; mark('rules'); },
  firmware: (f) => { S.firmware = f; mark('opn'); },
  config: (c) => { S.configs = c; mark('opn'); },
  muted: (m) => { S.muted = m || {}; mark('threats', 'kpis'); },
};
function extraState(s) {
  Object.assign(S, { crowdsec: s.crowdsec || {}, rules: s.rules || [], firmware: s.firmware || {}, configs: s.configs || [],
    muted: s.muted || {}, fwIPs: Array.isArray(s.fwIPs) ? s.fwIPs : Object.keys(s.fwIPs || {}), dnsClients: s.dnsClients || [] });
}
function extraBoot() {
  $('#hideFw').checked = S.hideFw;
  loadGW();
  setInterval(loadGW, 60000);
  if ('serviceWorker' in navigator && window.isSecureContext) navigator.serviceWorker.register('sw.js').catch(() => {});
}
const ccName = (cc) => (cc && NAME[cc]) || cc || '?';

// --------------- hide firewall traffic in the flow diagram ---------------
$('#hideFw').addEventListener('change', (e) => {
  S.hideFw = e.target.checked;
  localStorage.setItem('fwdash.hideFw', S.hideFw ? '1' : '0');
  mark('sankey');
});

// --------------- muted signatures ---------------
$('#threats').addEventListener('click', async (e) => {
  const b = e.target.closest('[data-mute]');
  if (!b) return;
  b.disabled = true;
  try { await post('/api/mute', { sid: +b.dataset.mute, sig: b.dataset.sig, mute: true }); }
  catch (err) { b.disabled = false; b.textContent = 'Failed'; }
});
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

// --------------- CrowdSec ---------------
R.crowdsec = () => {
  const c = S.crowdsec || {};
  if (!c.updated) { $('#crowdsec').innerHTML = '<div class="empty">Waiting for CrowdSec data…</div>'; $('#csState').textContent = ''; return; }
  $('#csState').innerHTML = c.running ? '<span class="tag grn">running</span>' : '<span class="tag red">not running</span>';
  const bans = c.bans || [], alerts = c.alerts || [];
  $('#crowdsec').innerHTML = `
    <div class="mini" style="margin-bottom:12px"><div><span class="muted small">Local bans now</span><b style="color:#fb7185">${num(bans.length)}</b></div>
      <div><span class="muted small">Community blocklist</span><b>${num((c.community || 0) + (c.community6 || 0))}</b></div>
      <div><span class="muted small">Alerts</span><b>${num(alerts.length)}</b></div></div>
    <h2 style="font-size:13px;margin:0 0 6px">Active bans</h2>
    ${bans.length ? bans.map((b) => `<div class="th" style="margin-bottom:6px"><span class="sev High">${esc(b.action || 'ban')}</span><div style="min-width:0;flex:1">
      <div class="sig">${esc(prettyScenario(b.reason))}</div>
      <div class="meta">${b.cc ? esc(b.cc) + ' ' : ''}<button type="button" class="ipl" data-ip="${esc(b.ip)}">${esc(b.ip)}</button> · ${esc(b.as || '')} · ${num(b.events)} events · ends in ${esc(b.expires)}</div></div></div>`).join('') : '<div class="empty" style="padding:8px 0">No active local bans.</div>'}
    <h2 style="font-size:13px;margin:12px 0 6px">Recent alerts</h2>
    <div class="cs-alerts">${alerts.slice(0, 12).map((a) => `<div class="ev"><span class="mono muted">${a.created ? ago(a.created) : ''}</span><span>${esc(prettyScenario(a.reason))}</span>
      <span>${a.cc ? esc(a.cc) + ' ' : ''}<button type="button" class="ipl" data-ip="${esc(a.ip)}">${esc(a.ip)}</button></span></div>`).join('') || '<div class="empty">No alerts.</div>'}</div>
    <p class="muted small" style="margin:10px 0 0;line-height:1.5">The community blocklist is shared by all CrowdSec users. Your firewall drops these IPs before any other rule.</p>`;
};
function prettyScenario(s) {
  const t = String(s || '').split('/').pop().replace(/[-_]/g, ' ');
  return t ? t[0].toUpperCase() + t.slice(1) : '?';
}

// --------------- rule usage ---------------
R.rules = () => {
  const all = S.rules || [];
  if (!all.length) { $('#ruleBody').innerHTML = '<tr><td colspan="7" class="empty">Loading rules…</td></tr>'; return; }
  const loaded = all.filter((r) => r.enabled && r.hasStats);
  const unused = loaded.filter((r) => r.packets === 0);
  const disabled = all.filter((r) => !r.enabled);
  $('#ruleSum').innerHTML = `${num(all.length)} rules · ${num(loaded.length)} active · <b style="color:#fbbf24">${num(unused.length)} never matched</b> since the counters last reset · ${num(disabled.length)} disabled. OPNsense resets the counters whenever the rules are reloaded, so “never matched” is only meaningful after a few days.`;
  const list = S.ruleFilter === 'unused' ? unused : S.ruleFilter === 'disabled' ? disabled : all;
  const maxP = Math.max(1, ...loaded.map((r) => r.packets));
  $('#ruleBody').innerHTML = list.length ? list.map((r) => {
    const act = (r.action || '').toLowerCase();
    return `<tr class="${r.enabled ? '' : 'off'}">
      <td><div class="rname" title="${esc(r.desc)}">${esc(r.desc || '(no description)')}${r.auto ? ' <span class="tag gry">automatic</span>' : ''}</div>
        ${r.hasStats ? `<div class="rbar"><span style="width:${Math.max(r.packets ? 1 : 0, Math.sqrt(r.packets / maxP) * 100).toFixed(1)}%"></span></div>` : ''}</td>
      <td>${esc(r.iface || 'any')}</td>
      <td><span class="act ${act === 'pass' ? 'pass' : 'block'}">${esc(act || '?')}</span></td>
      ${r.hasStats ? `<td class="num mono">${r.packets ? num(r.packets) : '<span style="color:#fbbf24">0</span>'}</td><td class="num mono">${fmtBytes(r.bytes)}</td><td class="num mono">${num(r.states)}</td><td class="num mono">${num(r.evals)}</td>`
        : `<td colspan="4" class="muted small">${r.enabled ? 'not loaded in pf' : 'disabled'}</td>`}</tr>`;
  }).join('') : '<tr><td colspan="7" class="empty">No rules in this view.</td></tr>';
};
$('#ruleSeg').addEventListener('click', (e) => {
  const b = e.target.closest('button'); if (!b) return;
  S.ruleFilter = b.dataset.rf;
  $('#ruleSeg').querySelectorAll('button').forEach((x) => x.classList.toggle('on', x === b));
  mark('rules');
});

// --------------- OPNsense status and config changes ---------------
R.opn = () => {
  const f = S.firmware || {};
  const upd = f.status === 'update' || f.status === 'upgrade';
  $('#opnStatus').innerHTML = f.version ? `<dl>
      <dt>Version</dt><dd class="mono">${esc(f.version)}</dd>
      <dt>Updates</dt><dd>${upd ? `<span class="tag yel">${esc(f.message)}</span>` : `<span class="tag grn">Up to date</span>`}</dd>
      ${f.needsReboot ? '<dt>Reboot</dt><dd><span class="tag red">Reboot needed</span></dd>' : ''}
      ${upd && (f.packages || []).length ? `<dt>Packages</dt><dd class="small"><details${f.packages.length <= 6 ? ' open' : ''}><summary>${f.packages.length} package${f.packages.length > 1 ? 's' : ''}${f.updateReboots ? ' · <b style="color:#fbbf24">reboots</b>' : ''}</summary>
        ${f.packages.map((p) => `<div class="mono">${esc(p.name)} <span class="muted">${p.kind === 'upgrade' || p.kind === 'downgrade' ? esc(p.from) + ' → ' + esc(p.to) : p.kind === 'remove' ? esc(p.from) + ' (removed)' : esc(p.to) + ' (' + esc(p.kind) + ')'}</span></div>`).join('')}</details></dd>` : ''}
      ${f.major ? `<dt>Major upgrade</dt><dd><span class="tag yel">${esc(f.major)} available</span></dd>` : ''}
      <dt>Last check</dt><dd class="muted small">${esc(f.checked || '—')}</dd></dl>` : '<div class="empty">Waiting…</div>';
  const c = S.configs || [];
  $('#cfgList').innerHTML = c.length ? c.slice(0, 10).map((x) => `<div class="ev"><span class="mono muted" title="${esc(new Date(x.ts).toLocaleString())}">${ago(x.ts)}</span><span title="${esc(x.desc)}">${esc(x.desc)}</span><span class="muted small">${esc((x.user || '').split('@')[0])}</span></div>`).join('')
    : '<div class="empty">No changes recorded.</div>';
};

// --------------- gateway history ---------------
async function loadGW() {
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
    if (p.down > 0) downBars += `<rect x="${x(p.ts).toFixed(1)}" y="${T}" width="${bw.toFixed(1)}" height="${H - T - B}" fill="#f43f5e" opacity=".18"><title>${esc(new Date(p.ts).toLocaleString())}: gateway down</title></rect>`;
    if (p.loss > 0.05) lossBars += `<rect x="${x(p.ts).toFixed(1)}" y="${yL(p.loss).toFixed(1)}" width="${bw.toFixed(1)}" height="${(H - B - yL(p.loss)).toFixed(1)}" fill="#fb7185" opacity=".75"><title>${esc(new Date(p.ts).toLocaleString())}: ${p.loss.toFixed(1)}% loss</title></rect>`;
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
  const fmtT = (t) => S.gwRange === '7d' ? new Date(t).toLocaleDateString([], { weekday: 'short', day: 'numeric' }) : new Date(t).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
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
// app.js uses the same resizeT timer and this listener runs last, so it must redraw everything
window.addEventListener('resize', () => { clearTimeout(resizeT); resizeT = setTimeout(() => mark('sankey', 'chart', 'gw', 'pins'), 200); });

// --------------- device details (private IPs) ---------------
const openIPBasic = openIP;
openIP = async (ip) => {
  if (!isPriv(ip) || (S.fwIPs || []).includes(ip)) return openIPBasic(ip);
  openDrawer(`<div class="head"><div><div class="muted small">Device</div><h1 style="font-size:22px">${esc(nameOf(ip) || ip)}</h1></div>${closeBtn}</div><div class="muted">Loading…</div>`);
  let d, ipd;
  try { [d, ipd] = await Promise.all([api('/api/device?ip=' + encodeURIComponent(ip)), api('/api/ip?ip=' + encodeURIComponent(ip))]); }
  catch (err) { $('#drawerBody').insertAdjacentHTML('beforeend', `<div class="status err">${esc(err.message)}</div>`); return; }
  renderDevice(d, ipd);
};
function renderDevice(d, ipd, msg) {
  const dev = d.device || {};
  const name = nameOf(d.ip) || dev.name || '';
  const maxDay = Math.max(1, ...d.days.map((x) => x.down + x.up));
  const weekTotal = d.days.reduce((a, x) => a + x.down + x.up, 0);
  const week = Date.now() - 7 * 864e5;
  const learning = d.learningSince && Date.now() - d.learningSince < 864e5;
  const usesUnbound = (S.dnsClients || []).includes(d.ip);
  const now = d.now ? fmtBps(d.now.down) + ' down · ' + fmtBps(d.now.up) + ' up' : 'idle';
  openDrawer(`
    <div class="head"><div><div class="muted small">Device</div><h1 style="font-size:22px">${esc(name || d.ip)}</h1>
      <div class="mono small muted">${esc(d.ip)}${dev.mac ? ' · ' + esc(dev.mac) : ''}</div></div>${closeBtn}</div>
    <div class="tags">${dev.online ? '<span class="tag grn">Online</span>' : '<span class="tag gry">Offline</span>'}${dev.iface ? `<span class="tag gry">${esc(dev.iface)}</span>` : ''}${dev.vendor ? `<span class="tag gry">${esc(dev.vendor)}</span>` : ''}${dev.new ? '<span class="tag yel">New device</span>' : ''}</div>
    <dl>
      <dt>Name</dt><dd><form id="nameForm" style="display:flex;gap:6px"><input type="text" id="nameIn" value="${esc(nameOf(d.ip))}" placeholder="${esc(dev.name || 'e.g. Living room TV')}" maxlength="64" aria-label="Device name"><button class="btn" type="submit">Save</button></form></dd>
      <dt>Right now</dt><dd class="mono">${now}</dd>
      <dt>First seen</dt><dd>${dev.firstSeen > 1 ? ago(dev.firstSeen) : 'before fwdash was installed'}</dd>
      <dt>Domain names</dt><dd class="small">${usesUnbound ? 'Uses OPNsense DNS, so destinations show the names it looked up.' : 'Does not use OPNsense DNS. Destinations show reverse-DNS names where they exist.'}</dd>
    </dl>
    <div><h2 style="margin-bottom:8px;font-size:14px">Data use per day · ${fmtBytes(weekTotal)} this week</h2>
      <div class="daybars">${d.days.map((x) => `<div title="${esc(x.day)}: ${fmtBytes(x.down)} down, ${fmtBytes(x.up)} up"><div class="stack"><span class="up" style="height:${(x.up / maxDay * 100).toFixed(1)}%"></span><span class="down" style="height:${(x.down / maxDay * 100).toFixed(1)}%"></span></div><b class="mono">${x.down + x.up ? fmtBytes(x.down + x.up) : '—'}</b><span class="muted">${esc(x.day.split(' ')[0])}</span></div>`).join('')}</div>
      <div class="chips" style="margin-top:6px"><span class="small muted"><i class="sw" style="background:#38bdf8"></i> download</span><span class="small muted"><i class="sw" style="background:#a78bfa"></i> upload</span></div></div>
    <div><h2 style="margin-bottom:6px;font-size:14px">Top destinations · 7 days</h2>
      ${d.dests.length ? `<table class="mini-t">${d.dests.map((x) => `<tr><td><button type="button" class="ipl" data-ip="${esc(x.ip)}">${esc(x.domain || x.host || x.ip)}</button>${x.domain || x.host ? `<div class="mono small muted">${esc(x.ip)}</div>` : ''}</td><td class="small">${x.cc ? `<span class="cc">${esc(x.cc)}</span>` : ''}${esc(x.org || '')}</td><td class="num mono">${fmtBytes(x.bytes)}</td></tr>`).join('')}</table>` : '<div class="empty">No traffic recorded yet. Destinations are stored from now on.</div>'}</div>
    <div><h2 style="margin-bottom:6px;font-size:14px">Countries it talks to</h2>
      <div class="chips">${d.countries.length ? d.countries.map((c) => `<span class="chip" style="cursor:default" title="${esc(ccName(c.cc))}${c.firstSeen ? ', first seen ' + esc(new Date(c.firstSeen).toLocaleString()) : ''}"><span class="cc">${esc(c.cc)}</span>${esc(ccName(c.cc))}${c.bytes ? ' · ' + fmtBytes(c.bytes) : ''}${c.firstSeen > week && !learning ? ' <span class="new">NEW</span>' : ''}</span>`).join('') : '<span class="muted small">None yet.</span>'}</div>
      <div class="muted small" style="margin-top:6px;line-height:1.5">${learning ? 'Still learning this device’s normal countries (first 24 hours). After that, a new country triggers the “new country” notification.' : 'A country this device has never contacted before triggers the “new country” notification.'}</div></div>
    <div><h2 style="margin-bottom:6px;font-size:14px">Blocked attempts · 7 days · ${num(d.blocked7d)}</h2>
      ${d.blocks.length ? d.blocks.map((b) => `<div class="ev blk"><span class="mono">${num(b.n)}×</span><span class="mono">${esc(b.dst)}${b.dport ? ':' + b.dport : ''}</span><span class="muted small">${esc(b.rule)}</span></div>`).join('') : '<div class="empty">None. Only rules with logging turned on are counted.</div>'}</div>
    <div><h2 style="margin-bottom:4px;font-size:14px">Recent firewall events</h2>
      ${(ipd.events || []).length ? ipd.events.slice(0, 15).map((e) => `<div class="ev"><span class="mono muted">${hms(e.ts)}</span><span class="k ${e.kind}">${e.kind}</span><span>${esc(e.text)}</span></div>`).join('') : '<div class="empty">Nothing in the stored history.</div>'}</div>
    <div class="actions"><button type="button" class="btn" id="filterBtn">Filter log to this device</button><button type="button" class="btn" id="flowBtn">Show its flows</button></div>
    <div id="ipMsg">${msg || ''}</div>`);
  $('#filterBtn').onclick = () => { S.search = d.ip; $('#search').value = d.ip; mark('log'); closeDrawer(); document.querySelector('.log').scrollIntoView({ behavior: 'smooth', block: 'center' }); };
  $('#flowBtn').onclick = () => { S.flowClient = d.ip; mark('sankey'); closeDrawer(); $('#sankey').scrollIntoView({ behavior: 'smooth', block: 'center' }); };
  $('#nameForm').onsubmit = async (e) => {
    e.preventDefault();
    try { await post('/api/name', { ip: d.ip, name: $('#nameIn').value }); $('#ipMsg').innerHTML = '<div class="status ok">Name saved.</div>'; }
    catch (err) { $('#ipMsg').innerHTML = `<div class="status err">${esc(err.message)}</div>`; }
  };
}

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
