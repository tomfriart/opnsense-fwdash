// Exposure, logins and certificates, CrowdSec, rule usage and Zenarmor.
import { $, esc, num, fmtBytes, ago, post, daysLeft } from './util.js';
import { S, R, mark, nameOf } from './state.js';
import { confirmBox } from './ui.js';

// --------------- 1. exposure ---------------
R.exposure = () => {
  const list = (S.more.exposure || []).filter((e) => e.enabled);
  const off = (S.more.exposure || []).length - list.length;
  $('#exposure').innerHTML = list.length ? `<table class="rules"><thead><tr><th>What</th><th>Port</th><th>Goes to</th><th>Allowed from</th><th class="num">Open now</th><th class="num">Blocked<br>24 h</th></tr></thead><tbody>
    ${list.map((e) => `<tr><td><span class="tag ${e.kind === 'forward' ? 'yel' : 'gry'}">${e.kind === 'forward' ? (e.via === 'tunnel' ? 'Tunnel forward' : 'Port forward') : (e.iface.startsWith('all interfaces') ? 'Floating rule' : 'WAN rule')}</span> ${esc(e.desc || '(no description)')}<div class="muted small">${esc(e.iface)}</div></td>
      <td class="mono">${esc(e.proto || 'any')}/${esc(e.port || 'any')}</td>
      <td class="mono">${e.target ? `<button type="button" class="ipl" data-ip="${esc(e.target)}">${esc(e.target)}</button>${e.tport ? ':' + esc(e.tport) : ''}${nameOf(e.target) ? `<div class="nm small">${esc(nameOf(e.target))}</div>` : ''}` : '<span class="muted">this firewall</span>'}</td>
      <td>${esc(e.source)}${e.geo ? `<div class="small" style="color:${e.geo.startsWith('before') ? '#fbbf24' : 'var(--soft)'}">GeoIP: ${esc(e.geo)}</div>` : ''}</td>
      <td class="num mono">${e.kind === 'forward' ? num(e.states) : '<span class="muted" title="OPNsense counts packets for rules">' + num(e.packets) + ' pkts</span>'}</td>
      <td class="num mono">${e.blocked ? `<span style="color:#fb7185">${num(e.blocked)}</span>` : '0'}</td></tr>`).join('')}</tbody></table>
    <p class="muted small" style="margin:8px 0 0;line-height:1.5">${off ? num(off) + ' disabled forwards and rules are not shown. ' : ''}Forwards on internal networks (LAN, VLANs) are left out: the internet cannot reach them. A tunnel forward is reachable when the far end of the VPN (a VPS, say) forwards to it.</p>`
    : '<div class="empty">Nothing is exposed: no enabled port forwards or inbound WAN pass rules.</div>';
};

// --------------- 4 + 5. logins and certificates ---------------
R.security = () => {
  const ls = S.more.logins || [];
  const real = ls.filter((l) => !l.fallback);
  const fails = real.filter((l) => !l.ok);
  $('#logins').innerHTML = (fails.length ? `<div class="status err" style="margin-bottom:8px">${num(fails.length)} failed login${fails.length > 1 ? 's' : ''} in the recent log</div>` : '') +
    (real.length ? `<div class="logins">${real.slice(0, 10).map((l) => `<div class="ev"><span class="mono muted" title="${esc(new Date(l.ts).toLocaleString([], { hourCycle: 'h23' }))}">${ago(l.ts)}</span><span class="k ${l.ok ? 'PASS' : 'BLOCK'}">${l.ok ? 'OK' : 'FAIL'}</span><span>${esc(l.user)} · ${esc(l.service)} · <span class="mono">${esc(l.from)}</span></span></div>`).join('')}</div>`
      : '<div class="empty">No logins in the recent log.</div>') +
    (ls.length > real.length ? `<p class="muted small" style="margin:6px 0 0">${num(ls.length - real.length)} TOTP checks that came right before a password check (the same attempt) are hidden.</p>` : '');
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
      <div class="meta">${b.cc ? esc(b.cc) + ' ' : ''}<button type="button" class="ipl" data-ip="${esc(b.ip)}">${esc(b.ip)}</button> · ${esc(b.as || '')} · ${num(b.events)} events · ends in ${esc(b.expires)}</div></div>${b.id ? `<button type="button" class="btn small" data-unban="${esc(b.id)}" data-ip="${esc(b.ip)}" style="align-self:center">Unban</button>` : ''}</div>`).join('') : '<div class="empty" style="padding:8px 0">No active local bans.</div>'}
    <h2 style="font-size:13px;margin:12px 0 6px">Recent alerts</h2>
    <div class="cs-alerts">${alerts.slice(0, 12).map((a) => `<div class="ev"><span class="mono muted">${a.created ? ago(a.created) : ''}</span><span>${esc(prettyScenario(a.reason))}</span>
      <span>${a.cc ? esc(a.cc) + ' ' : ''}<button type="button" class="ipl" data-ip="${esc(a.ip)}">${esc(a.ip)}</button></span></div>`).join('') || '<div class="empty">No alerts.</div>'}</div>
    <p class="muted small" style="margin:10px 0 0;line-height:1.5">The community blocklist is shared by all CrowdSec users. Your firewall drops these IPs before any other rule.</p>`;
};
function prettyScenario(s) {
  const t = String(s || '').split('/').pop().replace(/[-_]/g, ' ');
  return t ? t[0].toUpperCase() + t.slice(1) : '?';
}

$('#crowdsec').addEventListener('click', async (e) => {
  const b = e.target.closest('[data-unban]'); if (!b) return;
  e.stopPropagation();
  const ok = await confirmBox(b.closest('.th').parentElement, `Unban ${b.dataset.ip}?`, 'This deletes the CrowdSec decision, so this IP can reach you again until CrowdSec bans it anew. To block it permanently instead, use “Block this IP” in its details.', 'Unban');
  if (!ok) return;
  b.disabled = true;
  try { const r = await post('/api/crowdsec/unban', { id: +b.dataset.unban }); b.textContent = r.ok ? 'Unbanned' : r.result; }
  catch (err) { b.disabled = false; b.textContent = 'Failed'; }
});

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
