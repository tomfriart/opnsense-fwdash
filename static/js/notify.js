// Notifications: the bell, the list and settings drawer, and the custom alert rules editor.
// --------------- notifications ---------------
import { $, esc, num, ago, api, post } from './util.js';
import { S, R, mark } from './state.js';
import { openDrawer, closeBtn, msg } from './ui.js';
const NCOLOR = { dns_bypass: '#fbbf24', new_behaviour: '#fbbf24', zenarmor_threat: '#fb7185', zenarmor_down: '#f43f5e', threat_high: '#fb7185', new_device: '#fbbf24', client_bw: '#38bdf8', wan_down: '#f43f5e', block_spike: '#fb923c', wg_offline: '#64748b', new_country: '#fbbf24', config_change: '#a78bfa', config_drift: '#f43f5e', conn_lost: '#f43f5e', firmware_update: '#2dd4bf', vulnerable: '#fb7185', crowdsec_ban: '#fb7185', weekly_summary: '#38bdf8', login_failed: '#f43f5e', login_success: '#64748b', cert_expiry: '#fbbf24', service_down: '#f43f5e', dhcp_pool: '#fb923c', data_limit: '#38bdf8', custom_rule: '#a78bfa' };
const DAYS = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
function noteHTML(n) {
  return `<div class="note"><span class="dot" style="background:${NCOLOR[n.kind] || '#64748b'}"></span><div style="flex:1;min-width:0">
    <div style="font-size:13px;font-weight:500">${esc(n.title)}</div><div class="small muted" style="white-space:pre-line">${esc(n.body)}</div>
    <div class="mono small muted" style="margin-top:4px" title="${esc(new Date(n.ts).toLocaleString([], { hourCycle: 'h23' }))}">${ago(n.ts)} · ${esc(n.sent)}</div></div>
    <button type="button" class="ndel" data-del="${esc(n.id)}" aria-label="Delete this notification" title="Delete">×</button></div>`;
}
async function openNotify() {
  S.unread = 0; localStorage.setItem('fwdash.seen', String(Date.now())); mark('bell');
  openDrawer(`<div class="head"><h1>Notifications</h1>${closeBtn}</div><div class="muted">Loading…</div>`);
  let d;
  try { d = await api('/api/notify'); } catch (err) { $('#drawerBody').insertAdjacentHTML('beforeend', `<div class="status err">${esc(err.message)}</div>`); return; }
  const c = d.settings;
  const order = ['threat_high', 'new_device', 'new_country', 'new_behaviour', 'dns_bypass', 'client_bw', 'wan_down', 'block_spike', 'wg_offline', 'crowdsec_ban', 'zenarmor_threat', 'zenarmor_down', 'config_change', 'config_drift', 'conn_lost', 'firmware_update', 'vulnerable', 'weekly_summary', 'login_failed', 'login_success', 'cert_expiry', 'service_down', 'dhcp_pool', 'data_limit', 'custom_rule'];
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
  let oldest = d.recent.at(-1)?.id || 0;
  const setTotal = (t) => { $('#nTotal').textContent = num(t); $('#nClear').hidden = !t; if (!t) $('#nList').innerHTML = '<div class="empty">Nothing yet.</div>'; };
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
