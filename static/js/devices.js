// Devices: the table, the device drawer, pausing, the sinkhole, live connections, pause schedules and watching.
import { $, esc, num, fmtBps, fmtBytes, hms, ago, api, post, hm } from './util.js';
import { S, R, mark, nameOf, ccName } from './state.js';
import { openDrawer, closeDrawer, closeBtn, msg, confirmBox, BELL_ON } from './ui.js';
import { openIP } from './ipinfo.js';

R.devices = () => {
  const d = S.devices || [];
  const online = d.filter((x) => x.online).length;
  $('#devTitle').textContent = `Devices · ${online} online of ${d.length}`;
  const paused = S.more.paused || {}, sched = S.more.schedOn || {}, watch = S.more.watch || {};
  const ownDNS = new Set((S.dnsBypass || []).filter((x) => !x.redirected).map((x) => x.ip));
  // after the name: paused by hand or by a schedule, watched, asks an outside DNS server
  const tags = (x) => {
    const dev = d.find((y) => y.ip === x.ip);
    return (x.ip in paused ? '<span class="new paused">PAUSED</span>'
      : x.ip in sched ? `<span class="new paused" title="Paused by a schedule until ${esc(hm(sched[x.ip]))}">SCHEDULED</span>` : '')
      + ((S.more.sinkhole || {})[x.ip] ? `<span class="new sinked" title="Traffic to ${num(S.more.sinkhole[x.ip].length)} destination(s) goes to fwdash’s fake server. Open the device for details.">SINKHOLED</span>` : '')
      + (dev && watch[dev.mac] ? `<span class="watched" title="Watched: you get a notification when it goes offline or comes back">${BELL_ON}</span>` : '')
      + ((S.dnsServers || {})[x.ip] ? '<span class="new dnssrv" title="An AdGuard Home server from the fwdash settings: it asks the internet for DNS on behalf of your devices.">DNS SERVER</span>' : '')
      + (ownDNS.has(x.ip) ? '<span class="new dnsown" title="Asks an outside DNS server directly, past your firewall’s DNS. Open the device for details.">OWN DNS</span>' : '');
  };
  $('#devBody').innerHTML = d.length ? d.map((x) => `<tr data-open-ip="${esc(x.ip)}">
    <td><span class="on-dot" style="background:${x.online ? '#2dd4bf' : '#475569'}" title="${x.online ? 'online' : 'offline'}"></span><b style="font-weight:500">${esc(nameOf(x.ip) || x.name || 'unknown')}</b>${x.new ? '<span class="new">NEW</span>' : ''}${tags(x)}</td>
    <td class="mono">${esc(x.ip)}</td><td>${esc(x.vendor || '—')}</td><td>${esc(x.iface)}</td>
    <td class="mono">${x.down + x.up > 0 ? fmtBps(x.down + x.up) : '<span class="muted">—</span>'}</td>
    <td class="muted">${x.firstSeen > 1 ? ago(x.firstSeen) : 'before fwdash'}</td></tr>`).join('') : '<tr><td colspan="6" class="empty">Loading devices…</td></tr>';
};

// --------------- device drawer ---------------
export async function openDevice(ip) {
  openDrawer(`<div class="head"><div><div class="muted small">Device</div><h1 style="font-size:22px">${esc(nameOf(ip) || ip)}</h1></div>${closeBtn}</div><div class="muted">Loading…</div>`);
  let d, ipd;
  try { [d, ipd] = await Promise.all([api('/api/device?ip=' + encodeURIComponent(ip)), api('/api/ip?ip=' + encodeURIComponent(ip))]); }
  catch (err) { $('#drawerBody').insertAdjacentHTML('beforeend', `<div class="status err">${esc(err.message)}</div>`); return; }
  renderDevice(d, ipd);
}
function renderDevice(d, ipd, note) {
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
    ${dnsSections(d)}
    <div><h2 style="margin-bottom:6px;font-size:14px">Countries it talks to</h2>
      <div class="chips">${d.countries.length ? d.countries.map((c) => `<span class="chip" style="cursor:default" title="${esc(ccName(c.cc))}${c.firstSeen ? ', first seen ' + esc(new Date(c.firstSeen).toLocaleString([], { hourCycle: 'h23' })) : ''}"><span class="cc">${esc(c.cc)}</span>${esc(ccName(c.cc))}${c.bytes ? ' · ' + fmtBytes(c.bytes) : ''}${c.firstSeen > week && !learning ? ' <span class="new">NEW</span>' : ''}</span>`).join('') : '<span class="muted small">None yet.</span>'}</div>
      <div class="muted small" style="margin-top:6px;line-height:1.5">${learning ? 'Still learning this device’s normal countries (first 24 hours). After that, a new country triggers the “new country” notification.' : 'A country this device has never contacted before triggers the “new country” notification.'}</div></div>
    <div><h2 style="margin-bottom:6px;font-size:14px">Blocked attempts · 7 days · ${num(d.blocked7d)}</h2>
      ${d.blocks.length ? d.blocks.map((b) => `<div class="ev blk"><span class="mono">${num(b.n)}×</span><span class="mono">${esc(b.dst)}${b.dport ? ':' + b.dport : ''}</span><span class="muted small">${esc(b.rule)}</span></div>`).join('') : '<div class="empty">None. Only rules with logging turned on are counted.</div>'}</div>
    <div><h2 style="margin-bottom:4px;font-size:14px">Recent firewall events</h2>
      ${(ipd.events || []).length ? ipd.events.slice(0, 15).map((e) => `<div class="ev"><span class="mono muted">${hms(e.ts)}</span><span class="k ${esc(e.kind)}">${esc(e.kind)}</span><span>${esc(e.text)}</span></div>`).join('') : '<div class="empty">Nothing in the stored history.</div>'}</div>
    ${pauseSection(d)}
    <div class="actions"><button type="button" class="btn" id="filterBtn">Filter log to this device</button><button type="button" class="btn" id="flowBtn">Show its flows</button></div>
    <div id="ipMsg">${note || ''}</div>`);
  $('#filterBtn').onclick = () => { S.search = d.ip; $('#search').value = d.ip; mark('log'); closeDrawer(); document.querySelector('.log').scrollIntoView({ behavior: 'smooth', block: 'center' }); };
  $('#flowBtn').onclick = () => { S.flowClient = d.ip; mark('sankey'); closeDrawer(); $('#sankey').scrollIntoView({ behavior: 'smooth', block: 'center' }); };
  $('#nameForm').onsubmit = async (e) => {
    e.preventDefault();
    try { await post('/api/name', { ip: d.ip, name: $('#nameIn').value }); $('#ipMsg').innerHTML = '<div class="status ok">Name saved.</div>'; }
    catch (err) { $('#ipMsg').innerHTML = `<div class="status err">${esc(err.message)}</div>`; }
  };
  const ip = d.ip;
  $('#connBtn').onclick = () => loadConns(ip);
  $('#resumeBtn')?.addEventListener('click', () => doPause(ip, 0, true));
  $('#pauseBox').querySelectorAll('[data-pause]').forEach((b) => { b.onclick = () => doPause(ip, +b.dataset.pause, false); });
  if (S.sink) bindSink(ip);
  // the pause schedule and watching need the MAC address
  const mac = d.device?.mac;
  schedDev = mac ? { ip, mac } : null;
  if (!mac) return;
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
}
// DNS bypass, top domains (from AdGuard Home) and new behaviour
function dnsSections(d) {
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
        : fresh.length ? `<div class="chips">${fresh.map((x) => `<span class="chip" style="cursor:default" title="first asked ${esc(new Date(x.first).toLocaleTimeString([], { hourCycle: 'h23' }))}"><span class="mono small">${esc(x.domain)}</span>${x.blocked ? ' <span class="tag red">blocked</span>' : ''}</span>`).join('')}</div>` : '<div class="muted small">Nothing new today.</div>');
  }
  const nbHTML = nb.length
    ? nb.map((x) => `<div class="ev"><span class="tag yel">${x.kind === 'asn' ? 'network' : 'service'}</span><span>${esc(x.label)}</span><span class="muted small">${ago(x.first)}</span></div>`).join('')
    : '<div class="muted small">Nothing new in the last 7 days. A network or service port this device never used before shows up here, after 3 days of learning.</div>';
  return `
    <div><h2 style="margin-bottom:6px;font-size:14px">DNS</h2>${dnsHTML}</div>
    <div><h2 style="margin-bottom:6px;font-size:14px">Top domains · 7 days${dom.source ? ' <span class="muted small" style="font-weight:400">from ' + esc(dom.source) + '</span>' : ''}</h2>${domHTML}</div>
    <div><h2 style="margin-bottom:6px;font-size:14px">New behaviour · 7 days</h2>${nbHTML}</div>`;
}
// internet access: pause now, the pause schedule, watching, and live connections
function pauseSection(d) {
  const ip = d.ip, mac = d.device?.mac;
  const until = S.more.paused?.[ip];
  const paused = until !== undefined;
  return `<div class="pausebox" id="pauseBox"><h2 style="margin-bottom:6px;font-size:14px">Internet access</h2>
      ${paused ? `<div class="status err" style="margin-bottom:8px">Paused ${until ? 'until ' + new Date(until).toLocaleTimeString([], { hour: '2-digit', hourCycle: 'h23', minute: '2-digit' }) : 'until you resume it'}. The local network still works.</div>
        <button type="button" class="btn" id="resumeBtn">Resume internet</button>`
      : `<div class="small muted" style="margin-bottom:8px">Block this device from the internet for a while. It can still reach your local network.</div>
        <div class="chips">${[[30, '30 min'], [60, '1 hour'], [180, '3 hours'], [0, 'Until I resume']].map(([v, l]) => `<button type="button" class="btn" data-pause="${v}">${l}</button>`).join('')}</div>`}
      <div id="pauseMsg"></div></div>
    ${S.sink ? `<div class="pausebox" id="sinkBox">${sinkInner(ip)}</div>` : ''}
    ${mac ? `<div class="pausebox" id="schedBox"></div>
    <label class="watchline"><input type="checkbox" id="watchIn"${(S.more.watch || {})[mac] ? ' checked' : ''}> Notify me when this device goes offline or comes back
      <span class="muted small">noticed after 3 to 20 minutes, when OPNsense forgets the device</span></label><div id="watchMsg"></div>` : ''}
    <div><div class="head" style="margin-bottom:6px"><h2 style="font-size:14px">Live connections</h2><button type="button" class="btn small" id="connBtn">Show</button></div><div id="conns"></div></div>`;
}
// --------------- sinkhole ---------------
const v4 = (s) => s.split('.').reduce((n, x) => n * 256 + (+x), 0);
// does a log address belong to a destination (address or network; domains go by their learned addresses)
function sinkHit(addr, d) {
  const inNet = (a, cidr) => { const [net, bits] = cidr.split('/'), w = 2 ** (32 - bits); return Math.floor(v4(a) / w) === Math.floor(v4(net) / w); };
  if (!/^\d+\.\d+\.\d+\.\d+$/.test(addr)) return false;
  if (d.dest.includes('/')) return inNet(addr, d.dest);
  return addr === d.dest || (d.learned || []).includes(addr);
}
function sinkInner(ip) {
  const ds = S.more.sinkhole?.[ip] || [];
  const last = (d) => { if (!(S.more.sinkLog || {})[ip]) return 'hits not logged'; const e = (S.fw || []).filter((x) => x.src === ip && sinkHit(x.dst, d)).reduce((m, x) => Math.max(m, x.ts), 0); return e ? 'last hit ' + ago(e) : 'no hits in the live log'; };
  return `<h2 style="margin-bottom:6px;font-size:14px">Sinkhole</h2>
    <div class="small muted" style="margin-bottom:8px;line-height:1.5">Traffic from this device to these addresses goes to fwdash’s fake server instead, so the device thinks it got through. Plain HTTP gets an answer; HTTPS connects but never completes.</div>
    <label class="small" style="display:flex;gap:6px;align-items:center;margin-bottom:8px" title="Each connection this device makes to a sinkholed address shows in the firewall log (rule “rdr rule”). The firewall’s own traffic to the sink is never logged."><input type="checkbox" id="sinkLog"${(S.more.sinkLog || {})[ip] ? ' checked' : ''}> Show this device’s redirected traffic in the firewall log</label>
    ${ds.length ? `<table class="mini-t">${ds.map((d) => `<tr><td><span class="mono small" style="overflow-wrap:anywhere">${esc(d.dest)}</span>${(d.learned || []).length ? `<div class="muted small mono" style="overflow-wrap:anywhere">${(d.learned || []).map(esc).join(', ')}</div>` : ''}</td>
      <td class="muted small">${last(d)}</td><td><button type="button" class="btn small" data-unsink="${esc(d.dest)}">Remove</button></td></tr>`).join('')}</table>` : ''}
    <form id="sinkForm" style="display:flex;gap:6px;margin-top:8px"><input type="text" id="sinkIn" placeholder="IP, network or domain" maxlength="253" autocomplete="off" spellcheck="false" aria-label="Destination to sinkhole" style="flex:1;min-width:0"><button class="btn" type="submit">Add</button></form>
    <div id="sinkMsg"></div>`;
}
function bindSink(ip) {
  const box = $('#sinkBox');
  box.querySelectorAll('[data-unsink]').forEach((b) => { b.onclick = () => doSink(ip, b.dataset.unsink, true); });
  $('#sinkLog').onchange = async (e) => {
    if (!(S.more.sinkhole?.[ip] || []).length) return; // not set up yet: sent with the first destination
    const on = e.target.checked;
    try {
      msg($('#sinkMsg'), true, on ? 'Turning logging on…' : 'Turning logging off…');
      await post('/api/sinkhole', { ip, log: on });
      msg($('#sinkMsg'), true, on ? 'Redirected traffic is logged.' : 'Redirected traffic is no longer logged.');
    } catch (err) { e.target.checked = !on; msg($('#sinkMsg'), false, err.message); }
  };
  $('#sinkForm').onsubmit = (e) => { e.preventDefault(); const v = $('#sinkIn').value.trim(); if (v) doSink(ip, v, false); };
}
async function doSink(ip, dest, remove) {
  const box = $('#sinkBox');
  try {
    const first = !remove && !(S.more.sinkhole?.[ip] || []).length;
    const logOn = !!$('#sinkLog')?.checked;
    if (first) {
      const st = await api('/api/sinkhole/setup?ip=' + encodeURIComponent(ip) + '&dest=' + encodeURIComponent(dest));
      if (!st.snatOK) { msg($('#sinkMsg'), false, 'Outbound NAT is automatic: switch it to hybrid in Firewall → NAT → Outbound first.'); return; }
      const ok = await confirmBox(box, 'Set up the sinkhole for this device?', `fwdash adds to OPNsense:<br>• aliases <span class="mono">${esc(st.alias)}</span> and <span class="mono">${esc(st.alias)}_dns</span> (this device’s addresses and domains)<br>• two port forwards on <b>${esc(st.deviceIf)}</b>: this device’s TCP/UDP (any port) and ping to that alias go to <span class="mono">${esc(st.sink)}</span>${st.returnPath ? '' : `<br>• one outbound NAT rule on <b>${esc(st.sinkIf)}</b>, so the fake server’s replies go back through the firewall, and one pass rule there that lets that traffic out without logging it`}<br>• this device’s redirected traffic is <b>${logOn ? 'logged' : 'not logged'}</b> in the firewall log (you can change this later)<br><br>Applying also applies any other unapplied firewall and NAT changes pending in OPNsense. Removing the last destination deletes them again.`, 'Set up and add');
      if (!ok) return;
    }
    msg($('#sinkMsg'), true, remove ? 'Removing…' : 'Adding…');
    await post('/api/sinkhole', first ? { ip, dest, log: logOn } : { ip, dest, remove });
    openIP(ip);
  } catch (err) { msg($('#sinkMsg'), false, err.message); }
}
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

// --------------- pause schedules ---------------
const WEEK = [[1, 'Mon'], [2, 'Tue'], [3, 'Wed'], [4, 'Thu'], [5, 'Fri'], [6, 'Sat'], [0, 'Sun']];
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
export function refreshSchedBox() {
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
