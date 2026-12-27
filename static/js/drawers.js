// What opens at the side: an address, a device and what you can do with them on
// OPNsense, notifications, configuration changes and the report builder.
import { h, num, bytes, bps, when, ago, at, time, plural, icon, state, act, tag, note, empty, check, link, btn, kv, table, barList, legend, store, callout, showTip, hideTip, web, $ } from './dom.js';
import { S, api, post, changed, isPrivate, isLive, nameOf, cname } from './state.js';
import { drawer, closeDrawer, message, sure } from './sheet.js';
import { pauseBox, sinkBox, limitBox, dnsBox, closeConn } from './actions.js';
import { openSettings } from './settings.js';
import { openWhy, myWan } from './why.js';
import { heldBox } from './held.js';
import { PORTS, ip } from './panels-traffic.js';

const DAY = 864e5, wait = () => empty('Loading…');
const failed = (e) => callout('bad', 'This could not be loaded', e.message);
// drawn only when this drawer still shows the same thing
let turn = 0;
async function fetched(d, load, body) {
  const my = ++turn;
  let kids;
  try { kids = body(await load()); } catch (e) { kids = failed(e); }
  if (my !== turn || !d.el.isConnected) return;
  d.body.replaceChildren(...[kids].flat(5).filter(Boolean));
}
// show something on the page behind the windows
let goTo = () => {};
export const onGo = (f) => { goTo = f; };
const toLog = (a) => { S.cc = ''; changed('filter'); goTo('log', (b) => b.search(a)); };
const toFlows = (a) => { S.flowClient = a; changed('flow'); goTo('flows'); };

// block an address on the internet, or let it in again
function blockBox(a, x, m) {
  const on = x.blocklisted, first = !on && x.blocklistMissing;
  const why = on ? `Let ${a} in again? This takes it out of the alias fwdash_blocklist on OPNsense.` : first ? `Block ${a}? As this is the first one, fwdash also makes the alias fwdash_blocklist and a rule at the top of WAN that blocks the addresses in it. Applying that also applies other changes that are still waiting in OPNsense, if there are any.` : `Block ${a}? This adds it to the alias fwdash_blocklist on OPNsense, and your rule with that alias blocks it.`;
  return sure(on ? 'Stop blocking' : 'Block this address', why, on ? 'Let it in' : 'Block', async () => { await post('/api/block', { ip: a, remove: on, setup: first }); openAddress(a, on ? 'No longer blocked' : 'Blocked on OPNsense'); });
}
// what others report about an address, when an AbuseIPDB account is set up
function reputation(a) {
  const box = h('div', {}, note('Asking AbuseIPDB…'));
  const at0 = (x) => (!x.reports ? 'Nobody reported this address in the last ' + x.days + ' days' : `${plural(x.reports, 'report')} by ${plural(x.users, 'person', 'people')} in the last ${x.days} days`);
  api('/api/reputation?ip=' + encodeURIComponent(a)).then((x) => {
    const tone = x.score >= 75 ? 'bad' : x.score >= 25 ? 'warn' : 'ok';
    box.replaceChildren(kv([['Abuse score', state(tone, `${x.score} of 100`)], ['Reports', [at0(x), x.last ? h('small', {}, 'last one ', time(x.last)) : null]], x.usage ? ['Used as', x.usage] : null, x.tor ? ['Tor', 'It is a Tor exit'] : null, x.safe ? ['Trusted', 'On the list of trusted addresses of AbuseIPDB'] : null]), note(web('https://www.abuseipdb.com/check/' + encodeURIComponent(a), 'See the reports on AbuseIPDB')));
  }, (e) => box.replaceChildren(note(state('warn', 'AbuseIPDB: ' + e.message))));
  return [h('h3', {}, 'What others say about it'), box];
}
export function openIP(a) { if (isPrivate(a) && !S.fwIPs.has(a)) openDevice(a); else openAddress(a); }

const nameForm = (a, hint, d, sub) => {
  const m = message(), i = h('input', { type: 'text', name: 'name', value: nameOf(a), placeholder: hint || 'For example: Printer 2nd floor', maxlength: 64, 'aria-label': 'Name' });
  return [h('form', { class: 'inline', on: { submit: async (e) => { e.preventDefault(); try { await post('/api/name', { ip: a, name: i.value }); const n = i.value.trim() || hint; d.title(n || a, sub || (n ? a : '')); m.show(true, i.value.trim() ? 'Name saved' : 'Name taken out'); } catch (x) { m.show(false, x.message); } } } }, i, h('button', { class: 'btn', type: 'submit' }, 'Save')), m];
};
const events = (l) => (l?.length ? h('ul', { class: 'plain' }, l.map((e) => h('li', { class: 'ev' }, h('span', { class: 'dim' }, time(e.ts, at)), e.kind === 'BLOCK' ? act('block') : e.kind === 'PASS' ? act('pass') : state('warn', 'Threat'), h('span', {}, e.text)))) : note('Nothing in the stored history.'));
const copy = (a) => btn('Copy address', async (e) => { const b = e.currentTarget; try { await navigator.clipboard.writeText(a); b.textContent = 'Copied'; } catch { b.textContent = a; } });

function openAddress(a, done) {
  const d = drawer(a, 'Address', wait());
  fetched(d, () => api('/api/ip?ip=' + encodeURIComponent(a)), (x) => {
    const g = x.geo || {}, local = g.private, top = Math.max(1, ...(x.hourly || [0]));
    d.title(nameOf(a) || a, nameOf(a) ? a : local ? 'Local address' : 'Address on the internet');
    const m = message();
    if (done) m.show(true, done);
    return [
      h('div', { class: 'tags' }, x.blocklisted ? state('bad', 'You blocked it') : null, !local && x.geoBlocked ? state('bad', 'Its country is blocked') : null, x.threats24h ? state('warn', `${plural(x.threats24h, 'threat')} in 24 hours`) : null),
      local ? nameForm(a, '', d, nameOf(a) ? a : 'Local address') : null,
      local ? null : [h('div', { class: 'inline' }, x.blocklistError ? null : blockBox(a, x)), m, x.blocklistError ? note(state('warn', 'Blocking does not work now: ' + x.blocklistError)) : null, x.viaProxy ? note(`This sender comes in through ${x.viaProxy}, so its traffic arrives from the address of the proxy. Blocking it here does not stop it; block it on the proxy.`) : null],
      kv([!local ? ['Country', g.cc ? `${cname(g.cc)} (${g.cc})` : 'Unknown'] : null, !local ? ['Network', [g.org || 'Unknown', g.asn ? h('small', {}, 'AS' + g.asn) : null]] : null, ['DNS name', x.rdns || 'None'], ['First seen', x.firstSeen ? time(x.firstSeen) : 'Not in the history'], ['Last seen', x.lastSeen ? time(x.lastSeen) : 'Not in the history']]),
      h('div', { class: 'figs' }, h('div', { class: 'fig' }, h('span', {}, 'Blocked, 24 h'), h('b', { class: x.blocks24h ? 'bad' : null }, num(x.blocks24h))), h('div', { class: 'fig' }, h('span', {}, 'Allowed, 24 h'), h('b', {}, num(x.passes24h))), h('div', { class: 'fig' }, h('span', {}, 'Threats, 24 h'), h('b', { class: x.threats24h ? 'warn' : null }, num(x.threats24h)))),
      !local && S.more.repOn ? reputation(a) : null,
      h('h3', {}, 'Blocked per hour, last 24 hours'), h('div', { class: 'hours' }, (x.hourly || []).map((n, i) => h('span', { css: { '--v': (n / top * 100).toFixed(0) + '%' }, on: { pointermove: (e) => showTip(e.clientX, e.clientY, h('b', {}, num(n)), i === 23 ? 'this hour' : `${23 - i} hours ago`), pointerleave: hideTip } }))), h('div', { class: 'ends' }, h('span', {}, '24 hours ago'), h('span', {}, 'now')),
      x.ports?.length ? [h('h3', {}, 'Ports it tried'), barList(x.ports.map((p) => [PORTS[p.label] || 'Port ' + p.label, p.n, 'port ' + p.label]), num, 'blocked')] : null,
      h('h3', {}, 'Recent events'), events(x.events),
      h('div', { class: 'acts2' }, btn('Show in the log', () => toLog(a)), /^[\d.]+$/.test(a) && !local ? btn('Why is it blocked?', () => openWhy({ src: a, dst: myWan() })) : null, copy(a)),
    ];
  });
}

function openDevice(a) {
  const d = drawer(nameOf(a) || a, 'Device', wait());
  fetched(d, () => Promise.all([api('/api/device?ip=' + encodeURIComponent(a)), api('/api/ip?ip=' + encodeURIComponent(a))]), ([x, y]) => {
    const v = x.device || {}, name = nameOf(a) || v.name, top = Math.max(1, ...x.days.map((q) => q.down + q.up)), learning = x.learningSince && Date.now() - x.learningSince < DAY, fresh = x.behaviourSince && Date.now() - x.behaviourSince < 3 * DAY, conns = h('div', {}), m = message();
    d.title(name || a, [a, v.mac].filter(Boolean).join(', '));
    const load = async (e) => {
      const b = e.currentTarget;
      b.disabled = true;
      try {
        const c = (await api('/api/conns?ip=' + encodeURIComponent(a))).conns || [];
        conns.replaceChildren(c.length ? h('div', {}, note(`${plural(c.length, 'open connection')}, the biggest first. A device opens a closed one again when it still needs it.`), table(['With', '#Data', '#Open for'], c.slice(0, 80).map((q) => { const out = q.src === a, r = out ? q.dst : q.src, p = out ? q.dport : q.sport; return [[h('button', { type: 'button', class: 'link addr', 'data-ip': r }, q.host || nameOf(r) || r), h('small', {}, [q.host || nameOf(r) ? r : '', `${(q.proto || '').toUpperCase()} ${PORTS[p] || ''} ${p || ''}`.replace(/ +/g, ' ').trim(), out ? '' : 'incoming', q.cc && q.cc !== 'LAN' ? cname(q.cc) : '', q.org].filter(Boolean).join(', ')), closeConn(q)], bytes(q.bytesIn + q.bytesOut), q.age]; }))) : note('No open connections.'));
      } catch (err) { conns.replaceChildren(failed(err)); }
      b.disabled = false; b.textContent = 'Refresh';
    };
    return [
      v.mac ? heldBox(v.mac) : null,
      h('div', { class: 'tags' }, v.online ? state('ok', 'Online') : state('', 'Offline'), v.new ? tag('warn', 'New device') : null, v.iface ? tag('', v.iface) : null, v.vendor ? tag('', v.vendor) : null),
      nameForm(a, v.name, d, [a, v.mac].filter(Boolean).join(', ')),
      v.mac ? [check('Tell me when it goes offline or comes back', !!S.more.watch?.[v.mac], (on) => post('/api/watch', { mac: v.mac, watch: on }).then(() => m.show(true, on ? 'You get a notification when it goes offline or comes back' : 'No longer watched'), (e) => m.show(false, e.message))), m] : null,
      kv([['Now', x.now && (x.now.down || x.now.up) ? `${bps(x.now.down)} down, ${bps(x.now.up)} up` : 'No traffic'], ['First seen', v.firstSeen > 1 ? time(v.firstSeen) : 'Before fwdash was installed'], v.lastSeen && !v.online ? ['Last seen', time(v.lastSeen)] : null]),
      pauseBox(a, v.mac),
      h('h3', {}, `Data per day, ${bytes(x.days.reduce((s, q) => s + q.down + q.up, 0))} this week`),
      h('div', { class: 'days' }, x.days.map((q) => h('div', { on: { pointermove: (e) => showTip(e.clientX, e.clientY, q.day, `${bytes(q.down)} down, ${bytes(q.up)} up`), pointerleave: hideTip } }, h('div', { class: 'col' }, h('i', { class: 'up', css: { '--v': (q.up / top * 100).toFixed(1) + '%' } }), h('i', { class: 'dn', css: { '--v': (q.down / top * 100).toFixed(1) + '%' } })), h('b', {}, q.down + q.up ? bytes(q.down + q.up) : '0'), h('small', {}, q.day.split(' ')[0])))),
      legend([['var(--s1)', 'Download'], ['var(--s2)', 'Upload']]),
      limitBox(a),
      h('h3', {}, 'New behaviour, last 7 days'),
      x.newBehaviour?.length ? h('ul', { class: 'plain' }, x.newBehaviour.map((q) => h('li', {}, tag('warn', q.kind === 'asn' ? 'network' : 'service'), ' ' + q.label, h('small', {}, time(q.first))))) : null,
      note(fresh ? `fwdash learns the usual networks and services of this device until ${at(x.behaviourSince + 3 * DAY)}.` : x.newBehaviour?.length ? 'Networks and services this device never used before.' : 'Nothing new. A network or service this device never used before shows up here.'),
      h('h3', {}, 'Goes to most, last 7 days'),
      x.dests.length ? table(['To', '#Data'], x.dests.map((q) => [[h('button', { type: 'button', class: 'link addr', 'data-ip': q.ip }, q.domain || q.host || q.ip), h('small', {}, [q.domain || q.host ? q.ip : '', q.cc && q.cc !== 'LAN' ? cname(q.cc) : '', q.org].filter(Boolean).join(', '))], bytes(q.bytes)])) : note('No traffic stored yet.'),
      note(S.dnsClients.includes(a) ? 'The names are the ones it asked the DNS of OPNsense.' : 'This device does not use the DNS of OPNsense, so the names are the owners\' own DNS names.'),
      dnsBox(x),
      h('h3', {}, 'Countries it talks to'),
      x.countries.length ? h('div', { class: 'ccs' }, x.countries.map((c) => h('span', { class: 'cc', title: c.firstSeen ? 'First on ' + when(c.firstSeen) : null }, h('b', {}, c.cc), ' ' + cname(c.cc), c.bytes ? h('span', {}, bytes(c.bytes)) : null, c.firstSeen > Date.now() - 7 * DAY && !learning ? tag('warn', 'New') : null))) : null,
      note(learning ? 'fwdash learns the usual countries of this device for 24 hours. After that, a new country gives a notification.' : 'A country it never talked to before gives a notification.'),
      h('h3', {}, `Blocked attempts, last 7 days: ${num(x.blocked7d)}`),
      x.blocks.length ? table(['To', 'Rule', '#Times'], x.blocks.map((q) => [[ip(q.dst), h('small', {}, q.dport ? `${PORTS[q.dport] || 'port'} ${q.dport}` : '')], q.rule, num(q.n)])) : note('None, of the rules that log their connections.'),
      sinkBox(a),
      h('h3', {}, 'Connections now'), conns, h('div', {}, btn('Show the connections', load)),
      h('h3', {}, 'Recent events'), events((y.events || []).slice(0, 15)),
      h('div', { class: 'acts2' }, btn('Why is something blocked?', () => openWhy({ src: a })), btn('Show in the log', () => toLog(a)), btn('Show whom it talks to', () => toFlows(a)), copy(a)),
    ];
  });
}

export function openChange(c) {
  const d = drawer(c.desc || 'Configuration change', `${c.user || 'unknown'}, ${when(c.ts)}`, wait());
  fetched(d, () => api('/api/config/diff?id=' + encodeURIComponent(c.id)), (x) => {
    const l = (x.lines || []).filter((q) => !/^(---|\+\+\+) /.test(q));
    return l.length ? [h('pre', { class: 'diff' }, l.map((q) => h('span', { class: { '+': 'add', '-': 'del', '@': 'hunk' }[q[0]] || null }, q || ' '))), note('+ was added, − was taken out. Passwords, keys and certificates are left out.')] : note(x.note || 'No difference.');
  });
}
// two of the copies fwdash keeps of the configuration, side by side in words
export function openCompare() {
  const d = drawer('Compare two versions', 'The configuration of OPNsense', wait());
  fetched(d, () => api('/api/config/snapshots'), (all) => {
    const about = note('fwdash keeps a copy each time the configuration changes, for up to 400 days, without passwords, keys and certificates. A changed one shows as “(secret) changed”.');
    if (all.length < 2) return [empty(all.length ? 'There is one copy so far. Comparing needs two.' : 'There are no copies yet.'), about];
    const old = all.find((q) => q.ts <= all[0].ts - DAY) || all.at(-1), out = h('div', {}), list = (label, v) => h('select', { 'aria-label': label, on: { change: () => run() } }, all.map((q) => h('option', { value: q.ts, selected: q.ts === v }, [when(q.ts).replace(/:\d\d$/, ''), (q.user || '').split('@')[0], q.desc].filter(Boolean).join(', '))));
    const a = list('From', old.ts === all[0].ts ? all[1].ts : old.ts), b = list('To', all[0].ts);
    let n = 0;
    async function run() {
      const my = ++n, [from, to] = [+a.value, +b.value].sort((x, y) => x - y);
      if (from === to) { out.replaceChildren(empty('Choose two different versions.')); return; }
      out.replaceChildren(empty('Comparing…'));
      let kids;
      try { kids = differences(await api(`/api/config/compare?from=${from}&to=${to}`)); } catch (e) { kids = [failed(e)]; }
      if (my === n) out.replaceChildren(...kids);
    }
    run();
    return [h('div', { class: 'two pickers' }, h('label', {}, 'From', a), h('label', {}, 'To', b)), out, about];
  });
}
function differences(x) {
  if (!x.changes.length) return [empty('No differences.')];
  const by = new Map(), does = { add: 'added', del: 'taken out' };
  for (const c of x.changes) by.set(c.section, [...(by.get(c.section) || []), c]);
  return [note(plural(x.total, 'difference') + (x.total > x.changes.length ? `, the first ${num(x.changes.length)} are shown.` : '.')),
    ...[...by].flatMap(([t, l]) => [h('h3', {}, t, l[0].important ? tag('warn', 'important') : null), h('ul', { class: 'plain' }, l.slice(0, 200).map((c) => h('li', {}, h('b', {}, [c.item, c.field].filter(Boolean).join(', ')), ' ' + (does[c.kind] || (c.old || c.new ? '' : 'changed')), c.kind === 'mod' && (c.old || c.new) ? h('small', {}, `${c.old || 'empty'} became ${c.new || 'empty'}`) : null))), l.length > 200 ? note(`and ${num(l.length - 200)} more`) : ''].filter(Boolean))];
}

// ---------- notifications ----------
const BAD = new Set(['threat_high', 'zenarmor_threat', 'zenarmor_down', 'wan_down', 'service_down', 'login_failed', 'conn_lost']), GOOD = new Set(['weekly_summary', 'login_success', 'firmware_update']);
const CHANNELS = ['teamsUrl', 'ntfyUrl', 'tgToken', 'discordUrl'];
export function openNotifications() {
  S.unread = 0; store.set('seen', Date.now()); changed('notify');
  const d = drawer('Notifications', '', wait());
  fetched(d, () => api('/api/notify'), (x) => {
    const c = x.settings, list = h('ul', { class: 'rows notes' }), msg = message(), head = h('h3', {}), older = btn('Show older', load), clear = h('span', {});
    let total = x.total, oldest = x.recent.at(-1)?.id || 0;
    const count = (n) => { total = n; head.textContent = `Last ${plural(c.keepDays || 7, 'day')}: ${num(n)}`; clear.replaceChildren(...(n ? [sure('Delete all', `Delete all ${num(n)}?`, 'Delete', async () => { await post('/api/notify/delete', { all: true }); list.replaceChildren(); count(0); older.hidden = true; })] : [])); if (!n) list.replaceChildren(h('li', {}, 'Nothing yet.')); };
    const item = (n) => h('li', { class: BAD.has(n.kind) ? 'bad' : GOOD.has(n.kind) ? 'ok' : 'warn' }, h('i', { class: 'dotk' }), h('div', { class: 'grow1' }, h('b', {}, n.title), n.body ? h('p', {}, n.body) : null, h('small', {}, time(n.ts), ', ', h('span', { class: CHANNELS.some((k) => c[k]) && n.sent.startsWith('not sent') ? 'state warn' : null }, n.sent))),
      h('button', { type: 'button', class: 'iconb', 'aria-label': 'Delete: ' + n.title, title: 'Delete', on: { click: async (e) => { const b = e.currentTarget; b.disabled = true; try { const r = await post('/api/notify/delete', { id: n.id }); b.closest('li').remove(); count(r.total); } catch { b.disabled = false; } } } }, icon('bin', 16)));
    async function load() { try { const r = await api('/api/notify/list?limit=30&before=' + oldest); list.append(...r.items.map(item)); if (r.items.length) oldest = r.items.at(-1).id; count(r.total); older.hidden = r.items.length < 30; } catch (e) { msg.show(false, e.message); } }
    count(total); list.append(...x.recent.map(item)); older.hidden = total <= x.recent.length;

    return [h('div', { class: 'fhead' }, head, h('div', { class: 'inline' }, clear, btn('Settings', () => { d.close(); openSettings(); }, { ic: 'settings' }))), CHANNELS.some((k) => c[k]) ? null : note('They are only listed here. ', link('Send them to your phone or Teams too', () => { d.close(); openSettings('send'); })), msg, list, older];
  });
}

// ---------- reports ----------
const PERIODS = [['15m', 'Last 15 minutes'], ['1h', 'Last hour'], ['24h', 'Last 24 hours'], ['7d', 'Last 7 days'], ['30d', 'Last 30 days'], ['1y', 'Last year'], ['month', 'This month'], ['lastmonth', 'Last month'], ['custom', 'Choose dates']];
const TITLE = { overview: 'Overview', map: 'Traffic by country', fwlog: 'Firewall log', tops: 'Most blocked', traffic: 'Traffic per device', threats: 'Threats', rules: 'Rule usage', crowdsec: 'CrowdSec', zenarmor: 'Zenarmor', devices: 'Devices', wireguard: 'WireGuard', exposure: 'Open to the internet', security: 'Logins and certificates', datause: 'Data used', services: 'Services', quality: 'Connection quality', opnsense: 'OPNsense status', flows: 'Who talks to whom' };
const download = (url) => { const a = h('a', { href: url, download: '' }); document.body.append(a); a.click(); a.remove(); };
export function openExport() {
  const d = drawer('Export', '', wait());
  fetched(d, () => api('/api/panels'), (panels) => {
    const saved = store.get('reportPanels', null), on = Array.isArray(saved) ? saved : panels.map((p) => p.id), now = isLive() ? '24h' : S.range, msg = message(), local = (t) => new Date(t - new Date(t).getTimezoneOffset() * 6e4).toISOString().slice(0, 16);
    const radio = (name, v, t, sub, first) => h('label', { class: 'check' }, h('input', { type: 'radio', name, value: v, checked: first }), h('span', {}, t, sub ? h('small', {}, sub) : null));
    const dates = h('div', { class: 'inline', hidden: true }, h('input', { type: 'datetime-local', name: 'from', 'aria-label': 'From', value: local(Date.now() - DAY) }), 'to', h('input', { type: 'datetime-local', name: 'to', 'aria-label': 'To', value: local(Date.now()) }));
    const range = h('select', { name: 'range', 'aria-label': 'Period', on: { change: () => { dates.hidden = range.value !== 'custom'; } } }, PERIODS.map(([k, l]) => h('option', { value: k, selected: k === now }, l)));
    const all = (v) => { for (const c of form.querySelectorAll('[name=p]')) c.checked = v; };
    const form = h('form', { class: 'form', on: { submit: (e) => {
      e.preventDefault();
      const f = new FormData(form), ids = f.getAll('p');
      if (!ids.length) { msg.show(false, 'Choose at least one panel'); return; }
      const p = new URLSearchParams({ format: f.get('format'), range: range.value, panels: ids.length === panels.length ? 'all' : ids.join(',') });
      if (range.value === 'custom') { const a = new Date(f.get('from')).getTime(), b = new Date(f.get('to')).getTime(); if (!(a < b)) { msg.show(false, 'The start must be before the end'); return; } p.set('from', a); p.set('to', b); }
      store.set('reportPanels', ids);
      msg.show(true, 'Making the report. Your browser saves it when it is ready.');
      download('/api/report?' + p);
    } } },
    h('h3', {}, 'What kind of file'), radio('format', 'html', 'HTML', 'With graphs and tables. Open it in a browser, or print it to make a PDF.', true), radio('format', 'csv', 'CSV', 'For a spreadsheet: a zip with one file per table.'), radio('format', 'txt', 'Text', 'Columns in plain text.'),
    h('h3', {}, 'Which period'), range, dates,
    h('div', { class: 'fhead' }, h('h3', {}, 'Which panels'), h('span', {}, link('All', () => all(true)), ' ', link('None', () => all(false)))), h('div', { class: 'two' }, panels.map((p) => h('label', { class: 'check' }, h('input', { type: 'checkbox', name: 'p', value: p.id, checked: on.includes(p.id) }), h('span', {}, TITLE[p.id] || p.title, p.ranged ? null : h('small', {}, 'as it is now'))))),
    h('div', { class: 'acts2' }, h('button', { type: 'submit', class: 'btn main' }, 'Make the report')), msg);
    const filt = [S.act !== 'all' ? (S.act === 'block' ? 'blocked only' : 'allowed only') : '', S.iface, S.q && '“' + S.q + '”'].filter(Boolean).join(', ');
    const raw = h('form', { class: 'form', on: { submit: (e) => { e.preventDefault(); const f = new FormData(raw), p = new URLSearchParams({ kind: f.get('kind'), range: f.get('range2') }); if (f.get('kind') === 'fw') { if (S.act !== 'all') p.set('action', S.act); if (S.iface) p.set('iface', S.iface); if (S.q) p.set('q', S.q); } download('/api/export?' + p); } } },
      radio('kind', 'fw', 'Firewall log', filt ? 'Only what the log shows: ' + filt : '', true), radio('kind', 'alerts', 'Threats'), radio('kind', 'clients', 'Data per device'), radio('kind', 'peers', 'Whom devices talk to'), radio('kind', 'traffic', 'Speed of the interfaces'),
      h('h3', {}, 'Which period'), h('select', { name: 'range2', 'aria-label': 'Period' }, PERIODS.slice(1, 4).map(([k, l]) => h('option', { value: k, selected: k === (['1h', '24h', '7d'].includes(now) ? now : '7d') }, l))), h('div', { class: 'acts2' }, h('button', { type: 'submit', class: 'btn' }, 'Save as CSV')));
    return [form, h('details', { class: 'raw' }, h('summary', {}, 'The measurements themselves, per minute'), raw)];
  });
}
export { closeDrawer };
