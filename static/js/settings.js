// The settings, a page of its own: where notifications go, what they tell, quiet
// hours, own alert rules, watched and new devices, muted signatures and AbuseIPDB.
import { h, s, ago, plural, cap, icon, state, tag, note, empty, reading, check, link, btn, callout, kv } from './dom.js';
import { S, api, post, live, changed, savePrefs, reconnect } from './state.js';
import { queue, pending, spot } from './changes.js';
import { sheet, message, sure } from './sheet.js';
import { pauseFirst } from './actions.js';
import { heldList, waiting } from './held.js';
import { MARKS, markOf, markPatterns, loadWorld } from './map.js';

// what each notification is, in a few words; urgent ones are also sent in quiet hours
const TEXT = {
  threat_high: ['High-severity threat', 'From Suricata, with the sender and what it was after', true],
  crowdsec_ban: ['CrowdSec bans an address'],
  zenarmor_threat: ['Zenarmor finds malware or phishing', 'Not for parked or new domains', true],
  zenarmor_down: ['Zenarmor stops filtering', 'It is stopped or bypassed', true],
  login_failed: ['A login to OPNsense fails'], login_success: ['Someone logs in to OPNsense'],
  block_spike: ['Far more blocked connections than usual'],
  dns_bypass: ['A device skips your DNS', 'It asks a DNS server on the internet itself, or uses encrypted DNS'],
  vulnerable: ['OPNsense has a new known vulnerability', 'In one of its packages, checked every 6 hours'],
  wan_down: ['Trouble with an internet link', 'It goes down, loses over 5% of its packets, or is back', true],
  conn_lost: ['fwdash loses OPNsense or AdGuard', 'No answer for 5 minutes, or fwdash itself was not running', true],
  wg_offline: ['A WireGuard peer goes offline', 'Click the bell of a peer in the WireGuard tile to leave it out'],
  new_device: ['A new device joins the network'],
  quarantine: ['A new device waits for your approval', 'Only when you hold back new devices, see New devices', true],
  new_country: ['A device talks to a new country', 'One it never contacted before'],
  new_behaviour: ['A device does something new', 'A network or service it never used, after 3 days of learning. For the same devices as the new country'],
  client_bw: ['A device uses a lot of bandwidth'],
  data_limit: ['A device reaches its data limit', 'At 80% and at 100%. You set the limit in the details of the device'],
  dhcp_pool: ['A DHCP pool is almost full', 'From 90%'],
  config_change: ['The configuration changes'],
  config_drift: ['An important setting changes', 'Firewall rules, port forwards, aliases, intrusion detection, users, admin access or WireGuard', true],
  service_down: ['A service stops', '', true],
  firmware_update: ['An OPNsense update is available', '', true],
  fwdash_login: ['Someone types wrong passwords for fwdash', 'After five in a row, with the device they came from', true],
  self_vuln: ['fwdash itself has a known vulnerability', 'Checked once a day'],
  cert_expiry: ['A certificate runs out', 'Of OPNsense or of fwdash itself, also when renewing it failed'],
  weekly_summary: ['A summary of the week'],
  custom_rule: ['Notify me when one of my rules matches'],
  device_watch: ['Notify me when a watched device goes offline or comes back'],
};
const GROUPS = [
  ['Security', ['threat_high', 'crowdsec_ban', 'zenarmor_threat', 'zenarmor_down', 'login_failed', 'login_success', 'block_spike', 'dns_bypass', 'vulnerable']],
  ['Connection', ['wan_down', 'conn_lost', 'wg_offline']],
  ['Devices', ['new_device', 'quarantine', 'new_country', 'new_behaviour', 'client_bw', 'data_limit', 'dhcp_pool']],
  ['OPNsense', ['config_change', 'config_drift', 'service_down', 'firmware_update', 'cert_expiry']],
  ['fwdash', ['fwdash_login', 'self_vuln', 'weekly_summary']],
];
const TABS = { send: 'Sending', events: 'What to notify', rules: 'My alert rules', watch: 'Watched devices', held: 'New devices', muted: 'Muted signatures', rep: 'Address reputation', map: 'World map', pass: 'Password', cert: 'Certificate' };
const DAYS = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];

let P = null, pushed = false; // the open page; pushed: the back button leads to the page behind it
const HASH = '#settings', here = () => location.hash.startsWith(HASH);
const setHash = (tab, push) => history[push ? 'pushState' : 'replaceState']({ settings: true }, '', location.pathname + location.search + HASH + (tab ? '=' + tab : ''));

export function openSettings(tab = '', fromHash = false) {
  if (P) { if (TABS[tab]) P.go(tab); return; }
  const me = P = { go() {}, dirty: () => false, ask() {}, say() {} };
  me.win = sheet('full settings', 'Settings', {
    tools: signOut(me, 'btn'), // where the list of parts does not fit: small screens
    leave: () => { if (!me.dirty()) return true; me.ask(); return false; },
    onclose: () => { P = null; if (here()) { if (pushed) history.back(); else history.replaceState(null, '', location.pathname + location.search); } pushed = false; },
  });
  me.win.el.querySelector('.p-head .iconb').focus(); // not Sign out: Enter would sign you out
  if (!fromHash) { setHash(tab, true); pushed = true; }
  load(me, tab);
}
const signOut = (me, cls) => h('button', { type: 'button', class: cls + ' signout', on: { click: async () => {
  if (me.dirty()) { me.ask(); return; }
  try { await post('/api/auth/logout', {}); } catch (e) { me.say(e.message); return; }
  history.replaceState(null, '', location.pathname + location.search); // the next time fwdash opens as usual
  location.reload();
} } }, icon('signout', 18), 'Sign out');
async function load(me, tab) {
  me.win.body.replaceChildren(reading());
  let kids;
  try { kids = page(me, ...await Promise.all([api('/api/notify'), api('/api/rules/custom')]), tab); } catch (e) { me.dirty = () => false; kids = [callout('bad', 'The settings could not be loaded', e.message)]; }
  if (P === me) { me.win.body.replaceChildren(...kids); me.win.body.querySelector('nav [aria-current]')?.scrollIntoView({ block: 'nearest', inline: 'center' }); }
}
addEventListener('popstate', () => {
  if (here()) openSettings(location.hash.slice(HASH.length + 1), true);
  else if (P?.dirty()) { setHash('', true); P.ask(); } else if (P) { pushed = false; P.win.close(); }
});
addEventListener('beforeunload', (e) => { if (P?.dirty()) e.preventDefault(); });

// where to send: these fields are saved and shown again as they are named here
const FIELDS = ['teamsUrl', 'ntfyUrl', 'ntfyToken', 'fwdashUrl', 'tgToken', 'tgChat', 'discordUrl'];

// a piece of the real map with one kind of marks: France has traffic, Italy has none, Spain is allowed
const PIECE = ['FR', 'ES', 'PT', 'GB', 'BE', 'LU', 'DE', 'CH', 'IT', 'AT', 'SI', 'HR', 'BA', 'AD', 'MC', 'DZ', 'TN'], BUSY = { FR: '85%', BE: '62%', DE: '48%' };
function mapPiece(shapes, mark) {
  const id = 'example-' + mark, no = PIECE.filter((c) => c !== 'ES'), d = (list) => list.map((c) => shapes[c].d).join('');
  return s('svg', { viewBox: '447 166 58 40', 'aria-hidden': 'true', class: 'few', 'data-marks': mark, css: { '--u': 0.42 } }, s('defs', {}, markPatterns(id, mark, 0.42)),
    s('g', { class: 'land' }, PIECE.map((c) => s('path', { d: shapes[c].d, 'data-cc': c, class: c === 'ES' ? '' : 'no', css: { '--t': BUSY[c] || '0%' } }))),
    s('path', { d: d(no.filter((c) => !BUSY[c])), fill: `url(#${id}q)`, class: 'quiet' }), s('path', { d: d(no.filter((c) => BUSY[c])), fill: `url(#${id})` }));
}

// one switch with what it means, and its own settings while it is on
function row(sw, k, on, extra, fallback) {
  const [title, sub, urgent] = TEXT[k] || [fallback], box = h('input', { type: 'checkbox', role: 'switch', class: 'sw', checked: on }), more = extra ? h('div', { class: 'more' }, extra) : null;
  sw[k] = box;
  if (more) { const f = () => { more.hidden = !box.checked; }; box.addEventListener('change', f); f(); }
  return h('div', { class: 'srow' }, h('label', {}, h('span', { class: 'grow1' }, h('b', {}, title), urgent ? tag('warn', 'urgent') : null, sub ? h('small', {}, sub) : null), box), more);
}

function page(me, x, rules, first) {
  const c = x.settings, sw = {}, rows = h('div', { class: 'crules' });
  const n = (name, v, p = {}) => h('input', { type: 'number', name, value: v, min: 1, required: true, ...p }), pick = (name, opts, v, label) => h('select', { name, 'aria-label': label }, opts.map(([o, t]) => h('option', { value: o, selected: String(o) === String(v) }, t)));

  // ---------- sending ----------
  // an address or token that is saved comes back as dots; typing replaces it
  const secret = (name, label, p, how) => { const f = h('input', { type: 'text', id: name, name, value: c[name] || '', autocomplete: 'off', spellcheck: 'false', on: { focus: () => { if (f.value.startsWith('•')) f.select(); } }, ...p }); return { f, el: [h('div', { class: 'wide' }, h('label', { for: name }, label), h('div', { class: 'inline' }, f)), how ? note(how) : null] }; };
  const https = { placeholder: 'https://…', pattern: 'https://.+|•+', title: 'An address that starts with https://' };
  const teams = secret('teamsUrl', 'Address of the channel’s webhook', https, 'In Teams, open the menu of the channel, choose Workflows, then “Send webhook alerts to a channel”, and paste the address it gives you.');
  const ntfy = secret('ntfyUrl', 'Address of your topic', { placeholder: 'https://ntfy.sh/your-secret-topic', pattern: 'https?://.+|•+', title: 'An address such as https://ntfy.sh/your-secret-topic' }, 'Install the ntfy app on your phone and subscribe to a topic with a long name that nobody can guess: anyone who knows it can read along.');
  const access = secret('ntfyToken', 'Access token, only if your server asks for one', { placeholder: 'tk_…', pattern: 'tk_[0-9A-Za-z_\\-]+|•+', title: 'The token as ntfy shows it. It starts with tk_' }, 'You make one in the ntfy web app under Account, Access tokens, or with “ntfy token add” on your server. It must be allowed to write to the topic.');
  const opened = secret('fwdashUrl', 'Address of fwdash on your phone, for buttons in the notifications', { placeholder: 'https://192.0.2.10:8084', pattern: 'https?://[^\\/\\s]+/?', title: 'An address such as https://192.0.2.10:8084, with nothing behind it' }, ['With it, a notification gets a button to block an address, or to approve or pause a new device. It works where your phone can open fwdash: at home or over your VPN. Each button works once, for a day. Whoever can read your topic and reach fwdash can press it too. ', link('Use the address of this page', () => { opened.f.value = location.origin; sync(); })]);
  const token = secret('tgToken', 'Token of your bot', { placeholder: '123456789:AAF…', pattern: '[0-9A-Za-z:_\\-]+|•+', title: 'The token as BotFather shows it' }), chat = secret('tgChat', 'Number of the chat', { placeholder: '123456789' }, 'Ask @BotFather in Telegram for a new bot, and send your bot a message first: it may not start the conversation itself.');
  const discord = secret('discordUrl', 'Address of the channel’s webhook', https, 'In Discord, open the settings of the channel, then Integrations, Webhooks.');
  const CH = [['Microsoft Teams', () => teams.f.value, teams.el], ['ntfy', () => ntfy.f.value, [ntfy.el, access.el, opened.el]], ['Telegram', () => token.f.value && chat.f.value, [token.el, chat.el]], ['Discord', () => discord.f.value, discord.el]];
  const using = () => CH.filter(([, on]) => on()).map(([t]) => t), dots = CH.map(() => h('span', {}));
  const sentMsg = message(), last = x.recent.find((q) => q.sent !== 'quiet hours'), sending = async (e, path) => {
    const b = e.currentTarget;
    b.disabled = true;
    sentMsg.className = 'msg'; // what it said last time no longer counts
    try {
      if (!me.dirty() || await save()) {
        const r = await post(path);
        if (r.sent.startsWith('not sent')) sentMsg.show(false, using().length ? `Not sent: ${using().join(' and ')} did not take it. The log of fwdash says why.` : 'Not sent: fill in one of the channels first.');
        else sentMsg.show(!r.sent.includes('not sent'), 'Sent to ' + r.sent.replace(/ \+ /g, ' and '));
      }
    } catch (err) { sentMsg.show(false, err.message); }
    b.disabled = false;
  };
  const test = btn('Send a test', (e) => sending(e, '/api/notify/test')), threat = btn('Test with a threat', (e) => sending(e, '/api/notify/test?kind=threat'), { title: 'Sends the newest real high threat of the last 7 days again, marked as a test' });
  const more = [threat, btn('Test with Zenarmor', (e) => sending(e, '/api/notify/test?kind=zenarmor')), btn('Test with an update', (e) => sending(e, '/api/notify/test?kind=firmware'))];
  const from = h('input', { type: 'time', name: 'quietFrom', value: c.quietFrom || '23:00', required: true, 'aria-label': 'From' }), to = h('input', { type: 'time', name: 'quietTo', value: c.quietTo || '07:00', required: true, 'aria-label': 'To' }), quiet = h('input', { type: 'checkbox', role: 'switch', class: 'sw', checked: !c.quietOff }), hours = h('div', { class: 'more' }, 'from ', from, ' to ', to);
  const status = !using().length ? state('warn', 'Not set up: notifications are only listed in fwdash, under the bell') : !last ? null : last.sent.startsWith('not sent') ? state('warn', `The last one was ${last.sent}`) : last.sent.includes('not sent') ? state('warn', `The last one went to ${last.sent}`) : state('ok', `Last one sent ${ago(last.ts)}`);
  const send = [
    status, note('Fill in one or more. Each one gets every notification.'),
    h('div', { class: 'chans' }, CH.map(([t, on, el], i) => h('details', { open: !!on() || (i === 0 && !using().length) }, h('summary', {}, h('b', {}, t), dots[i]), h('div', {}, el)))),
    note('Anyone with these addresses can post in your channel, so fwdash shows a saved one only as dots. Clear a field to stop using it.'),
    h('div', { class: 'acts2' }, test, more, sentMsg),
    h('h3', {}, 'Quiet hours'),
    h('div', { class: 'srow' }, h('label', {}, h('span', { class: 'grow1' }, h('b', {}, 'Send nothing at night'), h('small', {}, 'They are still listed under the bell. Those marked urgent are always sent')), quiet), hours),
    h('h3', {}, 'How long to keep them'), h('label', { class: 'more' }, 'Keep notifications for ', n('keepDays', c.keepDays || 7, { max: 365 }), ' days'),
  ];

  // ---------- what to notify ----------
  const summary = h('pre', { hidden: true }), sendIt = btn('Send it now', (e) => sending(e, '/api/summary?range=7d'), { hidden: true });
  const example = link('Show this week’s', async () => {
    if (!summary.hidden) { summary.hidden = sendIt.hidden = true; example.textContent = 'Show this week’s'; return; }
    try { const s = await api('/api/summary?range=7d'); summary.textContent = s.title + '\n\n' + s.body; } catch (e) { summary.textContent = e.message; }
    summary.hidden = sendIt.hidden = false; example.textContent = 'Hide it';
  });
  const extra = {
    login_success: () => ['tell me about ', pick('loginMode', [['unusual', 'unusual logins only'], ['all', 'every login']], c.loginMode === 'all' ? 'all' : 'unusual', 'Which logins')],
    wg_offline: () => ['after ', n('wgMinutes', c.wgMinutes || 30, { max: 1440, 'aria-label': 'Minutes' }), ' minutes'],
    client_bw: () => ['over ', n('bwMbps', c.bwMbps, { 'aria-label': 'Mbps' }), ' Mbps for ', n('bwMinutes', c.bwMinutes, { 'aria-label': 'Minutes' }), ' minutes'],
    block_spike: () => ['more than ', n('spikeTimes', c.spikeTimes, { min: 1.5, step: 0.5, 'aria-label': 'Times' }), ' times the usual number'],
    cert_expiry: () => [n('certDays', c.certDays || 14, { max: 365, 'aria-label': 'Days' }), ' days before'],
    new_country: () => ['for ', pick('newCountryScope', [['iot', 'only IoT networks'], ['all', 'every device']], c.newCountryScope === 'all' ? 'all' : 'iot', 'Which devices')],
    weekly_summary: () => ['on ', pick('weeklyDay', DAYS.map((q, i) => [i, q]), c.weeklyDay, 'Day'), ' at ', pick('weeklyHour', Array.from({ length: 24 }, (_, i) => [i, String(i).padStart(2, '0') + ':00']), c.weeklyHour, 'Hour'), example, sendIt, summary],
  };
  const known = new Set(GROUPS.flatMap(([, l]) => l)), rest = Object.keys(x.titles).filter((k) => !known.has(k) && !TEXT[k]);
  const events = [note('Everything you switch on is listed under the bell, and sent to the channels you set up. Those marked ', tag('warn', 'urgent'), ' are also sent in quiet hours.'),
    h('div', { class: 'sgroups' }, GROUPS.map(([t, l], i) => h('section', {}, h('h3', {}, t), [...l, ...(i === GROUPS.length - 1 ? rest : [])].filter((k) => x.titles[k]).map((k) => row(sw, k, !!c.rules?.[k], extra[k]?.(), x.titles[k])))))];

  // ---------- my alert rules ----------
  const none = empty('You have no rules yet.');
  const one = (r = {}) => {
    const f = (label, name, p = {}, cls = '') => h('label', { class: cls }, label, h('input', { type: 'text', name, value: r[name] || '', autocomplete: 'off', ...p }));
    const on = h('select', { name: 'on', on: { change: () => fit() } }, [['fw', 'The firewall log'], ['flow', 'Live traffic of devices']].map(([v, t]) => h('option', { value: v, selected: (r.on || 'fw') === v }, t)));
    const el = h('fieldset', { class: 'crule' }, h('input', { type: 'hidden', name: 'id', value: r.id || '' }),
      h('div', { class: 'inline' }, h('input', { type: 'checkbox', name: 'enabled', role: 'switch', class: 'sw', checked: r.enabled !== false, 'aria-label': 'On' }), h('input', { type: 'text', name: 'name', value: r.name || '', placeholder: 'Name, for example: Camera talks to China', maxlength: 80, required: true, 'aria-label': 'Name' }), h('button', { type: 'button', class: 'iconb', 'aria-label': 'Delete this rule', title: 'Delete this rule', on: { click: () => { el.remove(); sync(); } } }, icon('bin', 18))),
      h('div', { class: 'two' }, h('label', {}, 'Look at', on), f('Country', 'cc', { placeholder: 'any, or CN', maxlength: 2, pattern: '[A-Za-z]{2}', title: 'Two letters, such as CN' }), f('From, address or network', 'src', { placeholder: 'any, or 192.0.2.0/24' }), f('To, address or network', 'dst', { placeholder: 'any' }),
        f('Port', 'port', { type: 'number', min: 0, max: 65535, value: r.port || '', placeholder: 'any' }, 'fw'), h('label', { class: 'fw' }, 'Action', h('select', { name: 'action' }, [['any', 'Any'], ['block', 'Blocked'], ['pass', 'Allowed']].map(([v, t]) => h('option', { value: v, selected: (r.action || 'any') === v }, t)))), f('Interface', 'iface', { placeholder: 'any, or WAN' }, 'fw')),
      check('Urgent: also send it in quiet hours', !!r.urgent, null, { name: 'urgent' }));
    const fit = () => { for (const q of el.querySelectorAll('.fw')) q.hidden = on.value !== 'fw'; };
    fit();
    return el;
  };
  rows.append(...(rules || []).map(one));
  const mine = [row(sw, 'custom_rule', !!c.rules?.custom_rule), note('You get a notification when traffic matches everything you fill in, at most once per 30 minutes for each rule. The firewall log knows ports and interfaces, but only of rules that log their connections. Live traffic knows whom every device talks to now, without ports.'),
    none, rows, h('div', { class: 'acts2' }, btn('Add a rule', () => { const r = one(); rows.append(r); sync(); r.querySelector('[name=name]').focus(); }, { ic: 'plus' }))];

  // ---------- watched devices and muted signatures: these take effect at once ----------
  const watched = h('ul', { class: 'rows' }), add = h('select', { 'aria-label': 'Device' }), addRow = h('div', { class: 'acts2' }), doneMsg = message();
  const watch = async (mac, on, name) => { try { await post('/api/watch', { mac, watch: on }); S.more.watch = { ...S.more.watch }; if (on) S.more.watch[mac] = true; else delete S.more.watch[mac]; changed('watch'); doneMsg.show(true, on ? `${name} is watched` : `${name} is no longer watched`); } catch (e) { doneMsg.show(false, e.message); } };
  const label = (d) => d.name || d.ip || d.mac, toWatch = btn('Watch', () => { if (add.value) watch(add.value, true, add.selectedOptions[0].textContent); }, { ic: 'plus' });
  addRow.append(add, toWatch, doneMsg);
  const devices = [row(sw, 'device_watch', !!c.rules?.device_watch), watched, addRow];
  let seen = '';
  const drawWatched = () => {
    const w = S.more.watch || {}, by = new Map((S.devices || []).map((d) => [d.mac, d])), on = Object.keys(w).filter((k) => w[k]), off = [...by.values()].filter((d) => d.mac && !w[d.mac]).sort((a, b) => label(a).localeCompare(label(b)));
    const sig = JSON.stringify([on.map((k) => [k, by.get(k)?.online, by.get(k)?.name]), off.map((d) => [d.mac, label(d)])]);
    if (sig === seen) return;
    seen = sig;
    watched.replaceChildren(...(on.length ? on.map((k) => { const d = by.get(k) || { mac: k }; return h('li', {}, h('div', {}, h('b', {}, label(d)), h('small', {}, [d.name ? d.ip : '', k].filter(Boolean).join(', '))), h('span', { class: 'inline' }, d.online == null ? null : state(d.online ? 'ok' : 'warn', d.online ? 'Online' : 'Offline'), btn('Stop watching', () => watch(k, false, label(d))))); }) : [h('li', {}, 'You are not watching any device yet.')]));
    const v = add.value;
    add.replaceChildren(h('option', { value: '' }, 'Choose a device'), ...off.map((d) => h('option', { value: d.mac, selected: d.mac === v }, label(d))));
    sync();
  };
  const mutedList = h('ul', { class: 'rows' }), muted = [note('Threats of these signatures are stored, but not shown, not counted and never sent. You mute one in the Threats tile.'), mutedList];
  const drawMuted = () => {
    const l = Object.entries(S.muted);
    mutedList.replaceChildren(...(l.length ? l.map(([sid, sig]) => h('li', {}, h('div', {}, h('b', {}, sig || 'Signature ' + sid), h('small', {}, 'number ' + sid)), btn('Show again', async (e) => { const b = e.currentTarget; b.disabled = true; try { await post('/api/mute', { sid: +sid, mute: false }); delete S.muted[sid]; changed('muted'); } catch (err) { b.textContent = err.message; } }))) : [h('li', {}, 'Nothing is muted.')]));
    sync();
  };

  // ---------- new devices: held back until you approve them ----------
  const holds = h('input', { type: 'checkbox', role: 'switch', class: 'sw' }), nets = h('div', { class: 'ticks' }), never = h('textarea', { rows: 4, spellcheck: 'false', 'aria-label': 'Never hold back', placeholder: '192.0.2.20' }), heldMsg = message(), askHere = h('div', {}), netsBox = h('div', { class: 'more block' });
  const heldPane = h('div', {}, reading());
  let q0 = null, wasHeld = null; // what OPNsense and fwdash have now; null until it is known
  const heldNow = () => ({ on: holds.checked, nets: [...nets.querySelectorAll('input:checked')].map((i) => i.value), never: never.value.split(/[\s,;]+/).filter(Boolean) }), heldSig = () => (q0 ? JSON.stringify(heldNow()) : null);
  const showHeld = (q) => { // what waits on the list of changes is shown as if it were so
    const v = pending('/api/quarantine')?.body || { on: q.on, nets: q.sel, never: q.never };
    q0 = q; holds.checked = v.on; never.value = v.never.join('\n');
    nets.replaceChildren(...q.nets.map((t) => h('label', { class: 'check' }, h('input', { type: 'checkbox', value: t.key, checked: v.nets.includes(t.key), disabled: !t.covered && !v.nets.includes(t.key) }), h('span', {}, t.name, t.covered ? null : h('small', {}, 'not in the rule for pausing')))));
    wasHeld = heldSig(); sync();
  };
  const loadHeld = async () => {
    try {
      const q = await api('/api/quarantine'), out = q.nets.filter((t) => !t.covered);
      showHeld(q);
      netsBox.replaceChildren(...[h('b', {}, 'On these networks'), nets, out.length ? note(`The rule “fwdash: paused devices (no internet)” on OPNsense decides which networks can be used. Add ${out.map((t) => t.name).join(', ')} to that rule to use ${out.length > 1 ? 'them' : 'it'} here.`) : null,
        h('b', {}, 'Never hold these back'), note('An address, a network or a MAC address on each line. For example a server that gets another MAC address each time it starts.'), never].filter(Boolean));
      heldPane.replaceChildren(...[q.error ? callout('bad', 'New devices are not held back', q.error + '.') : null,
        spot('/api/quarantine', () => true, () => []),
        h('div', { class: 'srow' }, h('label', {}, h('span', { class: 'grow1' }, h('b', {}, 'Hold back new devices'), h('small', {}, 'A device that fwdash never saw before has no internet until you approve it. It can still reach your own network')), holds), netsBox),
        note('Every device fwdash knows now is approved. A phone that changes its MAC address for each network counts as new once. Only IPv4 is held back.'), askHere, heldMsg, h('h3', {}, 'Waiting for approval'), heldList()].filter(Boolean));
      sync();
    } catch (e) { heldPane.replaceChildren(callout('bad', 'This could not be loaded', e.message), btn('Try again', loadHeld)); }
  };
  const saveHeld = async () => {
    const v = heldNow();
    if (v.on && !v.nets.length) throw new Error('Choose at least one network');
    const first = v.on && !q0.ready ? await pauseFirst(askHere, heldMsg, 'Set up') : [];
    if (!first) throw new Error('Not saved: new devices need the rule for pausing');
    await queue(...first, ['/api/quarantine', v, v.on ? `On ${plural(v.nets.length, 'network')}` : '']);
    heldWait = true; wasHeld = heldSig();
  };
  let heldWait = !!pending('/api/quarantine');
  const heldChanged = () => { const on = !!pending('/api/quarantine'); if (on !== heldWait) { heldWait = on; if (heldSig() === wasHeld) loadHeld(); } };

  // ---------- what others say about an address (AbuseIPDB): takes effect at once ----------
  const repMsg = message(), repBox = h('div', {}), repKey = h('input', { type: 'text', id: 'abuseKey', autocomplete: 'off', spellcheck: 'false', placeholder: 'The key of your account' });
  const repSave = btn('Test and save', async () => {
    if (!repKey.value.trim()) { repMsg.show(false, 'Fill in the key first'); return; }
    repSave.disabled = true;
    try { showRep(await post('/api/reputation', { key: repKey.value.trim() })); repKey.value = ''; repMsg.show(true, 'It works. Open an address on the internet to see its reputation.'); } catch (e) { repMsg.show(false, e.message); }
    repSave.disabled = false;
  }, { class: 'main' });
  repKey.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); repSave.click(); } });
  const repPane = [note('Shows how often others reported an address, in its details. This needs a free account at AbuseIPDB. fwdash then sends them the address you open, and nothing else. Without an account nothing is sent.'), repBox, repMsg];
  const showRep = (r) => {
    const web = h('a', { class: 'link', href: 'https://www.abuseipdb.com/account/api', target: '_blank', rel: 'noopener noreferrer' }, 'abuseipdb.com');
    repBox.replaceChildren(...(r.on ? [h('p', {}, r.error ? state('warn', cap(r.error)) : state('ok', 'In use' + (r.left >= 0 ? `, ${r.left} of ${r.limit} lookups left today` : ''))), h('div', { class: 'acts2' }, sure('Remove the account', 'Remove the key and everything that was looked up?', 'Remove', async () => { showRep(await post('/api/reputation', { remove: true })); repMsg.show(true, 'Removed. Nothing is sent to AbuseIPDB any more.'); }))]
      : [h('div', { class: 'form wide' }, h('label', { for: 'abuseKey' }, 'API key'), h('div', { class: 'inline' }, repKey, repSave)), note('Make one at ', web, ' under API. fwdash keeps it and never shows it again.')]));
    S.more.repOn = r.on; sync();
  };
  const loadRep = async () => { try { showRep(await api('/api/reputation')); } catch (e) { repMsg.show(false, e.message); } };

  // ---------- the map: a click on an example is saved at once ----------
  const looks = h('div', { class: 'samples', role: 'group', 'aria-label': 'Blocked countries' }, reading()), lookMsg = message();
  const mapPane = [h('h3', {}, 'Blocked countries'), note('How a country that your firewall blocks looks on the map. Blue has traffic, grey has none. In the examples Spain is allowed, so it has no marks.'), looks, lookMsg, note('Saved right away, for every device you open fwdash on.')];
  const drawLooks = () => { const on = markOf(S.more.prefs); small.map.textContent = MARKS[on][0]; for (const b of looks.children) if (b.dataset.look) b.setAttribute('aria-pressed', b.dataset.look === on); };
  const look = async (k) => {
    const old = markOf(S.more.prefs);
    if (k === old) return;
    lookMsg.className = 'msg';
    const saving = savePrefs({ mapMarks: k });
    drawLooks();
    try { await saving; } catch (e) { if (markOf(S.more.prefs) === k) { S.more.prefs = { ...S.more.prefs, mapMarks: old }; changed('prefs'); } drawLooks(); lookMsg.show(false, 'Not saved: ' + e.message); }
  };
  loadWorld().then((w) => { looks.replaceChildren(...Object.entries(MARKS).map(([k, [name]]) => h('button', { type: 'button', 'data-look': k, on: { click: () => look(k) } }, mapPiece(w.shapes, k), h('span', {}, icon('ok', 15), name)))); drawLooks(); }).catch((e) => looks.replaceChildren(empty(e.message)));

  // ---------- the page: a list of parts, one part at a time, and one Save for all ----------
  const passP = passPane(), certP = certPane((t) => { small.cert.textContent = t; });
  const panes = Object.fromEntries(Object.entries({ send, events, rules: mine, watch: devices, held: heldPane, muted, rep: repPane, map: mapPane, pass: passP.el, cert: certP.el }).map(([k, l]) => [k, h('div', { 'data-tab': k }, l)])), small = {}, tabs = Object.fromEntries(Object.entries(TABS).map(([k, t]) => [k, h('button', { type: 'button', on: { click: () => me.go(k) } }, h('b', {}, t), small[k] = h('small', {}))]));
  const what = h('b', {}), saveB = h('button', { type: 'submit', class: 'btn main' }, 'Save'), undo = btn('Undo', () => load(me, tab)), drop = btn('Close without saving', () => { me.dirty = () => false; me.win.close(); }, { hidden: true }), saveMsg = message(), bar = h('div', { class: 'savebar', hidden: true }, what, saveMsg, h('span', { class: 'gap' }), drop, undo, saveB);
  const form = h('form', { class: 'form', novalidate: true, on: { submit: (e) => { e.preventDefault(); save(); }, input: () => sync(), change: () => sync() } }, Object.values(panes), bar);
  const el = (name) => form.elements[name];
  const settings = () => ({ ...Object.fromEntries(FIELDS.map((k) => [k, el(k).value.trim()])), rules: Object.fromEntries(Object.entries(sw).map(([k, b]) => [k, b.checked])), bwMbps: +el('bwMbps').value, bwMinutes: +el('bwMinutes').value, wgMinutes: +el('wgMinutes').value, loginMode: el('loginMode').value, spikeTimes: +el('spikeTimes').value, newCountryScope: el('newCountryScope').value, weeklyDay: +el('weeklyDay').value, weeklyHour: +el('weeklyHour').value, quietFrom: from.value, quietTo: to.value, quietOff: !quiet.checked, keepDays: +el('keepDays').value, certDays: +el('certDays').value });
  const myRules = () => [...rows.children].map((f) => { const q = (k) => f.querySelector(`[name=${k}]`), t = (k) => q(k).value.trim(); return { id: t('id'), name: t('name'), enabled: q('enabled').checked, on: t('on'), src: t('src'), dst: t('dst'), cc: t('cc').toUpperCase(), port: +t('port') || 0, action: t('action'), iface: t('iface'), urgent: q('urgent').checked }; });
  let tab = '', was = null, wasRules = null, gone = 0;
  const now = () => JSON.stringify(settings()), nowRules = () => JSON.stringify(myRules());
  me.dirty = () => was !== null && (now() !== was || nowRules() !== wasRules || heldSig() !== wasHeld);
  function sync() {
    if (was === null) return;
    const on = Object.entries(sw).filter(([k]) => k !== 'custom_rule' && k !== 'device_watch'), w = Object.values(S.more.watch || {}).filter(Boolean).length, m = Object.keys(S.muted).length, d = me.dirty();
    small.send.textContent = using().join(', ') || 'Not set up';
    CH.forEach(([, on], i) => { const v = !!on(); if (dots[i].dataset.on !== String(v)) { dots[i].dataset.on = v; dots[i].replaceChildren(v ? state('ok', 'In use') : h('span', { class: 'dim' }, 'Not in use')); } });
    small.events.textContent = `${on.filter(([, b]) => b.checked).length} of ${on.length} on`;
    small.rules.textContent = !rows.children.length ? 'None' : sw.custom_rule.checked ? plural(rows.children.length, 'rule') : 'Switched off';
    small.watch.textContent = !w ? 'None' : sw.device_watch.checked ? plural(w, 'device') : 'Switched off';
    small.muted.textContent = m ? plural(m, 'signature') : 'None';
    small.held.textContent = !q0 ? '' : !q0.on ? 'Not held back' : waiting().length ? plural(waiting().length, 'device') + ' waiting' : 'Held back'; netsBox.hidden = !holds.checked;
    small.rep.textContent = S.more.repOn ? 'In use' : 'Not set up';
    none.hidden = !!rows.children.length; hours.hidden = !quiet.checked;
    test.textContent = d ? 'Save and send a test' : 'Send a test'; for (const b of more) b.hidden = d;
    if (d) { clearTimeout(gone); saveMsg.className = 'msg'; what.textContent = 'Not saved yet'; }
    what.hidden = undo.hidden = saveB.hidden = !d;
    if (d || !gone) bar.hidden = !d;
    if (!d) drop.hidden = true;
  }
  const said = (ok, text) => { bar.hidden = false; saveMsg.show(ok, text); clearTimeout(gone); gone = ok ? setTimeout(() => { gone = 0; bar.hidden = !me.dirty(); }, 4000) : 0; };
  async function save() {
    const bad = [...form.elements].find((e) => e.willValidate && !e.validity.valid && !e.closest('.more[hidden]'));
    if (bad) { me.go(bad.closest('[data-tab]').dataset.tab); const box = bad.closest('details'); if (box) box.open = true; bad.reportValidity(); return false; }
    let at = 'send';
    saveB.disabled = true;
    try {
      const a = settings(), r = nowRules();
      await post('/api/notify', a);
      const kept = (await api('/api/notify')).settings; // as saved, with dots for what stays secret
      for (const k of FIELDS) el(k).value = kept[k] || '';
      was = now();
      if (r !== wasRules) {
        at = 'rules';
        await post('/api/rules/custom', JSON.parse(r));
        (await api('/api/rules/custom')).forEach((q, i) => { const f = rows.children[i]?.querySelector('[name=id]'); if (f) f.value = q.id; }); // a new rule gets its number
        wasRules = nowRules();
      }
      const waits = heldSig() !== wasHeld;
      if (waits) { at = 'held'; await saveHeld(); }
      said(true, waits ? 'Added to the pending changes' : 'Saved'); sync();
      return true;
    } catch (e) { me.go(at); sync(); said(false, e.message); return false; } finally { saveB.disabled = false; }
  }
  me.say = (text) => said(false, text);
  me.ask = () => { drop.hidden = false; what.textContent = 'Save your changes first?'; bar.hidden = false; saveB.focus(); };
  me.go = (k) => {
    tab = k;
    for (const q in panes) { panes[q].hidden = q !== k; if (q === k) tabs[q].setAttribute('aria-current', 'page'); else tabs[q].removeAttribute('aria-current'); }
    tabs[k].scrollIntoView({ block: 'nearest', inline: 'nearest' });
    setHash(k, false);
    me.win.body.scrollTop = 0;
  };
  was = now(); wasRules = nowRules();
  small.pass.textContent = 'Set';
  drawWatched(); drawMuted(); drawLooks(); sync(); loadHeld(); loadRep(); certP.load();
  me.go(TABS[first] ? first : using().length ? 'events' : 'send');
  live(form, ['watch', 'devices', 'muted', 'held'], () => { drawWatched(); drawMuted(); sync(); }, { always: true });
  live(looks, ['prefs'], drawLooks, { always: true });
  live(form, ['changes'], heldChanged, { always: true });
  return [h('div', { class: 'set' }, h('nav', { 'aria-label': 'Parts of the settings' }, Object.values(tabs), signOut(me, 'last')), form), passP.form, certP.form];
}

// ---------- the password and the certificate: each has a form of its own, outside the big one ----------
// inputs name their form, as a form cannot stand inside another
const own = (id, send) => h('form', { id, novalidate: true, on: { submit: async (e) => { e.preventDefault(); const b = e.submitter; if (b) { b.disabled = true; b.classList.add('busy'); } await send(); if (b) { b.disabled = false; b.classList.remove('busy'); } } } });
const COMMAND = 'docker exec -it fwdash /fwdash password';
function passPane() {
  const msg = message(), f = (name, label, auto) => h('label', { class: 'pwl' }, label, h('input', { type: 'password', name, form: 'pwform', autocomplete: auto, maxlength: 200 }));
  const all = [f('old', 'Password now', 'current-password'), f('new', 'New password, at least 8 characters', 'new-password'), f('again', 'New password once more', 'new-password')], [now, next, again] = all.map((l) => l.querySelector('input'));
  const form = own('pwform', async () => {
    const bad = !now.value ? ['Type your password', now] : [...next.value].length < 8 ? ['Use at least 8 characters', next] : next.value !== again.value ? ['The two new ones are not the same', again] : null;
    if (bad) { msg.show(false, bad[0]); bad[1].focus(); return; }
    try { await post('/api/auth/password', { password: now.value, new: next.value }); reconnect(); now.value = next.value = again.value = ''; msg.show(true, 'Changed. Your other devices have to sign in again.'); } catch (e) { msg.show(false, e.message); now.select(); }
  });
  const copy = btn('Copy', async () => {
    try { await navigator.clipboard.writeText(COMMAND); copy.lastChild.textContent = 'Copied'; } catch { document.getSelection().selectAllChildren(code); }
  }), code = h('code', {}, COMMAND);

  return { form, el: [h('h3', {}, 'Password'), note('You sign in with it, and you confirm changes on OPNsense with it.'), h('input', { type: 'text', name: 'username', form: 'pwform', autocomplete: 'username', value: 'fwdash', hidden: true }), all,
    h('div', { class: 'acts2' }, h('button', { type: 'submit', form: 'pwform', class: 'btn main' }, 'Change password')), msg,
    h('div', { class: 'hint' }, h('b', {}, 'Forgot it? Run this on your Docker server:'), h('div', { class: 'inline' }, code, copy), note('It asks for a new password and signs out every device. You can also use it to change the password.'))] };
}
const b64 = async (file) => { let t = ''; for (const x of new Uint8Array(await file.arrayBuffer())) t += String.fromCharCode(x); return btoa(t); };
function certPane(tell) {
  const box = h('div', {}, reading()), msg = message(), pw = h('input', { type: 'password', name: 'certpw', form: 'certform', autocomplete: 'off', maxlength: 200 });
  const pick = (label, accept) => {
    const name = h('span', {}, 'none'), i = h('input', { type: 'file', form: 'certform', accept, class: 'pickf', on: { change: () => { name.textContent = i.files[0]?.name || 'none'; } } });
    return { i, el: h('div', { class: 'pwl' }, h('span', {}, label), h('label', { class: 'inline pickl' }, i, h('span', { class: 'btn' }, 'Choose a file'), name)), clear: () => { i.value = ''; name.textContent = 'none'; } };
  };
  const cert = pick('Certificate: .pfx, .p12 or .pem', '.pfx,.p12,.pem,.crt,.cer'), key = pick('Private key, if it is a file of its own', '.key,.pem');
  const send = async (body, done) => { try { show(await post('/api/cert', body)); msg.show(true, done); } catch (e) { msg.show(false, cap(e.message)); } };
  const form = own('certform', async () => {
    const [c, k] = [cert.i.files[0], key.i.files[0]];
    if (!c) { msg.show(false, 'Choose the file of the certificate first'); cert.i.focus(); return; }
    if (c.size + (k?.size || 0) > 500e3) { msg.show(false, 'This file is too large for a certificate'); return; }
    let body;
    try { body = { cert: await b64(c), key: k ? await b64(k) : '', password: pw.value }; } catch (e) { msg.show(false, e.message); return; }
    await send(body, 'fwdash uses it now. Reload the page to see it in your browser.');
  });
  const fields = [cert.el, key.el, h('label', { class: 'pwl' }, 'Password of the file, if it has one', pw), h('div', { class: 'acts2' }, h('button', { type: 'submit', form: 'certform', class: 'btn main' }, 'Check and use')), note('fwdash checks it first. If something is wrong, the certificate in use stays.')];
  function show(c) {
    tell({ off: 'https is off', self: 'Self-signed', own: 'Your own', file: 'Your own' }[c.kind]);
    if (c.kind === 'off') { box.replaceChildren(h('h3', {}, 'Certificate for https'), state('warn', 'https is off'), note('TLS_DISABLE is set in your docker-compose.yml. Take that line out to use https.')); return; }
    const mine = c.kind !== 'self', more = h('div', { hidden: mine }, fields);
    cert.clear(); key.clear(); pw.value = '';
    box.replaceChildren(h('h3', {}, 'Certificate for https'), c.until < Date.now() ? state('bad', 'This certificate has expired') : state('ok', mine ? 'Your own' : 'Self-signed, made by fwdash'),
      kv([['For', c.names.join(', ')], mine ? ['From', c.from] : null, ['Valid until', new Date(c.until).toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric' })], c.kind === 'file' ? ['File', c.file] : null]),
      note(!mine ? 'The connection is encrypted, but browsers warn because they do not know this certificate.' : c.fits ? 'You get a notification before it expires.' : `It is not made for ${c.host}, so your browser warns at this address. You get a notification before it expires.`),
      ...(mine ? [h('div', { class: 'acts2' }, btn('Replace it', (e) => { more.hidden = false; e.currentTarget.hidden = true; cert.i.focus(); }), sure('Go back to self-signed', 'Browsers will warn again.', 'Go back', () => send({ self: true }, 'fwdash uses its self-signed certificate now.')))] : [h('h3', {}, 'Use your own')]), more);
  }
  const load = async () => { try { show(await api('/api/cert')); } catch (e) { box.replaceChildren(callout('bad', 'This could not be loaded', e.message), btn('Try again', load)); } };
  return { form, el: [box, msg], load };
}
