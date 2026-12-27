// What you can do with a device on OPNsense: pause its internet, now or at set
// times, a data limit, the sinkhole, and closing a connection. What changes on OPNsense
// goes on the list of changes first (changes.js); what fwdash adds there is told before.
import { h, morph, num, bytes, ago, hm, time, state, tag, note, btn, link, table, check } from './dom.js';
import { S, api, post, live, nameOf } from './state.js';
import { message } from './sheet.js';
import { queue, pending, mark, forHow } from './changes.js';

// a question with what will happen; the answer is a promise. The message under it waits for the answer
export const ask = (place, msg, title, lines, yes) => new Promise((done) => {
  const was = msg.className, go = (v) => { place.replaceChildren(); msg.className = was; done(v); };
  msg.className = 'msg';
  place.replaceChildren(h('div', { class: 'callout warn ask', role: 'alertdialog', 'aria-label': title }, h('b', {}, title), h('ul', {}, lines.map((l) => h('li', {}, l))), h('div', { class: 'acts2' }, btn(yes, () => go(true), { class: 'main' }), btn('Cancel', () => go(false)))));
  place.querySelector('button').focus();
});
const PENDING = 'Applying this also applies other changes that are still waiting in OPNsense, if there are any.';
// tries something and says how it went
async function doing(msg, busy, fn, done) {
  msg.className = 'msg busy'; msg.textContent = busy;
  try { if (await fn() === false) { msg.className = 'msg'; return false; } if (done) msg.show(true, done); else msg.className = 'msg'; return true; } catch (e) { msg.show(false, e.message); return false; }
}

// ---------- pausing ----------
// what has to be set up first, as changes for the list; null when you do not want it
export async function pauseFirst(place, msg, yes) {
  const st = await api('/api/pause/setup');
  if (st.ready || pending('/api/pause/setup')) return [];
  if (!await ask(place, msg, 'Set up pausing on OPNsense?', ['The alias fwdash_paused, with the paused devices', 'The alias fwdash_lan_nets, with your own networks', `One rule at the top of ${st.ifNames.join(', ')}: the paused devices reach nothing outside your own networks`, PENDING + ' You can delete the rule and the aliases at any time.'], yes)) return null;
  return [['/api/pause/setup', {}, `The aliases fwdash_paused and fwdash_lan_nets, and one rule at the top of ${st.ifNames.join(', ')}`.slice(0, 290)]];
}
const WEEK = [[1, 'Mon'], [2, 'Tue'], [3, 'Wed'], [4, 'Thu'], [5, 'Fri'], [6, 'Sat'], [0, 'Sun']];
function dayText(days) {
  const on = WEEK.filter(([d]) => days.includes(d)), k = on.map(([d]) => d).join('');
  return { 1234560: 'Every day', 12345: 'Monday to Friday', 60: 'Weekend', 12340: 'School nights, Sunday to Thursday' }[k] || on.map(([, t]) => t).join(', ');
}
export function pauseBox(ip, mac) {
  const now = h('div', {}), place = h('div', {}), msg = message(), list = h('div', {});
  const pause = (minutes, resume) => doing(msg, 'Adding…', async () => {
    const first = resume ? [] : await pauseFirst(place, msg, 'Set up and pause');
    if (!first) return false;
    await queue(...first, ['/api/pause', { ip, minutes, resume: !!resume }]);
  });
  live(now, ['paused', 'schedules', 'changes'], () => {
    const until = S.more.paused[ip], plan = S.more.schedOn[ip], c = pending('/api/pause', (q) => q.ip === ip);
    morph(now, c ? h('div', { class: 'inline' }, mark(c), c.body.resume ? 'Resume internet' : `Pause, ${forHow(c.body.minutes).toLowerCase()}`) : until !== undefined ? h('div', { class: 'inline' }, state('bad', until ? `Paused until ${hm(until)}` : 'Paused until you resume it'), btn('Resume internet', () => pause(0, true)))
      : [plan ? h('p', { class: 'note' }, state('bad', `Paused by a schedule until ${hm(plan)}`)) : null, h('div', { class: 'inline' }, 'Pause for ', [[30, '30 min'], [60, '1 hour'], [180, '3 hours'], [0, 'Until I resume']].map(([m, t]) => btn(t, () => pause(m)))),
        note('The device can still reach your own network.')]);
  }, { always: true });
  const when = (s) => `${dayText(s.days)}, ${s.from} to ${s.to}`, send = (s, body) => doing(msg, 'Adding…', () => queue(['/api/schedules', { ...body, ip }, when(s)]));
  live(list, ['schedules', 'clock', 'changes'], () => {
    const plans = S.more.schedules.filter((s) => s.mac === mac), on = S.more.schedOn[ip], fresh = S.changes.list.filter((q) => q.path === '/api/schedules' && !q.body.id && q.body.mac === mac);
    morph(list, plans.length || fresh.length ? h('ul', { class: 'rows mid' }, plans.map((s) => {
      const skip = S.more.schedSkip[s.id] > Date.now(), c = pending('/api/schedules', (q) => q.id === s.id);
      if (c) return h('li', { 'data-key': s.id }, h('div', { class: 'grow1' }, h('b', {}, dayText(s.days)), h('small', {}, `${s.from} to ${s.to}. ${c.body.delete ? 'To be deleted' : c.body.skip ? 'Internet allowed now' : c.body.skip === false ? 'Paused again' : c.body.enabled ? 'To be switched on' : 'To be switched off'}`)), mark(c));
      return h('li', { 'data-key': s.id, class: s.enabled ? null : 'off' }, h('div', { class: 'grow1' }, h('b', {}, dayText(s.days)), h('small', {}, `${s.from} to ${s.to}${s.to < s.from ? ' the next morning' : ''}${skip ? `, allowed until ${hm(S.more.schedSkip[s.id])}` : ''}`),
        h('span', { class: 'acts' }, on && s.enabled && !skip ? link(`Allow until ${hm(on)}`, () => send(s, { id: s.id, skip: true })) : null, skip ? link('Pause again', () => send(s, { id: s.id, skip: false })) : null, link('Delete', () => send(s, { id: s.id, delete: true }), { class: 'link quiet' }))),
        check('On', s.enabled, (v) => send(s, { ...s, enabled: v })));
    }), fresh.map((c) => h('li', { 'data-key': c.id }, h('div', { class: 'grow1' }, h('b', {}, dayText(c.body.days)), h('small', {}, `${c.body.from} to ${c.body.to}`)), mark(c)))) : null);
  }, { always: true });
  const form = h('form', { class: 'sched', on: { submit: async (e) => {
    e.preventDefault();
    const f = new FormData(form), days = f.getAll('d').map(Number), from = f.get('from'), to = f.get('to');
    if (!days.length || from === to) { msg.show(false, days.length ? 'The start and the end must differ' : 'Choose at least one day'); return; }
    await doing(msg, 'Adding…', async () => {
      const first = await pauseFirst(place, msg, 'Set up and add');
      if (!first) return false;
      await queue(...first, ['/api/schedules', { mac, ip, days, from, to, enabled: true }, when({ days, from, to })]);
    });
  } } }, h('div', { class: 'daysel' }, WEEK.map(([d, t]) => h('label', {}, h('input', { type: 'checkbox', name: 'd', value: d, checked: d < 5 }), h('span', {}, t)))),
  h('div', { class: 'inline' }, 'From ', h('input', { type: 'time', name: 'from', value: '21:00', required: true, 'aria-label': 'From' }), ' to ', h('input', { type: 'time', name: 'to', value: '07:00', required: true, 'aria-label': 'To' }), h('button', { class: 'btn', type: 'submit' }, 'Add this schedule')));
  return [h('h3', {}, 'Internet access'), now, place, msg, mac ? [list, h('details', { class: 'raw small' }, h('summary', {}, 'Pause it at set times'), form)] : null];
}

// ---------- the data limit per month ----------
export function limitBox(ip) {
  const msg = message(), i = h('input', { type: 'number', name: 'gb', min: 0, max: 1e6, step: 'any', placeholder: 'none', 'aria-label': 'GB per month' });
  const text = h('span', {});
  live(text, ['limits'], () => { const l = S.more.limits[ip]; if (document.activeElement !== i) i.value = l || ''; text.textContent = l ? `${num(l)} GB per month` : 'None'; }, { always: true });
  return [h('h3', {}, 'Data limit: ', text), h('form', { class: 'inline', on: { submit: (e) => { e.preventDefault(); const gb = +i.value || 0; doing(msg, 'Saving…', () => post('/api/limit', { ip, gb }), gb ? 'Limit saved' : 'Limit taken out'); } } }, i, 'GB per month', h('button', { class: 'btn', type: 'submit' }, 'Save')), msg,
    note('Download and upload together, from the 1st of the month. You get a notification at 80% and at 100%; nothing is blocked.')];
}

// ---------- DNS: servers of its own, and what it looks up ----------
export function dnsBox(x) {
  const own = x.dnsBypass || [], dom = x.domains || {}, top = dom.top || [], fresh = dom.newToday || [];
  return [h('h3', {}, 'DNS'), own.length ? [h('ul', { class: 'plain' }, own.map((q) => h('li', {}, tag(q.redirected ? '' : 'warn', q.redirected ? 'redirected' : 'its own'), ` ${q.resolver}${q.name ? ` (${q.name})` : ''}, port ${q.port}`, h('small', {}, 'last ', time(q.last))))),
    note(own.some((q) => !q.redirected) ? 'It asks a DNS server on the internet itself, so your DNS filter does not see those questions. Browsers and phones do this with “secure DNS” or “private relay”. Turn it off on the device, or block the ports 53 and 853 to the internet with a rule.' : 'A rule on OPNsense sends these questions to your own DNS.')]
    : note('It only asks your own DNS. fwdash checks this every minute.'),
  !dom.source ? note('To see which names it looks up, connect AdGuard Home in the compose file (ADGUARD_URL).')
    : [h('h3', {}, `Looks up most, last 7 days`), top.length ? table(['Name', '#Times'], top.map((q) => [[q.domain, q.blocked ? h('small', {}, state('bad', `${num(q.blocked)} blocked`)) : null], num(q.n)])) : note('No names yet.'),
      h('h3', {}, `New today: ${num(fresh.length)}`), dom.learning ? note('fwdash collects a first day of names to compare with.') : fresh.length ? h('div', { class: 'ccs' }, fresh.map((q) => h('span', { class: 'cc' }, q.domain, q.blocked ? tag('bad', 'blocked') : null))) : note('Nothing new.'), note(`From ${dom.source}.`)]];
}

// ---------- the sinkhole ----------
const v4 = (a) => a.split('.').reduce((n, x) => n * 256 + (+x), 0);
// does an address in the log belong to a destination: an address, a network or a name
function hits(addr, d) {
  if (!/^\d+\.\d+\.\d+\.\d+$/.test(addr)) return false;
  if (d.dest.includes('/')) { const [net, bits] = d.dest.split('/'), w = 2 ** (32 - bits); return Math.floor(v4(addr) / w) === Math.floor(v4(net) / w); }
  return addr === d.dest || (d.learned || []).includes(addr);
}
export function sinkBox(ip) {
  if (!S.sink) return null;
  const msg = message(), place = h('div', {}), list = h('div', {}), dests = () => S.more.sinkhole[ip] || [], fresh = () => S.changes.list.filter((q) => q.path === '/api/sinkhole' && q.body.ip === ip && q.body.dest && !q.body.remove);
  const log = check('Show what it sends there in the firewall log', !!S.more.sinkLog[ip], async (on) => {
    if (!dests().length && !fresh().length) return; // goes along with the first address
    // together with what waits for this device, or as a change of its own
    const l = fresh().map((q) => [q.path, { ...q.body, log: on }, q.about]);
    if (!await doing(msg, 'Adding…', () => queue(...(l.length ? l : [['/api/sinkhole', { ip, log: on }]])))) log.querySelector('input').checked = !on;
  }), logWait = h('div', {});
  const change = (dest, remove) => doing(msg, 'Adding…', async () => {
    const first = !remove && !dests().length && !fresh().length, logOn = log.querySelector('input').checked;
    let about = '';
    if (first) {
      const st = await api(`/api/sinkhole/setup?ip=${encodeURIComponent(ip)}&dest=${encodeURIComponent(dest)}`);
      if (!st.snatOK) throw new Error('Outbound NAT on OPNsense is automatic. Set it to hybrid first, under Firewall, NAT, Outbound.');
      if (!await ask(place, msg, 'Set up the sinkhole for this device?', [`The aliases ${st.alias} and ${st.alias}_dns, with its addresses and names`, `Two port forwards on ${st.deviceIf}: what it sends to those goes to ${st.sink}`, ...(st.returnPath ? [] : [`One outbound NAT rule and one rule on ${st.sinkIf}, so the answers come back through OPNsense`]), PENDING + ' Taking out the last address deletes all of this again.'], 'Set up and add')) return false;
      about = `For ${nameOf(ip) || ip}. The first one, so this also makes the aliases and rules of the sinkhole`;
    }
    await queue(['/api/sinkhole', remove ? { ip, dest, remove: true } : { ip, dest, log: logOn }, about]);
  });
  let logWas = !!S.more.sinkLog[ip];
  live(list, ['sinkhole', 'sinkLog', 'clock', 'changes'], () => {
    const wait = pending('/api/sinkhole', (q) => q.ip === ip && !q.dest), logOn = wait ? wait.body.log : fresh().length ? !!fresh().at(-1).body.log : !!S.more.sinkLog[ip];
    if (logOn !== logWas) { logWas = logOn; log.querySelector('input').checked = logOn; }
    morph(logWait, wait ? mark(wait) : null);
    const l = dests(), adds = fresh().filter((q) => !l.some((d) => d.dest === q.body.dest)), seen = (d) => { if (!S.more.sinkLog[ip]) return ''; const t = S.fw.reduce((m, e) => (e.src === ip && e.ts > m && hits(e.dst, d) ? e.ts : m), 0); return t ? 'last ' + ago(t) : 'not in the live log'; };
    const right = (d) => { const c = pending('/api/sinkhole', (q) => q.ip === ip && q.dest === d.dest && q.remove); return c ? mark(c) : btn('Take out', () => change(d.dest, true)); };
    morph(list, l.length || adds.length ? h('ul', { class: 'rows mid' }, l.map((d) => h('li', { 'data-key': d.dest }, h('div', { class: 'grow1' }, h('b', {}, d.dest), h('small', {}, [seen(d), (d.learned || []).join(', ')].filter(Boolean).join(', '))), right(d))), adds.map((c) => h('li', { 'data-key': c.id }, h('div', { class: 'grow1' }, h('b', {}, c.body.dest)), mark(c)))) : null);
  }, { always: true });
  const i = h('input', { type: 'text', name: 'dest', placeholder: 'Address, network or name', maxlength: 253, autocomplete: 'off', spellcheck: 'false', 'aria-label': 'Address, network or name' });
  return [h('h3', {}, 'Sinkhole'), note('What this device sends to these addresses goes to a fake server of fwdash, so the device thinks it got through. HTTP gets an answer; HTTPS connects but never finishes.'), list,
    h('form', { class: 'inline', on: { submit: async (e) => { e.preventDefault(); const v = i.value.trim(); if (v && await change(v)) i.value = ''; } } }, i, h('button', { class: 'btn', type: 'submit' }, 'Add')), log, logWait, place, msg];
}

// ---------- one connection ----------
export const closeConn = (c) => link('Close', async (e) => {
  const b = e.currentTarget;
  b.disabled = true;
  try { await post('/api/conns/kill', { id: c.id }); b.textContent = 'Closed'; } catch (x) { b.textContent = 'Not closed: ' + x.message; b.disabled = false; }
}, { class: 'link quiet', 'aria-label': `Close this connection of ${bytes(c.bytesIn + c.bytesOut)}` });
