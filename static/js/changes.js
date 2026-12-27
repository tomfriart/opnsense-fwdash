// What you change on OPNsense waits in a list until you apply it with your password
// (go/changes.go). The list is kept on the server, so every device shows the same one.
// What was applied is in the history (go/changelog.go), where it can be undone.
import { h, icon, iconBtn, btn, link, morph, keep, plural, tag, note, empty, reading, say, at } from './dom.js';
import { S, api, post, live, changed, onEvent, nameOf, cname } from './state.js';
import { drawer } from './sheet.js';

const LIST = '/api/changes';
export const pending = (path, test = () => true) => S.changes.list.find((c) => c.path === path && test(c.body));
const running = () => !!S.changes.run?.on;
const take = (v) => { S.changes = v; changed('changes'); };
const who = (ip) => nameOf(ip) || S.devices.find((d) => d.ip === ip)?.name || ip;

// ---------- what a change is, in words ----------
const span = (min) => (min < 60 || min % 60 ? plural(min, 'minute') : plural(min / 60, 'hour'));
export const forHow = (min) => (min ? `For ${span(min)}, from when you apply` : 'Until you resume it');
function words({ path, body: b, about }) {
  switch (path) {
    case '/api/block': return b.remove ? [`Stop blocking ${b.ip}`, nameOf(b.ip) || 'Address on the internet'] : [`Block ${b.ip}`, b.setup ? 'The first one, so this also makes the alias fwdash_blocklist and a rule at the top of WAN that blocks it' : nameOf(b.ip) || 'Address on the internet'];
    case '/api/geoip': return [`${b.block ? 'Block' : 'Allow'} ${cname(b.cc)}`, about || 'Country'];
    case '/api/pause/setup': return ['Set up pausing', about];
    case '/api/pause': return b.resume ? [`Resume internet for ${who(b.ip)}`, who(b.ip) !== b.ip ? b.ip : ''] : [`Pause ${who(b.ip)}`, forHow(b.minutes)];
    case '/api/schedules': return [(b.delete ? 'Delete a schedule of ' : b.skip ? 'Allow internet now for ' : b.skip === false ? 'Pause again as planned: ' : !b.id ? 'Pause at set times: ' : b.enabled ? 'Switch on a schedule of ' : 'Switch off a schedule of ') + who(b.ip), about];
    case '/api/sinkhole': return b.dest ? [b.remove ? `Take ${b.dest} out of the sinkhole` : `Sinkhole ${b.dest}`, about || `For ${who(b.ip)}`] : [`${b.log ? 'Log' : 'Do not log'} what goes to the sinkhole`, `For ${who(b.ip)}`];
    case '/api/quarantine': return [b.on ? 'Hold back new devices' : 'Do not hold back new devices', about];
    case '/api/quarantine/approve': return [`Approve ${about || b.mac}`, 'It gets internet'];
    case '/api/crowdsec/unban': return [`Unban ${about}`, 'Until CrowdSec bans it again'];
    case '/api/service': return [`${b.action === 'start' ? 'Start' : b.action === 'stop' ? 'Stop' : 'Restart'} ${about || b.name}`, b.action === 'start' ? 'Service' : 'It stops working for a moment'];
  }
  return [path, ''];
}

// ---------- the message at the bottom ----------
const toast = h('div', { class: 'toast', role: 'status', hidden: true });
document.body.append(toast);
let going = 0;
let told = []; // the changes the message is about
const hide = () => { clearTimeout(going); toast.hidden = true; told = []; };
const later = (ms) => { clearTimeout(going); going = setTimeout(hide, ms); };
toast.addEventListener('pointerenter', () => clearTimeout(going));
toast.addEventListener('pointerleave', () => later(3000));
toast.addEventListener('focusin', () => clearTimeout(going));
toast.addEventListener('focusout', () => later(3000));
function tell(title, sub, tone, ...buttons) {
  // everything behind an open window is out of reach, so the message goes inside it
  const wins = document.querySelectorAll('dialog:modal'), top = wins[wins.length - 1];
  if (top && !top._toast) { top._toast = true; top.addEventListener('close', () => { if (top.contains(toast)) document.body.append(toast); }, { capture: true }); }
  (top || document.body).append(toast);
  toast.className = 'toast ' + tone;
  toast.replaceChildren(icon(tone === 'bad' ? 'alert' : 'ok', 18), h('div', { class: 'grow1' }, h('b', {}, title), sub ? h('small', {}, sub) : null), ...buttons.map(([t, f]) => link(t, () => { hide(); f(); })));
  toast.hidden = false; told = [];
  later(6000);
}

// ---------- the list ----------
// puts one or more changes on the list; the last one is what you asked for, the others make it possible
export const queue = (...add) => put({ add: add.map(([path, body, about]) => ({ path, body, about })) });
async function put(what) {
  const had = new Set(S.changes.list.map((c) => c.id));
  take(await post(LIST, what));
  const mine = S.changes.list.filter((c) => !had.has(c.id)), last = mine.at(-1);
  if (!last || shown()) return;
  tell(words(last)[0], 'Added to the pending changes', 'ok', ['Undo', () => drop(mine.map((c) => c.id))], ['Show', openChanges]);
  told = mine.map((c) => c.id);
}
async function drop(ids) {
  try { take(await post(LIST, { remove: ids })); } catch (e) { tell('Not taken out', e.message, 'bad'); }
}
async function discard() {
  const old = S.changes.list.map(({ path, body, about, undoes }) => ({ path, body, about, undoes }));
  try { take(await post(LIST, { clear: true })); } catch (e) { tell('Not discarded', e.message, 'bad'); return; }
  view?.d.close();
  tell(`${plural(old.length, 'change')} discarded`, '', 'ok', ['Undo', async () => { try { take(await post(LIST, { add: old })); } catch (e) { tell('Not put back', e.message, 'bad'); } }]);
}

// the button of a change, or "Pending" while it waits. done(body) runs once OPNsense has it
export function spot(path, test, draw, done) {
  const box = h('span', { class: 'askfor' });
  let had = null, was;
  const paint = () => {
    const c = pending(path, test), sig = c ? c.id + running() : '';
    if (sig === was) return;
    if (!c && had && S.changes.run?.steps.some((q) => q.id === had.id && q.state === 'ok')) done?.(had.body);
    had = c; was = sig;
    box.replaceChildren(...[c ? mark(c) : draw()].flat());
  };
  box.again = () => { was = undefined; paint(); };
  paint();
  live(box, ['changes'], paint, { always: true });
  return box;
}
export const mark = (c) => h('span', { class: 'waits' }, tag('bad', 'Pending'), running() ? null : link('Undo', () => drop([c.id]), { 'aria-label': 'Undo: ' + words(c)[0] }));
// a button that puts something on the list, and says so when that does not work
export const addBtn = (text, fn, p) => btn(text, async (e) => {
  const b = e.currentTarget;
  b.disabled = true;
  try { await fn(); } catch (x) { tell('Not added', x.message, 'bad'); }
  b.disabled = false;
}, p);

// ---------- the window ----------
let view = null;
const shown = () => !!view?.root.isConnected;
export function openChanges() {
  if (shown()) return;
  const root = h('div', { class: 'chgs' });
  view = { root, d: drawer('Changes', '', root), ask: false, run: running() ? S.changes.run.id : '' };
  hide();
  paint();
  live(root, ['changes', 'second'], paint, { always: true });
}
// the password, once per Apply; it stays the same element while the list is drawn again
function passForm() {
  const pw = h('input', { type: 'password', id: 'applypw', autocomplete: 'current-password', maxlength: 200 }), why = h('p', { class: 'msg', role: 'alert' }), yes = h('button', { type: 'submit', class: 'btn main grow1' });
  const bad = (t) => { why.className = t ? 'msg bad' : 'msg'; why.replaceChildren(...(t ? [icon('alert', 16), h('span', {}, t)] : [])); };
  const form = h('form', { class: 'passf', novalidate: true, on: { submit: async (e) => {
    e.preventDefault();
    if (yes.disabled) return;
    if (!pw.value) { bad('Type your password'); pw.focus(); return; }
    bad(''); yes.disabled = true; yes.classList.add('busy');
    try {
      const v = await post(LIST + '/apply', { password: pw.value, ids: S.changes.list.map((c) => c.id) }); // only what you see here
      if (view) Object.assign(view, { ask: false, run: v.run.id });
      take(v);
    } catch (x) { bad(x.message); pw.select(); }
    yes.disabled = false; yes.classList.remove('busy');
  } } }, h('input', { type: 'text', name: 'username', autocomplete: 'username', value: 'fwdash', hidden: true }), h('label', { for: 'applypw' }, 'Your fwdash password'), pw, why,
  h('div', { class: 'inline' }, btn('Cancel', () => { view.ask = false; paint(); }), yes));
  form.pw = pw; form.yes = yes;
  return form;
}
const SIGN = { wait: () => h('i', { class: 'ring' }), busy: () => h('i', { class: 'spin' }), saved: () => icon('ok', 18), ok: () => icon('ok', 18), bad: () => icon('alert', 18) };
const line = (c, state, right) => { const [t, sub] = words(c); return h('li', { 'data-key': c.id, class: state ? 'st ' + state : null }, state ? SIGN[state]() : null, h('div', { class: 'grow1' }, h('b', {}, t), sub ? h('small', {}, sub) : null, c.error ? h('small', { class: 'why2' }, 'Not done: ' + c.error) : null), right); };
const away = (c) => iconBtn('close', 'Take out: ' + words(c)[0], () => drop([c.id]));

function paint() {
  if (!shown()) return;
  const { list, run } = S.changes, { root, d } = view, foot = (...x) => h('div', { class: 'stick foot2' }, x);
  if (run?.on) {
    view.run = run.id;
    const n = run.steps.length, sec = Math.max(0, Math.round((Date.now() - run.since) / 1000));
    d.title(`Applying ${plural(n, 'change')}`, `Goes on if you close this page${sec ? `, ${sec} s so far` : ''}`);
    morph(root, h('ul', { class: 'rows mid' }, run.steps.filter((c) => !AFTER.has(c.path)).map((c) => line(c, c.state, c.state === 'busy' ? h('span', { class: 'muted' }, 'Saving') : null)),
      run.apply ? h('li', { 'data-key': 'apply', class: 'st ' + run.apply }, SIGN[run.apply](), h('div', { class: 'grow1' }, h('b', {}, 'Apply everything on OPNsense'), h('small', {}, 'All at once'))) : null,
      run.steps.filter((c) => AFTER.has(c.path)).map((c) => line(c, c.state, null))));
    return;
  }
  const mine = run && view.run === run.id, failed = mine ? run.steps.filter((c) => c.state === 'bad') : [];
  if (mine && !failed.length && !list.length) {
    d.title(`${plural(run.steps.length, 'change')} applied`, `OPNsense uses ${run.steps.length === 1 ? 'it' : 'them'} now`);
    morph(root, h('ul', { class: 'rows mid' }, run.steps.map((c) => line(c, 'ok'))), before(), foot(btn('Close', () => d.close(), { class: 'grow1' })));
    return;
  }
  if (!list.length) {
    d.title('No pending changes', '');
    morph(root, note('What you block, allow, pause or sinkhole waits here until you apply it.'), before());
    return;
  }
  if (mine) d.title(`${run.steps.length - failed.length} of ${plural(run.steps.length, 'change')} applied`, `${list.length} still pending`);
  else d.title(plural(list.length, 'pending change'), 'Not on OPNsense yet');
  const done = mine ? run.steps.filter((c) => c.state !== 'bad') : [];
  if (view.ask) { view.form ||= passForm(); view.form.yes.textContent = `Apply ${plural(list.length, 'change')}`; }
  morph(root, h('ul', { class: 'rows mid' }, done.map((c) => line(c, 'ok')), list.map((c) => line(c, mine && c.error ? 'bad' : mine ? 'wait' : '', away(c)))),
    list.some((c) => c.path.endsWith('/setup') || c.body.setup || /^\/api\/sinkhole/.test(c.path)) ? note('Applying rules on OPNsense also applies other changes that are still waiting there, if there are any.') : null, view.ask ? null : before(),
    foot(view.ask ? keep(view.form) : [btn('Discard all', discard), btn(failed.length ? 'Try again' : 'Apply', () => { view.ask = true; view.form = null; paint(); view.form.pw.focus(); }, { class: 'main grow1' })]));
}
const before = () => h('p', { class: 'note' }, link('Applied before', openHistory));
const AFTER = new Set(['/api/crowdsec/unban', '/api/service']);

// ---------- what fwdash changed before ----------
export function history(box) {
  let list = null, more = false, wrong = '', asked = 0;
  const load = async (older) => {
    const n = ++asked;
    try {
      const v = await api(`${LIST}/log?` + (older ? `before=${list.at(-1).n}` : `max=${Math.min(200, Math.max(50, list?.length || 0))}`));
      if (n !== asked) return;
      list = older ? [...list, ...v.list] : v.list; more = v.more; wrong = '';
    } catch (e) { if (n !== asked) return; wrong = e.message; }
    draw();
  };
  const about = (c) => (c.path === '/api/pause' && !c.body.resume ? (c.body.minutes ? `For ${span(c.body.minutes)}` : 'Until resumed') : c.path === '/api/schedules' || c.path === '/api/sinkhole' ? words(c)[1] : '');
  const right = (c) => {
    const w = S.changes.list.find((q) => q.undoes === c.id);
    return w ? h('span', { class: 'waits' }, tag('bad', 'Undo pending'), running() ? null : link('Cancel', () => drop([w.id]), { 'aria-label': 'Cancel: ' + words(w)[0] })) : c.undone ? tag('', 'Undone') : c.state === 'saved' ? tag('warn', 'Not in use yet') : c.canUndo && !running() ? h('span', { class: 'waits' }, link('Undo', async (e) => {
      const b = e.currentTarget;
      b.disabled = true;
      try { await put({ undo: c.id }); } catch (x) { tell('Not added', x.message, 'bad'); load(); }
      b.disabled = false;
    }, { 'aria-label': 'Undo: ' + words(c)[0] })) : null;
  };
  const draw = () => morph(box, wrong ? note('The history could not be read: ' + wrong) : !list ? reading() : !list.length ? empty('Nothing yet. What you apply from now on is listed here, and you can undo it.')
    : [h('ul', { class: 'rows mid' }, list.map((c) => { const [t] = words(c), a = about(c); return h('li', { 'data-key': c.id }, h('div', { class: 'grow1' }, h('b', {}, t), a ? h('small', {}, a) : null, h('small', {}, `${at(c.ts)}, from ${c.who}`)), right(c)); })),
      more ? h('div', { class: 'acts2' }, btn('Show older', () => load(true))) : null]);
  draw();
  live(box, ['changes', 'paused', 'schedules'], () => { draw(); if (!running()) load(); }, { always: true });
}
function openHistory() {
  const root = h('div', { class: 'chgs' });
  drawer('Applied before', 'What fwdash changed on OPNsense', root);
  history(root);
}

// ---------- the button at the top ----------
export function changesButton(instead) {
  const spin = h('i', { class: 'spin' }), b = h('button', { type: 'button', class: 'btn chg', 'aria-label': 'Changes', title: 'Changes that wait to be applied', hidden: true, on: { click: openChanges } }, icon('list', 18), spin, h('span', {}, 'Changes'));
  const fit = () => { const on = running() || S.changes.list.length > 0; b.hidden = !on; instead.hidden = on; b.classList.toggle('on', running()); };
  live(document.getElementById('header'), ['changes'], fit, { always: true });
  return b;
}
// tells how it went when the window is closed; and asks by itself when the live stream does not come through
let last = '', heard = 0;
onEvent((kinds) => {
  if (kinds.includes('changes')) {
    heard = Date.now();
    if (told.length && !S.changes.list.some((c) => told.includes(c.id))) hide(); // undone somewhere else, or applied
    const r = S.changes.run;
    if (r?.on) last = r.id; else if (r && last === r.id) {
      last = '';
      const bad = r.steps.filter((c) => c.state === 'bad').length, n = r.steps.length, text = bad ? `${n - bad} of ${plural(n, 'change')} applied` : `${plural(n, 'change')} applied`;
      say(text);
      if (!shown()) tell(text, bad ? `${plural(bad, 'change')} did not work and ${bad === 1 ? 'is' : 'are'} still pending` : '', bad ? 'bad' : 'ok', ...(bad ? [['Show', openChanges]] : []));
    }
  } else if (kinds.includes('second') && running() && Date.now() - heard > 3000) { heard = Date.now(); api(LIST).then(take).catch(() => {}); }
});
