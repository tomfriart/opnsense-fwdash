// The page: the bar at the top, the pages with panels, and what holds it together.
import { h, $, icon, iconBtn, btn, seg, state, store, ago, date, plural, web } from './dom.js';
import { S, start, live, setRange, setPause, isLive, changed, rangeText, streamsDown } from './state.js';
import { Grid, layoutTools, unlocked } from './grid.js';
import { PANELS, BOARDS, home, build } from './panels.js';
import { openIP, openNotifications, openExport, onGo } from './drawers.js';
import { readHash } from './full.js';
import { openSettings } from './settings.js';
import { waiting, openHeld } from './held.js';
import { kindOf, editCard, followCard, closeEdit } from './cards.js';
import { changesButton } from './changes.js';

const root = document.documentElement;
let grid = null, page = store.get('page', 'overview');
if (!BOARDS[page]) page = 'overview';
const host = h('div', {}), tools = layoutTools(() => grid, PANELS, { closeEdit }), tabs = h('nav', { class: 'tabs', 'aria-label': 'Pages' });

function show(p) {
  page = p; store.set('page', p);
  closeEdit(); grid?.close();
  grid = new Grid({ page: p, home: home(p), panels: PANELS, build, onedit: (id) => editCard(grid, id), onchange: () => { tools.refresh(); followCard(); } });
  host.replaceChildren(grid.root);
  tabs.replaceChildren(...Object.entries(BOARDS).map(([k, [t]]) => h('button', { type: 'button', 'aria-current': k === p ? 'page' : null, on: { click: () => { show(k); scrollTo(0, 0); } } }, t)));
  document.title = BOARDS[p][0] + ' · fwdash';
  tools.refresh();
}
// a drawer asks to show something in a panel: on this page, else on the page that has it
onGo((id, then) => {
  while ($('dialog[open]')) { const all = document.querySelectorAll('dialog[open]'); all[all.length - 1].close(); }
  const is = (i) => kindOf(i.id) === id;
  if (!grid.items.some(is)) { const p = Object.keys(BOARDS).find((k) => (S.more.prefs?.layout?.[k]?.items || home(k)).some(is)); if (!p) return; show(p); }
  const go = () => { const el = grid.els.get(grid.sorted().find(is)?.id); if (!el) return; then?.(el.querySelector('.p-body')); el.scrollIntoView({ behavior: 'smooth', block: 'center' }); };
  if (grid.W) go(); else requestAnimationFrame(() => requestAnimationFrame(go));
});

// ---------- the bar ----------
const ranges = seg('Period', [['live', 'Live'], ['1h', '1 h'], ['24h', '24 h'], ['7d', '7 d'], ['30d', '30 d', 'Totals per hour'], ['1y', '1 y', 'Totals per hour']], 'live', setRange);
const pause = iconBtn('pause', 'Pause', () => setPause(!S.paused)), badge = h('span', { class: 'badge', hidden: true }), bell = iconBtn('bell', 'Notifications', openNotifications, badge), gear = iconBtn('settings', 'Settings', () => openSettings());
const theme = iconBtn('sun', 'Light or dark', () => { const t = root.dataset.theme === 'dark' ? 'light' : 'dark'; root.dataset.theme = t; store.set('theme', t); colour(); });
const colour = () => $('meta[name=theme-color]').setAttribute('content', root.dataset.theme === 'dark' ? '#1d2530' : '#c3ccd7');
const out = btn(h('span', {}, 'Export'), openExport, { ic: 'down', class: 'exportb', 'aria-label': 'Export' });
$('#header').append(tabs, ranges, pause, changesButton(out), out, tools.button, bell, gear, theme);
gear.classList.add('gearb');
const strip = h('div', { class: 'strip', role: 'status' }), foot = h('footer', {});
$('#main').append(strip, tools.tray, host, foot);
colour();

live($('#header'), ['pause', 'range', 'status', 'notify'], () => {
  ranges.set(S.want);
  pause.hidden = S.want !== 'live';
  pause.replaceChildren(icon(S.paused ? 'play' : 'pause')); pause.title = S.paused ? 'Continue live' : 'Pause live'; pause.setAttribute('aria-label', pause.title); pause.setAttribute('aria-pressed', String(S.paused));
  badge.hidden = !S.unread; badge.textContent = S.unread > 99 ? '99+' : S.unread;
  bell.setAttribute('aria-label', S.unread ? `Notifications, ${S.unread} new` : 'Notifications');
}, { always: true });

// one line under the bar, only when there is something to tell
function status() {
  if (S.fail && !S.ready) return ['bad', 'fwdash does not answer: ' + S.fail];
  if (!S.sse && S.ready) return ['bad', 'No connection with fwdash. The page tries again by itself.'];
  if (S.stale) return ['warn', 'fwdash was updated. ', btn('Load the new version', () => location.reload())];
  if (S.kpi.apiWhy) return ['bad', `OPNsense does not answer${S.kpi.apiSince ? ` (since ${ago(S.kpi.apiSince).replace(' ago', '')})` : ''}. ${S.kpi.apiWhy}`];
  if (streamsDown().length) return ['warn', `The live ${streamsDown().map((k) => ({ firewall: 'firewall log', cpu: 'processor load' }[k] || k)).join(', ').replace(/, ([^,]*)$/, ' and $1')} of OPNsense stopped coming in. fwdash tries again by itself.`];
  if (S.histErr) return ['bad', 'This period could not be loaded: ' + S.histErr];
  if (S.want !== S.range) return ['reads', `Reading the ${rangeText({ range: S.want })}…`];
  if (S.paused) return ['', `Paused. ${plural(S.waiting, 'new log entry', 'new log entries')} waiting. `, btn('Continue', () => setPause(false))];
  if (!isLive()) return ['', `You are looking at the ${rangeText()}.${S.hist?.longFrom && ['30d', '1y'].includes(S.range) ? ` Totals per hour since ${date(S.hist.longFrom)}; the log and low threats go back ${plural(S.hist.keepDays || S.keepDays, 'day')}.` : ''} `, btn('Back to live', () => setRange('live'))];
  if (waiting().length) return ['warn', `${plural(waiting().length, 'new device waits', 'new devices wait')} for your approval. `, btn('Show', openHeld)];
  return null;
}
live($('#header'), ['status', 'kpi', 'pause', 'range', 'hist', 'fw', 'held'], () => {
  root.classList.toggle('filling', !S.ready && !S.fail); // no data yet: grey bars
  root.classList.toggle('reading', S.want !== S.range && !S.histErr); // old numbers, new ones on their way
  const s = status(), sig = s && s.map((x) => (typeof x === 'string' ? x : '')).join('|');
  if (strip.sig === sig) return;
  strip.sig = sig;
  strip.className = 'strip ' + (s ? 'on ' + s[0] : '');
  strip.replaceChildren(...(s ? [s[0] ? icon('alert', 18) : '', h('span', {}, s[1]), s[2] || ''].filter(Boolean) : []));
}, { always: true });
live(foot, ['health', 'second', 'status'], () => {
  const v = S.app && (/^\d/.test(S.app) ? ' ' + S.app : ` (${S.app})`), text = [`fwdash${v || ''}`, S.health.version, S.lastData ? 'updated ' + ago(S.lastData) : ''].filter(Boolean).join(', ');
  if (!foot.firstChild) foot.append(h('span', {}), h('span', {}, 'fwdash changes the settings of OPNsense only when you ask it to. Country data: IP geolocation by ', web('https://db-ip.com', 'DB-IP')));
  foot.firstChild.textContent = text;
}, { always: true });

document.addEventListener('click', (e) => { const a = e.target.closest?.('[data-ip]')?.getAttribute('data-ip'); if (a && !unlocked()) openIP(a); });
// a menu closes when you click beside it
document.addEventListener('pointerdown', (e) => { for (const m of document.querySelectorAll('details.menu[open]')) if (!m.contains(e.target)) m.open = false; });

start().then(() => { grid.read(); grid.render(true); });
show(page);
if (location.hash.includes('max=')) readHash(); else if (location.hash.startsWith('#settings')) openSettings(location.hash.slice(10), true);
addEventListener('pageshow', (e) => { if (e.persisted) location.reload(); });

// the page itself keeps working offline and can be installed as an app
if ('serviceWorker' in navigator && isSecureContext) {
  const safe = window.trustedTypes?.createPolicy('fwdash', { createScriptURL: (u) => { if (u !== '/sw.js') throw new TypeError(u); return u; } });
  navigator.serviceWorker.register(safe ? safe.createScriptURL('/sw.js') : '/sw.js').catch(() => {});
}
