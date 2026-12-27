// Everything the page knows, the live stream that keeps it up to date, and
// live(): a part of the page is drawn again only when its data changed, at most
// once per frame, and only while it is on screen.
import { store } from './dom.js';

export const S = {
  fw: [], alerts: [], kpi: {}, counts: [], traffic: {}, talkers: [], clientSer: [], geo: [], blocked: {}, health: {}, devices: [], names: {},
  streams: {}, rules: null, firmware: {}, audit: {}, configs: null, muted: {}, fwIPs: new Set(), dnsClients: [], dnsBypass: [], dnsServers: {}, sink: '', selfAudit: {}, wg: null, crowdsec: {}, zenarmor: {}, more: {}, keepDays: 7, app: '',
  changes: { list: [], run: null }, // what waits to be applied on OPNsense
  ready: false, sse: false, fail: '', stale: false, lastData: 0, unread: 0,
  range: 'live', want: 'live', hist: null, histErr: '', paused: false, frozen: null, waiting: 0,
  tops: null, pinned: null, threatSet: null, month: null, monthAsk: '',
  act: 'all', iface: '', q: '', cc: '', // what the firewall log you used last shows; cc: the country in every log
  flowClient: '', places: {}, // the countries' names by code
};

export async function api(path, opts) {
  const r = await fetch(path, opts);
  const j = await r.json().catch(() => ({}));
  if (r.status === 401) location.reload(); // signed out: the server now shows the sign-in page
  if (!r.ok) throw new Error(j.error || 'The server answered ' + r.status);
  return j;
}
export const post = (path, body, o) => api(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body || {}), ...o });

// ---------- drawing ----------
const subs = new Set(), byEl = new WeakMap(), listeners = new Set();
let frame = 0;
const watcher = new IntersectionObserver((es) => {
  for (const e of es) for (const b of byEl.get(e.target) || []) { b.seen = e.isIntersecting; if (b.seen && b.dirty) queue(); }
}, { rootMargin: '150px' });
// paint runs now-ish, and again after every event of these kinds
export function live(el, kinds, paint, { always = false } = {}) {
  const b = { el, kinds: new Set(kinds), paint, always, seen: false, dirty: true, drawn: false };
  subs.add(b);
  byEl.set(el, [...(byEl.get(el) || []), b]);
  watcher.observe(el);
  return () => { b.dirty = true; b.drawn = false; queue(); };
}
const queue = () => { frame ||= requestAnimationFrame(draw); };
function draw() {
  frame = 0;
  for (const b of subs) {
    if (!b.dirty || !b.seen || (S.paused && b.drawn && !b.always && !b.force)) continue;
    b.dirty = b.force = false; b.drawn = true;
    try { b.paint(); } catch (e) { console.error(e); }
  }
}
// draw everything in this part at once: a card that is built again must not be empty for a moment
export function drawNow(root) {
  for (const b of subs) if (root.contains(b.el)) { b.seen = b.drawn = true; b.dirty = b.force = false; try { b.paint(); } catch (e) { console.error(e); } }
}
// something changed; now = the user did it, so it is drawn even while paused
export function emit(kinds, now = false) {
  for (const b of subs) {
    if (b.el.isConnected) b.was = true; else if (b.was) { subs.delete(b); watcher.unobserve(b.el); continue; }
    if (kinds.some((k) => b.kinds.has(k))) { b.dirty = true; if (now) b.force = true; if (b.seen) queue(); }
  }
  for (const f of listeners) f(kinds);
}
export const changed = (...kinds) => emit(kinds, true);
export const onEvent = (f) => { listeners.add(f); return () => listeners.delete(f); };
const wanted = (kind) => { for (const b of subs) if (b.seen && b.el.isConnected && b.kinds.has(kind)) return true; return false; };

// ---------- data that is asked for, only while something on screen shows it ----------
const sources = [];
function source(kind, every, load, when = () => true) {
  const src = { kind, every, load, when, last: 0, busy: false };
  sources.push(src);
  return () => { src.last = 0; tick(); };
}
async function run(src) {
  src.busy = true; src.last = Date.now();
  try { await src.load(); emit([src.kind], !S.paused); } catch (e) { src.last = Date.now() - src.every + 10e3; console.warn(src.kind, e.message); }
  src.busy = false;
}
function tick() {
  if (document.hidden) return;
  for (const src of sources) if (!src.busy && Date.now() - src.last >= src.every && src.when() && wanted(src.kind)) run(src);
}
// the period of the page, and that of a card with its own
const PAGE = { on: ['range', 'hist'], get range() { return S.range; }, get hist() { return S.hist; } };
export const RANGES = { live: 'last 15 minutes', '1h': 'last hour', '24h': 'last 24 hours', '7d': 'last 7 days', '30d': 'last 30 days', '1y': 'last year' };
const HIST = {}; // period -> its data, for the cards that do not follow the page
export const periodOf = (r) => (!(r in RANGES) ? PAGE : { range: r, own: true, on: r === 'live' ? ['live'] : ['hist', 'range', 'hist-' + r], get hist() { return r === 'live' ? null : S.range === r ? S.hist : HIST[r] || null; } });
export const isLive = (v = PAGE) => v.range === 'live';
const anyLive = () => isLive() || wanted('live');
const slow = (r, d) => ['7d', '30d', '1y'].includes(r) && Date.now() - d?.to < 300e3; // these move slowly
source('tops', 30e3, async () => { S.tops = await api('/api/history?range=1h&only=tops'); }, anyLive);
source('threatSet', 30e3, async () => { S.threatSet = await api('/api/threats?range=live'); }, anyLive);
export const loadPinned = source('pinned', 60e3, async () => { S.pinned = await api('/api/alerts/high'); });
// the quality of the links: period -> data, for the periods that a card shows
export const GW = {};
const gwOf = new Map(); // card -> its period
const loadGw = source('gw', 60e3, async () => {
  for (const el of gwOf.keys()) if (!el.isConnected) gwOf.delete(el);
  await Promise.all([...new Set(gwOf.values())].map(async (r) => { GW[r] = await api('/api/gw?range=' + r); }));
});
export function showGw(el, range) { gwOf.set(el, range); if (!GW[range]) loadGw(); }
export const loadMonth = source('month', 300e3, async () => { const m = S.monthAsk, d = await api('/api/monthly' + (m ? '?month=' + m : '')); if (m === S.monthAsk) S.month = d; });
source('hist', 60e3, async () => {
  const r = S.range;
  if (slow(r, S.hist)) return;
  const d = await api('/api/history?range=' + r);
  if (r === S.range) S.hist = d;
}, () => !isLive());
for (const r in RANGES) if (r !== 'live') source('hist-' + r, 60e3, async () => { if (!slow(r, HIST[r])) HIST[r] = await api('/api/history?range=' + r); }, () => S.range !== r);

// the period at the top: the panels change when the data is there
let asked = 0;
export async function setRange(r) {
  const my = ++asked;
  S.want = r; S.histErr = '';
  if (r === 'live') { S.range = r; S.hist = null; changed('range', 'hist'); tick(); return; }
  if (S.paused) setPause(false);
  changed('status');
  try {
    const d = await api('/api/history?range=' + r);
    if (my !== asked) return;
    if (S.hist) HIST[S.range] = S.hist;
    S.range = r; S.hist = d;
    for (const x of sources) if (x.kind === 'hist') x.last = Date.now();
    changed('range', 'hist');
  } catch (e) { if (my === asked) { S.histErr = e.message; changed('status'); } }
}
export const rangeText = (v = PAGE) => RANGES[v.range];
export function setPause(on) {
  S.paused = on; S.frozen = on ? S.fw.slice() : null; S.waiting = 0;
  changed('pause', 'fw');
  if (!on) { for (const b of subs) if (b.dirty && b.seen) queue(); tick(); }
}

// ---------- small questions about the data ----------
export const streamsDown = () => Object.keys(S.streams).filter((k) => S.streams[k] === false);
export const nameOf = (ip) => S.names[ip] || '';
export const isPrivate = (ip) => /^(10\.|127\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|f[cd]|fe80:|::1$)/i.test(ip || '');
export const cname = (cc) => (cc === 'LAN' ? 'Local network' : S.places[cc] || cc || 'Unknown');
export const geoRows = (v = PAGE) => (isLive(v) ? S.geo : v.hist?.geo || []);
export const fwRows = (v = PAGE) => (isLive(v) ? (S.paused ? S.frozen : S.fw) : v.hist?.fw || []);
export const hideRules = () => S.more.prefs?.hideRules || [];
export const hideRulesOn = () => S.more.prefs?.hideRulesOn !== false;
// p: what changes here at once; send: what the server gets (it merges)
export function savePrefs(p, send = p) {
  S.more.prefs = { ...S.more.prefs, ...p };
  changed('prefs');
  return post('/api/prefs', send);
}
// ---------- the settings of the cards: page -> card -> settings ----------
export const cardSet = (page, id) => S.more.prefs?.cards?.[page]?.[id] || {};
const mine = new Map(); // changed here and not yet known to be on the server
let sendT = 0, waiting = [];
const put = (all, { page, id, set }) => { const cards = { ...all[page] }; if (set) cards[id] = set; else delete cards[id]; return { ...all, [page]: cards }; };
export function saveCard(page, id, set) { // null: the default settings
  const x = { page, id, set: set && Object.keys(set).length ? set : null };
  mine.set(page + ' ' + id, x);
  S.more.prefs = { ...S.more.prefs, cards: put(S.more.prefs?.cards || {}, x) };
  changed('prefs');
  clearTimeout(sendT); sendT = setTimeout(sendCards, 300);
  return new Promise((ok, no) => { waiting.push([ok, no]); });
}
export async function sendCards() { // several changes shortly after one another go together
  clearTimeout(sendT);
  const all = [...mine], who = waiting, body = {};
  if (!who.length) return;
  waiting = [];
  for (const [, { page, id, set }] of all) (body[page] ||= {})[id] = set;
  try { await post('/api/prefs', { cards: body }, { keepalive: true }); for (const [k, x] of all) if (mine.get(k) === x) mine.delete(k); who.forEach(([ok]) => ok()); } catch (e) { who.forEach(([, no]) => no(e)); }
}
export function isBlocked(cc) {
  const b = S.blocked;
  if (!cc || cc === 'LAN' || !b.mode) return false;
  return (b.countries || []).includes(cc) === (b.mode !== 'allow');
}
// a deny list that covers most of the world reads better as the few countries that are allowed
export function geoView() {
  const b = S.blocked;
  if (b.mode !== 'deny') return { mode: b.mode, countries: b.countries || [], inverted: false };
  const all = Object.keys(S.places), no = new Set(b.countries || []);
  if (!all.length || no.size <= all.length / 2) return { mode: 'deny', countries: [...no], inverted: false };
  return { mode: 'allow', countries: all.filter((c) => !no.has(c)).sort(), inverted: true };
}
// live: the server's last hour and the alerts that arrived since, without duplicates
const alertKey = (a) => `${a.ts}|${a.sid}|${a.src}|${a.sport || 0}`;
export function alertRows(v = PAGE) {
  if (!isLive(v)) return (v.hist?.alerts || []).filter((a) => !S.muted[a.sid]);
  const cut = Date.now() - 3600e3, base = (S.threatSet?.alerts || []).filter((a) => a.ts >= cut), seen = new Set(base.map(alertKey));
  return base.concat(S.alerts.filter((a) => a.ts >= cut && !seen.has(alertKey(a)))).filter((a) => !S.muted[a.sid]).sort((a, b) => a.ts - b.ts);
}

// ---------- the live stream ----------
// the countries of the last minute, for the hover text of the map
export const minute = [];
function noteCountry(e, t) { if (e.cc && e.cc !== 'LAN') minute.push({ cc: e.cc, block: e.action === 'block', t, e }); }
export function lastMinute(cc) {
  const now = Date.now();
  let i = 0;
  while (i < minute.length && now - minute[i].t > 60e3) i++;
  minute.splice(0, i);
  const out = { block: 0, pass: 0, last: null };
  for (const x of minute) if (x.cc === cc) { if (x.block) { out.block++; out.last = x; } else out.pass++; }
  return out;
}
const flashes = new Set(); // the maps that show new blocks and threats
// shows new blocks and threats on a map while on() says it is live
export function flashOn(map, on) {
  const f = (rows, cls) => {
    if (map.isConnected) f.was = true; else { if (f.was) flashes.delete(f); return; }
    if (on(cls)) for (const e of rows.slice(-25)) if (e.cc && e.cc !== 'LAN') map.flash(e.cc, e.ll, cls);
  };
  flashes.add(f);
}
const LIST = ['exposure', 'logins', 'certs', 'services', 'customRules', 'schedules', 'ifHealth', 'pools', 'temps'], MAPS = ['paused', 'watch', 'wgQuiet', 'limits', 'sinkhole', 'sinkLog', 'held', 'prefs', 'schedOn', 'schedSkip'];
const complete = (m) => { for (const k of LIST) m[k] ||= []; for (const k of MAPS) m[k] ||= {}; };
complete(S.more);
const EVENTS = {
  fw(rows) {
    S.fw.push(...rows);
    if (S.fw.length > 1000) S.fw.splice(0, S.fw.length - 1000);
    if (S.paused) S.waiting += rows.length;
    const now = Date.now();
    for (const e of rows) noteCountry(e, now);
    for (const f of flashes) f(rows.filter((e) => e.action === 'block'), '');
  },
  alerts(rows) {
    S.alerts.push(...rows);
    if (S.alerts.length > 200) S.alerts.splice(0, S.alerts.length - 200);
    for (const f of flashes) f(rows.filter((a) => a.sev !== 'Low'), 'warn');
    if (rows.some((a) => a.sev === 'High')) setTimeout(loadPinned, 3000); // once it is stored
  },
  kpi(k) { S.kpi = k; if (k.streams) S.streams = k.streams; },
  counts(p) { S.counts.push(p); if (S.counts.length > 91) S.counts.shift(); },
  traffic(m) { for (const k in m) { (S.traffic[k] ||= []).push(m[k]); if (S.traffic[k].length > 450) S.traffic[k].shift(); } },
  clients(c) {
    S.talkers = c.talkers || [];
    S.clientSer.push(c.sample);
    if (S.clientSer.length > 150) S.clientSer.shift();
    const now = new Map(S.talkers.map((t) => [t.ip, t])); // the device list follows the same measurement
    for (const d of S.devices) { const t = now.get(d.ip); d.down = t?.down || 0; d.up = t?.up || 0; }
  },
  geo(v) { S.geo = v || []; }, blocked(v) { S.blocked = v || {}; }, rules(v) { S.rules = v || []; }, health(v) { S.health = v || {}; }, devices(v) { S.devices = v || []; },
  names(v) { S.names = v || {}; }, firmware(v) { S.firmware = v || {}; }, config(v) { S.configs = v || []; }, muted(v) { S.muted = v || {}; }, selfaudit(v) { S.selfAudit = v || {}; }, audit(v) { S.audit = v || {}; },
  wg(v) { S.wg = v || []; }, crowdsec(v) { S.crowdsec = v || {}; }, zenarmor(v) { S.zenarmor = v || {}; }, dnsBypass(v) { S.dnsBypass = v || []; },
  notify() { S.unread++; }, pinned() { loadPinned(); }, changes(v) { S.changes = v; },
  ifhealth(v) { Object.assign(S.more, { ifHealth: v.ifs || [], pools: v.pools || [], temps: v.temps || [] }); },
  schedules(v) { Object.assign(S.more, { schedules: v.schedules || [], schedOn: v.on || {}, schedSkip: v.skip || {} }); },
};
for (const k of ['exposure', 'logins', 'certs', 'services', 'customRules']) EVENTS[k] = (v) => { S.more[k] = v || []; };
for (const k of ['paused', 'watch', 'wgQuiet', 'limits', 'sinkhole', 'sinkLog', 'held', 'prefs']) EVENTS[k] = (v) => { S.more[k] = v || {}; };
EVENTS.repOn = (v) => { S.more.repOn = !!v; };

// what the server sends may be older than what was just changed here
const prefsNow = (p) => { for (const x of mine.values()) p = { ...p, cards: put(p?.cards || {}, x) }; return p; };
EVENTS.prefs = (v) => { S.more.prefs = prefsNow(v || {}); };
function take(s) {
  const app = s.app || '';
  if (S.ready && S.app !== app) S.stale = true; // fwdash itself was updated: this page is the old one
  for (const k of ['fw', 'alerts', 'counts', 'talkers', 'clientSer', 'geo', 'devices', 'dnsClients', 'dnsBypass', 'rules', 'wg']) S[k] = s[k] || [];
  for (const k of ['kpi', 'traffic', 'blocked', 'health', 'names', 'streams', 'firmware', 'audit', 'crowdsec', 'zenarmor', 'dnsServers', 'muted', 'selfAudit', 'more']) S[k] = s[k] || {};
  if (s.changes) S.changes = s.changes;
  complete(S.more);
  Object.assign(S, { configs: s.configs, sink: s.sink || '', app, keepDays: s.keepDays || 7, fwIPs: new Set(Array.isArray(s.fwIPs) ? s.fwIPs : Object.keys(s.fwIPs || {})), lastData: Date.now(), ready: true, fail: '' });
  S.more.prefs = prefsNow(S.more.prefs || {});
  minute.length = 0;
  if (S.fw.length) { // the last minute, in OPNsense time shifted to this clock
    const shift = Math.min(0, Date.now() - S.fw.at(-1).ts);
    for (const e of S.fw) noteCountry(e, e.ts + shift);
  }
}
const ALL = ['range', 'hist', 'status', ...Object.keys(EVENTS), 'threatSet', 'tops', 'gw', 'month'];
async function load() {
  try { take(await api('/api/state')); } catch (e) { S.fail = e.message; }
  changed(...ALL);
  for (const x of sources) x.last = 0;
}
let stream = null;
// a new password ends every open stream: this page has its new session already, so it goes on at once
export const reconnect = () => { stream?.close(); connect(); };
function connect() {
  const es = stream = new EventSource('/api/live');
  let lost = false;
  es.onopen = async () => { S.sse = true; if (lost || S.fail) await load(); lost = false; changed('status'); };
  es.onerror = () => {
    S.sse = false; lost = true; changed('status');
    if (es.readyState === 2) { es.close(); setTimeout(async () => { await load(); connect(); }, 10e3); } // the browser gave up
  };
  for (const [name, f] of Object.entries(EVENTS)) es.addEventListener(name, (m) => { S.lastData = Date.now(); f(JSON.parse(m.data)); emit([name]); });
}
export async function start() {
  const places = fetch('geo/iso.json').then((r) => r.json()).then((iso) => { for (const k in iso) S.places[iso[k][0]] = iso[k][1]; changed('places', 'geo', 'blocked'); }).catch(() => {});
  await load();
  connect();
  setInterval(tick, 1000);
  setInterval(() => emit(['second']), 1000);
  setInterval(() => emit(['clock']), 20e3); // "5 min ago" moves on
  document.addEventListener('visibilitychange', tick);
  addEventListener('pagehide', sendCards);
  api('/api/notify').then((n) => { const seen = store.get('seen', 0); S.unread = (n.recent || []).filter((x) => x.ts > seen).length; changed('notify'); }).catch(() => {});
  return places;
}
