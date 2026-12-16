// fwdash front end: one page, live over SSE from the fwdash backend.
// Start-up, the time range, and the live stream. The other modules render
// their part of the page through R (state.js) and register their own clicks.
import { $, esc, ago, api, post } from './util.js';
import { S, MAP, R, LIVE, mark, live, rangeLabel } from './state.js';
import { loadMap } from './map.js';
import { loadGW } from './traffic.js';
import { loadPinned, loadThreats, startThreats } from './threats.js';
import { refreshSchedBox } from './devices.js';
import { loadMonth } from './month.js';
import { applyLayout } from './layout.js';
import './header.js';
import './wireguard.js';
import './security.js';
import './opnsense.js';
import './notify.js';
import './log.js';
import './maxview.js';
import './reports.js';

// --------------- range / pause ---------------
async function loadHistory(quiet) {
  if (live()) { S.hist = null; loadThreats(); renderAll(); return; }
  if (!quiet) $('#rangeNote').textContent = 'Loading history…';
  const range = S.range;
  let h;
  try { h = await api('/api/history?range=' + range); } catch (err) { if (!quiet) $('#rangeNote').textContent = 'History failed: ' + err.message; return; }
  if (range !== S.range) return; // the user picked another range meanwhile
  S.hist = h;
  renderAll();
  loadMapPts(range);
}
async function loadMapPts(range) {
  try {
    const r = await api('/api/map/blocks?range=' + range);
    if (range !== S.range) return;
    S.mapPts = { ...r, range, t: Date.now() };
    mark('pins');
  } catch (e) { /* the country dots still work */ }
}
// history views refresh every minute, so the dots and the hover text stay current
setInterval(() => { if (!live() && !document.hidden) loadHistory(true); }, 60000);
async function loadTops() {
  try { S.tops = await api('/api/history?range=1h&only=tops'); if (live()) mark('tops'); } catch (e) { /* retry later */ }
}
$('#ranges').addEventListener('click', (e) => {
  const b = e.target.closest('button'); if (!b) return;
  S.range = b.dataset.range;
  $('#ranges').querySelectorAll('button').forEach((x) => x.classList.toggle('on', x === b));
  $('#pause').hidden = !live();
  loadHistory();
});
$('#pause').addEventListener('click', () => {
  S.paused = !S.paused;
  S.frozen = S.paused ? S.fw.slice() : null;
  S.newWhilePaused = 0;
  $('#pause').textContent = S.paused ? 'Resume live' : 'Pause live';
  mark('log');
});
R.note = () => {
  $('#rangeNote').textContent = live() ? (S.lastData ? 'Updated ' + ago(S.lastData) : '') : (S.hist?.longFrom ? `History · ${rangeLabel()} · hourly totals since ${new Date(S.hist.longFrom).toLocaleDateString()}; the log and threats keep ${S.keepDays} days (RETENTION_DAYS)` : `History · ${rangeLabel()} · the log and threats keep ${S.keepDays} days (RETENTION_DAYS)`);
};
function renderAll() { mark('kpis', 'map', 'countries', 'log', 'tops', 'chart', 'threats', 'sankey', 'note', 'ccChip'); }

// --------------- live stream ---------------
function connect() {
  const es = new EventSource('/api/live');
  es.onopen = () => { S.sse = true; mark('conn'); };
  es.onerror = () => { S.sse = false; mark('conn'); };
  const on = (ev, fn) => es.addEventListener(ev, (m) => { S.lastData = Date.now(); fn(JSON.parse(m.data)); LIVE.dispatchEvent(new Event(ev)); });
  on('fw', (rows) => {
    for (const e of rows) {
      S.fw.push(e);
      S.freshKeys.add(e.ts + e.src + e.sport);
      if (e.action === 'block' && e.cc && e.cc !== 'LAN') S.recentPins.push({ cc: e.cc, lat: e.lat, lon: e.lon, color: '#fb7185', t: Date.now() });
    }
    if (S.fw.length > 1000) S.fw.splice(0, S.fw.length - 1000);
    if (S.paused) S.newWhilePaused += rows.length;
    if (live()) mark('log', 'pins');
  });
  on('alerts', (rows) => {
    const rx = Date.now();
    for (const a of rows) a.rx = rx; // when it arrived, for the threat counts
    S.alerts.push(...rows);
    if (S.alerts.length > 200) S.alerts.splice(0, S.alerts.length - 200);
    for (const a of rows) if (a.sev !== 'Low' && a.cc && a.cc !== 'LAN') S.recentPins.push({ cc: a.cc, lat: a.lat, lon: a.lon, color: '#fbbf24', t: Date.now() });
    if (rows.some((a) => a.sev === 'High')) setTimeout(loadPinned, 1500);
    if (live()) mark('threats', 'pins');
  });
  on('kpi', (k) => { S.kpi = k; if (k.streams) S.streams = k.streams; if (live()) mark('kpis', 'note'); mark('conn'); });
  on('traffic', (m) => {
    for (const k in m) { (S.traffic[k] ||= []).push(m[k]); if (S.traffic[k].length > 450) S.traffic[k].shift(); }
  });
  on('clients', (c) => {
    S.talkers = c.talkers || [];
    S.clientSer.push(c.sample);
    if (S.clientSer.length > 150) S.clientSer.shift();
    if (live()) mark('chart', 'sankey');
    mark('devices');
  });
  on('geo', (g) => { S.geo = g; if (live()) mark('map', 'countries'); });
  on('blocked', (b) => { S.blocked = b; mark('map', 'countries', 'kpis'); });
  on('health', (h) => { S.health = h; mark('health', 'conn'); });
  on('wg', (w) => { S.wg = w; mark('wg'); });
  on('devices', (d) => { S.devices = d; mark('devices'); });
  on('names', (n) => { S.names = n; mark('log', 'devices', 'chart', 'sankey'); });
  on('notify', () => { S.unread++; mark('bell'); });
  // OPNsense, CrowdSec, Zenarmor, rules and devices
  on('crowdsec', (c) => { S.crowdsec = c; mark('crowdsec'); });
  on('rules', (r) => { S.rules = r; mark('rules'); });
  on('firmware', (f) => { S.firmware = f; mark('opn'); });
  on('audit', (a) => { S.audit = a; mark('opn'); });
  on('selfaudit', (a) => { S.selfAudit = a; mark('opn'); });
  on('config', (c) => { S.configs = c; mark('opn'); });
  on('muted', (m) => { S.muted = m || {}; mark('threats', 'kpis'); loadPinned(); loadThreats(); });
  on('pinned', () => loadPinned());
  on('zenarmor', (z) => { S.zen = z || {}; mark('zen'); });
  on('exposure', (v) => { S.more.exposure = v || []; mark('exposure'); });
  on('logins', (v) => { S.more.logins = v || []; mark('security'); });
  on('certs', (v) => { S.more.certs = v || []; mark('security'); });
  on('services', (v) => { S.more.services = v || []; mark('services'); });
  on('ifhealth', (v) => { Object.assign(S.more, { ifHealth: v.ifs || [], pools: v.pools || [], temps: v.temps || [] }); mark('net'); });
  on('paused', (v) => { S.more.paused = v || {}; mark('devices'); });
  on('sinkhole', (v) => { S.more.sinkhole = v || {}; mark('devices'); });
  on('sinkLog', (v) => { S.more.sinkLog = v || {}; mark('devices'); });
  on('prefs', (v) => { S.more.prefs = v || {}; S.hideRules = S.more.prefs.hideRules || []; mark('log'); });
  on('customRules', (v) => { S.more.customRules = v || []; });
  on('limits', (v) => { S.more.limits = v || {}; loadMonth(); });
  on('wgQuiet', (v) => { S.more.wgQuiet = v || {}; mark('wg'); });
  on('watch', (v) => { S.more.watch = v || {}; mark('devices'); });
  on('schedules', (v) => { Object.assign(S.more, { schedules: v.schedules || [], schedOn: v.on || {}, schedSkip: v.skip || {} }); mark('devices'); refreshSchedBox(); });
  on('dnsBypass', (l) => { S.dnsBypass = l || []; mark('devices'); });
}

async function boot() {
  startThreats();
  loadMap().catch((e) => { $('#map').innerHTML = `<div class="status err">Map failed to load: ${esc(e.message)}</div>`; });
  try {
    const s = await api('/api/state');
    Object.assign(S, {
      fw: s.fw || [], alerts: s.alerts || [], kpi: s.kpi || {}, traffic: s.traffic || {}, talkers: s.talkers || [],
      clientSer: s.clientSer || [], geo: s.geo || [], blocked: s.blocked || {}, health: s.health || {}, wg: s.wg || [],
      devices: s.devices || [], names: s.names || {}, streams: s.streams || {}, lastData: Date.now(),
      crowdsec: s.crowdsec || {}, rules: s.rules || [], firmware: s.firmware || {}, audit: s.audit || {}, selfAudit: s.selfAudit || {}, configs: s.configs || [],
      muted: s.muted || {}, fwIPs: Array.isArray(s.fwIPs) ? s.fwIPs : Object.keys(s.fwIPs || {}), dnsClients: s.dnsClients || [], dnsServers: s.dnsServers || {},
      sink: s.sink || '', keepDays: s.keepDays || 7, zen: s.zenarmor || {}, dnsBypass: s.dnsBypass || [],
    });
    if (s.app) $('#appVer').textContent = ' ' + (/^\d/.test(s.app) ? 'v' + s.app : s.app);
    Object.assign(S.more, s.more || {});
    S.more.paused ||= {}; S.more.limits ||= {}; S.more.watch ||= {}; S.more.schedules ||= []; S.more.schedOn ||= {}; S.more.schedSkip ||= {}; S.more.sinkhole ||= {}; S.more.sinkLog ||= {};
    S.more.prefs ||= {};
    S.hideRules = S.more.prefs.hideRules || [];
    const old = JSON.parse(localStorage.getItem('fwdash.hideRules') || '[]');
    if (!S.more.prefs.hideRules && Array.isArray(old) && old.length) post('api/prefs', { hideRules: old }).then(() => localStorage.removeItem('fwdash.hideRules')).catch(() => {});
  } catch (e) {
    $('#conn').className = 'pill bad'; $('#conn').textContent = 'Cannot reach fwdash backend';
  }
  try {
    const n = await api('/api/notify');
    const seen = +(localStorage.getItem('fwdash.seen') || 0);
    S.unread = (n.recent || []).filter((x) => x.ts > seen).length;
  } catch (e) { /* ignore */ }
  mark('health', 'wg', 'devices', 'bell', 'conn', 'rules', 'crowdsec', 'opn', 'zen', 'exposure', 'security', 'services', 'net', 'month');
  $('#hideFw').checked = S.hideFw;
  loadGW();
  setInterval(loadGW, 60000);
  if ('serviceWorker' in navigator && window.isSecureContext) navigator.serviceWorker.register('sw.js').catch(() => {});
  loadMonth();
  setInterval(loadMonth, 5 * 60000);
  applyLayout();
  renderAll();
  connect();
  loadTops();
  setInterval(loadTops, 30000);
  setInterval(() => { if (live()) mark('note', 'pins'); }, 1000);
  setInterval(() => { if (live()) mark('chart'); }, 4000);
}
// for the screenshot and test scripts: the state and the scheduler in the browser console
window.fwdash = { S, R, mark, MAP };
boot();
