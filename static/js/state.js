// The page state, the render registry R and the scheduler that redraws the parts marked dirty.

// ---------------- state ----------------
export const S = {
  fw: [], alerts: [], kpi: {}, traffic: {}, talkers: [], clientSer: [], geo: [], blocked: {}, health: {},
  wg: [], devices: [], names: {}, streams: {}, sse: false,
  range: 'live', hist: null, tops: null, paused: false, frozen: null, newWhilePaused: 0,
  act: 'all', iface: '', search: '', cc: '', dir: 'down', chartIf: 'WAN', flowClient: '', showLow: false,
  recentPins: [], unread: 0, freshKeys: new Set(), mapPts: null,
  // OPNsense, CrowdSec, Zenarmor, rules and devices
  crowdsec: {}, rules: [], firmware: {}, audit: {}, selfAudit: {}, configs: [], muted: {}, fwIPs: [], dnsClients: [], dnsBypass: [], zen: {},
  ruleFilter: 'all', gwRange: '24h', gwName: '', gw: null,
  hideFw: localStorage.getItem('fwdash.hideFw') !== '0',
  hideOwn: localStorage.getItem('fwdash.hideOwn') !== '0', // firewall log: hide OPNsense's own passes
  hideRules: (() => { try { return JSON.parse(localStorage.getItem('fwdash.hideRules') || '[]'); } catch { return []; } })(), // firewall log: rules whose entries are hidden
  more: { exposure: [], logins: [], certs: [], services: [], ifHealth: [], pools: [], temps: [], paused: {}, customRules: [], limits: {} },
  month: null, monthData: null,
  // threats: high alerts pinned for 24 h, and the server's list for the live view
  pinned: [], showHidden: false, threatSet: null, openSenders: new Set(),
};
export const ISO = {};   // numeric id -> [alpha2, name]
export const NAME = {};  // alpha2 -> name
export const MAP = { ready: false, paths: {}, hatch: {}, centers: {} };

// --------------- rendering scheduler ---------------
const dirty = new Set();
let rafPending = false;
export function mark(...parts) {
  parts.forEach((p) => dirty.add(p));
  if (!rafPending) {
    rafPending = true;
    requestAnimationFrame(() => {
      rafPending = false;
      const d = [...dirty];
      dirty.clear();
      for (const p of d) try { R[p](); } catch (e) { console.error(p, e); }
    });
  }
}
export const R = {};
// every event of the live stream, by name (the full view listens to it)
export const LIVE = new EventTarget();

// --------------- data helpers ---------------
export const live = () => S.range === 'live';
export const nameOf = (ip) => S.names[ip] || '';
export const isPriv = (ip) => /^(10\.|127\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|f[cd]|fe80:|::1$)/i.test(ip || '');
export function blockedCC(cc) {
  const b = S.blocked;
  if (!cc || cc === 'LAN' || !b || !b.mode) return false;
  const inList = (b.countries || []).includes(cc);
  return b.mode === 'allow' ? !inList : inList;
}
// the GeoIP rules that match a country, with a short text: "blocks all", "blocks port 22", "passes port 443", "to it: blocks all"
export function geoRulesFor(cc) {
  return (S.blocked?.geoRules || []).filter((r) => r.countries.includes(cc) !== r.inverted).map((r) => {
    const what = (r.action === 'pass' ? 'passes ' : r.action + 's ') + (r.ports ? 'port ' + r.ports : 'all');
    return { ...r, text: (r.side === 'destination' ? 'traffic to it: ' : '') + what };
  });
}
export function geoRows() { return live() ? S.geo : (S.hist?.geo || []); }
export function fwRows() { return live() ? (S.paused ? S.frozen : S.fw) : (S.hist?.fw || []); }
export function rangeLabel() { return { '1h': 'last hour', '24h': 'last 24 h', '7d': 'last 7 days', '30d': 'last 30 days', '1y': 'last year' }[S.range] || 'live'; }
export const ccName = (cc) => (cc && NAME[cc]) || cc || '?';
