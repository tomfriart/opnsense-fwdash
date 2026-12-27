// Panels about traffic: speed, blocked and allowed, the map, the log, devices.
import { h, morph, num, compact, bytes, bps, ms, pct, cap, clock, ago, at, time, date, monthName, plural, icon, state, act, tag, note, empty, seg, pick, check, link, btn, key, legend, table, barList, meter, iconBtn } from './dom.js';
import { S, live, changed, post, isLive, isBlocked, geoRows, geoView, fwRows, hideRules, hideRulesOn, savePrefs, nameOf, isPrivate, cname, lastMinute, flashOn, GW, showGw, loadMonth, streamsDown, rangeText } from './state.js';
import { chart, flows, colours } from './charts.js';
import { worldMap, markOf } from './map.js';
import { replay } from './replay.js';
import { openIP } from './drawers.js';
import { showing, limit } from './cards.js';
import { queue, spot, addBtn } from './changes.js';
import { openWhy } from './why.js';

export const PORTS = { 20: 'FTP', 21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS', 67: 'DHCP', 69: 'TFTP', 80: 'HTTP', 110: 'POP3', 123: 'NTP', 135: 'RPC', 137: 'NetBIOS', 138: 'NetBIOS', 139: 'NetBIOS', 143: 'IMAP', 161: 'SNMP', 389: 'LDAP', 443: 'HTTPS', 445: 'SMB', 465: 'SMTPS', 500: 'IPsec', 514: 'Syslog', 587: 'Mail', 853: 'DNS over TLS', 993: 'IMAPS', 1433: 'SQL Server', 1723: 'PPTP', 1900: 'SSDP', 2222: 'SSH', 3306: 'MySQL', 3389: 'RDP', 4500: 'IPsec', 5060: 'SIP', 5432: 'Postgres', 5900: 'VNC', 6379: 'Redis', 8080: 'HTTP', 8443: 'HTTPS', 9200: 'Elastic', 11211: 'memcached', 27017: 'MongoDB' };
// an address you can click for its details, with its name when it has one
export const ip = (a, small) => { if (!a) return small || ''; const t = nameOf(a) || a; return h('button', { type: 'button', class: /^[\d.]+$/.test(t) ? 'link addr v4' : 'link addr', 'data-ip': a }, t); }; // v4: never broken over two lines
const addr = (a, extra) => [ip(a), nameOf(a) || extra ? h('small', {}, [nameOf(a) ? a : '', extra].filter(Boolean).join(', ')) : null];
// a panel's colour when it needs you: '', 'warn' or 'bad'
export const tone = (b, t) => { const p = b.closest('.panel'); if (p && (p.dataset.tone || '') !== t) { if (t) p.dataset.tone = t; else delete p.dataset.tone; } };
const WAIT = 'Waiting for the first measurements…';
// each card gets o: o.get() for its settings, o.put() to keep a choice made in the card, o.view for its period
const wait = (v, none) => (isLive(v) ? WAIT : v.hist ? none : 'Loading…');
const netNames = (t) => Object.keys(t).sort((x, y) => (y === 'WAN') - (x === 'WAN') || x.localeCompare(y));
const NET = { k: 'net', label: 'Interface', type: 'pick', def: 'WAN', of: () => netNames({ WAN: 0, ...S.traffic }).map((x) => [x, x === 'WAN' ? 'Internet' : x]) };
const GRAPH = { k: 'graph', label: 'Graph', type: 'seg', def: 'line', of: [['line', 'Lines'], ['bar', 'Bars'], ['none', 'Only numbers']] };
// bars: at most 60 of them, each the average of its time
function graph(d) {
  const size = Math.ceil((d.t.at(-1) - d.t[0]) / d.step / 60) * d.step, by = new Map();
  if (d.kind !== 'bar' || size <= d.step) return d;
  d.t.forEach((x, i) => { const k = Math.floor(x / size) * size; if (!by.has(k)) by.set(k, []); by.get(k).push(i); });
  return { ...d, t: [...by.keys()], step: size, series: d.series.map((q) => ({ ...q, v: [...by.values()].map((l) => l.reduce((a, i) => a + (q.v[i] || 0), 0) / l.length) })) };
}

// ---------- the gateways: those of the internet link first, and of these the ones OPNsense measures ----------
export const links = () => (S.health.gateways || []).map((g) => ({ ...g, wan: /wan/i.test(g.name) })).sort((a, b) => b.wan - a.wan || (b.delay >= 0) - (a.delay >= 0)); // else in the order OPNsense gives them
const linkState = (g) => (!g.online ? state('bad', 'Down') : g.loss >= 5 ? state('warn', `Loses ${pct(g.loss)}`) : state('ok', 'Online'));
const fact = (label, ...v) => h('div', {}, h('span', {}, label), h('b', {}, v));

const health = {
  title: 'OPNsense now', w: 4, h: 4, full: 'overview',
  opts: [showing(['links', 'Gateways'], ['delay', 'Delay and loss'], ['states', 'States'], ['up', 'Running for'], ['cpu', 'CPU'], ['mem', 'Memory']), limit('maxcpu', 'Red from this CPU use', 90), limit('maxmem', 'Red from this memory use', 88)],
  build(b, o) {
    const on = (k) => o.get('show').includes(k), cpu = o.get('maxcpu'), mem = o.get('maxmem');
    live(b, ['health', 'status', 'kpi'], () => {
      const x = S.health, l = links(), main = l[0]?.online ? l[0] : null, apiDown = !!S.kpi.apiWhy || streamsDown().length > 2;
      const hot = [on('cpu') && x.cpu >= cpu ? 'the CPU' : '', on('mem') && x.memPct >= mem ? 'the memory' : ''].filter(Boolean);
      tone(b, apiDown || hot.length || (on('links') && l.some((g) => g.wan && !g.online)) ? 'bad' : on('links') && l.some((g) => g.wan && g.loss >= 5) ? 'warn' : '');
      if (!x.updated && !x.version) { morph(b, empty(apiDown ? 'OPNsense does not answer.' : WAIT)); return; }
      morph(b, h('div', { class: 'facts now' },
        on('links') ? l.slice(0, 4).map((g) => fact(g.name, linkState(g))) : null,
        on('delay') && main?.delay >= 0 ? fact(main.name.length > 12 || l.filter((g) => g.wan).length < 2 ? 'Delay' : 'Delay ' + main.name, ms(main.delay)) : null, on('delay') && main?.delay >= 0 ? fact('Loss', pct(Math.max(0, main.loss))) : null,
        on('states') ? fact('States', num(x.states)) : null, on('up') ? fact('Running for', (x.uptime || '').replace(/ days?,.*/, (d) => d.split(',')[0]) || 'Unknown') : null),
      on('cpu') ? meter('CPU', x.cpu || 0, (x.cpu ?? '?') + '%', x.cpu >= cpu ? 'bad' : '') : null, on('mem') ? meter('Memory', x.memPct || 0, Math.round(x.memPct || 0) + '%', x.memPct >= mem ? 'bad' : '') : null,
      hot.length ? h('p', { class: 'note' }, state('bad', cap(hot.join(' and ')) + (hot.length > 1 ? ' are' : ' is') + ' above the limit of this card')) : null,
      on('links') && l.length > 4 && l.slice(4).some((g) => !g.online) ? h('p', { class: 'note' }, 'Also down: ' + l.slice(4).filter((g) => !g.online).map((g) => g.name).join(', ')) : null);
    });
  },
};

// numbers over a graph; sides: [name, its colour, text live, text of a period]
function figures(b, sides, c, ...more) {
  const all = sides.map(([color]) => { const label = h('span', {}), value = h('b', {}); return { label, value, el: h('div', {}, h('span', {}, key(color), label), value) }; });
  b.classList.toggle('nums', !c);
  b.append(h('div', { class: 'big2' }, all.map((x) => x.el), more), ...(c ? [c] : []));
  return (texts) => texts.forEach(([label, value], i) => { all[i].label.textContent = label; all[i].value.textContent = value; });
}
const speed = {
  title: 'Internet speed', w: 4, h: 4, full: 'overview', period: true,
  opts: [NET, GRAPH, showing(['down', 'Download'], ['up', 'Upload'])],
  named: (o) => (o.get('net') === 'WAN' ? '' : 'Speed of ' + o.get('net')),
  build(b, o) {
    const v = o.view, net = o.get('net'), kind = o.get('graph'), rows = () => (isLive(v) ? S.traffic : v.hist?.traffic || {})[net] || [];
    // what your own devices download goes out on their network
    const sides = [['down', 'Download', 'var(--s1)', net === 'WAN' ? 'in' : 'out'], ['up', 'Upload', 'var(--s2)', net === 'WAN' ? 'out' : 'in']].filter(([k]) => o.get('show').includes(k));
    const c = kind === 'none' ? null : chart(() => {
      const t = rows();
      if (t.length < 2) return wait(v, 'No measurements in this period.');
      return graph({ t: t.map((x) => x.ts), step: isLive(v) ? 2000 : v.hist.bucket * 1000, kind, unit: 'bps', fill: true, rolling: isLive(v), series: sides.map(([, name, color, f]) => ({ name, color, v: t.map((x) => x[f]) })) });
    }, { label: o.title });
    const put = figures(b, sides.map((x) => [x[2]]), c);
    live(b, ['kpi', ...v.on], () => {
      const t = rows(), now = net === 'WAN' ? { in: S.kpi.wanIn, out: S.kpi.wanOut } : t.at(-1) || {};
      put(sides.map(([, name, , f]) => (isLive(v) ? [name, bps(now[f])] : [name + 'ed', bytes(t.reduce((a, x) => a + x[f] * v.hist.bucket / 8, 0))])));
      c?.draw();
    });
  },
};

const counts = {
  title: 'Blocked and allowed', w: 4, h: 4, full: 'fwlog', period: true,
  opts: [GRAPH, showing(['block', 'Blocked'], ['pass', 'Allowed'])],
  build(b, o) {
    const v = o.view, kind = o.get('graph'), usual = h('span', { class: 'aside' });
    const sides = [['block', 'Blocked', 'var(--block)', 'blocksMin', 'blocks'], ['pass', 'Allowed', 'var(--allow)', 'passesMin', 'passes']].filter(([k]) => o.get('show').includes(k));
    const c = kind === 'none' ? null : chart(() => {
      const t = (isLive(v) ? S.counts : v.hist?.counts) || [];
      if (t.length < 2) return wait(v, 'Nothing logged in this period.');
      return graph({ t: t.map((q) => q.ts), step: isLive(v) ? 10e3 : v.hist.step * 1000, kind, unit: 'n', fill: true, suffix: ' per minute', rolling: isLive(v), series: sides.map(([k, name, color]) => ({ name, color, v: t.map((q) => q[k]) })).reverse() });
    }, { label: 'Connections blocked and allowed per minute' });
    const put = figures(b, sides.map((x) => [x[2]]), c, usual);
    b.title = 'Counts the rules that log their connections';
    live(b, ['kpi', 'counts', ...v.on], () => {
      put(sides.map(([, name, , now, all]) => (isLive(v) ? [name + ' per minute', num(S.kpi[now])] : [name, num(v.hist?.kpi?.[all])])));
      usual.textContent = isLive(v) && S.kpi.blockAvg && o.get('show').includes('block') ? `Usually ${num(S.kpi.blockAvg)} blocked` : '';
      c?.draw();
    });
  },
};

// ---------- the map ----------
export const rulesFor = (cc) => (S.blocked.geoRules || []).filter((r) => r.countries.includes(cc) !== r.inverted);
const isDot = (t) => t.dot;
// what the GeoIP rules do with a country, and the addresses they let through anyway
export function geoRuleRows(cc) {
  return [...rulesFor(cc).map((r) => h('div', { class: 'tip-p' }, h('span', { class: r.action === 'pass' ? 'tip-ok' : 'tip-bad' }, (r.side === 'destination' ? 'Traffic to it: ' : '') + (r.action === 'pass' ? 'allows ' : 'blocks ') + (r.ports || 'everything')), ' by ' + (r.desc || 'a rule without a name'))),
    ...(S.blocked.exceptions || []).filter((q) => q.cc === cc).map((x) => h('div', { class: 'tip-p' }, h('span', { class: 'tip-warn' }, 'Allowed anyway: '), h('b', {}, x.ip), `, ${x.rule || 'a rule without a name'}${x.ports ? ', port ' + x.ports : ''}${x.alias ? ` (${x.alias})` : ''}`))];
}
function countryRows(cc, v) {
  const g = geoRows(v).find((x) => x.cc === cc) || {}, rows = [h('div', { class: 'tip-t' }, h('b', {}, cname(cc)), h('span', { class: 'dim' }, ' ' + cc), isBlocked(cc) ? h('span', { class: 'tip-bad' }, ' Blocked') : null)];
  if (isLive(v)) {
    const m = lastMinute(cc);
    rows.push(h('div', {}, 'Last 60 seconds: ', h('b', { class: m.block ? 'tip-bad' : null }, num(m.block)), ' blocked, ', h('b', {}, num(m.pass)), ' allowed'));
    if (m.last) rows.push(h('div', {}, `Last block ${ago(m.last.t)}: `, h('b', {}, m.last.e.src), ` to port ${m.last.e.dport}${PORTS[m.last.e.dport] ? ' (' + PORTS[m.last.e.dport] + ')' : ''}`, m.last.e.rule ? h('div', { class: 'dim' }, 'Rule ' + m.last.e.rule) : null));
  }
  rows.push(h('div', {}, isLive(v) ? 'Last 15 minutes: ' : 'In this period: ', h('b', {}, bytes(g.bytes)), ', ', h('b', {}, num(g.blocks)), ' blocked', g.bps ? [', now ', h('b', {}, bps(g.bps))] : null));
  rows.push(...geoRuleRows(cc), h('div', { class: 'dim' }, 'Click to show it in the log'));
  return rows;
}
// allow or block the country you clicked, by changing the alias of the GeoIP rule
const canEdit = () => S.blocked.mode && (S.blocked.aliases || []).length === 1;
function countryBar() {
  const box = h('div', { class: 'ccbar' }); // empty rather than hidden: only what is on screen is drawn
  let sig = '';
  live(box, ['filter', 'blocked', 'places'], () => {
    const cc = S.cc, b = S.blocked, no = isBlocked(cc), now = JSON.stringify([cc, no, b.aliases, b.mode, cname(cc)]);
    if (now === sig) return;
    sig = now;
    if (!cc || cc === 'LAN') { box.replaceChildren(); return; }
    const about = `In the alias ${b.aliases?.[0]}`.slice(0, 290);
    box.replaceChildren(no ? state('bad', `${cname(cc)} is blocked`) : h('b', {}, cname(cc)), ...(canEdit() ? [spot('/api/geoip', (q) => q.cc === cc, () => addBtn(no ? 'Allow this country' : 'Block this country', () => queue(['/api/geoip', { cc, block: !no }, about])))] : []), link('Show every country', () => { S.cc = ''; changed('filter'); }));
  }, { always: true });
  return box;
}
const map = {
  title: 'Traffic by country', w: 8, h: 8, full: 'map', period: true,
  opts: [{ ...showing(['dots', 'Blocked connections'], ['warn', 'New threats, live'], ['legend', 'Explanation below']), least: 0 }],
  build(b, o) {
    const v = o.view, on = (k) => o.get('show').includes(k);
    b.classList.add('flush');
    const byTown = (k) => k >= 2.5 && !isLive(v) && v.hist?.points?.length;
    const town = h('span', {}), threat = h('span', {}, key('var(--warn)', 'round'), 'New threat'), words = (k) => { town.textContent = isLive(v) ? 'Just blocked' : byTown(k) ? 'Blocked by town (about)' : 'Blocked connections'; threat.hidden = !isLive(v) || !on('warn'); };
    const m = worldMap({
      get() {
        const rows = geoRows(v), top = Math.max(0, ...rows.map((g) => g.bytes || 0)), share = {};
        for (const g of rows) if (g.bytes > 0) share[g.cc] = Math.sqrt(g.bytes / top);
        return {
          share, blocked: new Set(Object.keys(S.places).filter(isBlocked)), selected: S.cc, marks: markOf(S.more.prefs), labels: !isLive(v),
          dots(k) {
            if (isLive(v) || !on('dots')) return []; // live only the pulsing dots, see flashOn
            const towns = byTown(k), src = towns ? v.hist.points.map((p) => [m.place(p.lat, p.lon), p]) : rows.filter((g) => g.blocks > 0).map((g) => [m.centre(g.cc), g]), list = src.filter(([p]) => p), most = Math.max(1, ...list.map(([, g]) => g.blocks));
            return list.sort((x, y) => y[1].blocks - x[1].blocks).map(([p, g]) => ({ k: 'b', cc: g.cc, x: p[0], y: p[1], n: g.blocks, r: (towns ? 2.5 : 3.5) + 9 * Math.sqrt(g.blocks / most), data: towns ? g : null }));
          },
        };
      },
      tip(t) {
        const p = isDot(t) && t.dot.data;
        if (!p) return countryRows(t.cc || t.dot.cc, v);
        return [h('div', { class: 'tip-t' }, h('b', {}, [p.city, cname(p.cc)].filter(Boolean).join(', '))), `${num(p.blocks)} blocked, from ${plural(p.ips, 'address', 'addresses')}`, h('div', {}, 'Most from ', h('b', {}, p.top)), h('div', { class: 'dim' }, 'About where the address is registered, not where the sender is. Click for details.')];
      },
      click(t) {
        if (isDot(t) && t.dot.data) { openIP(t.dot.data.top); return; }
        const cc = t.cc || t.dot.cc;
        S.cc = S.cc === cc ? '' : cc;
        changed('filter');
      },
      onzoom: words,
    });
    const markKey = h('i', { class: 'hatchkey' });
    b.append(m, countryBar(), h('div', { class: 'legend', hidden: !on('legend') }, h('span', {}, h('i', { class: 'ramp' }), 'Traffic, little to much'), h('span', {}, markKey, 'Blocked by a GeoIP rule'), h('span', { hidden: !on('dots') }, key('var(--block)', 'round'), town), threat));
    const film = replay(m, { query: () => 'range=' + (isLive(v) ? '24h' : v.range), warn: () => on('warn'), label: () => `Play back the ${isLive(v) ? 'last 24 hours' : rangeText(v)}` });
    live(m, ['prefs'], () => { markKey.dataset.marks = markOf(S.more.prefs); m.draw(); }, { always: true });
    live(m, ['geo', 'blocked', ...v.on, 'filter', 'places'], () => { if (!isLive(v) && !m.playing) m.still(); film.name(); words(m.view().k); m.draw(); });
    live(m, ['second'], m.retip);
    flashOn(m, (cls) => isLive(v) && !S.paused && !m.playing && on(cls || 'dots'));
  },
};

const chipCC = (cc, n, cls = '') => h('button', { type: 'button', class: 'cc ' + cls, 'data-cc': cc, 'aria-pressed': String(S.cc === cc), title: cname(cc) + ': show it in the log' }, h('b', {}, cc), ' ' + cname(cc), n != null ? h('span', {}, num(n)) : null);
const countries = {
  title: 'Countries', w: 4, h: 6, full: 'map', period: true,
  opts: [showing(['top', 'Most traffic'], ['list', 'Blocked or allowed countries'], ['no', 'Most blocked'], ['more', 'Exceptions and other rules']), { k: 'n', label: 'Countries with the most traffic', type: 'num', min: 3, max: 25, def: 8 }],
  build(b, o) {
    const w = o.view, on = (k) => o.get('show').includes(k);
    const out = h('div', {});
    b.append(countryBar(), out);
    b.addEventListener('click', (e) => { const c = e.target.closest('[data-cc]'); if (c) { S.cc = S.cc === c.dataset.cc ? '' : c.dataset.cc; changed('filter'); } });
    live(b, ['geo', 'blocked', ...w.on, 'places', 'filter'], () => {
      const rows = geoRows(w), top = rows.filter((g) => g.bytes > 0 && g.cc !== 'LAN').sort((x, y) => y.bytes - x.bytes).slice(0, o.get('n')), v = geoView(), g = S.blocked;
      const most = rows.filter((x) => x.blocks > 0 && x.cc !== 'LAN').sort((x, y) => y.blocks - x.blocks), some = (g.geoRules || []).filter((r) => !r.full), n = (cc) => rows.find((x) => x.cc === cc)?.blocks || 0;
      morph(out, !on('top') ? null : top.length ? barList(top.map((x) => [cname(x.cc), x.bytes]), bytes) : empty(wait(w, 'No traffic measured in this period.')),
        !on('list') ? null : v.mode === 'allow' ? [h('h3', {}, `Allowed countries (${v.countries.length})`), note(v.inverted ? 'Your rules block most of the world. Only these countries get in:' : 'Traffic from the internet is only allowed from these countries. Every other country is blocked:'), h('div', { class: 'ccs' }, v.countries.map((c) => chipCC(c, null)))]
          : v.mode === 'deny' ? [h('h3', {}, `Blocked countries (${v.countries.length})`), h('div', { class: 'ccs' }, v.countries.slice().sort((x, y) => n(y) - n(x)).map((c) => chipCC(c, n(c))))] : g.updated ? note('No rule on OPNsense blocks countries.') : null,
        on('more') && (g.exceptions || []).length ? [h('h3', {}, 'Exceptions'), h('ul', { class: 'plain' }, g.exceptions.map((x) => h('li', {}, ip(x.ip), ` in ${cname(x.cc)} may reach ${x.ports ? 'port ' + x.ports : 'everything'}`, h('small', {}, [x.rule, x.alias ? 'alias ' + x.alias : ''].filter(Boolean).join(', ')))))] : null,
        on('no') && v.mode === 'allow' && most.length ? [h('h3', {}, 'Most blocked'), h('div', { class: 'ccs' }, most.slice(0, 24).map((x) => chipCC(x.cc, x.blocks, 'no')))] : null,
        on('more') && some.length ? [h('h3', {}, 'Other GeoIP rules'), h('ul', { class: 'plain' }, some.map((r) => h('li', {}, act(r.action === 'pass' ? 'pass' : 'block', r.action === 'pass' ? 'Allows' : 'Blocks'), ` ${r.ports || 'everything'} ${r.side === 'destination' ? 'to' : 'from'} ${r.inverted ? 'every country except ' : ''}${r.countries.map(cname).join(', ')}`, h('small', {}, [r.desc, r.iface].filter(Boolean).join(', '))))), note('These cover part of the traffic only, so the map does not stripe them.')] : null,
        on('list') && (g.rules || []).length ? note(`From the ${g.aliases?.length > 1 ? 'aliases' : 'alias'} ${(g.aliases || []).join(', ')} in ${g.rules.length > 1 ? 'the rules' : 'the rule'} ${g.rules.join(', ')}. ${num(g.hits)} packets blocked. ${canEdit() ? 'Click a country to allow or block it.' : ''}`) : null);
    });
  },
};

// ---------- the firewall log ----------
const LOGCOLS = ['Time', 'Action', 'Interface', 'From', 'To', 'Rule'], ACTIONS = [['all', 'All'], ['block', 'Blocked'], ['pass', 'Allowed']];
const looking = new Map(); // what you search for in each log, until the page is loaded again
// the numbers of the columns that are not shown, for data-no (app.css)
export const hiddenCols = (all, on) => all.map(([k]) => k).filter((k) => !on.includes(k)).join(' ') || null;
const log = {
  title: 'Firewall log', w: 8, h: 7, full: 'fwlog', period: true,
  opts: [{ k: 'act', label: 'Show', type: 'seg', def: 'all', of: ACTIONS }, { k: 'iface', label: 'Interface', type: 'pick', def: '', of: () => [['', 'Every interface'], ...[...new Set(S.fw.map((e) => e.iface))].sort().map((i) => [i, i])] },
    { k: 'cols', label: 'Columns', type: 'many', least: 1, of: LOGCOLS.map((t, i) => [String(i + 1), t]) }],
  build(b, o) {
    const v = o.view, start = JSON.stringify([o.get('act'), o.get('iface')]);
    let f = looking.get(o.key);
    if (f?.start !== start) looking.set(o.key, f = { start, act: o.get('act'), iface: o.get('iface'), q: '' }); // it starts with the settings of the card
    const use = (x) => { Object.assign(f, x); Object.assign(S, { act: f.act, iface: f.iface, q: f.q }); again(); };
    b.search = (q) => use({ act: 'all', iface: '', q });
    b.full = () => ({ f: { action: f.act === 'all' ? '' : f.act, iface: f.iface, cc: S.cc, q: f.q } });
    const body = h('tbody', {}), foot = h('div', { class: 'foot' }), chips = h('span', { class: 'chips' }), none = h('p', { class: 'empty' });
    const find = h('input', { type: 'search', placeholder: 'Address, port, rule, name', 'aria-label': 'Search the log', autocomplete: 'off', value: f.q });
    const nets = pick('Interface', (x) => use({ iface: x })), show = seg('Show', ACTIONS, f.act, (x) => use({ act: x }));
    let t = 0;
    find.addEventListener('input', () => { clearTimeout(t); t = setTimeout(() => use({ q: find.value.trim() }), 150); });
    b.append(h('div', { class: 'tools' }, show, nets, h('label', { class: 'field' }, icon('search', 16), find), link('Why is it blocked?', () => openWhy(), { title: 'Check what stops one device from reaching something' }), chips),
      h('div', { class: 'scroll' }, h('table', { class: 'log', 'data-no': hiddenCols(this.opts[2].of, o.get('cols')) }, h('thead', {}, h('tr', {}, LOGCOLS.map((x) => h('th', {}, x)))), body), none), foot);
    body.addEventListener('click', (e) => {
      const r = e.target.closest('[data-rule]')?.dataset.rule;
      if (r && !hideRules().includes(r)) savePrefs({ hideRules: [...hideRules(), r].slice(-200), hideRulesOn: true }).catch(() => {});
    });
    const made = new Map(); // an entry keeps its row, so only new entries cost anything
    const cell = (e) => {
      const cc = e.srcCC || (e.cc !== 'LAN' && !isPrivate(e.src) ? e.cc : ''), port = (p) => (p ? (PORTS[p] ? PORTS[p] + ' ' : 'port ') + p : '');
      return h('tr', {}, h('td', { class: 'dim' }, clock(e.ts)), h('td', {}, act(e.action)), h('td', {}, e.iface, h('small', {}, e.dir + ' ' + e.proto)),
        h('td', {}, ip(e.src), h('small', {}, [nameOf(e.src) ? e.src : '', cc && cc !== 'LAN' ? cname(cc) : '', e.sport ? 'port ' + e.sport : ''].filter(Boolean).join(', '))), h('td', {}, ip(e.dst), h('small', {}, [nameOf(e.dst) ? e.dst : '', port(e.dport)].filter(Boolean).join(', '))),
        h('td', {}, e.rule ? h('button', { type: 'button', class: 'plainb', 'data-rule': e.rule, title: 'Hide the entries of this rule' }, e.rule) : ''));
    };
    let hidden = '';
    const menu = () => {
      const l = hideRules(), now = JSON.stringify([l, hideRulesOn(), S.cc]);
      if (now === hidden) return;
      hidden = now;
      chips.replaceChildren(...[S.cc ? h('button', { type: 'button', class: 'chip', title: 'Show every country', on: { click: () => { S.cc = ''; changed('filter'); } } }, cname(S.cc), icon('close', 14)) : null,
        l.length ? check('Hide', hideRulesOn(), (on) => savePrefs({ hideRulesOn: on }).catch(() => {}), { title: 'Leave out the rules you clicked in the log' }) : null,
        l.length ? h('details', { class: 'menu' }, h('summary', {}, plural(l.length, 'rule')), h('div', {}, l.map((r) => h('button', { type: 'button', class: 'chip', title: 'Show this rule again', on: { click: () => savePrefs({ hideRules: hideRules().filter((x) => x !== r) }).catch(() => {}) } }, r, icon('close', 14))))) : null].filter(Boolean));
    };
    const again = live(b, ['fw', ...v.on, 'filter', 'prefs', 'pause', 'names'], () => {
      const all = fwRows(v), q = f.q.toLowerCase(), no = hideRulesOn() ? new Set(hideRules()) : new Set(), max = Math.min(300, 60 + Math.ceil(b.clientHeight / 8));
      if (find.value.trim() !== f.q && document.activeElement !== find) find.value = f.q;
      show.set(f.act);
      nets.fill([['', 'Every interface'], ...[...new Set([...all.map((e) => e.iface), ...(f.iface ? [f.iface] : [])])].sort().map((i) => [i, i])], f.iface);
      menu();
      const ok = (e) => (f.act === 'all' || e.action === f.act) && (!f.iface || e.iface === f.iface) && (!S.cc || e.cc === S.cc || e.srcCC === S.cc)
        && (!q || `${e.src} ${e.sport} ${e.dst} ${e.dport} ${PORTS[e.dport] || ''} ${e.rule} ${e.proto} ${e.iface} ${nameOf(e.src)} ${nameOf(e.dst)} ${e.cc} ${cname(e.cc)}`.toLowerCase().includes(q));
      let n = 0, left = 0;
      const rows = [], key0 = S.names;
      for (let i = all.length - 1; i >= 0; i--) { const e = all[i]; if (!ok(e)) continue; if (no.has(e.rule)) { left++; continue; } n++; if (rows.length < max) rows.push(e); }
      if (made.names !== key0) { made.clear(); made.names = key0; }
      const keep = new Set(rows);
      for (const e of made.keys()) if (!keep.has(e)) made.delete(e);
      const trs = rows.map((e) => { let r = made.get(e); if (!r) made.set(e, r = cell(e)); return r; });
      let at0 = body.firstChild;
      for (const r of trs) { if (r === at0) at0 = at0.nextSibling; else body.insertBefore(r, at0); }
      while (at0) { const x = at0.nextSibling; at0.remove(); at0 = x; }
      none.hidden = rows.length > 0;
      none.textContent = left ? `All ${num(left)} matching entries come from rules you hid.` : all.length ? 'No entry matches.' : isLive(v) ? 'Waiting for the firewall log. Only rules that log their connections appear here.' : wait(v, 'Nothing logged in this period.');
      const x = v.hist || {}, days = { '30d': 30, '1y': 365 }[v.range] || 0;
      foot.textContent = (!isLive(v) ? `The newest ${num(all.length)} of ${num(x.fwTotal ?? all.length)} entries in this period${x.fwTotal > all.length ? '; open the full view to page through all' : ''}${days > (x.keepDays || S.keepDays) ? `. The log keeps ${plural(x.keepDays || S.keepDays, 'day')}` : ''}`
        : S.paused ? `Paused, ${plural(S.waiting, 'new entry', 'new entries')} waiting` : `${num(n)} of the last ${num(all.length)} entries`) + (left ? `, ${num(left)} hidden by rule` : '');
    });
  },
};

const tops = {
  title: 'Most blocked', w: 4, h: 7, full: 'tops', period: 'last hour',
  opts: [{ k: 'by', label: 'Group by', type: 'seg', def: 'src', of: [['src', 'Senders'], ['port', 'Ports'], ['rule', 'Rules']] }, { k: 'n', label: 'At most', type: 'num', min: 3, max: 10, def: 10 }],
  build(b, o) {
    let k = o.get('by');
    const w = o.view, out = h('div', {}), again = live(b, ['tops', ...w.on, 'names'], () => {
      const t = isLive(w) ? S.tops : w.hist, l = { src: t?.topSources, port: t?.topPorts, rule: t?.topRules }[k];
      if (!l) { morph(out, empty('Counting…')); return; }
      morph(out, l.length ? barList(l.slice(0, o.get('n')).map((i) => [k === 'src' ? ip(i.label) : k === 'port' ? PORTS[i.label] || 'Port ' + i.label : i.label || 'No rule name', i.n, k === 'src' ? [nameOf(i.label) ? i.label : '', cname(i.sub)].filter(Boolean).join(', ') : k === 'port' ? `port ${i.label} ${i.sub || ''}` : i.sub]), num, 'blocked') : empty('Nothing blocked.'));
    });
    b.append(h('div', { class: 'tools' }, seg('Group by', this.opts[0].of, k, (v) => { k = v; o.put('by', v); again(); })), out);
  },
};

// ---------- traffic per device ----------
const clients = {
  title: 'Traffic per device', w: 8, h: 6, full: 'traffic', period: true,
  opts: [{ k: 'graph', label: 'Graph', type: 'seg', def: 'stack', of: [['stack', 'Stacked'], ['line', 'Lines']] }, { k: 'dir', label: 'Direction', type: 'seg', def: 'down', of: [['down', 'Download'], ['up', 'Upload']] }, { ...NET, of: () => NET.of().map(([x, t]) => [x, x === 'WAN' ? 'All devices' : t]) }],
  build(b, o) {
    let dir = o.get('dir'), want = o.get('net'), net = want, last = [];
    const stack = o.get('graph') !== 'line', w = o.view, traffic = () => (isLive(w) ? S.traffic : w.hist?.traffic || {});
    const leg = h('div', { class: 'legend' }), nets = pick('Interface', (v) => { want = v; o.put('net', v); again(); });
    const c = chart(() => {
      const ser = isLive(w) ? S.clientSer : w.hist?.clientSer || [];
      if (ser.length < 2) { last = []; return wait(w, 'No measurements in this period.'); }
      const only = net && net !== 'WAN' ? new Set([...S.devices.filter((d) => d.iface === net), ...S.talkers.filter((d) => d.iface === net)].map((d) => d.ip)) : null, sum = {};
      for (const x of ser) for (const a in x[dir]) if (!only || only.has(a)) sum[a] = (sum[a] || 0) + x[dir][a];
      const top = Object.keys(sum).filter((a) => a !== 'other').sort((x, y) => sum[y] - sum[x]).slice(0, 5), col = colours(top), rest = ser.map((x) => { let v = 0; for (const a in x[dir]) if (!top.includes(a) && (!only || only.has(a))) v += x[dir][a]; return v; });
      if (stack) top.sort((x, y) => col(x).localeCompare(col(y))); // everybody keeps their place, also when another becomes the biggest
      const series = top.map((a) => ({ name: nameOf(a) || a, ip: a, color: col(a), v: ser.map((x) => x[dir][a] || 0) }));
      if (rest.some((v) => v)) series.push({ name: 'Other devices', color: 'var(--other)', v: rest });
      // the interface itself, measured apart from the devices: the nearest sample of each moment
      const tr = traffic()[net] || [], field = (net === 'WAN') === (dir === 'down') ? 'in' : 'out';
      if (tr.length > 1) { let j = 0; series.push({ name: net === 'WAN' ? 'Internet link' : net + ' in total', color: 'var(--ink2)', line: true, v: ser.map((x) => {
        if (!isLive(w)) { const of = tr.filter((q) => q.ts >= x.ts && q.ts < x.ts + w.hist.step * 1000); return of.length ? of.reduce((n, q) => n + q[field], 0) / of.length : null; }
        while (j < tr.length - 1 && tr[j + 1].ts <= x.ts) j++; return Math.abs(tr[j].ts - x.ts) < 15e3 ? tr[j][field] : null;
      }) }); }
      last = series;
      return { t: ser.map((x) => x.ts), step: isLive(w) ? 5000 : w.hist.step * 1000, kind: stack ? 'area' : 'line', unit: 'bps', log: !stack, rolling: isLive(w), series };
    }, { label: 'Traffic per device' });
    b.append(h('div', { class: 'tools' }, seg('Direction', this.opts[1].of, dir, (v) => { dir = v; o.put('dir', v); again(); }), nets), c, leg);
    const again = live(b, ['clients', ...w.on, 'names'], () => {
      const names = netNames(traffic());
      net = !names.length || names.includes(want) ? want : names[0];
      nets.fill(names.map((x) => [x, x === 'WAN' ? 'All devices' : x]), net);
      c.draw();
      morph(leg, last.map((q) => (q.ip ? h('button', { type: 'button', class: 'plainb', 'data-ip': q.ip, 'data-key': q.ip }, key(q.color), q.name, h('b', {}, bps(q.v.at(-1)))) : h('span', {}, key(q.color, q.line ? 'dash' : ''), q.name, h('b', {}, bps(q.v.findLast((v) => v != null)))))));
    });
  },
};

const flow = {
  title: 'Who talks to whom', w: 8, h: 6, full: 'flows',
  opts: [{ k: 'hidefw', label: 'Hide traffic to the firewall itself', type: 'check', def: true }],
  build(b, o) {
    let hideFw = o.get('hidefw');
    const who = pick('Device', (v) => { S.flowClient = v; again(); });
    const f = flows(() => {
      let l = S.talkers.map((t) => ({ ...t, peers: (t.peers || []).filter((p) => !hideFw || !S.fwIPs.has(p.addr)) })).filter((t) => t.peers.length && (!S.flowClient || t.ip === S.flowClient));
      if (!l.length) return S.flowClient ? 'This device sends and receives nothing now.' : WAIT;
      const sum = (t) => t.peers.reduce((a, p) => a + p.bps, 0), n = S.flowClient ? 1 : 5, m = S.flowClient ? 8 : 6;
      l.sort((x, y) => sum(y) - sum(x));
      const col = colours(l.slice(0, n).map((t) => t.ip)), left = l.slice(0, n).map((t) => ({ id: t.ip, name: nameOf(t.ip) || t.name || t.ip, sub: nameOf(t.ip) || t.name ? t.ip : t.iface, color: col(t.ip), peers: t.peers }));
      if (l.length > n) left.push({ id: '_rest', name: 'Other devices', sub: plural(l.length - n, 'device'), color: 'var(--other)', peers: l.slice(n).flatMap((t) => t.peers) });
      const tot = {}, about = {};
      for (const t of left) for (const p of t.peers) { tot[p.addr] = (tot[p.addr] || 0) + p.bps; about[p.addr] = p; }
      const ids = Object.keys(tot).sort((x, y) => tot[y] - tot[x]), top = new Set(ids.slice(0, m));
      const right = ids.slice(0, m).map((a) => { const p = about[a], host = p.domain || p.host || nameOf(a); return { id: a, name: host || a, sub: [host ? a : '', p.cc === 'LAN' ? 'Local network' : cname(p.cc), p.org].filter(Boolean).join(', ') }; });
      if (ids.length > m) right.push({ id: '_more', name: 'Other', sub: plural(ids.length - m, 'address', 'addresses') });
      const links = [];
      for (const t of left) { const by = {}; for (const p of t.peers) { const k = top.has(p.addr) ? p.addr : '_more'; by[k] = (by[k] || 0) + p.bps; } for (const k in by) links.push({ from: t.id, to: k, v: by[k] }); }
      const rank = new Map(right.map((r, i) => [r.id, i]));
      return { left, right, links: links.sort((x, y) => rank.get(x.to) - rank.get(y.to)) };
    }, openIP);
    b.append(h('div', { class: 'tools' }, who, check('Hide traffic to the firewall itself', hideFw, (v) => { hideFw = v; o.put('hidefw', v); again(); })), f);
    const again = live(b, ['clients', 'names', 'flow'], () => {
      const l = S.talkers.slice(0, 60).map((t) => [t.ip, `${nameOf(t.ip) || t.name || t.ip}`]);
      if (S.flowClient && !l.some(([a]) => a === S.flowClient)) l.unshift([S.flowClient, nameOf(S.flowClient) || S.flowClient]);
      who.fill([['', 'Every device'], ...l], S.flowClient);
      f.draw();
    });
  },
};

// ---------- devices ----------
const devices = {
  title: 'Devices', w: 8, h: 11, full: 'devices',
  opts: [{ k: 'who', label: 'Show', type: 'seg', def: 'all', of: [['all', 'All'], ['on', 'Online'], ['new', 'New']] }, { k: 'sort', label: 'Sort by', type: 'seg', def: 'speed', of: [['speed', 'Busiest'], ['name', 'Name'], ['new', 'Newest']] },
    { k: 'cols', label: 'Columns', type: 'many', of: [['2', 'Address'], ['3', 'Network'], ['4', 'Download'], ['5', 'Upload'], ['6', 'First seen']] }],
  build(b, o) {
    let q = '', sort = o.get('sort');
    const who = o.get('who'), count = h('span', { class: 'muted' }), body = h('div', { class: 'scroll', 'data-no': hiddenCols(this.opts[2].of, o.get('cols')) });
    b.append(h('div', { class: 'tools' }, seg('Sort by', this.opts[1].of, sort, (v) => { sort = v; o.put('sort', v); again(); }), h('label', { class: 'field' }, icon('search', 16), h('input', { type: 'search', placeholder: 'Name, address, make, network', 'aria-label': 'Search devices', on: { input: (e) => { q = e.target.value.trim().toLowerCase(); again(); } } })), count), body);
    const again = live(b, ['devices', 'clients', 'names', 'watch', 'held', 'paused', 'schedules', 'sinkhole', 'dnsBypass', 'clock'], () => {
      const name = (d) => nameOf(d.ip) || d.name || '', all = S.devices, w = S.more.watch, own = new Set(S.dnsBypass.filter((x) => !x.redirected).map((x) => x.ip));
      const marks = (d) => [S.more.held[d.mac] ? h('span', { class: 'tag warn', title: 'It has no internet until you approve it. Click the device to do that' }, 'Waits for approval') : null, d.ip in S.more.paused ? tag('bad', 'Paused') : d.ip in S.more.schedOn ? h('span', { class: 'tag bad', title: 'Paused by a schedule until ' + at(S.more.schedOn[d.ip]) }, 'Paused') : null,
        S.more.sinkhole[d.ip] ? h('span', { class: 'tag warn', title: 'Traffic to some addresses goes to the fake server of fwdash' }, 'Sinkhole') : null, S.dnsServers[d.ip] ? h('span', { class: 'tag', title: 'An AdGuard Home server from the settings of fwdash' }, 'DNS server') : null,
        own.has(d.ip) ? h('span', { class: 'tag warn', title: 'It asks a DNS server on the internet itself, past your own' }, 'Own DNS') : null];
      count.textContent = `${num(all.filter((d) => d.online).length)} of ${num(all.length)} online`;
      const l = all.filter((d) => (who === 'all' || (who === 'on' ? d.online : d.new)) && (!q || `${name(d)} ${d.ip} ${d.mac} ${d.vendor} ${d.iface}`.toLowerCase().includes(q)))
        .sort((x, y) => (sort === 'name' ? 0 : sort === 'new' ? y.firstSeen - x.firstSeen : (y.online - x.online) || (y.down + y.up) - (x.down + x.up)) || (name(x) || '~').localeCompare(name(y) || '~') || x.ip.localeCompare(y.ip));
      morph(body, l.length ? table(['Device', 'Address', 'Network', '#Download', '#Upload', 'First seen'], l.slice(0, 500).map((d) => ({ key: d.mac || d.ip, cls: d.online ? null : 'off', cells: [
        [h('button', { type: 'button', class: 'link', 'data-ip': d.ip }, name(d) || 'No name'), d.new ? tag('warn', 'New') : null, marks(d), w[d.mac] ? h('span', { class: 'watched', title: 'You get a notification when it goes offline or comes back' }, icon('bell', 14)) : null, h('small', {}, [d.vendor, d.online ? '' : 'offline'].filter(Boolean).join(', ') || 'Unknown make')],
        d.ip, d.iface, d.down ? bps(d.down) : '', d.up ? bps(d.up) : '', d.firstSeen > 1 ? time(d.firstSeen) : 'Before fwdash']}))) : empty(all.length ? (q || who === 'all' ? 'No device matches.' : who === 'on' ? 'No device is online.' : 'No new devices.') : 'Loading the devices…'));
    });
  },
};

const monthNow = () => { const d = new Date(); return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}`; };
const month = {
  title: 'Data used per month', w: 4, h: 6, full: 'datause',
  opts: [{ k: 'n', label: 'Devices', type: 'seg', def: 'all', of: [['all', 'All'], ['5', 'Top 5'], ['10', 'Top 10'], ['20', 'Top 20']] }],
  build(b, o) {
    const n = +o.get('n') || Infinity;
    const move = (by) => { const [y, m] = (S.monthAsk || S.month?.month || monthNow()).split('-').map(Number), d = new Date(y, m - 1 + by, 1); S.monthAsk = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}`; loadMonth(); };
    const label = h('b', {}), next = iconBtn('right', 'Next month', () => move(1)), out = h('div', {});
    b.append(h('div', { class: 'tools near' }, iconBtn('left', 'Previous month', () => move(-1)), label, next), out);
    live(b, ['month', 'names', 'limits'], () => {
      const d = S.month;
      if (!d) { morph(out, empty('Counting…')); return; }
      const [y, m] = d.month.split('-').map(Number), sum = d.rows.reduce((a, r) => a + r.down + r.up, 0);
      label.textContent = monthName(new Date(y, m - 1, 1)); next.disabled = d.month >= monthNow();
      const now = d.month >= monthNow(), used = (r) => { const l = now && S.more.limits[r.ip]; return l ? (r.down + r.up) / l / 1e7 : 0; }, over = (r) => { const u = used(r); return u ? h('span', { class: 'state ' + (u >= 100 ? 'bad' : u >= 80 ? 'warn' : '') }, `${pct(u)} of ${num(S.more.limits[r.ip])} GB`) : ''; };
      tone(b, d.rows.some((r) => used(r) >= 100) ? 'bad' : d.rows.some((r) => used(r) >= 80) ? 'warn' : '');
      morph(out, d.rows.length ? [barList(d.rows.slice(0, n).map((r) => [[h('button', { type: 'button', class: 'link', 'data-ip': r.ip }, nameOf(r.ip) || r.name || r.ip), ' ', over(r)], r.down + r.up, `${bytes(r.down)} down, ${bytes(r.up)} up`]), bytes), note(`${bytes(sum)} in total by ${plural(d.rows.length, 'device')}${d.since ? ', counted since ' + date(new Date(d.since)) : ''}. Open a device to give it a limit.`)] : empty('No data in this month.'));
    });
  },
};

// ---------- the quality of the internet links ----------
const gwNames = (d) => { const s = d?.series || {}; return Object.keys(s).filter((n) => s[n].some((p) => p.delay != null || p.down)).sort((x, y) => (/wan/i.test(y) - /wan/i.test(x)) || x.localeCompare(y)); };
const quality = {
  title: 'Connection quality', w: 8, h: 5, full: 'quality',
  opts: [{ k: 'gw', label: 'Link', type: 'pick', def: '', of: () => [['', 'The internet link'], ...[...new Set(Object.values(GW).flatMap(gwNames))].map((n) => [n, n])] }, { k: 'range', label: 'Period', type: 'seg', def: '24h', of: [['1h', '1 h'], ['24h', '24 h'], ['7d', '7 d']] }, showing(['delay', 'Delay'], ['loss', 'Packets lost'])],
  build(b, o) {
    let want = o.get('gw'), gw = want, range = o.get('range');
    const names = pick('Link', (v) => { want = v; o.put('gw', v); again(); }), sum = h('div', { class: 'muted' }), on = (k) => o.get('show').includes(k), data = () => GW[range];
    const series = () => data()?.series?.[gw] || [];
    b.full = () => ({ range });
    const base = () => {
      const p = series();
      if (!data()) return 'Loading…';
      if (p.length < 2) return 'The first measurements appear after a few minutes.';
      const marks = [];
      for (const x of p) if (x.down > 0) { const m = marks.at(-1), to = x.ts + data().bucket * 1000; if (m && x.ts - m.to < 1000) m.to = to; else marks.push({ from: x.ts, to, text: 'The link was down' }); }
      return { t: p.map((x) => x.ts), step: data().bucket * 1000, from: Math.max(data().from, Math.min(p[0].ts, Date.now() - 15 * 6e4)), to: Date.now(), marks };
    };
    const delay = chart(() => { const d = base(); return typeof d === 'string' ? d : { ...d, kind: 'line', unit: 'ms', series: [{ name: 'Delay', color: 'var(--s1)', v: series().map((x) => x.delay ?? null) }] }; }, { label: 'Delay in milliseconds', left: 58 });
    const loss = chart(() => { const d = base(); if (typeof d === 'string') return ' '; const v = series().map((x) => x.loss || 0), top = Math.max(...v); return { ...d, kind: 'bar', unit: 'pct', max: top > 50 ? 100 : top > 10 ? 50 : 10, series: [{ name: 'Packets lost', color: 'var(--block)', v }] }; }, { label: 'Packets lost, in percent', compact: true, left: 58 });
    if (on('delay')) loss.classList.add('low'); // else it gets all the room
    b.append(h('div', { class: 'tools' }, names, seg('Period', this.opts[1].of, range, (v) => { range = v; o.put('range', v); again(); }), sum), ...(on('delay') ? [h('div', { class: 'cap' }, 'Delay'), delay] : []), ...(on('loss') ? [h('div', { class: 'cap' }, 'Packets lost'), loss] : []));
    const again = live(b, ['gw'], () => {
      showGw(b, range);
      const l = gwNames(data());
      gw = l.includes(want) ? want : l[0] || '';
      names.fill(l.map((n) => [n, n]), gw);
      const p = series(), d = p.map((x) => x.delay).filter((v) => v != null).sort((x, y) => x - y), q = (f) => d[Math.min(d.length - 1, Math.floor(f * d.length))], ls = p.filter((x) => x.loss != null), away = Math.round(p.filter((x) => x.down > 0).length * (data()?.bucket || 0) / 60);
      sum.textContent = p.length < 2 ? '' : [d.length ? `Delay usually ${ms(q(0.5))}, 95% under ${ms(q(0.95))}` : 'Delay not measured', ls.length ? `${pct(ls.reduce((a, x) => a + x.loss, 0) / ls.length)} lost` : '', away ? `down for about ${plural(away, 'minute')}` : 'never down'].filter(Boolean).join(', ');
      delay.draw(); loss.draw();
    });
  },
};

export const TRAFFIC = { health, speed, counts, map, countries, log, tops, clients, flows: flow, devices, month, quality };
export { addr };
