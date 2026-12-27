// Panels about security and OPNsense itself.
import { h, morph, keep, num, compact, bytes, pct, ago, at, time, date, plural, cap, icon, state, act, tag, note, empty, callout, seg, check, link, btn, iconBtn, kv, row, web, table, barList, meter, when } from './dom.js';
import { S, live, post, changed, isLive, nameOf, cname, alertRows, rangeText, loadPinned } from './state.js';
import { ip, tone, hiddenCols, PORTS } from './panels-traffic.js';
import { openChange, openCompare } from './drawers.js';
import { openSettings } from './settings.js';
import { showing, limit } from './cards.js';
import { queue, spot, addBtn, history } from './changes.js';

const DAY = 864e5;
const WAITING = 'fwdash asks OPNsense for this shortly after it starts.';
const RANK = { High: 3, Med: 2, Low: 1 };

// ---------- threats: high ones stay for 24 hours, the rest is grouped by sender ----------
const threats = {
  title: 'Threats', w: 4, h: 8, full: 'threats', period: 'last hour',
  opts: [{ k: 'sev', label: 'Show', type: 'many', least: 1, def: ['High', 'Med'], of: [['High', 'High'], ['Med', 'Medium'], ['Low', 'Low']] }],
  build(b, o) {
    const v = o.view;
    let sev = o.get('sev'), hiddenToo = false;
    const open = new Set(), out = h('div', {}), tools = h('div', { class: 'tools near' });
    const from = (x) => [ip(x.src), nameOf(x.src) ? ` ${x.src}` : '', x.cc && x.cc !== 'LAN' ? `, ${cname(x.cc)}` : '', x.via ? `, via ${x.via}` : ''];
    const to = (n, a) => (n > 1 ? ` to ${num(n)} addresses` : [' to ', ip(a.dst), a.dport ? ` ${PORTS[a.dport] || 'port ' + a.dport}` : '']);
    const more = (k, sigs) => (sigs.length > 1 ? link(open.has(k) ? 'Less' : `All ${sigs.length} signatures`, () => { if (!open.delete(k)) open.add(k); again(); }, { 'aria-expanded': String(open.has(k)) }) : null);
    const mute = (x) => +x.sid > 0 && link('Mute', (e) => { e.target.disabled = true; post('/api/mute', { sid: +x.sid, sig: x.sig, mute: true }).catch(() => { e.target.disabled = false; }); }, { title: 'Hide this signature everywhere; it is still stored', class: 'link quiet' });
    const sigList = (k, sigs) => (open.has(k) ? h('ul', { class: 'sub' }, sigs.map((x) => h('li', {}, h('span', {}, x.sig), h('b', {}, num(x.n) + '×'), mute(x)))) : null);
    b.append(tools, out);
    const again = live(b, ['alerts', 'threatSet', 'pinned', 'muted', 'kpi', ...v.on, 'names', 'clock'], () => {
      const low = sev.includes('Low'), pins = (isLive(v) && sev.includes('High') ? S.pinned || [] : []).map((p) => ({ ...p, sigs: p.sigs.filter((x) => !S.muted[x.sid]) })).filter((p) => p.sigs.length), hid = pins.filter((p) => p.hidden).length, shown = pins.filter((p) => hiddenToo || !p.hidden);
      const all = alertRows(v), rest = all.filter((a) => (!isLive(v) || a.sev !== 'High') && sev.includes(a.sev)), by = new Map(), muted = Object.keys(S.muted).length;
      for (let i = rest.length - 1; i >= 0; i--) {
        const a = rest[i];
        const from = a.real || a.src; // the sender behind your own proxy
        let g = by.get(from);
        if (!g) by.set(from, g = { src: from, via: a.real ? a.via || a.src : '', cc: a.cc, n: 0, ts: a.ts, top: a, sigs: new Map(), dst: new Set(), loose: 0 });
        g.n++; g.dst.add(a.dst);
        if (/pass|detect|monitor|allow/i.test(a.action)) g.loose++;
        if ((RANK[a.sev] || 0) > (RANK[g.top.sev] || 0)) g.top = a;
        const q = g.sigs.get(a.sid);
        if (q) q.n++; else g.sigs.set(a.sid, { sid: a.sid, sig: a.sig, sev: a.sev, n: 1 });
      }
      const k = S.kpi, c = isLive(v) ? { High: k.high1h, Med: Math.max(0, (k.threats1h || 0) - (k.high1h || 0)), Low: k.low1h } : v.hist?.alertCounts || {};
      tone(b, shown.some((p) => p.detected && !p.hidden) ? 'bad' : '');
      morph(tools, h('span', { class: 'muted' }, `${num(c.High)} high, ${num(c.Med)} medium, ${num(c.Low)} low`), check('Show low', low, (on) => { sev = [...sev.filter((x) => x !== 'Low'), ...(on ? ['Low'] : [])]; o.put('sev', sev); again(); }), hid || hiddenToo ? check(`Show hidden (${hid})`, hiddenToo, (v) => { hiddenToo = v; again(); }) : null, muted ? link(plural(muted, 'muted signature'), () => openSettings('muted')) : null);
      const pin = (p) => {
        const top = p.sigs[0], key = 'p' + p.src;
        return h('li', { 'data-key': key, class: p.hidden ? 'off' : null }, h('div', { class: 'grow1' }, h('b', {}, top.sig), h('small', {}, from(p), to(p.dsts, p)), h('span', { class: 'acts' }, more(key, p.sigs), link(p.hidden ? 'Show again' : 'Hide', (e) => { e.target.disabled = true; post('/api/alerts/hide', { id: p.id, hide: !p.hidden }).then(loadPinned, () => { e.target.disabled = false; }); }, { title: p.hidden ? '' : 'Hide this sender until it sends a new high alert', class: 'link quiet' }), p.sigs.length === 1 ? mute(top) : null), sigList(key, p.sigs)),
          h('div', { class: 'r' }, p.detected ? act('warn', `${num(p.detected)} not blocked`) : state('ok', 'All blocked'), h('small', {}, `${num(p.n)}×, last ${at(p.ts)}`)));
      };
      const sender = (g) => {
        const sigs = [...g.sigs.values()].sort((x, y) => (RANK[y.sev] || 0) - (RANK[x.sev] || 0) || y.n - x.n), key = 's' + g.src;
        return h('li', { 'data-key': key }, h('div', { class: 'grow1' }, h('b', {}, g.top.sig), h('small', {}, from(g), to(g.dst.size, g.top)), h('span', { class: 'acts' }, more(key, sigs), sigs.length === 1 ? mute(sigs[0]) : null), sigList(key, sigs)),
          h('div', { class: 'r' }, g.loose ? act('warn', g.loose === g.n ? 'Not blocked' : `${num(g.loose)} not blocked`) : state('ok', 'Blocked'), h('small', {}, [(g.top.sev === 'Med' ? 'medium' : g.top.sev.toLowerCase()), g.n > 1 ? `${num(g.n)}×` : '', at(g.ts)].filter(Boolean).join(', '))));
      };
      // past periods: high alerts of which only the totals are left
      const gone = isLive(v) ? [] : (v.hist?.alertsGone || []).filter((x) => sev.includes(x.sev) && !S.muted[x.sid]);
      const total = (x) => h('li', { 'data-key': 'g' + x.sid + x.sev }, h('div', { class: 'grow1' }, h('b', {}, x.sig || `Signature ${x.sid}`), h('small', {}, 'Sender and target are no longer stored')),
        h('div', { class: 'r' }, h('span', { class: 'muted' }, x.sev === 'Med' ? 'Medium' : x.sev), h('small', {}, `${num(x.n)}×, last ${at(x.ts)}`)));
      // the worst first, so many low ones can't push the rest off the card
      const list = [...by.values()].sort((x, y) => (RANK[y.top.sev] || 0) - (RANK[x.top.sev] || 0)).slice(0, 60);
      morph(out, shown.length ? [h('h3', {}, 'High, last 24 hours'), h('ul', { class: 'rows' }, shown.map(pin))] : null, shown.length && list.length ? h('h3', {}, sev.includes('Med') ? 'Medium' + (low ? ' and low' : '') : 'Low') : null,
        list.length || gone.length ? h('ul', { class: 'rows' }, list.filter((g) => g.top.sev === 'High').map(sender), gone.map(total), list.filter((g) => g.top.sev !== 'High').map(sender)) : shown.length ? null : empty(!isLive(v) && !v.hist ? 'Loading…' : all.some((a) => !sev.includes(a.sev)) ? (sev.includes('Med') && !low ? 'Only low alerts. Tick “Show low” to see them.' : 'Only alerts of a level this card does not show.') : `No threats in the ${rangeText(v).replace('last 15 minutes', 'last hour')}.`));
    });
  },
};

// ---------- rules ----------
const rules = {
  title: 'Rule usage', w: 8, h: 6, full: 'rules',
  opts: [{ k: 'by', label: 'Show', type: 'seg', def: 'all', of: [['all', 'All'], ['never', 'Never used'], ['off', 'Disabled']] }, { k: 'cols', label: 'Columns', type: 'many', of: [['2', 'Action'], ['3', 'Packets'], ['4', 'Data'], ['5', 'States now']] }],
  build(b, o) {
    let k = o.get('by'), q = '';
    const sum = h('p', { class: 'note' }), body = h('div', { class: 'scroll', 'data-no': hiddenCols(this.opts[1].of, o.get('cols')) });
    b.append(h('div', { class: 'tools' }, seg('Show', this.opts[0].of, k, (v) => { k = v; o.put('by', v); again(); }), h('label', { class: 'field' }, icon('search', 16), h('input', { type: 'search', placeholder: 'Rule or interface', 'aria-label': 'Search rules', on: { input: (e) => { q = e.target.value.trim().toLowerCase(); again(); } } }))), body, sum);
    const again = live(b, ['rules'], () => {
      const all = S.rules || [], on = all.filter((r) => r.enabled && r.hasStats), never = on.filter((r) => !r.packets), off = all.filter((r) => !r.enabled);
      const l = { all, never, off }[k].filter((r) => !q || `${r.desc} ${r.iface}`.toLowerCase().includes(q));
      morph(body, l.length ? table(['Rule', 'Action', '#Packets', '#Data', '#States now'], l.map((r, i) => ({ key: (r.uuid || i) + r.desc, cls: r.enabled ? null : 'off', cells: [
        [r.desc || 'No name', r.auto ? [' ', tag('', 'automatic')] : null, h('small', {}, r.iface || 'any')], act(r.action === 'pass' ? 'pass' : 'block', r.action === 'pass' ? 'Allows' : r.action === 'reject' ? 'Rejects' : 'Blocks'),
        !r.enabled ? 'Disabled' : !r.hasStats ? 'Not loaded' : r.packets ? num(r.packets) : state('warn', 'Never'), r.hasStats ? bytes(r.bytes) : '', r.hasStats ? num(r.states) : '']}))) : empty(all.length ? 'No rule in this list.' : 'Loading the rules…'));
      sum.textContent = `${plural(all.length, 'rule')}, ${num(never.length)} never used, ${num(off.length)} disabled. OPNsense starts counting again whenever the rules are loaded, so wait a few days before you remove one.`;
    });
  },
};

// ---------- open to the internet ----------
const exposure = {
  title: 'Open to the internet', w: 8, h: 5, full: 'exposure',
  build(b) {
    live(b, ['exposure', 'names'], () => {
      const all = S.more.exposure, l = all.filter((e) => e.enabled), off = all.length - l.length, wide = l.filter((e) => e.geo.startsWith('before'));
      tone(b, wide.length ? 'warn' : '');
      const kind = (e) => (e.via === 'tunnel' ? 'port forward on a tunnel' : e.kind === 'forward' ? 'port forward' : 'rule');
      morph(b, wide.length ? h('p', { class: 'note' }, state('warn', `${plural(wide.length, 'rule stands', 'rules stand')} above your GeoIP rule, so every country can use ${wide.length > 1 ? 'them' : 'it'}`)) : null,
        l.length ? h('div', { class: 'scroll' }, table(['Outside', 'Goes to', 'Allowed from', '#In use', '#Blocked, 24 h'], l.map((e) => ({ key: e.desc + e.iface + e.port + e.target, cells: [
          [`${e.iface}, ${(e.proto || 'any').toUpperCase()} ${e.port || 'any port'}`, h('small', {}, `${e.desc || 'No name'}, ${kind(e)}`)], e.target ? [ip(e.target), h('small', {}, [nameOf(e.target) ? e.target : '', e.tport ? 'port ' + e.tport : ''].filter(Boolean).join(', '))] : 'OPNsense itself', [e.source || 'any', e.geo ? h('small', {}, cap(e.geo)) : null],
          e.kind === 'forward' ? [num(e.states), h('small', {}, 'connections now')] : [compact(e.packets), h('small', {}, 'packets')], num(e.blocked)]})))) : empty('Nothing: no port forward or rule lets the internet in.'),
        note((off ? plural(off, 'disabled one is', 'disabled ones are') + ' not listed. ' : '') + 'Port forwards on your own networks are left out. One on a tunnel can be reached when the other side of the VPN forwards to it.'));
    });
  },
};

const admins = {
  title: 'Admin logins', w: 4, h: 5, full: 'security',
  opts: [{ k: 'only', label: 'Only refused logins', type: 'check', def: false }],
  build(b, o) {
    const only = o.get('only');
    live(b, ['logins', 'clock'], () => {
      const l = S.more.logins.filter((x) => !x.fallback), bad = l.filter((x) => !x.ok), codes = S.more.logins.length - l.length;
      morph(b, bad.length ? h('p', { class: 'note' }, state('warn', `${plural(bad.length, 'login')} refused recently`)) : null,
        (only ? bad : l).length ? h('div', { class: 'scroll' }, table(['Time', 'Admin', 'Result'], (only ? bad : l).slice(0, 40).map((x) => ({ key: x.ts + x.user, cells: [time(x.ts, at), [x.user, h('small', {}, `${x.from || ''} ${x.service || ''}`.trim())], x.ok ? state('ok', 'Logged in') : state('bad', 'Refused')] })))) : empty(l.length ? 'No login was refused.' : 'No logins in the recent log of OPNsense.'),
        codes ? note(`${plural(codes, 'check')} of a one-time code right before a password check ${codes === 1 ? 'is' : 'are'} left out: they belong to the same login.`) : null);
    });
  },
};

const certs = {
  title: 'Certificates', w: 4, h: 5, full: 'security',
  opts: [{ k: 'days', label: 'Amber when a certificate is valid for less than', type: 'num', min: 3, max: 60, unit: ' days', def: 14 }],
  build(b, o) {
    const least = o.get('days');
    live(b, ['certs', 'clock'], () => {
      const now = Date.now(), l = S.more.certs, days = (c) => Math.floor((c.expires - now) / DAY);
      tone(b, l.some((c) => c.expires < now) ? 'bad' : l.some((c) => days(c) < least || c.renewOk === false) ? 'warn' : '');
      morph(b, l.length ? h('ul', { class: 'rows' }, l.slice().sort((x, y) => x.expires - y.expires).map((c) => row('', c.name, [c.cn && c.cn !== c.name ? c.cn : '', !c.acme ? 'renewed by hand' : c.autoOn ? 'renews by itself' : 'ACME, but renewing is switched off', c.renewOk === false ? '' : c.renewAt ? 'renewed ' + ago(c.renewAt) : ''].filter(Boolean).join(', '),
        c.expires < now ? state('bad', 'Expired') : days(c) < Math.max(30, least) ? state('warn', plural(days(c), 'day') + ' left') : state('ok', plural(days(c), 'day') + ' left'), c.renewOk === false ? 'last renewal failed' : date(c.expires), { 'data-key': c.name + c.cn }))) : empty('No certificates in use.'));
    });
  },
};

// ---------- CrowdSec and Zenarmor: plugins you may not have ----------
const fact = (label, ...v) => h('div', {}, h('span', {}, label), h('b', {}, v));
const KNOWN = { 'pf-scan-multi_ports': 'Port scan', 'http-probing': 'Looks for weak pages', 'http-crawl-non_statics': 'Crawls the website', 'http-bad-user-agent': 'Known attack tool', 'http-sensitive-files': 'Looks for private files', 'http-path-traversal-probing': 'Looks for private files' };
// a scenario of CrowdSec in words: crowdsecurity/ssh-slow-bf, http-cve-2021-41773
function plain(s) {
  const n = String(s || '').split('/').pop(), bf = n.match(/^(.+?)(-slow)?-bf(_user-enum)?$/), cve = n.match(/cve-(\d{4}-\d+)/i);
  return h('span', { title: s }, KNOWN[n] || (bf ? `Guesses passwords, ${bf[1].replace(/[-_]/g, ' ').toUpperCase()}` : cve ? `Tries CVE-${cve[1]}` : cap(n.replace(/[-_]/g, ' ')) || 'Unknown'));
}
const crowdsec = {
  title: 'CrowdSec', w: 4, h: 7, full: 'crowdsec',
  opts: [showing(['facts', 'Numbers'], ['bans', 'Banned by your own firewall'], ['alerts', 'Recent alerts'])],
  build(b, o) {
    const on = (k) => o.get('show').includes(k);
    const asks = new Map(); // a question you were asked stays there while the list changes
    live(b, ['crowdsec', 'names', 'clock'], () => {
      const c = S.crowdsec, bans = c.bans || [], alerts = c.alerts || [];
      if (!c.updated) { tone(b, ''); morph(b, empty('No data from CrowdSec. Without its plugin on OPNsense this tile stays empty; you can take it off this page.')); return; }
      tone(b, c.running ? '' : 'bad');
      for (const k of asks.keys()) if (!bans.some((x) => x.id === k)) asks.delete(k);
      const free = (x) => { if (!asks.has(x.id)) asks.set(x.id, spot('/api/crowdsec/unban', (q) => q.id === x.id, () => addBtn('Unban', () => queue(['/api/crowdsec/unban', { id: x.id }, x.ip])))); return keep(asks.get(x.id)); };
      const about = (x) => [ip(x.ip), ...[x.cc ? cname(x.cc) : '', x.as].filter(Boolean).map((t) => ', ' + t)];
      morph(b, c.running ? null : callout('bad', 'CrowdSec is not running', 'Start it under Services.'),
        !on('facts') ? null : h('div', { class: 'facts' }, fact('Banned now', num(bans.length)), fact('Shared blocklist', num((c.community || 0) + (c.community6 || 0))), fact('Alerts', num(alerts.length))),
        on('bans') ? h('h3', {}, 'Banned by your own firewall') : null,
        !on('bans') ? null : bans.length ? h('ul', { class: 'rows' }, bans.map((x) => h('li', { 'data-key': 'b' + x.id }, h('div', { class: 'grow1' }, h('b', {}, plain(x.reason)), h('small', {}, about(x)), x.id ? h('span', { class: 'acts' }, free(x)) : null), h('div', { class: 'r' }, x.action && x.action !== 'ban' ? cap(x.action) : `${num(x.events)}×`, h('small', {}, x.expires ? 'ends in ' + x.expires : ''))))) : empty('Nobody at the moment.'),
        on('alerts') && alerts.length ? [h('h3', {}, 'Recent alerts'), h('ul', { class: 'plain' }, alerts.slice(0, 12).map((x) => h('li', {}, plain(x.reason), h('small', {}, about(x), x.created ? [', ', time(x.created)] : ''))))] : null,
        note('OPNsense drops the addresses on the shared blocklist of all CrowdSec users before any other rule.'));
    });
  },
};
const HARM = /malware|virus|phish|botnet|command|spyware|ransom|crypto|exploit|trojan|fraud|compromis|hacking/i;
const zenarmor = {
  title: 'Zenarmor', w: 4, h: 7, full: 'zenarmor',
  opts: [{ k: 'by', label: 'Show', type: 'seg', def: 'cats', of: [['cats', 'Threats'], ['apps', 'Apps'], ['hosts', 'Devices']] }],
  build(b, o) {
    let k = o.get('by');
    const top = h('div', {}), out = h('div', {}), foot = note('');
    const tabs = h('div', { class: 'tools' }, seg('Show', this.opts[0].of, k, (v) => { k = v; o.put('by', v); again(); }));
    b.append(top, tabs, out, foot);
    const again = live(b, ['zenarmor', 'names'], () => {
      const z = S.zenarmor, ok = z.engine && !z.bypass, there = z.updated && z.installed;
      tabs.hidden = !there; foot.textContent = '';
      tone(b, there && !ok ? 'bad' : '');
      if (!there) { morph(top, empty(z.updated ? 'Zenarmor is not installed on OPNsense. You can take this tile off the page.' : 'Waiting for the data of Zenarmor…')); morph(out); return; }
      morph(top, h('div', { class: 'facts' }, fact('Filtering', ok ? state('ok', 'On') : state('bad', z.bypass ? 'Bypassed' : 'Stopped')), fact('Threats found', num(z.threats)), fact('Threats blocked', num(z.blocked)), fact('Active devices', num(z.devices)), fact('Cloud lookup', z.cti ? `${num(z.ctiMs)} ms` : state('warn', 'Offline'))));
      const l = { cats: z.threatCats, apps: z.apps, hosts: z.hosts }[k] || [];
      morph(out, l.length ? barList(l.map((x) => (k === 'hosts' ? [ip(x.label), x.n, nameOf(x.label) ? x.label : ''] : [k === 'cats' && HARM.test(x.label) ? state('bad', x.label) : x.label, x.n])), k === 'cats' ? num : bytes, k === 'cats' ? 'blocked' : '') : empty('Nothing.'));
      foot.textContent = `${[z.version ? 'Version ' + z.version : '', z.mode ? z.mode + ' mode' : '', z.ifaces?.length ? 'on ' + z.ifaces.join(', ') : '', z.database ? '' : 'its reporting database is not running'].filter(Boolean).join(', ')}. It counts over the period of its own dashboard.`;
    });
  },
};

const wireguard = {
  title: 'WireGuard', w: 4, h: 5, full: 'wireguard',
  opts: [{ k: 'who', label: 'Show', type: 'seg', def: 'all', of: [['all', 'All'], ['on', 'Connected'], ['off', 'Offline']] }],
  build(b, o) {
    const who = o.get('who'), there = (p) => p.hsAge >= 0 && p.hsAge < 180;
    live(b, ['wg', 'wgQuiet', 'clock'], () => {
      const l = S.wg?.filter((p) => who === 'all' || there(p) === (who === 'on'));
      morph(b, l?.length ? h('ul', { class: 'rows' }, l.map((p) => {
        const id = p.tunnel + '/' + p.name, quiet = !!S.more.wgQuiet[id], on = there(p), seen = Date.now() - p.hsAge * 1000;
        const bell = iconBtn(quiet ? 'belloff' : 'bell', quiet ? `No notification when ${p.name} goes offline. Click to get one` : `Notification when ${p.name} goes offline. Click for none, for a phone or laptop`, async (e) => { const x = e.currentTarget; x.disabled = true; try { await post('/api/wg/quiet', { tunnel: p.tunnel, name: p.name, quiet: !quiet }); S.more.wgQuiet = { ...S.more.wgQuiet, [id]: !quiet }; changed('wgQuiet'); } finally { x.disabled = false; } });
        return h('li', { 'data-key': id }, h('div', { class: 'grow1' }, h('b', {}, p.name), h('small', {}, [p.tunnel, p.endpoint || 'address unknown'].join(', ')), h('small', {}, `${bytes(p.rx)} in, ${bytes(p.tx)} out`)), h('div', { class: 'r' }, on ? state('ok', 'Connected') : state('', 'Offline'), h('small', {}, p.hsAge < 0 ? 'never seen' : on ? '' : 'seen ' + ago(seen))), bell);
      })) : empty(!l ? 'Loading…' : !S.wg.length ? 'No WireGuard peers.' : who === 'on' ? 'No peer is connected.' : 'Every peer is connected.'));
    });
  },
};

const services = {
  title: 'Services', w: 4, h: 6, full: 'services',
  opts: [{ k: 'only', label: 'Only stopped services', type: 'check', def: false }],
  build(b, o) {
    const only = o.get('only');
    const asks = new Map();
    live(b, ['services'], () => {
      const l = S.more.services, down = l.filter((s) => !s.running);
      tone(b, down.length ? 'warn' : '');
      const go = (s) => {
        const what = s.running ? 'Restart' : 'Start', k = s.name + s.id + what;
        if (!asks.has(k)) asks.set(k, spot('/api/service', (q) => q.name === s.name && q.id === s.id, () => addBtn(what, () => queue(['/api/service', { name: s.name, id: s.id, action: what.toLowerCase() }, s.desc || s.name]))));
        return keep(asks.get(k));
      };
      morph(b, l.length ? [h('p', { class: 'note' }, down.length ? state('warn', plural(down.length, 'service') + ' stopped') : state('ok', `All ${num(l.length)} run`)),
        h('ul', { class: 'rows mid' }, (only ? down : l).slice().sort((x, y) => x.running - y.running).map((s) => h('li', { 'data-key': s.name + s.id }, h('div', { class: 'grow1' }, h('b', {}, s.desc || s.name), h('small', {}, s.id)), h('div', { class: 'r' }, s.running ? state('ok', 'Runs') : state('bad', 'Stopped')), s.locked ? h('small', { title: 'OPNsense manages this service itself' }, 'system') : go(s))))] : empty('Loading the services…'));
    });
  },
};

// ---------- known vulnerabilities: OPNsense's own audit, and fwdash itself ----------
const cve = (list) => (list || []).map((c, i) => [i ? ', ' : '', /^CVE-\d{4}-\d{4,}$/.test(c) ? web('https://www.cve.org/CVERecord?id=' + c, c) : c]);
const vulns = {
  title: 'Known vulnerabilities', w: 4, h: 5, full: 'opnsense',
  opts: [showing(['os', 'OPNsense'], ['self', 'fwdash itself'])],
  build(b, o) {
    const on = (k) => o.get('show').includes(k);
    live(b, ['audit', 'selfaudit', 'clock'], () => {
      const q = S.audit, a = S.selfAudit, v = (on('self') && a.vulns) || [], l = (on('os') && q.vulns) || [], fixed = l.filter((x) => x.fixedBy).length, name = (x) => (x === 'stdlib' ? 'Go' : x);
      tone(b, l.length || v.length ? 'warn' : '');
      morph(b, on('os') ? h('h3', {}, 'OPNsense') : null,
        !on('os') ? null : !q.checked ? note('fwdash lets OPNsense check its packages every 6 hours. The first result comes within a few minutes.')
          : l.length ? [h('ul', { class: 'rows' }, l.map((x) => h('li', { 'data-key': x.name + x.title }, h('div', {}, h('b', {}, web(x.url, x.title)), h('small', {}, `${x.name} ${x.version}`, x.cves?.length ? [', ', cve(x.cves)] : '')), h('div', { class: 'r' }, state('warn', x.fixedBy ? 'Update ready' : 'No fix yet'), x.fixedBy ? h('small', {}, x.fixedBy) : null)))), note(fixed ? `The waiting update of OPNsense brings a newer version for ${fixed === l.length ? 'all of them' : `${num(fixed)} of ${num(l.length)}`}.` : 'OPNsense has no newer versions yet.')]
            : h('p', { class: 'note' }, state('ok', 'No known vulnerabilities')),
        on('os') && q.checked ? note(`Checked ${ago(q.checked)}.`) : null,
        on('self') ? h('h3', {}, 'fwdash itself') : null,
        !on('self') ? null : a.off ? note('Not checked (SELF_VULN_CHECK is off).') : !a.checked ? note(a.err ? 'Could not check yet: ' + a.err : 'fwdash checks its own parts at OSV.dev once a day.')
          : v.length ? [h('ul', { class: 'rows' }, v.map((x) => row('', web(x.url, x.title), [`${name(x.pkg)} ${x.version}`, x.id, ...(x.cves || [])].join(', '), state('warn', x.fixed ? 'Fixed in ' + x.fixed : 'No fix yet'), '', { 'data-key': x.id + x.pkg }))), note('Build fwdash again to get the fixes: ', h('code', {}, 'docker compose build --pull'), ', then ', h('code', {}, 'docker compose up -d'), '.')]
            : h('p', { class: 'note' }, state('ok', 'No known vulnerabilities')),
        on('self') && a.checked ? note(`Go ${a.go || '?'}, ${plural(a.modules || 0, 'module')}${a.debian ? ', ' + plural(a.debian, 'image package') : ''}, checked ${ago(a.checked)}.${a.skipped ? ` ${plural(a.skipped, 'other advisory is', 'other advisories are')} about code fwdash does not contain.` : ''}${a.err ? ' The last check failed: ' + a.err : ''}`) : null);
    });
  },
};

const changes = {
  title: 'Configuration changes', w: 4, h: 5, full: 'opnsense',
  opts: [{ k: 'by', label: 'Show', type: 'seg', def: 'all', of: [['all', 'All'], ['fwdash', 'By fwdash']] }],
  build(b, o) {
    let by = o.get('by');
    const out = h('div', {}), mine = h('div', {});
    let started = false;
    const pick = () => { mine.hidden = by !== 'fwdash'; out.hidden = !mine.hidden; if (!mine.hidden && !started) { started = true; history(mine); } };
    b.append(h('div', { class: 'tools' }, seg('Show', this.opts[0].of, by, (v) => { by = v; o.put('by', v); pick(); })), out, mine);
    pick();
    live(b, ['config', 'clock'], () => {
      const c = S.configs || [];
      morph(out, c.length ? h('ul', { class: 'rows' }, c.slice(0, 50).map((x) => row('', x.desc || 'Change', `${x.user || 'unknown'}, ${at(x.ts)}`, x.id ? link('What changed', () => openChange(x)) : null, '', { 'data-key': x.id || x.ts }))) : empty(S.configs ? 'No changes recorded.' : WAITING),
        h('div', { class: 'acts2' }, btn('Compare two versions', openCompare)));
    });
  },
};

const opnsense = {
  title: 'OPNsense', w: 4, h: 7, full: 'opnsense',
  opts: [showing(['about', 'Version and updates'], ['temps', 'Temperatures'], ['errs', 'Interface errors'], ['pools', 'DHCP pools']), limit('maxpool', 'Red when a DHCP pool is this full', 90)],
  build(b, o) {
    const on = (k) => o.get('show').includes(k), most = o.get('maxpool'), used = (p) => (p.size ? p.used / p.size * 100 : 0);
    live(b, ['firmware', 'health', 'ifhealth', 'clock'], () => {
      const f = S.firmware, m = S.more, upd = f.status === 'update' || f.status === 'upgrade', pk = upd ? f.packages || [] : [];
      tone(b, on('pools') && m.pools.some((p) => used(p) >= most) ? 'bad' : on('about') && f.needsReboot ? 'warn' : '');
      const errs = m.ifHealth.filter((i) => i.dInErrors + i.dOutErrors + i.dDrops > 0), hour = (i) => (i.span >= 3500 ? 'in the last hour' : `in ${plural(Math.max(1, Math.round(i.span / 60)), 'minute')}`);
      const step = (p) => (p.kind === 'upgrade' || p.kind === 'downgrade' ? `${p.from} to ${p.to}` : p.kind === 'remove' ? `${p.from}, is removed` : `${p.to}, ${p.kind === 'new' ? 'new' : 'installed again'}`);
      morph(b, kv([...(on('about') ? [['Version', (f.version || S.health.version || 'unknown').replace(/^OPNsense /, '')], ['Updates', upd ? state('warn', plural(pk.length, 'package') + ' waiting') : f.version ? state('ok', 'Up to date') : 'Not checked yet'],
        f.needsReboot ? ['Restart', state('bad', 'Needed')] : upd && f.updateReboots ? ['Restart', 'The update restarts OPNsense'] : null, f.major ? ['Next version', state('warn', f.major + ' is out')] : null, f.checked ? ['Last check', f.checked] : null,
        S.health.uptime ? ['Running for', S.health.uptime.replace(/^(\d+ days?), (\d+):(\d+).*/, '$1, $2:$3 h')] : null, S.health.load ? ['Load, 1, 5 and 15 min', S.health.load] : null] : []),
        ...(on('temps') ? m.temps : []).map((t) => [`Temperature ${t.name}`, t.c.toFixed(0) + ' °C']),
        on('errs') && m.ifHealth.length ? ['Interface errors', errs.length ? errs.map((i) => h('div', { title: `${i.device}. Since OPNsense started: ${num(i.inErrors)} in, ${num(i.outErrors)} out, ${num(i.drops)} dropped` }, i.dInErrors + i.dOutErrors ? state('warn', `${i.name}: ${num(i.dInErrors + i.dOutErrors)}`) : `${i.name}: ${num(i.dDrops)} dropped`, h('small', {}, hour(i)))) : 'None'] : null]),
      on('about') && pk.length ? [h('h3', {}, 'In the update'), h('ul', { class: 'plain' }, pk.map((p) => h('li', {}, p.name, h('small', {}, step(p)))))] : null,
      on('pools') && m.pools.length ? [h('h3', {}, 'DHCP pools'), m.pools.map((p) => { const x = used(p); return h('div', { title: p.range }, meter(p.name, x, `${num(p.used)} of ${num(p.size)}`, x >= most ? 'bad' : x >= most - 15 ? 'warn' : '')); })] : null);
    });
  },
};

export const SECURITY = { threats, rules, exposure, admins, certs, crowdsec, zenarmor, wireguard, services, vulns, changes, opnsense };
