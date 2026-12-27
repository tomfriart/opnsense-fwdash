// "Why is this blocked?": from whom to whom, and what stops it. It only looks.
import { h, note, state, icon, act, btn, time, at, empty } from './dom.js';
import { S, api, nameOf, isPrivate, cname } from './state.js';
import { drawer, message } from './sheet.js';

const TONE = { blocked: ['bad', 'Blocked'], allowed: ['ok', 'Not blocked'], partly: ['warn', 'Sometimes blocked'], sink: ['warn', 'Sinkhole'], unsure: ['warn', 'Not certain'], direct: ['', 'Not through the firewall'] };
const SIGN = { ok: ['ok', 'Lets it through'], block: ['bad', 'Stops it'], maybe: ['warn', 'Not certain'], info: ['', ''] };
const PROTO = [['tcp', 'TCP'], ['udp', 'UDP'], ['icmp', 'Ping']];
export const myWan = () => [...S.fwIPs].find((a) => /^[\d.]+$/.test(a) && !isPrivate(a)) || '';

// what you filled in last stays, so you can come back to it
let kept = { src: '', dst: '', port: 443, proto: 'tcp' };
export function openWhy(from = null) {
  if (from) kept = { port: 443, proto: 'tcp', src: '', dst: '', ...from };
  // devices by name when that name is the only one, else by address
  const seen = {}, list = S.devices.map((d) => [nameOf(d.ip) || d.name || '', d.ip]);
  for (const [n] of list) seen[n.toLowerCase()] = (seen[n.toLowerCase()] || 0) + 1;
  const devices = h('datalist', { id: 'why-devices' }, list.sort((a, b) => (a[0] || '~').localeCompare(b[0] || '~')).map(([n, a]) => (n && seen[n.toLowerCase()] === 1 ? h('option', { value: n }, a) : h('option', { value: a }, n))));
  const f = (name, hint) => h('input', { type: 'text', name, value: kept[name], placeholder: hint, list: 'why-devices', required: true, maxlength: 200, autocomplete: 'off', autocapitalize: 'off', spellcheck: 'false' });
  const src = f('src', 'Device or address'), dst = f('dst', 'Name, address or device'), port = h('input', { type: 'number', name: 'port', min: 1, max: 65535, required: true, value: kept.port || 443 }), portL = h('label', {}, 'Port', port);
  const proto = h('select', { name: 'proto', on: { change: () => fit() } }, PROTO.map(([v, t]) => h('option', { value: v, selected: v === kept.proto }, t))), fit = () => { portL.hidden = proto.value === 'icmp'; port.disabled = portL.hidden; };
  const out = h('div', { class: 'why', 'aria-live': 'polite' }), msg = message(), go = h('button', { type: 'submit', class: 'btn main' }, 'Check');
  const form = h('form', { class: 'form', on: { submit: (e) => { e.preventDefault(); run(); } } }, devices,
    h('div', { class: 'two ask2' }, h('label', {}, 'From', src), h('label', {}, 'To', dst), h('label', {}, 'Kind', proto), portL),
    h('div', { class: 'acts2' }, go, btn('Swap from and to', () => { [src.value, dst.value] = [dst.value, src.value]; if (src.value && dst.value) run(); })), msg);
  let turn = 0;
  async function run() {
    const my = ++turn;
    kept = { src: src.value.trim(), dst: dst.value.trim(), port: +port.value || 443, proto: proto.value };
    msg.className = 'msg'; go.disabled = true; out.replaceChildren(empty('Checking…'));
    try { const x = await api('/api/why?' + new URLSearchParams(kept)); if (my === turn) out.replaceChildren(...answer(x)); } catch (e) { if (my === turn) { out.replaceChildren(); msg.show(false, e.message); } }
    if (my === turn) go.disabled = false;
  }
  fit();
  drawer('Why is this blocked?', 'It only looks, it changes nothing', form, out);
  if (kept.src && kept.dst) run(); else (kept.src ? dst : src).focus();
}

function end(label, x) {
  const name = x.name || x.host || x.ip, sub = [name !== x.ip ? x.ip : '', x.name && x.host ? x.host : '', x.net || (x.cc && x.cc !== 'LAN' ? cname(x.cc) : '')].filter(Boolean).join(', ');
  return h('div', {}, h('dt', {}, label), h('dd', {}, x.ip ? h('button', { type: 'button', class: 'link addr', 'data-ip': x.ip }, name) : name, sub ? h('small', {}, sub) : null));
}
function answer(x) {
  const [tone, word] = TONE[x.verdict] || ['', ''];
  return [
    h('div', { class: 'callout ' + tone }, h('b', {}, word), h('span', {}, x.title)),
    h('dl', { class: 'kv' }, end('From', x.src), end('To', x.dst)),
    h('h3', {}, 'What was checked'),
    h('ul', { class: 'rows' }, x.steps.map((q) => { const [t, w] = SIGN[q.state]; return h('li', { class: 'wstep' }, h('span', { class: 'state ' + t, title: w }, icon(t === 'ok' ? 'ok' : t === 'bad' ? 'close' : t ? 'alert' : 'info', 16)), h('div', {}, h('b', {}, q.what), w ? h('span', { class: 'sr' }, w) : null, h('small', {}, q.text))); })),
    h('h3', {}, 'In the log, last 24 hours'),
    x.log.length ? h('ul', { class: 'plain' }, x.log.map((e) => h('li', { class: 'ev' }, h('span', { class: 'dim' }, time(e.ts, at)), act(e.action), h('span', {}, `${e.proto} port ${e.dport || '–'}, ${e.rule || 'no rule name'}`)))) : note('Nothing between these two. Only rules that log their connections show up here.'),
    note('This follows the rules, port forwards, lists and DNS filter as they are now. An app can also fail for other reasons, such as a server that is down.'),
  ];
}
