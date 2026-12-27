// New devices that are held back until you approve them (go/quarantine.go).
import { h, ago, note, btn, state, plural, empty } from './dom.js';
import { S, post, live, nameOf } from './state.js';
import { drawer, message } from './sheet.js';

export const waiting = () => Object.entries(S.more.held).map(([mac, d]) => ({ mac, ...d })).sort((a, b) => b.since - a.since);
export const approveBtn = (mac, msg) => btn('Approve', async (e) => {
  const b = e.currentTarget;
  b.disabled = true;
  try { await post('/api/quarantine/approve', { mac }); msg?.show(true, 'Approved, it has internet now'); } catch (x) { b.disabled = false; if (msg) msg.show(false, x.message); else b.textContent = 'Not done: ' + x.message; }
}, { class: 'main' });

// the list, for the drawer and the settings
export function heldList(msg) {
  const ul = h('ul', { class: 'rows mid' });
  let sig = '';
  live(ul, ['held', 'names', 'clock'], () => {
    const l = waiting(), now = JSON.stringify([l, l.map((d) => [nameOf(d.ip), ago(d.since)])]);
    if (now === sig) return;
    sig = now;
    ul.replaceChildren(...(l.length ? l.map((d) => h('li', {}, h('div', {}, h('b', {}, nameOf(d.ip) || d.name || 'No name'), h('small', {}, [d.ips?.join(' and ') || d.ip, d.iface, d.vendor || 'unknown make', d.mac, 'joined ' + ago(d.since)].filter(Boolean).join(', '))), approveBtn(d.mac, msg))) : [h('li', {}, 'No device is waiting.')]));
  }, { always: true });
  return ul;
}
export function openHeld() {
  const msg = message();
  drawer('New devices', 'Held back until you approve them', note('These devices have no internet. They can still reach your own network. If you do not know one, leave it here.'), msg, heldList(msg));
}
// above the details of a device that waits
export function heldBox(mac) {
  const box = h('div', {}), msg = message();
  live(box, ['held'], () => {
    const on = !!S.more.held[mac];
    if (box.on === on) return;
    box.on = on;
    box.replaceChildren(...(on ? [h('div', { class: 'callout warn' }, h('b', {}, 'This device is new and waits for your approval'), h('span', {}, 'It has no internet until then.'), h('div', { class: 'acts2' }, approveBtn(mac, msg)))] : []));
  }, { always: true });
  return [box, msg];
}
