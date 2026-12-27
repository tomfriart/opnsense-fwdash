// New devices that are held back until you approve them (go/quarantine.go).
import { h, ago, note } from './dom.js';
import { S, live, nameOf } from './state.js';
import { queue, spot, addBtn } from './changes.js';
import { drawer } from './sheet.js';

export const waiting = () => Object.entries(S.more.held).map(([mac, d]) => ({ mac, ...d })).sort((a, b) => b.since - a.since);
export const approveBtn = (mac) => spot('/api/quarantine/approve', (q) => q.mac === mac, () => addBtn('Approve', () => { const d = S.more.held[mac] || {}; return queue(['/api/quarantine/approve', { mac }, nameOf(d.ip) || d.name || mac]); }, { class: 'main' }));

// the list, for the drawer and the settings
export function heldList() {
  const ul = h('ul', { class: 'rows mid' });
  let sig = '';
  live(ul, ['held', 'names', 'clock'], () => {
    const l = waiting(), now = JSON.stringify([l, l.map((d) => [nameOf(d.ip), ago(d.since)])]);
    if (now === sig) return;
    sig = now;
    ul.replaceChildren(...(l.length ? l.map((d) => h('li', {}, h('div', {}, h('b', {}, nameOf(d.ip) || d.name || 'No name'), h('small', {}, [d.ips?.join(' and ') || d.ip, d.iface, d.vendor || 'unknown make', d.mac, 'joined ' + ago(d.since)].filter(Boolean).join(', '))), approveBtn(d.mac))) : [h('li', {}, 'No device is waiting.')]));
  }, { always: true });
  return ul;
}
export function openHeld() {
  drawer('New devices', 'Held back until you approve them', note('These devices have no internet. They can still reach your own network. If you do not know one, leave it here.'), heldList());
}
// above the details of a device that waits
export function heldBox(mac) {
  const box = h('div', {});
  live(box, ['held'], () => {
    const on = !!S.more.held[mac];
    if (box.on === on) return;
    box.on = on;
    box.replaceChildren(...(on ? [h('div', { class: 'callout warn' }, h('b', {}, 'This device is new and waits for your approval'), h('span', {}, 'It has no internet until then.'), h('div', { class: 'acts2' }, approveBtn(mac)))] : []));
  }, { always: true });
  return box;
}
