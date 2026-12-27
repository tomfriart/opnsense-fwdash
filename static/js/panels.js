// Every panel there is, the pages they are on at first, and the tile around them.
import { h, icon } from './dom.js';
import { live, isLive, rangeText } from './state.js';
import { TRAFFIC } from './panels-traffic.js';
import { SECURITY } from './panels-security.js';
import { openFull } from './full.js';
import { kindOf, options } from './cards.js';

export const PANELS = { ...TRAFFIC, ...SECURITY };
// page: [its name, [panel, column, row, width, height] …]
export const BOARDS = {
  overview: ['Overview', [['speed', 0, 0, 4, 4], ['counts', 4, 0, 4, 4], ['health', 8, 0, 4, 4], ['map', 0, 4, 8, 8], ['threats', 8, 4, 4, 8], ['log', 0, 12, 8, 8], ['tops', 8, 12, 4, 8], ['exposure', 0, 20, 8, 6], ['wireguard', 8, 20, 4, 6]]],
  traffic: ['Traffic', [['clients', 0, 0, 8, 6], ['countries', 8, 0, 4, 6], ['flows', 0, 6, 8, 7], ['month', 8, 6, 4, 7], ['quality', 0, 13, 8, 5], ['speed', 8, 13, 4, 5]]],
  security: ['Security', [['threats', 0, 0, 4, 9], ['exposure', 4, 0, 8, 5], ['vulns', 4, 5, 4, 4], ['counts', 8, 5, 4, 4], ['rules', 0, 9, 8, 7], ['tops', 8, 9, 4, 7], ['crowdsec', 0, 16, 4, 8], ['zenarmor', 4, 16, 4, 8], ['admins', 8, 16, 4, 4], ['certs', 8, 20, 4, 4]]],
  devices: ['Devices', [['devices', 0, 0, 8, 12], ['month', 8, 0, 4, 6], ['wireguard', 8, 6, 4, 6]]],
  opnsense: ['OPNsense', [['opnsense', 0, 0, 4, 10], ['health', 4, 0, 4, 4], ['services', 8, 0, 4, 10], ['changes', 4, 4, 4, 6], ['vulns', 0, 10, 4, 6], ['certs', 4, 10, 4, 6], ['admins', 8, 10, 4, 6], ['quality', 0, 16, 12, 5]]],
};
export const home = (page) => BOARDS[page][1].map(([id, x, y, w, t]) => ({ id, x, y, w, h: t }));

let n = 0;
// id: the card, speed or speed-2 for the second one of its kind; page: where its settings are kept
export function build(id, extra, page) {
  const kind = kindOf(id), p = PANELS[kind], o = options(p, page, id), body = h('div', { class: 'p-body' }), title = 'p' + ++n, span = p.period ? h('span', { class: 'span' }) : null;
  const full = () => openFull(kind, { ...(o.view.own ? { range: isLive(o.view) ? '15m' : o.view.range } : null), ...body.full?.(), card: o });
  const el = h('section', { class: 'panel', 'data-id': id, 'data-size': o.get('size') === 'm' ? null : o.get('size'), 'data-tint': o.get('tint') || null, 'data-period': p.period && !o.view.own ? '' : null, 'aria-labelledby': title }, h('header', { class: 'p-head' }, h('h2', { id: title }, o.title), span, h('span', { class: 'gap' }), extra, h('button', { type: 'button', class: 'iconb exp', 'aria-label': 'Open ' + o.title + ' full screen', title: 'Full screen' + (p.full ? ', more detail and export' : ''), on: { click: full } }, icon('full', 18))), body);
  if (span) live(span, ['range'], () => { span.textContent = isLive(o.view) && typeof p.period === 'string' ? p.period : rangeText(o.view); }, { always: true });
  p.build(body, o);
  el.card = o;
  return el;
}
