// The map as a film: what was blocked in a period, in about half a minute.
import { h, icon, num, at, hideTip } from './dom.js';
import { api } from './state.js';

const LONG = 30e3, LIFE = 1100; // how long it plays, and how long a dot stays

// adds the play button to a map. query() gives the period to play and warn() whether to
// show the threats too. The film stops by itself when the period of the map changes
export function replay(map, { query, label, warn = () => true }) {
  const start = h('button', { type: 'button', class: 'iconb filmb', on: { click: () => play() } }, icon('play', 18));
  const pause = h('button', { type: 'button', class: 'iconb', on: { click: () => (on ? hold() : go()) } }), slide = h('input', { type: 'range', min: 0, step: 'any', 'aria-label': 'Moment' }), clock = h('b', {}), count = h('span', {});
  const stopB = h('button', { type: 'button', class: 'iconb', 'aria-label': 'Stop, back to the map', title: 'Stop, back to the map', on: { click: () => stop() } }, icon('close', 18));
  const bar = h('div', { class: 'film', hidden: true, role: 'group', 'aria-label': 'Play back' }, pause, h('div', { class: 'grow1' }, h('div', { class: 'filmt' }, clock, count), slide), stopB), msg = h('div', { class: 'zoomhint', role: 'status', hidden: true });
  let d = null, sums = [], most = 1, now = 0, on = false, last = 0, asked = '', end = 0, turn = 0;
  const name = () => { const t = label(); start.title = t; start.setAttribute('aria-label', t); };
  const say = (t, ms) => { msg.textContent = t; msg.hidden = !t; if (ms) setTimeout(() => { if (msg.textContent === t) msg.hidden = true; }, ms); };
  const face = () => { const t = on ? 'Pause' : now >= d.blocks.length ? 'Play again' : 'Play'; pause.replaceChildren(icon(on ? 'pause' : 'play', 18)); pause.title = t; pause.setAttribute('aria-label', t); };
  const tell = () => {
    const i = Math.min(d.blocks.length - 1, Math.floor(now)), t = d.from + Math.min(now, d.blocks.length) * d.step;
    clock.textContent = at(Math.min(t, d.to)); count.textContent = `${num(sums[i])} blocked`;
    slide.value = now; slide.setAttribute('aria-valuetext', clock.textContent);
  };
  const step = (i) => {
    for (const [cc, n] of Object.entries(d.blocks[i] || {})) map.flash(cc, null, '', { life: LIFE, size: 1 + 1.6 * Math.sqrt(n / most) });
    if (warn()) for (const cc of Object.keys(d.threats[i] || {})) map.flash(cc, null, 'warn', { life: LIFE * 1.5, size: 1.4 });
  };
  function tick(t) {
    if (!on) return;
    if (!map.isConnected || asked !== query()) { stop(); return; }
    const was = Math.floor(now);
    now = Math.min(d.blocks.length, now + Math.min(250, t - last) / LONG * d.blocks.length); last = t; // a hidden page does not jump ahead
    for (let i = was; i < Math.floor(now); i++) step(i);
    tell();
    if (now >= d.blocks.length) { on = false; face(); end = setTimeout(stop, 4000); return; }
    requestAnimationFrame(tick);
  }
  function go() { clearTimeout(end); if (now >= d.blocks.length) now = 0; on = true; last = performance.now(); face(); requestAnimationFrame(tick); }
  function hold() { on = false; clearTimeout(end); face(); }
  function stop() {
    turn++; on = false; clearTimeout(end);
    if (!map.playing) return;
    const inside = bar.contains(document.activeElement);
    bar.hidden = true; start.hidden = false; map.film(false);
    if (inside) start.focus();
  }
  async function play() {
    const my = ++turn;
    asked = query(); hideTip(); say('Loading…');
    try {
      const x = await api('/api/replay?' + asked);
      if (my !== turn || !map.isConnected) return;
      d = x;
    } catch (e) { say(e.message, 4000); return; }
    let sum = 0;
    sums = d.blocks.map((f) => (sum += Object.values(f || {}).reduce((a, b) => a + b, 0)));
    if (!sum && !d.threats.some(Boolean)) { say('Nothing was blocked in this period', 3000); return; }
    say('');
    // a single peak must not make every other dot small: size by the 98th percentile
    const all = d.blocks.flatMap((f) => Object.values(f || {})).sort((a, b) => a - b);
    most = Math.max(1, all[Math.floor(all.length * 0.98)] || 1);
    slide.max = d.blocks.length; now = 0;
    map.film(true); bar.hidden = false; start.hidden = true; pause.focus({ preventScroll: true });
    tell(); go();
  }
  slide.addEventListener('input', () => { hold(); now = +slide.value; map.still(); step(Math.min(d.blocks.length - 1, Math.floor(now))); tell(); face(); });
  bar.addEventListener('keydown', (e) => { if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); stop(); } });
  name();
  map.append(start, bar, msg);
  return { name, stop };
}
