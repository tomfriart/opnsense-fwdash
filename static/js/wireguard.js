// WireGuard peers, with a bell per peer to turn its offline alert on or off.
import { $, esc, fmtBytes, secs, post } from './util.js';
import { S, R, mark } from './state.js';
import { BELL_ON, BELL_OFF } from './ui.js';

R.wg = () => {
  const w = S.wg || [];
  $('#wg').innerHTML = w.length ? w.map((p) => {
    const on = p.hsAge >= 0 && p.hsAge < 180;
    return `<div class="wgp"><span class="dot" style="background:${on ? '#2dd4bf' : '#475569'}"></span>
      <div style="min-width:0"><div style="font-size:13px;font-weight:500">${esc(p.name)} <span class="muted" style="font-weight:400">· ${esc(p.tunnel)}</span></div>
      <div class="m">${esc(p.endpoint || 'no endpoint')} · handshake ${secs(p.hsAge)}</div></div>
      <span class="mono small" style="text-align:right;color:var(--soft)">↓ ${fmtBytes(p.rx)}<br>↑ ${fmtBytes(p.tx)}</span>${wgBell(p)}</div>`;
  }).join('') : '<div class="empty">No WireGuard peers.</div>';
};
function wgBell(p) {
  const quiet = !!(S.more.wgQuiet || {})[p.tunnel + '/' + p.name];
  const label = quiet ? `No alert when ${p.name} goes offline. Click to turn it on.` : `Alert when ${p.name} goes offline. Click to turn it off (for phones and laptops).`;
  return `<button type="button" class="iconbtn wgbell${quiet ? ' off' : ''}" data-wgq="${esc(p.tunnel)}" data-wgn="${esc(p.name)}" aria-pressed="${!quiet}" aria-label="${esc(label)}" title="${esc(label)}">${quiet ? BELL_OFF : BELL_ON}</button>`;
}
$('#wg').addEventListener('click', async (e) => {
  const b = e.target.closest('[data-wgq]'); if (!b) return;
  const key = b.dataset.wgq + '/' + b.dataset.wgn, quiet = !(S.more.wgQuiet || {})[key];
  b.disabled = true;
  try {
    await post('/api/wg/quiet', { tunnel: b.dataset.wgq, name: b.dataset.wgn, quiet });
    S.more.wgQuiet = { ...S.more.wgQuiet }; if (quiet) S.more.wgQuiet[key] = true; else delete S.more.wgQuiet[key];
    mark('wg');
  } catch (err) { b.disabled = false; b.title = err.message; }
});
