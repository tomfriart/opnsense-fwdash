// Shared pieces of the interface: the tooltip, the side drawer, status messages and confirmations.
import { $, esc } from './util.js';

// --------------- tooltip ---------------
export function showTip(e, html) {
  const t = $('#tip');
  t.innerHTML = html; t.hidden = false;
  const x = Math.min(e.clientX + 14, window.innerWidth - t.offsetWidth - 8);
  const y = Math.min(e.clientY + 14, window.innerHeight - t.offsetHeight - 8);
  t.style.left = x + 'px'; t.style.top = y + 'px';
}
export function hideTip() { $('#tip').hidden = true; }

// --------------- drawers ---------------
let lastFocus = null;
export function openDrawer(html) {
  lastFocus = document.activeElement;
  $('#drawerBody').innerHTML = html;
  $('#drawer').hidden = false; $('#scrim').hidden = false;
  $('#drawer').querySelector('button,input,a')?.focus();
}
export function closeDrawer() {
  $('#drawer').hidden = true; $('#scrim').hidden = true;
  lastFocus?.focus?.();
}
$('#scrim').addEventListener('click', closeDrawer);
document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && !$('#drawer').hidden) closeDrawer(); });
export const closeBtn = '<button type="button" class="iconbtn" data-close aria-label="Close" style="width:40px;height:40px"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M6 6l12 12M18 6L6 18"/></svg></button>';
$('#drawer').addEventListener('click', (e) => { if (e.target.closest('[data-close]')) closeDrawer(); });

export const msg = (el, ok, text) => { el.innerHTML = `<div class="status ${ok ? 'ok' : 'err'}">${esc(text)}</div>`; };
// a small inline "are you sure" box; resolves true when confirmed
export function confirmBox(anchor, title, text, okLabel, danger = true) {
  return new Promise((resolve) => {
    anchor.querySelector('.iconfirm')?.remove();
    const box = document.createElement('div');
    box.className = 'iconfirm';
    box.innerHTML = `<div role="alertdialog" aria-label="${esc(title)}"><h2 style="font-size:15px">${esc(title)}</h2>
      <p class="small" style="margin:0;color:var(--soft);line-height:1.55">${text}</p>
      <div class="actions" style="justify-content:flex-end"><button type="button" class="btn" data-x>Cancel</button><button type="button" class="btn${danger ? ' danger' : ''}" data-ok>${esc(okLabel)}</button></div></div>`;
    anchor.appendChild(box);
    box.querySelector('[data-ok]').focus();
    box.querySelector('[data-x]').onclick = () => { box.remove(); resolve(false); };
    box.querySelector('[data-ok]').onclick = () => { box.remove(); resolve(true); };
  });
}

export const BELL_ON = '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M6 8a6 6 0 0 1 12 0c0 7 3 9 3 9H3s3-2 3-9"/><path d="M10.3 21a1.94 1.94 0 0 0 3.4 0"/></svg>';
export const BELL_OFF = '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M8.7 3A6 6 0 0 1 18 8a21.3 21.3 0 0 0 .6 5"/><path d="M17 17H3s3-2 3-9a4.67 4.67 0 0 1 .3-1.7"/><path d="M10.3 21a1.94 1.94 0 0 0 3.4 0"/><path d="m2 2 20 20"/></svg>';
