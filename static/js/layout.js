// Layout: show, hide, collapse and reorder sections (saved in this browser).
// --------------- 14. layout: show/hide, collapse, reorder ---------------
import { $, esc } from './util.js';
import { mark } from './state.js';
import { openDrawer, closeBtn } from './ui.js';
const LAYOUT_KEY = 'fwdash.layout';
function units() {
  // top-level blocks of the page; each gets a stable id from its first card's label
  return [...document.querySelector('.page').children].filter((el) => !el.matches('header, footer'))
    .map((el) => { const cards = el.matches('section') ? [el] : [...el.querySelectorAll(':scope > section')]; el.dataset.unit ||= cards.map((c) => c.getAttribute('aria-label')).join(' + '); return { el, id: el.dataset.unit, cards }; });
}
const getLayout = () => { try { return JSON.parse(localStorage.getItem(LAYOUT_KEY)) || {}; } catch (e) { return {}; } };
export function applyLayout() {
  const L = getLayout(), us = units(), page = document.querySelector('.page'), footer = page.querySelector('footer');
  const order = (L.order || []).filter((id) => us.some((u) => u.id === id));
  for (const u of us) if (!order.includes(u.id)) order.splice(us.indexOf(u), 0, u.id); // new sections keep their default spot
  for (const id of order) page.insertBefore(us.find((u) => u.id === id).el, footer);
  for (const u of us) for (const c of u.cards) {
    const label = c.getAttribute('aria-label');
    c.hidden = (L.hidden || []).includes(label);
    c.classList.toggle('collapsed', (L.collapsed || []).includes(label));
    if (c.classList.contains('card') && !c.querySelector(':scope > .head .collapse')) {
      const head = c.querySelector(':scope > .head');
      head?.insertAdjacentHTML('beforeend', '<button type="button" class="iconbtn collapse" aria-label="Collapse or expand this section" title="Collapse / expand"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M6 9l6 6 6-6"/></svg></button>');
    }
  }
  mark('chart', 'sankey', 'gw');
}
function saveLayout(L) { localStorage.setItem(LAYOUT_KEY, JSON.stringify(L)); applyLayout(); }
document.addEventListener('click', (e) => {
  const b = e.target.closest('.collapse'); if (!b) return;
  const label = b.closest('section').getAttribute('aria-label'), L = getLayout();
  const set = new Set(L.collapsed || []); set.has(label) ? set.delete(label) : set.add(label);
  saveLayout({ ...L, collapsed: [...set] });
});
$('#layoutBtn').addEventListener('click', openLayout);
function openLayout() {
  const L = getLayout(), us = units();
  openDrawer(`<div class="head"><h1>Layout</h1>${closeBtn}</div>
    <p class="muted small" style="margin:0;line-height:1.5">Show, hide and reorder sections. Collapse a section with the arrow in its header. Saved in this browser only.</p>
    <ol class="layout">${us.map((u, i) => `<li data-id="${esc(u.id)}"><div class="lbtns"><button type="button" class="iconbtn" data-mv="-1" aria-label="Move up"${i ? '' : ' disabled'}>↑</button><button type="button" class="iconbtn" data-mv="1" aria-label="Move down"${i < us.length - 1 ? '' : ' disabled'}>↓</button></div>
      <div>${u.cards.map((c) => { const l = c.getAttribute('aria-label'); return `<label class="rule"><input type="checkbox" data-card="${esc(l)}"${(L.hidden || []).includes(l) ? '' : ' checked'}> ${esc(l)}</label>`; }).join('')}</div></li>`).join('')}</ol>
    <div class="actions"><button type="button" class="btn" id="layoutReset">Reset to default</button></div>`);
  const body = $('#drawerBody');
  body.onchange = (e) => {
    const l = e.target.dataset.card; if (!l) return;
    const cur = getLayout(), set = new Set(cur.hidden || []);
    e.target.checked ? set.delete(l) : set.add(l);
    saveLayout({ ...cur, hidden: [...set] });
  };
  body.onclick = (e) => {
    if (e.target.id === 'layoutReset') { localStorage.removeItem(LAYOUT_KEY); location.reload(); return; }
    const b = e.target.closest('[data-mv]'); if (!b) return;
    const ids = units().map((u) => u.id), id = b.closest('li').dataset.id, i = ids.indexOf(id), j = i + +b.dataset.mv;
    if (j < 0 || j >= ids.length) return;
    [ids[i], ids[j]] = [ids[j], ids[i]];
    saveLayout({ ...getLayout(), order: ids });
    openLayout();
    $('#drawerBody').querySelector(`li[data-id="${CSS.escape(id)}"] [data-mv="${b.dataset.mv}"]`)?.focus();
  };
}
