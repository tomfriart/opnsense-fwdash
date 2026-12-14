// Monthly data use per device, with optional limits.
// --------------- 13. monthly data ---------------
// local month, like the server (toISOString would give the UTC month for the first hours of a month)
import { $, esc, fmtBytes, api, post } from './util.js';
import { S, R, mark, nameOf } from './state.js';
const thisMonth = () => { const d = new Date(); return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}`; };
export async function loadMonth() {
  try { S.monthData = await api('/api/monthly' + (S.month ? '?month=' + S.month : '')); mark('month'); } catch (e) { /* retry later */ }
}
const shiftMonth = (n) => { const [y, m] = (S.monthData?.month || thisMonth()).split('-').map(Number); const d = new Date(y, m - 1 + n, 1); S.month = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}`; loadMonth(); };
$('#monthPrev').onclick = () => shiftMonth(-1);
$('#monthNext').onclick = () => shiftMonth(1);
R.month = () => {
  const d = S.monthData;
  if (!d) return;
  const [y, m] = d.month.split('-').map(Number);
  const label = new Date(y, m - 1, 1).toLocaleDateString([], { month: 'long', year: 'numeric' });
  const isNow = d.month === thisMonth();
  $('#monthTitle').textContent = 'Data use · ' + label;
  $('#monthNext').disabled = isNow;
  const tot = d.rows.reduce((a, r) => a + r.down + r.up, 0);
  $('#monthSum').textContent = `${fmtBytes(tot)} in total across ${d.rows.length} devices${d.since ? ' · counted since ' + new Date(d.since).toLocaleDateString([], { day: 'numeric', month: 'short', year: 'numeric' }) : ''}. Limits apply to download + upload and reset on the 1st.`;
  const limits = S.more.limits || {};
  $('#monthBody').innerHTML = d.rows.length ? d.rows.map((r) => {
    const t = r.down + r.up, lim = limits[r.ip] || 0, pct = lim ? t / (lim * 1e9) * 100 : 0;
    return `<tr><td><button type="button" class="ipl" data-ip="${esc(r.ip)}" style="text-decoration:none">${esc(nameOf(r.ip) || r.name || r.ip)}</button><div class="mono small muted">${esc(r.ip)}</div></td>
      <td class="num mono">${fmtBytes(r.down)}</td><td class="num mono">${fmtBytes(r.up)}</td><td class="num mono"><b>${fmtBytes(t)}</b></td>
      <td><div style="display:flex;align-items:center;gap:8px">${lim ? `<div class="rbar" style="flex:1;margin:0;min-width:60px"><span style="width:${Math.min(100, pct).toFixed(1)}%;background:${pct >= 100 ? '#f43f5e' : pct >= 80 ? '#fbbf24' : '#38bdf8'}"></span></div><span class="mono small">${pct.toFixed(0)}% of ${lim} GB</span>` : '<span class="muted small">none</span>'}
        ${isNow ? `<button type="button" class="linkbtn small" data-limit="${esc(r.ip)}" data-cur="${lim}">${lim ? 'Change' : 'Set'}</button>` : ''}</div></td></tr>`;
  }).join('') : '<tr><td colspan="5" class="empty">No data for this month.</td></tr>';
};
$('#monthBody').addEventListener('click', (e) => {
  const b = e.target.closest('[data-limit]'); if (!b) return;
  const cell = b.parentElement;
  cell.innerHTML = `<form class="limform" style="display:flex;gap:6px;align-items:center"><input type="number" min="0" step="1" value="${b.dataset.cur !== '0' ? b.dataset.cur : ''}" placeholder="GB" style="width:80px;min-height:30px" aria-label="Monthly limit in GB"> GB
    <button class="btn small" type="submit">Save</button><span class="muted small">0 or empty removes it</span></form>`;
  const f = cell.querySelector('form'); f.querySelector('input').focus();
  f.onsubmit = async (ev) => { ev.preventDefault(); try { await post('/api/limit', { ip: b.dataset.limit, gb: +f.querySelector('input').value || 0 }); } catch (err) { cell.insertAdjacentHTML('beforeend', `<div class="status err small">${esc(err.message)}</div>`); } };
});
