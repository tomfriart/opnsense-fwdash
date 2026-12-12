// The report builder behind the header's Export button: pick panels, a time
// range and a format (HTML, CSV, plain text). Raw per-minute CSVs stay
// available under "Raw data".
import { $, esc, api } from './util.js';
import { S, live } from './state.js';
import { openDrawer, closeBtn } from './ui.js';

const PICK_KEY = 'fwdash.reportPanels';
const RANGES = [['15m', 'Last 15 minutes'], ['1h', 'Last hour'], ['24h', 'Last 24 hours'], ['7d', 'Last 7 days'], ['30d', 'Last 30 days'], ['1y', 'Last year'], ['month', 'This month'], ['lastmonth', 'Last month'], ['custom', 'Custom…']];
const toLocal = (ms) => new Date(ms - new Date(ms).getTimezoneOffset() * 6e4).toISOString().slice(0, 16);
const go = (url) => { const a = document.createElement('a'); a.href = url; a.download = ''; document.body.appendChild(a); a.click(); a.remove(); };

$('#exportBtn').addEventListener('click', openReport);
async function openReport() {
  openDrawer(`<div class="head"><h1>Export a report</h1>${closeBtn}</div><div class="muted">Loading…</div>`);
  let panels;
  try { panels = await api('/api/panels'); } catch (err) { $('#drawerBody').insertAdjacentHTML('beforeend', `<div class="status err">${esc(err.message)}</div>`); return; }
  let picked;
  try { picked = JSON.parse(localStorage.getItem(PICK_KEY)); } catch (e) { picked = null; }
  if (!Array.isArray(picked)) picked = panels.map((p) => p.id);
  const r = live() ? '24h' : S.range;
  const now = Date.now();
  const filt = [S.act !== 'all' ? (S.act === 'block' ? 'blocked only' : 'passed only') : '', S.iface ? 'interface ' + S.iface : '', S.search ? '“' + S.search + '”' : ''].filter(Boolean).join(', ');
  openDrawer(`<div class="head"><h1>Export a report</h1>${closeBtn}</div>
    <form id="rpForm" class="form">
      <fieldset class="radios"><legend>Format</legend>
        <label><input type="radio" name="format" value="html" checked> HTML <span class="muted small">a page with charts and tables; open it in a browser or print it to PDF</span></label>
        <label><input type="radio" name="format" value="csv"> CSV <span class="muted small">for spreadsheets; a .zip with one file per table</span></label>
        <label><input type="radio" name="format" value="txt"> Plain text <span class="muted small">aligned columns</span></label>
      </fieldset>
      <fieldset class="radios"><legend>Period</legend>
        <select name="range" id="rpRange" aria-label="Period">${RANGES.map(([k, l]) => `<option value="${k}"${k === r ? ' selected' : ''}>${l}</option>`).join('')}</select>
        <div id="rpCustom" class="mcustom" hidden><label class="small muted">From <input type="datetime-local" name="from" value="${toLocal(now - 864e5)}"></label><label class="small muted">To <input type="datetime-local" name="to" value="${toLocal(now)}"></label></div>
        <span class="muted small">Panels marked “now” show the current state whatever the period.</span>
      </fieldset>
      <fieldset class="radios"><legend>Panels <button type="button" class="linkbtn small" id="rpAll">all</button> <button type="button" class="linkbtn small" id="rpNone">none</button></legend>
        <div class="rpgrid">${panels.map((p) => `<label><input type="checkbox" name="p" value="${esc(p.id)}"${picked.includes(p.id) ? ' checked' : ''}> ${esc(p.title)}${p.ranged ? '' : ' <span class="muted small">now</span>'}</label>`).join('')}</div>
      </fieldset>
      <div class="actions"><button type="submit" class="btn" style="background:#0369a1;border-color:#0369a1">Download report</button></div>
      <div id="rpMsg"></div>
      <p class="muted small" style="margin:0;line-height:1.5">Each panel also has its own export in its full view (the ⤢ button). Times are the fwdash server’s local time. Big ranges can take a few seconds.</p>
    </form>
    <details class="rpraw"><summary>Raw data, per minute (CSV)</summary>
      <form id="xForm" class="form">
        <fieldset class="radios"><legend>What</legend>
          <label><input type="radio" name="kind" value="fw" checked> Firewall log${filt ? ` <span class="muted small">(uses the log filter: ${esc(filt)})</span>` : ''}</label>
          <label><input type="radio" name="kind" value="alerts"> Suricata alerts</label>
          <label><input type="radio" name="kind" value="clients"> Data use per device, per minute</label>
          <label><input type="radio" name="kind" value="peers"> Device → destination, per minute</label>
          <label><input type="radio" name="kind" value="traffic"> Interface traffic, per minute</label>
        </fieldset>
        <fieldset class="radios"><legend>Period</legend>
          ${['1h', '24h', '7d'].map((x) => `<label><input type="radio" name="range" value="${x}"${x === (['1h', '24h', '7d'].includes(r) ? r : '7d') ? ' checked' : ''}> ${{ '1h': 'Last hour', '24h': 'Last 24 hours', '7d': 'Last 7 days' }[x]}</label>`).join('')}
        </fieldset>
        <div class="actions"><button type="submit" class="btn">Download CSV</button></div>
      </form>
    </details>`);
  const form = $('#rpForm');
  const sync = () => { $('#rpCustom').hidden = $('#rpRange').value !== 'custom'; };
  $('#rpRange').onchange = sync; sync();
  $('#rpAll').onclick = () => form.querySelectorAll('[name=p]').forEach((c) => { c.checked = true; });
  $('#rpNone').onclick = () => form.querySelectorAll('[name=p]').forEach((c) => { c.checked = false; });
  form.onsubmit = (e) => {
    e.preventDefault();
    const fd = new FormData(form);
    const ids = fd.getAll('p');
    const msg = $('#rpMsg');
    if (!ids.length) { msg.innerHTML = '<div class="status err">Pick at least one panel.</div>'; return; }
    const p = new URLSearchParams({ format: fd.get('format'), range: fd.get('range'), panels: ids.length === panels.length ? 'all' : ids.join(',') });
    if (fd.get('range') === 'custom') {
      const from = new Date(fd.get('from')).getTime(), to = new Date(fd.get('to')).getTime();
      if (!(from < to)) { msg.innerHTML = '<div class="status err">The start must be before the end.</div>'; return; }
      p.set('from', from); p.set('to', to);
    }
    localStorage.setItem(PICK_KEY, JSON.stringify(ids));
    msg.innerHTML = '<div class="status ok">Making the report… your browser downloads it when it is ready.</div>';
    go('/api/report?' + p);
  };
  $('#xForm').onsubmit = (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const p = new URLSearchParams({ kind: fd.get('kind'), range: fd.get('range') });
    if (fd.get('kind') === 'fw') { if (S.act !== 'all') p.set('action', S.act); if (S.iface) p.set('iface', S.iface); if (S.search) p.set('q', S.search); }
    go('/api/export?' + p);
  };
}
