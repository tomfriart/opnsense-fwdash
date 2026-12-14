// The details drawer for an IP address. Devices on the local network open the device drawer instead.
import { $, esc, num, hms, ago, api, post, PORTS } from './util.js';
import { S, NAME, mark, nameOf, isPriv } from './state.js';
import { openDrawer, closeDrawer, closeBtn } from './ui.js';
import { openDevice } from './devices.js';

export function openIP(ip) {
  if (!isPriv(ip) || (S.fwIPs || []).includes(ip)) return openAddress(ip);
  return openDevice(ip);
}
async function openAddress(ip) {
  openDrawer(`<div class="head"><div><div class="muted small">IP details</div><h1 class="mono" style="font-size:22px;font-weight:500">${esc(ip)}</h1></div>${closeBtn}</div><div class="muted">Loading…</div>`);
  let d;
  try { d = await api('/api/ip?ip=' + encodeURIComponent(ip)); } catch (err) {
    $('#drawerBody').insertAdjacentHTML('beforeend', `<div class="status err">${esc(err.message)}</div>`); return;
  }
  renderIP(d);
}
function renderIP(d, msg) {
  const g = d.geo || {};
  const priv = g.private;
  const maxH = Math.max(1, ...(d.hourly || [0]));
  const tags = [
    d.blocklisted ? '<span class="tag red">On fwdash_blocklist</span>' : '',
    !priv && d.geoBlocked ? `<span class="tag red">Blocked by GeoIP rule</span>` : '',
    d.viaProxy ? `<span class="tag gry">Comes in via ${esc(d.viaProxy)}</span>` : '',
    d.threats24h ? `<span class="tag yel">${num(d.threats24h)} threat alert${d.threats24h > 1 ? 's' : ''} · 24 h</span>` : '',
    `<span class="tag gry">${priv ? 'Local network' : 'External'}</span>`,
  ].join('');
  openDrawer(`
    <div class="head"><div><div class="muted small">IP details</div><h1 class="mono" style="font-size:22px;font-weight:500">${esc(d.ip)}</h1></div>${closeBtn}</div>
    <div class="tags">${tags}</div>
    <dl>
      ${priv ? `<dt>Device name</dt><dd><form id="nameForm" style="display:flex;gap:6px"><input type="text" id="nameIn" value="${esc(nameOf(d.ip))}" placeholder="e.g. Living room TV" maxlength="64" aria-label="Device name"><button class="btn" type="submit">Save</button></form></dd>` : ''}
      <dt>Country</dt><dd>${priv ? 'Local network' : esc((NAME[g.cc] || '?') + ' (' + (g.cc || '?') + ')')}</dd>
      <dt>Reverse DNS</dt><dd class="mono">${esc(d.rdns || 'no PTR record')}</dd>
      ${priv ? '' : `<dt>Network owner</dt><dd>${esc(g.org || '?')}${g.asn ? ' · AS' + g.asn : ''}</dd>`}
      <dt>First seen</dt><dd>${d.firstSeen ? ago(d.firstSeen) + ' <span class="muted small">(' + new Date(d.firstSeen).toLocaleString([], { hourCycle: 'h23' }) + ')</span>' : 'not in history'}</dd>
      <dt>Last seen</dt><dd>${d.lastSeen ? ago(d.lastSeen) : '—'}</dd>
    </dl>
    <div class="mini"><div><span class="muted small">Blocks · 24 h</span><b style="color:#fb7185">${num(d.blocks24h)}</b></div>
      <div><span class="muted small">Passes · 24 h</span><b>${num(d.passes24h)}</b></div>
      <div><span class="muted small">Threats · 24 h</span><b style="color:#fbbf24">${num(d.threats24h)}</b></div></div>
    <div><h2 style="margin-bottom:8px;font-size:14px">Blocks per hour from this IP · last 24 h</h2>
      <div class="hbars">${(d.hourly || []).map((n) => `<span style="height:${(n / maxH * 100).toFixed(0)}%" title="${n}"></span>`).join('')}</div>
      <div class="xax mono muted small" style="display:flex;justify-content:space-between;margin-top:4px"><span>−24 h</span><span>−12 h</span><span>now</span></div></div>
    ${d.ports?.length ? `<div><h2 style="margin-bottom:8px;font-size:14px">Ports it tried</h2><div class="chips">${d.ports.map((p) => `<span class="chip mono" style="cursor:default">${esc(p.label)}${PORTS[p.label] ? ' ' + PORTS[p.label] : ''} · ${num(p.n)}</span>`).join('')}</div></div>` : ''}
    <div><h2 style="margin-bottom:4px;font-size:14px">Recent events</h2>
      ${(d.events || []).length ? d.events.map((e) => `<div class="ev"><span class="mono muted">${hms(e.ts)}</span><span class="k ${esc(e.kind)}">${esc(e.kind)}</span><span>${esc(e.text)}</span></div>`).join('') : '<div class="empty">Nothing in the stored history.</div>'}</div>
    <div class="actions">
      ${priv ? '' : `<button type="button" class="btn danger" id="blockBtn">${d.blocklisted ? 'Remove from blocklist' : 'Block this IP'}</button>`}
      <button type="button" class="btn" id="filterBtn">Filter log to this IP</button>
      <button type="button" class="btn" id="copyBtn">Copy IP</button>
    </div>
    ${d.viaProxy && !priv ? `<p class="muted small" style="margin:0;line-height:1.5">This sender reaches the firewall through ${esc(d.viaProxy)}, so its traffic arrives from the proxy's address and a block here won't stop it. Block it on the proxy instead.</p>` : ''}
    ${d.blocklistError && !priv ? `<div class="status err">Blocklist unavailable: ${esc(d.blocklistError)}</div>` : ''}
    <div id="ipMsg">${msg || ''}</div>`);
  $('#filterBtn').onclick = () => { S.search = d.ip; $('#search').value = d.ip; mark('log'); closeDrawer(); document.querySelector('.log').scrollIntoView({ behavior: 'smooth', block: 'center' }); };
  $('#copyBtn').onclick = () => navigator.clipboard?.writeText(d.ip).then(() => { $('#ipMsg').innerHTML = '<div class="status ok">Copied.</div>'; });
  const nf = $('#nameForm');
  if (nf) nf.onsubmit = async (e) => {
    e.preventDefault();
    try { await post('/api/name', { ip: d.ip, name: $('#nameIn').value }); $('#ipMsg').innerHTML = '<div class="status ok">Name saved.</div>'; }
    catch (err) { $('#ipMsg').innerHTML = `<div class="status err">${esc(err.message)}</div>`; }
  };
  const bb = $('#blockBtn');
  if (bb) bb.onclick = () => {
    const remove = d.blocklisted;
    const setup = !remove && d.blocklistMissing;
    const box = document.createElement('div');
    box.className = 'confirm';
    box.innerHTML = `<div role="alertdialog" aria-label="Confirm"><h2 style="font-size:16px">${remove ? 'Unblock' : 'Block'} ${esc(d.ip)}?</h2>
      <p class="small" style="margin:0;color:var(--soft);line-height:1.5">${remove ? 'This removes the IP from the alias <span class="mono">fwdash_blocklist</span> on OPNsense and applies the change.' : setup ? 'This is the first block: fwdash creates the alias <span class="mono">fwdash_blocklist</span> with this IP and a rule at the top of WAN that blocks traffic from the addresses in it, then applies both. Later blocks only change the alias. You can undo it here or in OPNsense.' : 'This adds the IP to the alias <span class="mono">fwdash_blocklist</span> on OPNsense and applies it. Your rule that uses this alias then drops its traffic. You can undo it here or in OPNsense.'}</p>
      <div class="actions" style="justify-content:flex-end"><button type="button" class="btn" data-x>Cancel</button><button type="button" class="btn danger" data-ok>${remove ? 'Unblock' : setup ? 'Create and block' : 'Block IP'}</button></div></div>`;
    $('#drawerBody').appendChild(box);
    box.querySelector('[data-ok]').focus();
    box.querySelector('[data-x]').onclick = () => box.remove();
    box.querySelector('[data-ok]').onclick = async () => {
      box.querySelectorAll('button').forEach((b) => { b.disabled = true; });
      try {
        await post('/api/block', { ip: d.ip, remove, setup });
        d.blocklisted = !remove;
        d.blocklistMissing = false;
        renderIP(d, `<div class="status ok">${remove ? 'Removed from' : setup ? 'Created the alias and WAN rule; added to' : 'Added to'} alias <span class="mono">fwdash_blocklist</span> and applied on OPNsense.</div>`);
      } catch (err) {
        box.remove();
        $('#ipMsg').innerHTML = `<div class="status err">${esc(err.message)}</div>`;
      }
    };
  };
}
