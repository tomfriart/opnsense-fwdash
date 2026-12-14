// OPNsense status, configuration changes (diff and compare), services and network health.
import { $, esc, num, ago, api, post } from './util.js';
import { S, R } from './state.js';
import { openDrawer, closeBtn, confirmBox } from './ui.js';

// --------------- OPNsense status and config changes ---------------
const CVE_ID = /^CVE-\d{4}-\d{4,}$/;
const extLink = (url, text, cls = '') => `<a${cls ? ` class="${cls}"` : ''} href="${esc(url)}" target="_blank" rel="noopener noreferrer">${text}</a>`;
const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;
// the panel is rebuilt on every update: a list the user opened or closed stays so
const opened = {};
const openAttr = (key, byDefault) => ((opened[key] ?? byDefault) ? ' open' : '');
$('#opnStatus').addEventListener('toggle', (e) => { const k = e.target.dataset?.keep; if (k) opened[k] = e.target.open; }, true);

// Known vulnerabilities (CVEs) in the installed packages, from OPNsense's
// security audit, which fwdash runs every 6 hours.
function auditRows() {
  const a = S.audit || {};
  if (!a.checked) return '<dt>Security</dt><dd class="muted small">Not checked yet: fwdash runs OPNsense\'s security audit every 6 hours</dd>';
  const when = `<dt>Last audit</dt><dd class="muted small" title="${esc(new Date(a.checked).toLocaleString([], { hourCycle: 'h23' }))}">${ago(a.checked)}</dd>`;
  const v = a.vulns || [];
  if (!v.length) return '<dt>Security</dt><dd><span class="tag grn">No known vulnerabilities</span></dd>' + when;
  const pkgs = [...new Set(v.map((x) => x.name))];
  const newer = pkgs.filter((n) => v.some((x) => x.name === n && x.fixedBy)).length;
  const sub = newer === pkgs.length ? (pkgs.length === 1 ? 'The pending update installs a newer version of it.' : 'The pending update installs a newer version of each.')
    : newer ? `The pending update installs a newer version of ${newer} of them.` : 'No newer version is available yet.';
  const body = pkgs.map((n) => {
    const list = v.filter((x) => x.name === n);
    const fix = list[0].fixedBy;
    return `<div class="vpkg"><div><span class="mono">${esc(n)} ${esc(list[0].version)}</span> ${fix ? `<span class="tag grn" title="the pending OPNsense update installs this version">update → ${esc(fix)}</span>` : '<span class="tag gry">no newer version yet</span>'}</div>
      ${list.map((x) => `<div class="vadv">${/^https:\/\//.test(x.url || '') ? extLink(x.url, esc(x.title)) : esc(x.title)}${(x.cves || []).length ? `<div class="vcves">${x.cves.map((c) => (CVE_ID.test(c) ? extLink('https://www.cve.org/CVERecord?id=' + c, c, 'mono') : `<span class="mono">${esc(c)}</span>`)).join('')}</div>` : ''}</div>`).join('')}</div>`;
  }).join('');
  return `<dt class="top">Security</dt><dd><span class="tag red">${plural(v.length, 'known vulnerability', 'known vulnerabilities')}</span><div class="muted small" style="margin-top:4px">In ${plural(pkgs.length, 'package', 'packages')}. ${sub}</div></dd>
    <dt class="top">Affected</dt><dd class="small"><details data-keep="vulns"${openAttr('vulns', pkgs.length <= 3)}><summary>${plural(pkgs.length, 'package', 'packages')} · ${plural(new Set(v.flatMap((x) => x.cves || [])).size, 'CVE', 'CVEs')}</summary>${body}</details></dd>` + when;
}

// Known vulnerabilities in fwdash itself: the Go version and modules it was
// built with and the packages of its image, checked at OSV.dev once a day.
function selfRows() {
  const a = S.selfAudit || {};
  const dt = '<dt class="top">fwdash itself</dt>';
  if (a.off) return dt + '<dd class="muted small">Not checked (SELF_VULN_CHECK=false)</dd>';
  if (!a.checked) return dt + `<dd class="muted small">${a.err ? 'Could not check yet: ' + esc(a.err) : 'Not checked yet: fwdash checks its own packages at OSV.dev once a day'}</dd>`;
  const what = `Go ${esc(a.go || '?')}, ${plural(a.modules || 0, 'module', 'modules')}${a.debian ? ', ' + plural(a.debian, 'image package', 'image packages') : ''}`;
  const other = a.skipped ? ` · ${plural(a.skipped, 'more advisory concerns', 'more advisories concern')} code fwdash does not contain or another system` : '';
  const foot = `<div class="muted small" style="margin-top:4px" title="${esc(new Date(a.checked).toLocaleString([], { hourCycle: 'h23' }))}">${what} · checked ${ago(a.checked)} at OSV.dev${other}</div>`
    + (a.err ? `<div class="muted small">The last check failed: ${esc(a.err)}</div>` : '');
  const v = a.vulns || [];
  if (!v.length) return dt + `<dd><span class="tag grn">No known vulnerabilities</span>${foot}</dd>`;
  const name = (p) => (p === 'stdlib' ? 'Go' : p);
  // one block per package: the newest fix of its advisories brings it up to date
  const pkgs = [...new Set(v.map((x) => x.pkg))];
  const body = pkgs.map((p) => {
    const list = v.filter((x) => x.pkg === p);
    const fixes = list.map((x) => x.fixed).filter(Boolean);
    const fix = fixes.length === list.length ? fixes.sort((a, b) => a.localeCompare(b, 'en', { numeric: true })).pop() : '';
    return `<div class="vpkg"><div><span class="mono">${esc(name(p))} ${esc(list[0].version)}</span> ${fix ? `<span class="tag grn">fixed in ${esc(fix)}</span>` : '<span class="tag gry">not all fixed yet</span>'}</div>
      ${list.map((x) => `<div class="vadv">${/^https:\/\//.test(x.url || '') ? extLink(x.url, esc(x.title)) : esc(x.title)} <span class="muted mono">${esc(x.id)}</span>${(x.cves || []).length ? `<div class="vcves">${x.cves.map((c) => (CVE_ID.test(c) ? extLink('https://www.cve.org/CVERecord?id=' + c, c, 'mono') : `<span class="mono">${esc(c)}</span>`)).join('')}</div>` : ''}</div>`).join('')}</div>`;
  }).join('');
  return dt + `<dd><span class="tag red">${plural(v.length, 'known vulnerability', 'known vulnerabilities')}</span>
    <div class="muted small" style="margin-top:4px">Update fwdash when a newer image is out (docker compose pull).</div>
    <details class="small" data-keep="selfvulns"${openAttr('selfvulns', v.length <= 3)}><summary>${plural(pkgs.length, 'package', 'packages')} · ${plural(v.length, 'advisory', 'advisories')}</summary>${body}</details>${foot}</dd>`;
}

R.opn = () => {
  const f = S.firmware || {};
  const upd = f.status === 'update' || f.status === 'upgrade';
  $('#opnStatus').innerHTML = f.version ? `<dl>
      <dt>Version</dt><dd class="mono">${esc(f.version)}</dd>
      <dt>Updates</dt><dd>${upd ? `<span class="tag yel">${esc(f.message)}</span>` : `<span class="tag grn">Up to date</span>`}</dd>
      ${f.needsReboot ? '<dt>Reboot</dt><dd><span class="tag red">Reboot needed</span></dd>' : ''}
      ${upd && (f.packages || []).length ? `<dt>Packages</dt><dd class="small"><details data-keep="pkgs"${openAttr('pkgs', f.packages.length <= 6)}><summary>${f.packages.length} package${f.packages.length > 1 ? 's' : ''}${f.updateReboots ? ' · <b style="color:#fbbf24">reboots</b>' : ''}</summary>
        ${f.packages.map((p) => `<div class="mono">${esc(p.name)} <span class="muted">${p.kind === 'upgrade' || p.kind === 'downgrade' ? esc(p.from) + ' → ' + esc(p.to) : p.kind === 'remove' ? esc(p.from) + ' (removed)' : esc(p.to) + ' (' + esc(p.kind) + ')'}</span></div>`).join('')}</details></dd>` : ''}
      ${f.major ? `<dt>Major upgrade</dt><dd><span class="tag yel">${esc(f.major)} available</span></dd>` : ''}
      <dt>Last check</dt><dd class="muted small">${esc(f.checked || '—')}</dd>
      ${auditRows()}${selfRows()}</dl>` : '<div class="empty">Waiting…</div>';
  const c = S.configs || [];
  $('#cfgList').innerHTML = c.length ? c.slice(0, 10).map((x) => `<div class="ev${x.id ? ' clickable' : ''}"${x.id ? ` data-cfg="${esc(x.id)}" tabindex="0"` : ''}><span class="mono muted" title="${esc(new Date(x.ts).toLocaleString([], { hourCycle: 'h23' }))}">${ago(x.ts)}</span><span title="${esc(x.desc)}">${esc(x.desc)}</span><span class="muted small">${esc((x.user || '').split('@')[0])}</span></div>`).join('')
    : '<div class="empty">No changes recorded.</div>';
};

$('#cfgList').addEventListener('click', (e) => { const el = e.target.closest('[data-cfg]'); if (el) openDiff(el.dataset.cfg); });
$('#cfgList').addEventListener('keydown', (e) => { const el = e.target.closest('[data-cfg]'); if (el && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); openDiff(el.dataset.cfg); } });
async function openDiff(id) {
  const c = (S.configs || []).find((x) => x.id === id) || {};
  openDrawer(`<div class="head"><div><div class="muted small">Configuration change · ${esc(c.ts ? new Date(c.ts).toLocaleString([], { hourCycle: 'h23' }) : '')}</div><h1 style="font-size:18px;overflow-wrap:anywhere">${esc(c.desc || id)}</h1><div class="muted small">by ${esc(c.user || '?')}</div></div>${closeBtn}</div><div class="muted" id="diffWait">Comparing with the previous version… this takes about 10 seconds.</div>`);
  let d;
  try { d = await api('/api/config/diff?id=' + encodeURIComponent(id)); } catch (err) { $('#drawerBody').insertAdjacentHTML('beforeend', `<div class="status err">${esc(err.message)}</div>`); return; }
  const body = d.lines.length ? `<pre class="diff">${d.lines.filter((l) => !/^(---|\+\+\+) /.test(l)).map((l) => `<span class="${l[0] === '+' ? 'add' : l[0] === '-' ? 'del' : l.startsWith('@@') ? 'hunk' : ''}">${esc(l)}</span>`).join('\n')}</pre>
    <p class="muted small" style="margin:0">Green lines were added, red lines removed. Passwords, keys and certificates are hidden.</p>` : `<div class="empty">${esc(d.note || 'No differences.')}</div>`;
  $('#diffWait')?.remove();
  $('#drawerBody').insertAdjacentHTML('beforeend', body);
}

// --------------- compare stored configuration versions ---------------
const cmpWhen = (ts) => new Date(ts).toLocaleString([], { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', hourCycle: 'h23', minute: '2-digit' });
let cmpSeq = 0;
async function openCompare() {
  openDrawer(`<div class="head"><div><div class="muted small">OPNsense configuration</div><h1 style="font-size:18px">Compare versions</h1></div>${closeBtn}</div><div id="cmpBody" class="muted">Loading…</div>`);
  let snaps;
  try { snaps = await api('/api/config/snapshots'); } catch (e) { snaps = e; }
  const body = $('#cmpBody');
  if (!body) return; // the drawer shows something else by now
  if (snaps instanceof Error) { body.innerHTML = `<div class="status err">${esc(snaps.message)}</div>`; return; }
  if (snaps.length < 2) {
    body.innerHTML = `<div class="empty">fwdash keeps a copy each time the configuration changes. ${snaps.length ? 'There is one copy so far' : 'There are no copies yet'}, and comparing needs two.</div>`;
    return;
  }
  const opt = (s) => `<option value="${s.ts}">${esc(cmpWhen(s.ts))}${s.user ? ' · ' + esc(s.user.split('@')[0]) : ''}${s.desc ? ' · ' + esc(s.desc) : ''}</option>`;
  const opts = snaps.map(opt).join('');
  body.outerHTML = `<div class="cmpctl"><label class="small muted">From<select id="cmpFrom">${opts}</select></label><label class="small muted">To<select id="cmpTo">${opts}</select></label></div>
    <div id="cmpOut"></div>
    <p class="muted small" style="margin:0;line-height:1.5">fwdash keeps a copy each time the configuration changes, for up to 400 days. Passwords, keys and certificates are not stored; a changed one shows as “(secret) changed”.</p>`;
  const dayAgo = snaps.find((s) => s.ts <= snaps[0].ts - 864e5) || snaps[snaps.length - 1];
  $('#cmpFrom').value = String(dayAgo.ts === snaps[0].ts ? snaps[1].ts : dayAgo.ts);
  $('#cmpTo').value = String(snaps[0].ts);
  $('#cmpFrom').onchange = $('#cmpTo').onchange = runCompare;
  runCompare();
}
function cmpRow(c) {
  const sign = c.kind === 'add' ? '+' : c.kind === 'del' ? '−' : '~';
  const what = `${c.item ? '<b>' + esc(c.item) + '</b>' : ''}${c.item && c.field ? ' · ' : ''}${esc(c.field || '')}`;
  let tail = '';
  if (c.kind === 'add') tail = ' <span class="muted">added</span>';
  else if (c.kind === 'del') tail = ' <span class="muted">removed</span>';
  else if (!c.old && !c.new) tail = ' <span class="muted">changed</span>';
  const vals = c.kind === 'mod' && (c.old || c.new) ? `<div class="mono small"><span class="o">${esc(c.old || '(empty)')}</span> → <span class="n">${esc(c.new || '(empty)')}</span></div>` : '';
  return `<div class="cmprow ${esc(c.kind)}"><span class="k">${sign}</span><div style="min-width:0;overflow-wrap:anywhere">${what}${tail}${vals}</div></div>`;
}
async function runCompare() {
  const seq = ++cmpSeq;
  let from = +$('#cmpFrom').value, to = +$('#cmpTo').value;
  if (from > to) [from, to] = [to, from];
  const out = $('#cmpOut');
  if (from === to) { out.innerHTML = '<div class="empty">Pick two different versions.</div>'; return; }
  out.innerHTML = '<div class="muted small">Comparing…</div>';
  let d;
  try { d = await api(`/api/config/compare?from=${from}&to=${to}`); } catch (e) { d = e; }
  if (seq !== cmpSeq || !out.isConnected) return; // a newer choice was made, or the drawer changed
  if (d instanceof Error) { out.innerHTML = `<div class="status err">${esc(d.message)}</div>`; return; }
  if (!d.changes.length) { out.innerHTML = '<div class="empty">No differences.</div>'; return; }
  const groups = new Map();
  for (const c of d.changes) { if (!groups.has(c.section)) groups.set(c.section, { imp: c.important, list: [] }); groups.get(c.section).list.push(c); }
  out.innerHTML = `<div class="muted small">${num(d.total)} change${d.total > 1 ? 's' : ''} between ${esc(cmpWhen(from))} and ${esc(cmpWhen(to))}${d.total > d.changes.length ? ` · first ${num(d.changes.length)} shown` : ''}</div>`
    + [...groups].map(([sec, g]) => `<div class="cmpsec"><h2>${esc(sec)} <span class="muted small" style="font-weight:400">${g.list.length}</span>${g.imp ? ' <span class="tag red">watched</span>' : ''}</h2>
      ${g.list.slice(0, 200).map(cmpRow).join('')}${g.list.length > 200 ? `<div class="muted small">… ${g.list.length - 200} more</div>` : ''}</div>`).join('');
}
$('#cfgCompare').addEventListener('click', openCompare);

// --------------- 10. services ---------------
R.services = () => {
  const sv = S.more.services || [];
  const down = sv.filter((s) => !s.running);
  $('#svcSum').innerHTML = sv.length ? (down.length ? `<span class="tag red">${down.length} stopped</span>` : '<span class="tag grn">all running</span>') : '';
  $('#services').innerHTML = sv.length ? sv.map((s) => `<div class="svc"><span class="dot" style="background:${s.running ? '#2dd4bf' : '#f43f5e'}"></span>
      <div style="min-width:0;flex:1"><div style="font-size:13px">${esc(s.desc || s.name)}</div><div class="mono small muted">${esc(s.id)}</div></div>
      ${s.locked ? '<span class="muted small" title="OPNsense manages this service itself">system</span>' : `<button type="button" class="btn small" data-svc="${esc(s.name)}" data-id="${esc(s.id)}" data-act="${s.running ? 'restart' : 'start'}">${s.running ? 'Restart' : 'Start'}</button>`}</div>`).join('')
    : '<div class="empty">Loading…</div>';
};
$('#services').addEventListener('click', async (e) => {
  const b = e.target.closest('[data-svc]'); if (!b) return;
  const card = b.closest('.svc');
  const ok = await confirmBox(card, `${b.dataset.act === 'restart' ? 'Restart' : 'Start'} ${b.dataset.svc}?`, 'This runs on OPNsense right away. A restart briefly interrupts the service (for example DNS for a few seconds when restarting Unbound).', b.dataset.act === 'restart' ? 'Restart' : 'Start', false);
  if (!ok) return;
  b.disabled = true; b.textContent = 'Working…';
  try { await post('/api/service', { name: b.dataset.svc, id: b.dataset.id, action: b.dataset.act }); b.textContent = 'Done'; }
  catch (err) { b.disabled = false; b.textContent = 'Failed'; card.insertAdjacentHTML('beforeend', `<div class="status err small">${esc(err.message)}</div>`); }
});

// --------------- 11. network health (in the OPNsense card) ---------------
R.net = () => {
  const m = S.more;
  const pools = (m.pools || []).map((p) => { const pct = p.size ? p.used / p.size * 100 : 0; return `<div class="pool"><span>${esc(p.name)}</span><div class="rbar"><span style="width:${pct.toFixed(1)}%;background:${pct >= 90 ? '#f43f5e' : pct >= 75 ? '#fbbf24' : '#38bdf8'}"></span></div><span class="mono small">${p.used}/${p.size}</span></div>`; }).join('');
  const ifs = (m.ifHealth || []).map((i) => {
    const bad = i.dInErrors + i.dOutErrors > 0;
    return `<div class="ifrow"><span>${esc(i.name)} <span class="mono small muted">${esc(i.device)}</span></span><span class="mono small" title="Since boot: ${num(i.inErrors)} in / ${num(i.outErrors)} out errors, ${num(i.drops)} drops">${bad ? `<b style="color:#fb7185">${num(i.dInErrors + i.dOutErrors)} err</b>` : '0 err'} · ${num(i.dDrops)} drops <span class="muted">/ ${i.span >= 3500 ? 'h' : Math.max(1, Math.round(i.span / 60)) + ' min'}</span></span></div>`;
  }).join('');
  const temps = (m.temps || []).map((t) => `<span class="chip" style="cursor:default">${esc(t.name)} · <b class="mono">${t.c.toFixed(1)} °C</b></span>`).join('');
  $('#netHealth').innerHTML = (pools ? `<h2 style="font-size:13px;margin:6px 0">DHCP pools</h2>${pools}` : '') +
    (ifs ? `<h2 style="font-size:13px;margin:12px 0 6px">Interfaces · errors and drops, last hour</h2>${ifs}` : '') +
    (temps ? `<h2 style="font-size:13px;margin:12px 0 6px">Temperature</h2><div class="chips">${temps}</div>` : '');
};

