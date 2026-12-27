// The page in front of fwdash: sign in, or choose the password the first time.
// It stands alone, as nothing else is sent before you are signed in.
const $ = (id) => document.getElementById(id), form = $('signin'), go = $('go');
let first = false;

const say = (text) => { $('why').textContent = text; $('why').className = text ? 'msg bad' : 'msg'; };
async function look() {
  const r = await fetch('/api/auth/state', { cache: 'no-store' });
  if (!r.ok) throw new Error();
  first = !(await r.json()).set;
  $('first').hidden = $('more').hidden = !first;
  $('ask').textContent = first ? 'Password, at least 8 characters' : 'Password';
  $('p1').autocomplete = first ? 'new-password' : 'current-password';
  go.textContent = first ? 'Save and open fwdash' : 'Sign in';
  document.title = first ? 'Choose a password · fwdash' : 'Sign in · fwdash';
}
form.addEventListener('submit', async (e) => {
  e.preventDefault();
  if (go.disabled) return;
  const pw = $('p1').value, stay = $('stay').checked;
  const bad = first ? ([...pw].length < 8 ? 'Use at least 8 characters' : pw !== $('p2').value ? 'The two are not the same' : '') : pw ? '' : 'Type your password';
  say(bad);
  if (bad) { (first && [...pw].length >= 8 ? $('p2') : $('p1')).focus(); return; }
  go.disabled = true; go.classList.add('busy');
  try {
    const r = await fetch(first ? '/api/auth/setup' : '/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(first ? { new: pw, stay } : { password: pw, stay }) });
    if (r.ok) { location.reload(); return; }
    say((await r.json().catch(() => ({}))).error || 'fwdash answered ' + r.status);
    if (r.status === 409) await look();
    $('p1').select();
  } catch { say('fwdash does not answer. Try again in a moment.'); }
  go.disabled = false; go.classList.remove('busy');
});
look().catch(() => say('fwdash does not answer. Reload this page.')).finally(() => { form.hidden = false; $('p1').focus(); });
