// The panel's web interface. No dependencies; all text is inserted as text, never as HTML.
import { icon } from './icons.js';
import { screen } from './vm.js';
import { bucketsPage } from './bucket.js';
import { inventory } from './inventory.js';
import { databasePage } from './database.js';
import { aiPage } from './ai.js';
export { h, place, api, button, field, selector, makeForm, dialog, cancel, confirmDialog, notice, table, header, can, sim, power, ram, gb, when_text, range_text, go, addServer, prepareServer, removeServer, askRoot, me, currentView };
function currentView() { return view_id; }
const $app = document.getElementById('app');
let me = {}, view_id = 0, app_name = '';

function h(t, a = {}, ...children) {
  const [tag, ...cl] = t.split('.');
  const e = document.createElement(tag || 'div');
  if (cl.length) e.className = cl.join(' ');
  for (const [k, v] of Object.entries(a || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else if (k in e && k !== 'list' && k !== 'form') e[k] = v;
    else e.setAttribute(k, v === true ? '' : v);
  }
  e.append(...children.flat(9).filter(x => x != null && x !== false));
  return e;
}
const place = (n, ...x) => n.replaceChildren(...x.flat(9).filter(y => y != null && y !== false));

function notice(text, bad) {
  const d = h(bad ? '.bad' : 'div', {}, text);
  document.getElementById('warnings').append(d);
  setTimeout(() => d.remove(), bad ? 9000 : 4500);
}

// ---------- API ----------
async function api(path, data, method, polling, again = 3) {
  // reading can be repeated without harm: behind a balancer, another copy answers when one falls
  const repeat = async () => { await new Promise(ok => setTimeout(ok, 1500)); return api(path, data, method, polling, again - 1); };
  const r = await fetch('/api/' + path, {
    method: method || (data === undefined ? 'GET' : 'POST'),
    headers: { 'X-Panel': '1', ...(polling ? { 'X-Panel-Polling': '1' } : {}), ...(data === undefined ? {} : { 'Content-Type': 'application/json' }) },
    body: data === undefined ? undefined : JSON.stringify(data),
  }).catch(() => { if (data === undefined && !method && again) return null; throw Error('The panel does not respond. Is the window where you started it still open?'); });
  if (!r || (data === undefined && !method && again && [502, 503, 504].includes(r.status) && location.hostname !== 'localhost')) return repeat();
  const j = await r.json().catch(() => ({}));
  if (r.ok) return j;
  if (j.code === 'step_up') { await step_up(); return api(path, data, method); }
  if (j.code === 'session' && me.stage === 'complete') { me = {}; notice('The session has expired. Sign in again.', true); start_up(); }
  throw Object.assign(Error(j.error || `Error ${r.status}`), { state: r.status, field: j.field, code: j.code, fingerprint: j.fingerprint });
}
/** Button that locks while it works and shows the error. */
function button(text, kind, f, extra = {}) {
  const b = h('button.button' + (kind ? '.' + kind : ''), { type: 'button', ...extra }, text);
  b.addEventListener('click', async ev => {
    ev.preventDefault(); b.disabled = true;
    try { await f(b); } catch (e) { if (e.message !== 'cancelled') notice(e.message, true); }
    b.disabled = false;
  });
  return b;
}
/** Marks the field the server has rejected. */
function mark(f, name) {
  const x = name && f.elements[name]; if (!x) return;
  x.setAttribute('aria-invalid', 'true'); x.focus();
  x.addEventListener('input', () => x.removeAttribute('aria-invalid'), { once: true });
}
function makeForm(fields, text, send, ...more) {
  const err = h('.note.bad', { hidden: true, role: 'alert' });
  const b = h('button.button.p', { type: 'submit' }, text);
  const f = h('form.stack', {}, fields, err, h('.row', {}, b, more));
  f.addEventListener('submit', async ev => {
    ev.preventDefault(); b.disabled = true; err.hidden = true;
    const d = {};
    for (const x of f.elements) if (x.name) d[x.name] = x.type === 'checkbox' ? x.checked : x.value;
    try { await send(d, f); } catch (e) { if (e.message !== 'cancelled') { err.textContent = e.message; err.hidden = false; mark(f, e.field); } }
    b.disabled = false;
  });
  return f;
}
const field = (label_text, name, a = {}, help) => h('label.field', {}, label_text, h('input', { name, ...a }), help && h('small', {}, help));
const selector = (label_text, name, ops, value, help, a = {}) => h('label.field', {}, label_text,
  h('select', { name, ...a }, ops.map(([v, t]) => h('option', { value: v, selected: String(v) === String(value) }, t))), help && h('small', {}, help));

function dialog(title, ...c) {
  const d = h('dialog', { 'aria-label': title });
  d.append(h('.stack', {}, h('h2', {}, title), c), h('button.icon-button', { type: 'button', 'aria-label': 'Close', title: 'Close', onclick: () => d.close() }, icon('close')));
  document.body.append(d);
  d.addEventListener('close', () => d.remove());
  d.showModal();
  return d;
}
const cancel = d => h('button.button', { type: 'button', onclick: ev => ev.target.closest('dialog').close() }, d || 'Cancel');
/** Asks and waits: resolves true if accepted. */
const confirmDialog = (title, text, yes, danger) => new Promise(ok => {
  let r = false;
  const d = dialog(title, h('p', {}, text), h('.row', {},
    h('button.button' + (danger ? '.danger' : '.p'), { type: 'button', onclick: () => { r = true; d.close(); } }, yes), cancel()));
  d.addEventListener('close', () => ok(r));
});

// ---------- fingerprint (WebAuthn) ----------
const aB = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
const toB = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const byIP = /^[\d.]+$|^\[/.test(location.hostname);      // passkeys belong to a name: browsers do not accept them for an IP address
const hasPasskey = () => !!(window.PublicKeyCredential && window.isSecureContext && !byIP);
function translate(e) {
  if (e.name === 'NotAllowedError') return Error('It was cancelled or timed out. Try again.');
  if (e.name === 'InvalidStateError') return Error('This device is already registered in your account.');
  return e;
}
async function usePasskey() {
  const o = await api('second_factor/options', {});
  o.challenge = aB(o.challenge);
  o.allowCredentials = (o.allowCredentials || []).map(c => ({ ...c, id: aB(c.id) }));
  const c = await navigator.credentials.get({ publicKey: o }).catch(e => { throw translate(e); });
  return { id: c.id, rawId: toB(c.rawId), type: c.type, clientExtensionResults: {}, response: {
    clientDataJSON: toB(c.response.clientDataJSON), authenticatorData: toB(c.response.authenticatorData),
    signature: toB(c.response.signature), userHandle: c.response.userHandle ? toB(c.response.userHandle) : null } };
}
async function enrollPasskey(name) {
  const o = await api('security/passkey/options', {});
  o.challenge = aB(o.challenge); o.user.id = aB(o.user.id);
  o.excludeCredentials = (o.excludeCredentials || []).map(c => ({ ...c, id: aB(c.id) }));
  const c = await navigator.credentials.create({ publicKey: o }).catch(e => { throw translate(e); });
  return api('security/passkey', { name, cred: { id: c.id, rawId: toB(c.rawId), type: c.type, clientExtensionResults: {},
    response: { clientDataJSON: toB(c.response.clientDataJSON), attestationObject: toB(c.response.attestationObject) } } });
}
const codeField = () => field('6-digit code', 'code', { inputMode: 'numeric', autocomplete: 'one-time-code', maxLength: 7, required: true, className: 'code' });

let steppingUp = null;
function step_up() {
  return steppingUp ||= new Promise((ok, no) => {
    let done = false;
    const finish = async d => { await api('step_up', d); done = true; dlg.close(); };
    const f = me.factors;
    const dlg = dialog('Confirm it is you',
      h('p.muted', {}, 'This action is sensitive. The confirmation lasts 10 minutes.'),
      f.passkeys > 0 && hasPasskey() && button('Use fingerprint or passkey', 'p', async () => finish({ cred: await usePasskey() })),
      f.passkeys > 0 && f.totp && h('.o', {}, 'or'),
      f.totp && makeForm([codeField()], 'Confirm', finish),
      h('.row', {}, cancel()));
    dlg.addEventListener('close', () => { steppingUp = null; done ? ok() : no(Error('cancelled')); });
  });
}

// ---------- sign-in ----------
const brand = () => h('.brand', {}, h('img', { src: '/static/icon.svg', alt: '' }), h('span', {}, h('b', {}, app_name), h('small', {}, 'One panel for everything')));
function themeButton() {
  const dark = () => document.documentElement.dataset.theme !== 'light';
  const b = h('button.icon-button', { type: 'button' }), render = () => { const t = dark() ? 'Light theme' : 'Dark theme'; b.title = t; b.setAttribute('aria-label', t); place(b, icon(dark() ? 'light' : 'dark')); };
  b.addEventListener('click', () => { const t = dark() ? 'light' : 'dark'; document.documentElement.dataset.theme = t; try { localStorage.setItem('theme', t); } catch { /* storage blocked */ } render(); });
  render(); return b;
}
const FEATURES = [['migrate', 'Running VMs on the move', 'With the shortest pause and the expected downtime up front.'], ['ha', 'High availability', 'If a server falls, its VMs start on another one.'],
  ['network', 'Networks and storage', 'Switches, LUNs, NFS and S3 buckets from one place.'], ['shield', 'Every change under control', 'Second factor, exact steps in advance and activity log.']];
function authScreen(title, ...c) {
  place($app, h('.authScreen', {}, h('.corner', {}, themeButton()),
    h('section.hero', {}, h('h2', {}, 'All your hypervisors.', h('em', {}, 'One panel.')), h('p', {}, 'Manage your virtual machines, servers, networks and storage without jumping from one console to another.'),
      h('.features', {}, FEATURES.map(([i, t, d]) => h('.feature', {}, icon(i), h('span', {}, h('b', {}, t), d))))),
    h('main.gate', {}, h('.sheet', {}, brand(), h('h1', {}, title), c))));
  $app.querySelector('input')?.focus();
}
function initialScreen() {
  const m = location.hash.match(/^#setup=(.+)$/);
  authScreen('Create your administrator account', h('p.muted', {}, 'It is a local account. It works even if the LDAP directory is not configured or does not respond.'),
    makeForm([!m && field('Setup code', 'initial', { required: true, autocomplete: 'off', spellcheck: false, placeholder: 'xxxxx-xxxxx-xxxxx-xxxxx' }, me.container ? 'It proves that the server is yours. On the server: docker logs allvisor. With Compose, in its folder: docker compose logs allvisor' : 'It is shown in the window where you started the panel.'),
      field('User', 'name', { required: true, autocomplete: 'username' }),
      field('Password', 'password', { type: 'password', required: true, minLength: 12, autocomplete: 'new-password' }, 'At least 12 characters.'),
      field('Repeat the password', 'password2', { type: 'password', required: true, autocomplete: 'new-password' })], 'Create account',
    async d => {
      if (d.password !== d.password2) throw Error('The two passwords do not match.');
      await api('initial', { initial: m ? m[1] : d.initial.trim().toLowerCase(), name: d.name, password: d.password });
      history.replaceState(null, '', '/'); start_up();
    }));
}
function signInScreen() {
  authScreen('Sign in', makeForm([field('User', 'name', { required: true, autocomplete: 'username' }, 'Local or from your company directory.'),
    field('Password', 'password', { type: 'password', required: true, autocomplete: 'current-password' })], 'Continue',
  async d => { await api('enter', d); start_up(); }));
}
function secondFactorScreen() {
  const f = me.factors, finish = async d => { await api('second_factor', d); start_up(); };
  const rec = makeForm([field('Recovery code', 'recovery', { required: true, autocomplete: 'off' })], 'Sign in', finish); rec.hidden = true;
  authScreen('Second factor', h('p.muted', {}, `Hello, ${me.user}.`),
    f.passkeys > 0 && (hasPasskey() ? button('Use fingerprint or passkey', 'p', async () => finish({ cred: await usePasskey() }))
      : h('.note.cutoff', {}, 'This browser cannot use your fingerprint here. Use another factor.')),
    f.passkeys > 0 && f.totp && h('.o', {}, 'or'),
    f.totp && makeForm([codeField()], 'Sign in', finish),
    h('.row.ends', {}, h('button.link', { type: 'button', onclick: () => { rec.hidden = false; rec.querySelector('input').focus(); } }, 'I have lost my phone or device'),
      h('button.link', { type: 'button', onclick: sign_out }, 'Cancel')), rec);
}
function enrollScreen() {
  authScreen('Protect your account', h('p', {}, 'A second factor is required to sign in. Choose one; you can add more later.'),
    !byIP && [button('Use this device\'s fingerprint', 'p', () => addPasskey(start_up), { disabled: !hasPasskey() }),
      h('p.muted.small', {}, 'Touch ID on a Mac, Windows Hello on Windows. The fingerprint does not leave the device: the panel only stores a public key.')],
    button('Use a code app on your phone', byIP ? 'p' : '', () => addTotp(start_up)),
    byIP && h('p.muted.small', {}, 'Fingerprints and passkeys only work when the panel is opened by a name, not by an IP address.'),
    h('.row', {}, h('button.link', { type: 'button', onclick: sign_out }, 'Cancel')));
}
async function sign_out() { await api('sign_out', {}); me = {}; location.hash = ''; start_up(); }

function addPasskey(then) {
  const d = dialog('Register fingerprint or passkey', h('p.muted', {}, 'The browser will ask for the device\'s fingerprint, face or PIN.'),
    makeForm([field('Device name', 'name', { required: true, value: /Mac/.test(navigator.userAgent) ? 'My computer' : 'My device' })], 'Register',
      async x => { const r = await enrollPasskey(x.name); d.close(); showCodes(r.codes, then); }, cancel()));
}
async function addTotp(then) {
  const t = await api('security/totp', {});
  const d = dialog('Code app', h('p', {}, 'Scan the code with Google Authenticator, Microsoft Authenticator, 1Password or another TOTP app.'),
    h('img.qr', { src: t.qr, alt: 'QR code for the authenticator app' }),
    h('p.small', {}, 'If you cannot scan it, type this key: ', h('code', {}, t.key)),
    makeForm([codeField()], 'Turn on', async x => { const r = await api('security/totp/activate', x); d.close(); showCodes(r.codes, then); }, cancel()));
}
function showCodes(c, then) {
  if (!c) { notice('Second factor added.'); return then(); }
  const d = dialog('Keep your recovery codes', h('p', {}, 'Each one works once, if you lose the device. They will not be shown again.'),
    h('ul.keys', {}, c.map(x => h('li', {}, x))),
    h('.row', {}, h('button.button.p', { type: 'button', onclick: () => d.close() }, 'I have saved them'),
      button('Copy', '', async () => { await navigator.clipboard.writeText(c.join('\n')); notice('Codes copied.'); })));
  d.addEventListener('close', then);
}

// ---------- formats ----------
const when_text = t => t ? new Date(t * 1000).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }) : 'never';
const gb = b => b >= 1e12 ? (b / 1e12).toLocaleString(undefined, { maximumFractionDigits: 1 }) + ' TB' : Math.round(b / 1e9) + ' GB';
const ram = m => m >= 1024 ? (m / 1024).toLocaleString(undefined, { maximumFractionDigits: 1 }) + ' GB' : m + ' MB';
const seg = s => s >= 90 ? `${Math.floor(s / 60)} min ${Math.round(s % 60)} s` : `${s.toLocaleString(undefined, { maximumFractionDigits: s < 10 ? 1 : 0 })} s`;
const range_text = p => p.min === p.max ? seg(p.max) : p.max < 90 ? `${p.min} to ${p.max} s` : `${seg(p.min)} to ${seg(p.max)}`;
const sim = d => d ? h('span.simulated', {}, 'simulated') : null;
const power = e => h('span.dot' + ({ powered_on: '.on', suspended: '.sus' }[e] || ''), {}, { powered_on: 'Running', powered_off: 'Powered off', suspended: 'Suspended' }[e] || e);
const STATE = { running: ['Running', 'cutoff'], correct: ['Done', 'good'], failed: ['Not done', 'bad'], halted: ['Stopped: review', 'bad'], interrupted: ['Interrupted', 'bad'] };
const counter = (ic, label_text, value, under, a = {}) => h((a.href ? 'a' : 'div') + '.sheet.counter' + (a.alert ? '.alert' : '') + (a.tone ? '.tone-' + a.tone : ''), { href: a.href },
  h('.label', {}, icon(ic), label_text), h('.value', {}, value), h('.under', {}, under));
const badge = t => { const [x, c] = t.state === 'halted' && t.reviewed ? ['Stopped, reviewed', ''] : STATE[t.state]; return h('span.badge' + (c ? '.' + c : ''), {}, x); };
const table = (head, rows) => h('.table', {}, h('table', {}, h('thead', {}, h('tr', {}, head.map(c => h('th.no', {}, c)))), h('tbody', {}, rows)));
/** Title and actions of a page. The first one goes up to the top bar. */
const header = (t, sub, ...acc) => h('.heading', {}, h('.stack.tight', {}, h('h1', {}, t), sub && h('p.muted', {}, sub)), h('.row', {}, acc));
const can = r => ({ viewer: 1, operator: 2, admin: 3 })[me.role] >= ({ viewer: 1, operator: 2, admin: 3 })[r];

/** The downtime line. stage: null (estimate), 'prior', 'pause', 'done', 'back' */
function cutoffLine(source, target, text, stage) {
  const c = (n, act, fut) => n + (act ? '.is_active' : '') + (fut ? '.future' : '');
  return h('.spans', { role: 'img', 'aria-label': `Running on ${source}, pause ${text}, running on ${target}` },
    h(c('.span', stage === 'previous'), {}, `Running on ${source}`),
    h(c('.span.pause', stage === 'pause', stage === 'previous'), {}, text),
    h(c('.span', false, stage === 'previous' || stage === 'pause'), {}, `Running on ${stage === 'back' ? source : target}`));
}

// ---------- pages ----------
async function summary() {
  const [conn, tr] = await Promise.all([api('connections'), api('jobs')]);
  const mig = tr.filter(t => t.type === 'migrate'), pend = mig.filter(t => t.state === 'halted' && !t.reviewed);
  if (!conn.length) return [header('Overview'), h('.sheet', {}, h('.empty', {}, icon('host'), h('h2', {}, 'No servers connected yet'),
    h('p', {}, can('admin') ? 'Add your first server, or turn on the demonstration to try a complete migration without touching any server.' : 'Ask an administrator to add the connections.'),
    can('admin') && h('.row', {}, h('a.button.p', { href: '#/connections' }, 'Add server'), button('Try the demonstration', '', () => enableDemo(true)))))];
  const all = conn.flatMap(c => c.inventory?.vms || []), on = all.filter(v => v.state === 'powered_on'), ok = conn.filter(c => !c.error).length;
  const ds = [...new Map(conn.flatMap(c => (c.inventory?.datastores || []).map(d => [d.uuid || c.id + d.name, d]))).values()], add = (l, k) => l.reduce((a, x) => a + (x[k] || 0), 0), total = add(ds, 'total');
  const installed = add(conn.flatMap(c => c.inventory?.machines || []), 'ram_mb'), used = add(on, 'ram_mb'), last = mig.find(t => t.result?.pause);
  const split = t => { const [n, u] = t.split(' '); return [n, h('small', {}, ' ' + u)]; };
  return [header('Overview', `${conn.length} ${conn.length === 1 ? 'server' : 'servers'}, ${all.length} virtual machines`, can('operator') && h('a.button.p', { href: '#/migrate' }, 'Migrate a VM')),
    h('.counters', {}, counter('host', 'Servers connected', [ok, h('small', {}, ' of ' + conn.length)], ok === conn.length ? 'All of them respond' : `${conn.length - ok} with errors`, { href: '#/connections', alert: ok < conn.length }),
      counter('vm', 'VMs running', [on.length, h('small', {}, ' of ' + all.length)], `${all.length - on.length} powered off or suspended`, { href: '#/inventory', tone: 'green' }),
      counter('memory', 'Memory in use', split(ram(used)), installed ? `${Math.round(used / installed * 100)} % of ${ram(installed)} installed` : 'assigned to running VMs', { tone: 'violet' }),
      counter('ds', 'Free storage', split(gb(add(ds, 'free_space'))), total ? `${Math.round(add(ds, 'free_space') / total * 100)} % of ${gb(total)}` : 'no data', { tone: 'teal' }),
      counter('migrations', 'Last migration', last ? split(seg(last.result.pause)) : '—', last ? `of downtime, ${last.vm}` : 'none yet', { href: '#/migrations', tone: 'amber' })),
    pend.map(t => h('.note.bad', {}, `The migration of "${t.vm}" stopped and must be reviewed. `, h('a', { href: '#/migrations/' + t.id }, 'See what to do'))),
    conn.filter(c => c.error).map(c => h('.note.bad', {}, h('strong', {}, c.name + ': '), c.error)),
    h('.sheet.without', {}, h('.head', {}, h('h2', {}, 'Servers')), table(['Server', 'Platform', 'VMs on', 'RAM of those on', 'Read'], conn.map(c => {
      const v = c.inventory?.vms || [], on = v.filter(x => x.state === 'powered_on');
      return h('tr', {}, h('td', {}, c.name, sim(c.demo)), h('td', {}, c.inventory?.version || '—'), h('td.num', {}, c.inventory ? `${on.length} of ${v.length}` : '—'),
        h('td.num', {}, c.inventory ? ram(on.reduce((a, x) => a + x.ram_mb, 0)) : '—'), h('td.no', {}, c.error ? h('span.badge.bad', {}, 'Error') : when_text(c.updated)));
    }))),
    h('.sheet.without', {}, h('.head', {}, h('h2', {}, 'Latest migrations')), mig.length ? migrationsTable(mig.slice(0, 5)) : h('.empty.muted', {}, 'No VM has been migrated from the panel yet.'))];
}
const migrationsTable = l => table(['VM', 'From', 'To', 'Result', 'Expected downtime', 'Measured downtime', 'When'], l.map(t => h('tr', {},
  h('td', {}, h('a', { href: '#/migrations/' + t.id }, t.vm), sim(t.demo)), h('td', {}, t.source), h('td', {}, t.target), h('td', {}, badge(t)),
  h('td.num', {}, t.options.foreseen ? range_text(t.options.foreseen) : '—'), h('td.num', {}, t.result?.pause ? seg(t.result.pause) : '—'), h('td.no', {}, when_text(t.created)))));

async function migrate(_, pair) {
  if (!can('operator')) return [header('Migrate'), h('.note', {}, 'Your role is read-only.')];
  const conn = (await api('connections')).filter(c => c.type === 'esxi' && c.inventory);
  const vms = conn.flatMap(c => c.inventory.vms.filter(v => v.state === 'powered_on').map(v => ({ ...v, c })));
  const help = h('.note.plain', {}, h('strong', {}, 'What it does: '), 'it copies everything possible with the VM running, suspends it for a few seconds, sends the memory and resumes it on the other ESXi host. If something fails before resuming, the VM goes back to the source. For now only between two ESXi hosts; moving from ESXi to Proxmox is not available yet.');
  if (conn.length < 2 || !vms.length) return [header('Migrate'), help, h('.sheet', {}, h('.empty', {}, h('p', {}, 'Two connected ESXi hosts and a running VM are needed.'), h('a.button', { href: '#/connections' }, 'Go to connections')))];
  const vmKey = v => v.c.id + '|' + v.name, res = h('.stack'), dest = h('div'), dsd = h('div');
  const sv = h('select', { name: 'vm' }, vms.map(v => h('option', { value: vmKey(v), selected: vmKey(v) === pair.get('source') + '|' + pair.get('vm') }, `${v.name} (${v.c.name}, ${ram(v.ram_mb)})`)));
  const sel = () => vms.find(v => vmKey(v) === sv.value);
  let sd, sds;
  const clean_up = () => { place(res); };
  const pd = () => { const b = conn.find(c => c.id == sd.value), v = sel(), u = v.c.inventory.datastores.find(x => x.name === v.ds)?.uuid;
    const common = !!u && b.inventory.datastores.some(x => x.uuid === u);
    sds = h('select', { name: 'ds' }, b.inventory.datastores.map(x => h('option', { value: x.name, selected: x.name === v.ds }, `${x.name} (${gb(x.free_space)} free)`)));
    place(dsd, common ? h('.note.good', {}, `Both ESXi hosts see "${v.ds}": the disk is not copied.`) : h('label.field', {}, 'Target datastore', sds, h('small', {}, 'The target does not see the current datastore, so the disks are copied before the pause.')));
    if (common) sds = null; clean_up(); };
  const pv = () => { const v = sel(), l = conn.filter(c => c.id !== v.c.id && c.demo === v.c.demo);
    if (!l.length) { sd = null; place(dest, h('.note.bad', {}, 'There is no other ESXi host of the same kind (real or demonstration) to take it to.')); place(dsd); return; }
    sd = h('select', { name: 'target', onchange: () => pd() }, l.map(c => h('option', { value: c.id }, c.name)));
    place(dest, h('label.field', {}, 'Target ESXi', sd)); pd(); };
  sv.onchange = pv; pv();
  const b = button('Check without changing anything', 'p', async () => {
    if (!sd) return; const v = sel(); clean_up();
    const { id } = await api('prechecks', { source: v.c.id, target: +sd.value, vm: v.name, target_datastore: sds ? sds.value : '' });
    place(res, h('.sheet', {}, h('p', {}, 'Checking CPU, versions, networks, disks and space on both ESXi hosts…')));
    const t = await wait_for(id); if (t) place(res, checked(t, () => b.click()));
  });
  return [header('Migrate a running VM'), help, h('.sheet.stack', {}, h('.two', {}, h('label.field', {}, 'Virtual machine', sv), dest), dsd, h('.row', {}, b)), res];
}
async function wait_for(id) {
  const v = view_id;
  for (;;) { const t = await api('jobs/' + id, undefined, 'GET', true); if (v !== view_id) return null; if (t.state !== 'running') return t; await new Promise(r => setTimeout(r, 700)); }
}
function checked(t, repeat) {
  if (t.state !== 'correct') return h('.sheet.stack', {}, h('h2', {}, 'It cannot be migrated like this', sim(t.demo)),
    t.result.problems.length ? h('.note.bad', {}, h('ul', {}, t.result.problems.map(p => h('li', {}, p)))) : h('pre.log', {}, t.output || 'No reply from the migrator.'),
    h('p.muted', {}, 'Nothing has been changed on any server.'));
  const p = t.foreseen;
  return h('.sheet.stack', {}, h('h2', {}, 'Expected downtime', sim(t.demo)), h('.figure', {}, range_text(p)),
    h('.line', {}, cutoffLine(t.source, t.target, `pause ${range_text(p)}`, null)),
    h('p', {}, p.shared ? 'The disk stays where it is. During the pause the memory is saved and resumed on the target.' : 'The disks are copied beforehand, with the VM running and passing through the computer where this panel runs. The memory and the last changes travel during the pause.'),
    h('.note' + (p.measured ? '' : '.cutoff'), {}, p.separate_memory ? 'The VM saves its memory in another folder at an unknown speed: the range is wide.'
      : p.measured ? `Calculated with the measured speed of "${p.datastore}"${p.shared ? '' : ' and an assumed network'}. It is a calculation, not a guarantee.`
      : `Wide range: the speed of "${p.datastore}" has not been measured. `,
      !p.measured && !p.separate_memory && [' Measuring it writes and deletes a 2 GB file on that datastore. ', button('Measure speed', 'mini', async () => {
        const { id } = await api('measurements', { connection: t.source_id, datastore: p.datastore }); notice('Measuring…');
        const m = await wait_for(id); if (!m) return; if (m.state !== 'correct') throw Error('It could not be measured. ' + (m.output.split('\n').filter(Boolean).pop() || ''));
        notice(`${m.result.gbs.toLocaleString(undefined)} GB/s on ${p.datastore}.`); repeat(); })]),
    !t.demo && h('.note.cutoff', {}, 'The migrator has not been tested with real ESXi hosts yet. Use a test VM and have a backup.'),
    h('.row', {}, button('Migrate…', 'p', () => confirm(t, p))));
}
function confirm(t, p) {
  const d = dialog(`Migrate "${t.vm}"`, h('p', {}, `From ${t.source} to ${t.target}. The VM will stop responding for ${range_text(p)}.`, t.demo ? ' It is a simulation: there is no real VM.' : ''),
    makeForm([field(`Type ${t.vm} to confirm`, 'confirmation', { required: true, autocomplete: 'off', spellcheck: false })], 'Migrate now',
      async x => { const r = await api('migrations', { check_result: t.id, confirmation: x.confirmation }); d.close(); location.hash = '#/migrations/' + r.id; }, cancel()));
}

async function migrations(id) {
  if (id) return detail(id);
  const l = (await api('jobs')).filter(t => t.type === 'migrate');
  return [header('Migrations', null, can('operator') && h('a.button.p', { href: '#/migrate' }, 'Migrate a VM')),
    h('.sheet.without', {}, l.length ? migrationsTable(l) : h('.empty', {}, h('p', {}, 'Each migration will appear here with its expected and measured downtime.')))];
}
async function detail(id) {
  const box = h('.stack'), v = view_id;
  const render = t => {
    const at = n => t.steps.find(p => p.step === n)?.at, pause = at('pause'), r = t.result || {}, live = t.state === 'running';
    const stage = r.pause ? 'done' : r.rollback_plan && pause ? 'back' : pause ? 'pause' : 'previous';
    const txt = r.pause ? `pause ${seg(r.pause)}` : stage === 'back' ? 'pause and back' : pause ? (live ? `paused for ${Math.max(0, Math.round(t.now - pause))} s` : 'paused') : t.options.foreseen ? `pause ${range_text(t.options.foreseen)}` : 'pause';
    const log = box.querySelector('.log'), down = !log || log.scrollHeight - log.scrollTop - log.clientHeight < 30;
    place(box, header(t.vm, `${TYPE[t.type]} from ${t.source}${t.target ? ' to ' + t.target : ''}, by ${t.user}, ${when_text(t.created)}`, sim(t.demo), badge(t)),
      t.type === 'migrate' && h('.sheet.stack', {}, cutoffLine(t.source, t.target, txt, live || r.pause || stage === 'back' ? stage : pause ? 'pause' : 'previous'),
        live && h('p', {}, !pause ? 'The VM keeps running on the source while everything is prepared.' : 'The VM is paused. Do not power on or touch the VM on any host.'),
        live && h('p.muted.small', {}, 'You can close this page. Do not turn off the computer where the panel runs.'),
        r.pause && h('dl.data', {}, h('dt', {}, 'Measured downtime'), h('dd', {}, h('strong', {}, seg(r.pause)), t.demo ? ' (simulated time)' : ''),
          t.options.foreseen && [h('dt', {}, 'Expected downtime'), h('dd', {}, range_text(t.options.foreseen))],
          Object.entries(r.stages || {}).map(([k, s]) => [h('dt', {}, k[0].toUpperCase() + k.slice(1)), h('dd', {}, seg(s))])),
        t.state === 'failed' && h('.note' + (r.rollback_plan ? '.cutoff' : '.bad'), {}, r.rollback_plan ? `Not migrated. The VM keeps running on ${t.source}. The reason is in the detail.` : 'Not migrated, and the VM was never paused. The reason is in the detail.'),
        t.state === 'interrupted' && h('.note.bad', {}, 'The process was cut before pausing the VM. Check on the source that it is still running; a partial copy may remain on the target.'),
        t.state === 'halted' && h('.note.bad.stack', {}, h('strong', {}, t.reviewed ? `Reviewed by ${t.reviewed}` : 'It is not known for sure where the VM is running'),
          t.lost && !t.reviewed && h('p', {}, `The copy of the panel that was moving it has stopped responding. The last step known here is "${t.lost}". It may finish by itself on that computer: if it comes back, the real result will appear here.`),
          !t.reviewed && [h('p', {}, `Do not power it on yet. Go into ${t.source} and ${t.target} and see where it is running. If it is running on one, do not start it on the other: both would write to the same disk and it would be damaged.`),
            t.review_from > Date.now() / 1000 ? h('p.small', {}, `You can close the review from ${when_text(t.review_from)}, when it is certain that it is not still running.`) : can('admin') && button('I have checked it…', '', () => { const d = dialog('Close the review', makeForm([field('What you found', 'note', { required: true, placeholder: `Running on ${t.target}, withdrawn on ${t.source}` })], 'Save and allow migrating it again', async x => { await api(`jobs/${t.id}/reviewed`, x); d.close(); go(); }, cancel())); })])),
      h('.sheet.stack', {}, h('h2', {}, 'Migrator detail'), h('pre.log', { tabIndex: 0 }, t.output || 'Starting…')));
    const nl = box.querySelector('.log'); if (down) nl.scrollTop = nl.scrollHeight; else nl.scrollTop = log.scrollTop;
  };
  let t = await api('jobs/' + id); render(t);
  (async () => { while (t.state === 'running') { await new Promise(r => setTimeout(r, 700)); if (v !== view_id) return;
    try { t = await api('jobs/' + id, undefined, 'GET', true); } catch { if (!me.stage) return; continue; } if (v === view_id) render(t); } })();
  return [box];
}
const TYPE = { migrate: 'Migration', check: 'Check', measure: 'Measurement' };

async function enableDemo(yes) {
  await api('demo', { active: yes }); me.demo = yes; notice(yes ? 'Demonstration on: three simulated ESXi hosts and one Proxmox.' : 'Demonstration removed.'); frame(); go();
}
async function connections() {
  const conn = await api('connections'), demo = conn.some(c => c.demo), adm = can('admin');
  return [header('Connections', 'Servers the panel can read and use.', adm && h('button.button.p', { type: 'button', onclick: () => addServer() }, 'Add server')),
    conn.length > 0 && h('.sheet.without', {}, table(['Server', 'Address', 'Identity', 'Status', ''], conn.map(c => h('tr', {},
      h('td', {}, c.name, sim(c.demo), h('.muted.small', {}, c.inventory?.version || c.platform)),
      h('td', {}, c.demo ? 'none' : h('span.mono', {}, `${c.address}:${c.port}`)), h('td', {}, h('span.mono.small', {}, c.fingerprint.length > 60 ? c.fingerprint.slice(0, 29) + '…' : c.fingerprint)),
      h('td', {}, c.error ? h('.stack.tight', {}, h('span', {}, h('span.badge.bad', {}, 'Error')), h('span.small', {}, c.error)) : h('span.badge.good', {}, 'Connected')),
      h('td', {}, h('.row', {}, button('Refresh', 'mini', async () => { await api(`connections/${c.id}/refresh_now`, {}); go(); }),
        adm && !c.demo && [(!c.ops || c.has_password) && button(c.ops ? `Change the ${c.credential}` : 'Prepare access', 'mini', () => prepareServer(c)), button('Remove', 'mini.danger', async () => removeServer(c))])))))),
    adm && h('.sheet.stack', {}, h('h2', {}, 'Demonstration'), h('p', {}, 'Three ESXi hosts and one Proxmox simulated in a local folder. It uses the real migrator against fake servers, so you can see a successful migration, one that goes back and one that is rejected. The times and the VMs are made up.'),
      h('.row', {}, demo ? [button('Restart the demonstration', '', () => enableDemo(true)), button('Remove the demonstration', '', () => enableDemo(false))] : button('Turn on the demonstration', '', () => enableDemo(true))))];
}
const who = ({ type, address, port }) => ({ type, address, port });
const WHERE = { esxi: 'In the ESXi console, with the command for the key type: ssh-keygen -lf /etc/ssh/ssh_host_ecdsa_key.pub (or ssh_host_rsa_key.pub).',
  proxmox: 'In Proxmox: node, Certificates, Fingerprint column (SHA-256).' };
const CHANGES = {
  esxi: ['Adds the panel\'s public key to root\'s SSH keys. Any keys already there are not touched.',
    'With that key the panel gets in as root: the migrator needs it to move VMs. It installs nothing and does not change the password.'],
  proxmox: ['Creates the user panel@pve, without a password, if it does not exist yet.', 'Gives it the PVEAuditor role (read-only) on "/".',
    'Creates a new token with that same role and stores it encrypted on this computer.'] };
const changes = (title, l) => h('.note', {}, title, h('ul', {}, l.map(x => h('li', {}, x))));
/** Asks for the root password (and the second factor, only if Proxmox requires it) and runs the step. */
function askRoot(type, text, perform, previous, ...more) {
  const otp = h('div', { hidden: true }, field('Proxmox second factor code', 'otp', { autocomplete: 'off', className: 'code' }));
  return makeForm([type === 'proxmox' && field('Proxmox user', 'root_user', { required: true, value: 'root@pam', autocomplete: 'off' }),
    field(type === 'proxmox' ? 'Its password' : 'ESXi root password', 'root_password', { type: 'password', required: true, autocomplete: 'off', value: previous || '' }, 'It is used now and not stored.'), otp],
  text, async (d, f) => {
    try { await perform(d); } catch (e) {
      if (e.code === 'tfa') { otp.hidden = false; f.elements.otp.required = true; setTimeout(() => f.elements.otp.focus()); }
      else if (e.message !== 'cancelled') { f.elements.otp.value = ''; if (e.state === 502) f.elements.root_password.value = ''; }
      throw e;
    }
  }, more);
}
/** ESXi answers on the web, but not over SSH: tries to enable it or explains how. */
const sshOff = (x, i, follow) => h('.stack', {}, h('p', {}, h('b', {}, `${x.address} does not respond over SSH on port ${x.port}.`), ' Usually the service is stopped.'),
  h('p', {}, 'The panel can try to start it. The ESXi web interface identifies itself like this; compare it with what your browser shows when viewing the certificate:'), h('pre.order', {}, i.web_fingerprint),
  changes('What changes on the ESXi host:', ['Starts the SSH service. It stays on until you stop it or restart the ESXi host.']),
  askRoot('esxi', 'It matches, enable SSH', async d => { await api('connections/enable-ssh', { ...who(x), web_fingerprint: i.web_fingerprint, root_password: d.root_password }); await follow(d.root_password); }, '', cancel()),
  h('p.muted.small', {}, `The free edition may not allow it. In that case, ${i.step[0].toLowerCase()}${i.step.slice(1)}`),
  h('.row', {}, button('I have enabled it', '', () => follow())));

const access = (g, user) => [field(g.user_label || 'User', 'user', { required: true, value: user || g.user, autocomplete: 'off', spellcheck: false }, g.user_help || null), g.transport === 'tls' && field(g.secret_label || 'Password', 'secret_value', { type: 'password', required: true, autocomplete: 'off' }, 'It is stored encrypted and not shown again.')].filter(Boolean);
/** place: { datacenter_id } or { cluster_id } where to leave it in the tree. */
function addServer(spot) {
  const zone = h('div'), d = dialog('Add server', zone);
  const choose = (ops, v, f) => h('.row', {}, ops.map(([o, t]) => button(t, o === v ? 'p' : '', () => f(o), { 'aria-pressed': String(o === v) })));
  let guides = {};
  const kinds = (type, mode) => choose([['esxi', 'ESXi'], ['proxmox', 'Proxmox VE'], ...Object.entries(guides).map(([t, g]) => [t, g.name])], type, t => step1(t, mode || 'auto'));
  /** The platforms that the panel describes by itself: what to do on the server, and with which user it gets in. */
  const other = (type, g, was = {}) => {
    place(zone, h('.stack', {}, kinds(type), h('p', {}, g.intro), g.command && h('pre.order', {}, g.command), h('ul.tight.muted.small', {}, g.notes.map(n => h('li', {}, n))),
      makeForm([field('Name', 'name', { required: true, maxLength: 60, value: was.name || '', placeholder: `${g.name.split(/[ ,]/)[0]} 1` }),
        h('.two', {}, field('Network name or IP', 'address', { required: true, value: was.address || '', placeholder: '192.168.1.10', autocomplete: 'off' }), field('Port', 'port', { type: 'number', required: true, value: was.port || g.port })),
        ...access(g, was.user)], 'Continue', x => identify({ ...x, type }), cancel())));
    zone.querySelector('input').focus();
  };
  const step1 = async (type, mode) => {
    const g = guides[type]; if (g) return other(type, g);
    const esxi = type === 'esxi', auto = mode === 'auto', k = esxi && !auto ? await api('ssh-key') : null;
    place(zone, h('.stack', {}, kinds(type, mode),
      choose([['auto', 'Automatic'], ['manual', 'Manual']], mode, m => step1(type, m)),
      auto ? h('p', {}, 'The panel prepares the server for you with the root password. First you will see its identity and what is going to change.')
        : esxi ? [h('p', {}, '1. On the ESXi host, start the SSH service and run this command so that it accepts the panel\'s key:'), h('pre.order', {}, k.order),
          h('p.muted.small', {}, 'It gives administrator (root) access to the ESXi host. The migrator needs it, because the free edition does not allow writing through the API.'), h('p', {}, '2. Tell the panel where it is:')]
          : h('p', {}, 'Create an API token in Proxmox with the PVEAuditor role on "/", for the token and for its user. With that the panel can only read. To create networks and storages you can widen it later, from the inventory.'),
      makeForm([field('Name', 'name', { required: true, placeholder: esxi ? 'ESXi 1' : 'Proxmox 1' }),
        h('.two', {}, field('Network name or IP', 'address', { required: true, placeholder: '192.168.1.10', autocomplete: 'off' }), field('Port', 'port', { type: 'number', required: true, value: esxi ? 22 : 8006 })),
        !esxi && !auto && [field('Token identifier', 'user', { required: true, placeholder: 'panel@pve!migration', autocomplete: 'off' }), field('Token secret', 'secret_value', { type: 'password', required: true, autocomplete: 'off' }, 'It is stored encrypted and not shown again.')]],
      'Continue', x => identify({ ...x, type, mode }), cancel())));
    zone.querySelector('input').focus();
  };
  const identify = async (x, password) => {
    const i = await api('connections/identity', who(x));
    place(zone, i.ssh_off ? sshOff(x, i, c => identify(x, c)) : step2(x, i.fingerprint, password));
  };
  const step2 = (x, fingerprint, password) => {
    const enroll = async more => { const { id, done } = await api('connections', { ...x, fingerprint, ...more }); d.close(); if (spot) await api(`connections/${id}/locate`, spot).catch(e => notice(e.message, true)); notice(['Server added.', ...done].join(' ')); go(); };
    return h('.stack', {}, h('p', {}, `${x.address} identifies itself like this. Compare it with the server itself before trusting it:`), h('pre.order', {}, fingerprint), h('p.muted.small', {}, guides[x.type]?.where || WHERE[x.type]),
      x.mode === 'auto' ? [changes(`What is going to change on ${x.name}:`, CHANGES[x.type]), askRoot(x.type, 'It matches, prepare and connect', enroll, password, cancel('It does not match'))]
        : h('.row', {}, button('It matches, connect', 'p', () => enroll({})), guides[x.type] && button('Back', '', async () => other(x.type, guides[x.type], x)), cancel('It does not match')));
  };
  api('platforms').then(g => { guides = g; return step1('esxi', 'auto'); }).catch(e => { d.close(); notice(e.message, true); });
}
/** Installs the key or the token again on a server already in the list. */
async function prepareServer(c) {
  if (c.ops) {
    const g = (await api('platforms'))[c.type], d = dialog(`Access to ${c.name}`, h('p', {}, `If the ${c.credential} or the user has changed on the server, enter the new one here. It is checked before it is saved.`),
      makeForm(access(g, c.user), 'Check and save', async x => { const { done } = await api(`connections/${c.id}/prepare`, x); d.close(); notice(done.join(' ')); go(); }, cancel()));
    return;
  }
  const zone = h('div');
  let d;
  const follow = async password => {
    const i = await api('connections/identity', who(c));
    if (!i.ssh_off && i.fingerprint !== c.fingerprint) throw Error(`${c.name} does not identify itself as when you added it. If you reinstalled it or renewed its certificate, remove it and add it again.`);
    place(zone, i.ssh_off ? sshOff(c, i, follow) : h('.stack', {}, h('p', {}, 'Its identity is the same one you confirmed when adding it.'),
      changes('What is going to change on the server:', [...CHANGES[c.type], c.type === 'proxmox' && (c.user.startsWith('panel@pve!auto-') ? `Deletes the previous token, ${c.user}.` : `The panel stops using ${c.user}. That token is not deleted.`)].filter(Boolean)),
      askRoot(c.type, 'Prepare access', async x => { const { done } = await api(`connections/${c.id}/prepare`, x); d.close(); notice(done.join(' ')); go(); }, password, cancel())));
    d ||= dialog(`Prepare ${c.name}`, zone);
  };
  await follow();
}
function removeServer(c) {
  const px = c.type === 'proxmox', zone = h('div');
  const remove = async x => { const { done } = await api(`connections/${c.id}/remove`, x); d.close(); notice(['Server removed from the panel.', ...done].join(' ')); go(); };
  const which = h('input', { type: 'checkbox', checked: !c.error });
  const render = () => place(zone, which.checked && px ? askRoot('proxmox', 'Remove', x => remove({ ...x, withdraw: true }), '', cancel())
    : h('.row', {}, button('Remove', 'danger', () => remove({ withdraw: which.checked })), cancel()));
  which.addEventListener('change', render);
  if (c.ops) {
    const d = dialog(`Remove ${c.name}`, h('p', {}, 'The panel forgets the server and its credential. The virtual machines are not touched.'),
      h('p.muted.small', {}, c.has_password ? 'Nothing is changed on the server.' : `The panel's key stays in the authorized keys of ${c.user} on the server. Delete there the line that ends in "allvisor".`), h('.row', {}, button('Remove', 'danger', async () => { const { done } = await api(`connections/${c.id}/remove`, {}); d.close(); notice(['Server removed from the panel.', ...done].join(' ')); go(); }), cancel()));
    return;
  }
  const d = dialog(`Remove ${c.name}`, h('p', {}, 'The panel forgets the server and its credential. The virtual machines are not touched.'),
    h('label.tick', {}, which, h('span', {}, px ? `Also delete the token ${c.user} from Proxmox, and the user panel@pve if the panel created it and nobody else uses it` : 'Also withdraw the panel\'s key from the ESXi host')), zone);
  render();
}

const ROLES = [['viewer', 'Viewer: only looks'], ['operator', 'Operator: also migrates'], ['admin', 'Administrator: everything']];
async function users() {
  const l = await api('users'), change = async (u, x) => { await api('users/' + u.id, x); go(); };
  return [header('Users', 'Directory accounts appear when they sign in for the first time.', h('button.button.p', { type: 'button', onclick: () => {
    const d = dialog('New local account', makeForm([field('User', 'name', { required: true, autocomplete: 'off' }), field('Initial password', 'password', { type: 'password', required: true, minLength: 12, autocomplete: 'new-password' }, 'At least 12 characters. A second factor must be registered at the first sign-in.'),
      selector('Role', 'role', ROLES, 'viewer')], 'Create', async x => { await api('users', x); d.close(); go(); }, cancel())); } }, 'New local account')),
  h('.sheet.without', {}, table(['User', 'Origin', 'Role', 'Second factor', 'Last sign-in', ''], l.map(u => h('tr', {},
    h('td', {}, u.name, u.me && h('span.muted', {}, ' (you)'), !u.is_active && [' ', h('span.badge.bad', {}, 'Disabled')]), h('td', {}, u.source === 'ldap' ? 'Directory' : 'Local'),
    h('td', {}, u.source === 'ldap' || u.me ? ROLES.find(r => r[0] === u.role)[1].split(':')[0] : h('select', { 'aria-label': 'Role of ' + u.name, onchange: ev => change(u, { action: 'role', role: ev.target.value }).catch(e => { if (e.message !== 'cancelled') notice(e.message, true); go(); }) }, ROLES.map(([v, t]) => h('option', { value: v, selected: v === u.role }, t.split(':')[0])))),
    h('td', {}, [u.factors.totp && 'App', u.factors.passkeys && `${u.factors.passkeys} fingerprint or passkey`].filter(Boolean).join(', ') || 'Pending'), h('td.no', {}, when_text(u.last_access)),
    h('td', {}, !u.me && h('.row', {}, button('Reset factor', 'mini', async () => { if (await confirmDialog(`Reset the second factor of ${u.name}`, 'Their sessions close and they will have to register a new factor when signing in. Make sure it is that person who asks for it.', 'Reset')) await change(u, { action: 'reset' }); }),
      button(u.is_active ? 'Disable' : 'Turn on', 'mini', () => change(u, { action: 'is_active', is_active: !u.is_active }))))))))];
}

async function directory() {
  const c = await api('ldap'), out_path = h('div');
  const AD = { filter: '(&(objectCategory=person)(objectClass=user)(sAMAccountName={user}))', attribute: 'sAMAccountName' }, OL = { filter: '(&(objectClass=person)(uid={user}))', attribute: 'uid' };
  const f = makeForm([
    h('label.row', {}, h('input', { type: 'checkbox', name: 'is_active', checked: c.is_active }), h('strong', {}, 'Allow signing in with directory accounts')),
    h('.two', {}, selector('Type', 'type', [['openldap', 'OpenLDAP or another LDAP'], ['ad', 'Active Directory']], c.type, null, { onchange: ev => Object.entries(ev.target.value === 'ad' ? AD : OL).forEach(([k, v]) => { f.elements[k].value = v; }) }),
      field('Address', 'url', { required: true, value: c.url, placeholder: 'ldaps://dc1.company.local' }),
      selector('Encryption', 'encrypted', [['ldaps', 'LDAPS (port 636)'], ['starttls', 'StartTLS (port 389)'], ['none', 'Unencrypted: only for tests']], c.encrypted, 'Without encryption, passwords travel readable over the network.'),
      field('Search base', 'base', { required: true, value: c.base, placeholder: 'dc=company,dc=local' }),
      field('Query account', 'bind_dn', { value: c.bind_dn, placeholder: 'cn=panel,ou=services,dc=company,dc=local', autocomplete: 'off' }, 'DN, or user@domain in Active Directory. Read permission is enough.'),
      field('Query password', 'bind_password', { type: 'password', autocomplete: 'new-password', placeholder: c.has_password ? 'Saved; type to change it' : '' }, 'It is stored encrypted.'),
      field('User filter', 'filter', { required: true, value: c.filter }), field('Name attribute', 'attribute', { required: true, value: c.attribute })),
    h('label.field', {}, 'Authority certificate (PEM)', h('textarea', { name: 'ca', value: c.ca, placeholder: '-----BEGIN CERTIFICATE-----' }), h('small', {}, 'Only if the directory uses an internal authority.')),
    h('h3', {}, 'Who can sign in'), h('p.muted', {}, 'Full DN of the group that gives each role, for example CN=my-group,CN=Users,DC=example,DC=com. Whoever is in none of them cannot sign in.'),
    h('.two', {}, field('Administrators', 'admin_group', { value: c.admin_group }), field('Operators', 'operator_group', { value: c.operator_group }), field('Viewers', 'viewer_group', { value: c.viewer_group })),
    h('h3', {}, 'Test before saving'), h('.two', {}, field('Directory user', 'test_user', {}, 'It looks it up and tells you which role it would have. It does not ask for its password.')), out_path],
  'Save', async d => { await api('ldap', d); notice('Directory saved.'); go(); },
  button('Test', '', async () => { const d = {}; for (const x of f.elements) if (x.name) d[x.name] = x.type === 'checkbox' ? x.checked : x.value; place(out_path);
    try { const { found: u } = await api('ldap/test_it', d);
      place(out_path, u ? h('.note.' + (u.role ? 'good' : 'cutoff'), {}, `Found: ${u.name}. `, u.role ? `Would sign in as ${ROLES.find(r => r[0] === u.role)[1].split(':')[0].toLowerCase()}.` : 'Not in any group with access.', h('.mono.small', {}, u.dn),
        u.missing_ones?.length > 0 && h('p', {}, `Cannot find the group of: ${u.missing_ones.join(', ')}. It does not exist with that DN or the query account cannot see it.`),
        u.clashes && h('p', {}, `There is already a local account named ${u.name}. With that name the local one always signs in, not the directory one.`)) : h('.note.cutoff', {}, 'Connection correct, but that user does not appear (or there are several).'));
    } catch (e) { if (e.message !== 'cancelled') { place(out_path, h('.note.bad', {}, e.message)); mark(f, e.field); } } }));
  return [header('LDAP directory', 'So that your team signs in with their company accounts. The second factor is required all the same.'), h('.sheet', {}, f)];
}

async function audit_log() {
  const l = await api('audit_log');
  return [header('Activity log', 'Last 500 actions. The download includes all of them.', h('a.button', { href: '/api/audit_log.csv', download: '' }, 'Download CSV')),
    h('.sheet.without', {}, table(['When', 'User', 'Action', 'Detail', 'From'], l.map(r => h('tr', {}, h('td.no', {}, when_text(r.at)), h('td', {}, r.user || '—'),
      h('td', {}, r.ok ? r.action : h('span.badge.bad', {}, r.action)), h('td', {}, r.detail), h('td.mono.small', {}, r.ip || 'panel')))))];
}

async function security() {
  const s = await api('security'), after_that = () => start_up();
  me.factors = { totp: s.totp, passkeys: s.passkeys.length };
  const nav = a => (a.match(/Edg|Firefox|Chrome|Safari/) || ['Browser'])[0].replace('Edg', 'Edge');
  return [header('My security'),
    h('.sheet.stack', {}, h('.row.ends', {}, h('h2', {}, 'Fingerprints and passkeys'), button('Add', '', async () => { addPasskey(after_that); }, { disabled: !hasPasskey() })),
      s.passkeys.length ? table(['Device', 'Added', 'Last use', ''], s.passkeys.map(p => h('tr', {}, h('td', {}, p.name), h('td.no', {}, when_text(p.created)), h('td.no', {}, when_text(p.used_at)),
        h('td', {}, button('Remove', 'mini.danger', async () => { await api('security/remove', { passkey: p.id }); go(); }))))) : h('p.muted', {}, 'None. On a Mac, Touch ID is the fastest way to confirm a migration.')),
    h('.sheet.stack', {}, h('.row.ends', {}, h('h2', {}, 'Code app (TOTP)'), h('.row', {}, button(s.totp ? 'Change phone' : 'Turn on', '', () => addTotp(after_that)), s.totp && button('Remove', 'danger', async () => { await api('security/remove', {}); go(); }))),
      h('p.muted', {}, s.totp ? 'On.' : 'Off.')),
    h('.sheet.stack', {}, h('.row.ends', {}, h('h2', {}, 'Recovery codes'), button('Generate new ones', '', async () => { showCodes((await api('security/codes', {})).codes, go); })), h('p.muted', {}, `You have ${s.codes} left. New ones cancel the previous ones.`)),
    s.source === 'local' && h('.sheet.stack', {}, h('h2', {}, 'Password'), makeForm([h('.two', {}, field('New password', 'password', { type: 'password', required: true, minLength: 12, autocomplete: 'new-password' }), field('Repeat it', 'password2', { type: 'password', required: true, autocomplete: 'new-password' }))], 'Change', async (d, f) => { if (d.password !== d.password2) throw Error('The two passwords do not match.'); await api('security/password', { password: d.password }); f.reset(); notice('Password changed. Your other sessions have been closed.'); })),
    h('.sheet.without', {}, h('.head.row.ends', {}, h('h2', {}, 'Open sessions'), button('Close the others', '', async () => { await api('security/close-others', {}); go(); })),
      table(['Browser', 'From', 'Last activity'], s.sessions.map(x => h('tr', {}, h('td', {}, nav(x.agent || ''), x.current && h('span.muted', {}, ' (this one)')), h('td.mono.small', {}, x.ip), h('td.no', {}, when_text(x.seen))))))];
}

// ---------- frame ----------
const PAGES = { summary: ['Overview', summary], inventory: ['Inventory', inventory], migrate: ['Migrate', migrate, 'operator'], migrations: ['Migrations', migrations], buckets: ['S3 buckets', bucketsPage], ai: ['AI assistants', aiPage], connections: ['Connections', connections],
  users: ['Users', users, 'admin'], directory: ['LDAP directory', directory, 'admin'], database: ['Database', databasePage, 'admin'], audit_log: ['Activity log', audit_log, 'admin'], security: ['My security', security], screen: ['VM screen', screen, 'operator'] };
const SECTIONS = [['General', ['summary', 'inventory', 'connections']], ['Operations', ['migrate', 'migrations', 'buckets', 'ai']], ['Administration', ['users', 'directory', 'database', 'audit_log']]];
function frame() {
  const link = k => (!PAGES[k][2] || can(PAGES[k][2])) && h('a', { href: '#/' + k, 'data-p': k }, icon(k), h('span', {}, PAGES[k][0]), h('span.count', { hidden: true }));
  const role = ROLES.find(r => r[0] === me.role)[1].split(':')[0], menu = h('details.account', {}, h('summary', { 'aria-label': 'Your account' }, h('.avatar', {}, me.user.slice(0, 2).toUpperCase())),
    h('.options-menu', {}, h('.who', {}, h('b', {}, me.user), h('span.badge', {}, role)), h('a', { href: '#/security', onclick: () => { menu.open = false; } }, icon('security'), 'My security'),
      h('button', { type: 'button', onclick: () => sign_out().catch(e => notice(e.message, true)) }, icon('sign_out'), 'Sign out')));
  place($app, h('.frame', {}, h('nav.side', { 'aria-label': 'Main' }, brand(),
    h('.links', {}, SECTIONS.map(([t, l]) => { const x = l.map(link).filter(Boolean); return x.length > 0 && [h('.title', {}, t), x]; })), h('.foot', { id: 'foot' }, h('b', {}, app_name), ' ' + me.version)),
  h('.body', {}, h('.top', {}, h('.heading', { id: 'heading' }), h('.spring'), h('span.live-pill', { id: 'live', title: 'The panel responds' }, 'LIVE'), h('span.clock', { id: 'clock' }), themeButton(), menu),
    me.demo && h('.band', {}, 'Demonstration on: whatever is tagged "simulated" does not exist and its times are made up.'), h('div', { id: 'alerts', role: 'alert' }), h('main.page', { id: 'page' }))));
  tick();
}
const tick = () => { const c = document.getElementById('clock'); if (c) c.textContent = new Date().toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit' }); };
setInterval(tick, 1000);
addEventListener('click', ev => document.querySelectorAll('details.account[open]').forEach(d => { if (!d.contains(ev.target)) d.open = false; }));
/** Puts a page in place and its title in the top bar. */
function show(p, c) {
  const main = document.getElementById('page'), l = [c].flat(9).filter(x => x != null && x !== false), first = l[0]?.matches?.('.heading') ? l.shift() : header(PAGES[p][0]);
  place(document.getElementById('heading'), [...first.childNodes]);
  main.className = 'page ' + (p === 'inventory' ? 'wide' : p === 'screen' ? 'full' : ''); place(main, l);
  main.classList.add('fresh'); setTimeout(() => main.classList.remove('fresh'), 700);   // only when arriving, not on each refresh
}
async function go() {
  if (me.stage !== 'complete') return;
  const v = ++view_id, [path, pair] = location.hash.replace(/^#\/?/, '').split('?'), [k, id] = path.split('/');
  const p = PAGES[k] ? k : 'summary';
  document.querySelectorAll('.links a').forEach(a => a.dataset.p === p ? a.setAttribute('aria-current', 'page') : a.removeAttribute('aria-current'));
  document.title = `${PAGES[p][0]} · ${app_name}`;
  try { const c = await PAGES[p][1](id, new URLSearchParams(pair)); if (v === view_id) show(p, c); }
  catch (e) { if (v === view_id && me.stage) show(p, [header(PAGES[p][0]), h('.note.bad', {}, e.message)]); }
}
/** HA alert on every page: whatever waits for a person must not go unnoticed. */
async function alerts() {
  const z = document.getElementById('alerts'); if (!z || me.stage !== 'complete') return;
  const live = yes => { const x = document.getElementById('live'); if (!x) return; x.classList.toggle('off', !yes); x.textContent = yes ? 'LIVE' : 'OFFLINE'; x.title = yes ? 'The panel responds' : 'The panel does not respond'; };
  const [l, conn, s3, asks] = await Promise.all(['ha/alerts', 'connections', 'gateways/alerts', 'ai/alerts'].map(r => api(r, undefined, 'GET', true))).catch(e => { live(!!e.state); throw e; });
  live(true);
  const failing = conn.filter(c => c.error).length;
  for (const [k, n] of Object.entries({ connections: failing, inventory: l.length, buckets: s3.length, ai: asks.waiting })) { const x = document.querySelector(`.links a[data-p=${k}] .count`); if (x) { x.textContent = n; x.hidden = !n; } }
  place(document.getElementById('foot'), h('b', {}, app_name), ` ${me.version}`, h('div', {}, `${conn.length - failing} of ${conn.length} servers connected`));
  const t = i => ({ waiting: `${i.server_name} does not respond. You need to decide.`, isolating: `Powering off ${i.server_name}…`, starting: `Starting the VMs of ${i.server_name} on another server…`, duplicated: `A VM is powered on at ${i.server_name} and on another server at the same time.`, partial: `Not all the VMs of ${i.server_name} could be started.`, done: `${i.server_name} is still down. Its VMs are already on another one.` })[i.state];
  const txt = JSON.stringify([l.map(i => [i.id, i.state]), s3, asks]); if (z.dataset.t === txt) return; z.dataset.t = txt;
  place(z, asks.closing && h('.band', {}, 'The panel has been asked to stop. It is only waiting for what is under way, and accepts nothing new.'), l.map(i => h('.band' + (['waiting', 'duplicated', 'partial'].includes(i.state) ? '.bad' : ''), {}, t(i), ' ', h('a', { href: `#/inventory?o=cluster:${i.cluster_id}&v=hosts&p=ha` }, 'View'), sim(conn.find(c => c.id === i.connection_id)?.demo))),
    s3.map(i => h('.band.bad', {}, `Bucket ${i.name}: ${i.text} `, h('a', { href: '#/buckets' }, 'View'), sim(i.demo))),
    asks.waiting > 0 && h('.band', {}, asks.waiting === 1 ? 'An AI assistant asks for something. ' : `AI assistants ask for ${asks.waiting} things. `, h('a', { href: '#/ai' }, 'Review')));
}
setInterval(() => alerts().catch(() => {}), 5000);
async function start_up() {
  try { me = await api('state'); } catch (e) { app_name ||= document.title; return authScreen('The panel cannot be opened', h('p', {}, e.message), button('Retry', 'p', start_up)); }
  app_name = me.app; document.title = app_name;
  if (!me.configured) return initialScreen();
  ({ second_factor: secondFactorScreen, enroll: enrollScreen, complete: () => { frame(); go(); alerts().catch(() => {}); } }[me.stage] || signInScreen)();
}
addEventListener('hashchange', () => me.stage === 'complete' ? go() : start_up());
start_up();
