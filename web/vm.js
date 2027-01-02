// Virtual machines: power on and off, snapshots, configuration, create, and their screen in the browser.
import { h, place, api, button, field, selector, makeForm, dialog, cancel, notice, table, can, power, ram, when_text, go, currentView, sim } from './app.js';
import { icon } from './icons.js';
import { review, ask, direct, grantPermissions } from './config.js';

const ad = () => can('admin'), op = () => can('operator');
const mini = (t, f, danger) => button(t, 'mini' + (danger ? '.danger' : ''), async () => f());
const head = (t, ...b) => h('.head.row.ends', {}, h('h2', {}, t), h('.row', {}, b));
const badge = (t, c) => h('span.badge' + (c ? '.' + c : ''), {}, t);
const GIB = 2 ** 30, size_text = b => b ? `${(b / GIB).toLocaleString(undefined, { maximumFractionDigits: 1 })} GB` : '—';
const SO = { 'ubuntu-64': 'Ubuntu', 'debian11-64': 'Debian 11', 'debian12-64': 'Debian 12', 'rhel8-64': 'RHEL 8', 'rhel9-64': 'RHEL 9', 'other5xlinux-64': 'Linux', 'windows2019srvnext-64': 'Windows Server 2022', 'windows2019srv-64': 'Windows Server 2019', 'windows9srv-64': 'Windows Server 2016', 'windows9-64': 'Windows 10', 'freebsd13-64': 'FreeBSD', 'other-64': 'Another', l26: 'Linux', win11: 'Windows 11 or Server 2022/2025', win10: 'Windows 10 or Server 2016/2019', other: 'Another', container: 'Container' };
export const system = s => SO[s] || s;
const vm = (x, op_, title, data = {}) => direct(x.conn.id, title, op_, { path: x.o.path, ...data });
const has = (x, o) => !x.conn.ops || x.conn.ops.includes(o);      // the newest platforms do not have everything yet
const lxc = x => (x.o.path || '').startsWith('lxc/');

/** A button that unfolds options. It closes when choosing, with Escape or when leaving it. */
function menu(text, ops) {
  const d = h('details.menu', {}, h('summary.button', {}, text), h('.options-menu', {}, ops.filter(Boolean).map(([t, f, danger]) => h('button' + (danger ? '.danger' : ''), { type: 'button', onclick: () => { d.open = false; Promise.resolve(f()).catch(e => notice(e.message, true)); } }, t))));
  d.addEventListener('keydown', e => { if (e.key === 'Escape') { d.open = false; d.firstChild.focus(); } });
  d.addEventListener('focusout', e => { if (!d.contains(e.relatedTarget)) d.open = false; });
  return d;
}
export function vmActions(x) {
  const e = x.o.state, on = e === 'powered_on', n = x.n, esxi = x.conn.type === 'esxi', B = (t, f, c = '') => button(t, c, async () => f());
  if (!op()) return null;
  return [on && has(x, 'console') && B('Open screen', () => openScreen(x)), !on && B(e === 'suspended' ? 'Resume' : 'Power on', () => vm(x, 'vm_power_on', e === 'suspended' ? 'Resume' : 'Power on'), 'p'),
    on && B('Shut down', () => vm(x, 'vm_shutdown', 'Shut down')),
    menu('More actions', [on && ['Restart', () => vm(x, 'vm_reboot', 'Restart')], on && !lxc(x) && has(x, 'vm_suspend') && ['Suspend', () => vm(x, 'vm_suspend', 'Suspend')], ['Take a snapshot', () => createSnapshot(x)],
      (e === 'powered_on' || x.conn.type === 'vcenter') && has(x, 'vm_migrate') && x.conn.ops && ['Move to another server', () => moveVm(x)], ad() && x.conn.ops && has(x, 'vm_ha') && ['If its server fails…', () => ifItFails(x)],
      e !== 'powered_off' && ['Power off', () => vm(x, 'vm_power_off', 'Power off'), true], on && !lxc(x) && ['Reset', () => vm(x, 'vm_reset', 'Reset'), true],
      ad() && !on && esxi && ['Remove from the inventory', () => vm(x, 'vm_unregister', 'Remove from the inventory'), true], ad() && !on && has(x, 'vm_delete') && ['Delete the VM and its disks', () => vm(x, 'vm_delete', 'Delete the VM'), true]]),
    esxi && on && h('a.button.p', { href: `#/migrate?source=${x.conn.id}&vm=${encodeURIComponent(n)}` }, 'Migrate')];
}

const placesOf = async (x, title) => {
  const zone = h('div', {}, h('p.muted', { role: 'status' }, 'Asking the servers…')), d = dialog(title, zone);
  try { return [zone, await api(`connections/${x.conn.id}/vm-places?path=${encodeURIComponent(x.o.path)}`), d]; } catch (e) { d.close(); throw e; }
};
const nothing = (zone, t) => place(zone, h('.stack', {}, h('.note', {}, t), h('.row.end', {}, cancel('Close'))));
async function moveVm(x) {
  const [zone, { move: m }] = await placesOf(x, `Move ${x.n}`), can_ = m.hosts.filter(y => !y.why), cannot = m.hosts.filter(y => y.why);
  const why = cannot.length > 0 && h('details', { open: !can_.length }, h('summary', {}, can_.length ? 'Where it cannot go, and why' : 'It cannot go to any of the others now'), h('ul.small', {}, cannot.map(y => h('li', {}, h('strong', {}, y.name), `: ${y.why}`))));
  if (m.why || !can_.length) return nothing(zone, m.why || (cannot.length ? why : m.note));
  const to = selector('Where to', 'to', can_.map(y => [y.id, y.name])), store = h('div'), choice = to.querySelector('select');
  const draw = () => { const s = can_.find(y => y.id === choice.value).storages; place(store, s && selector('Storage for its disks', 'storage', s.map(y => [y.id, `${y.name} (${size_text(y.free_space)} free)`]), null, 'Its disks are not seen from there, so they are copied.')); };
  choice.addEventListener('change', draw); draw();
  const f = makeForm([m.node && h('p.muted', {}, `It is on ${m.node} now.`), to, store, m.ways.length > 0 && selector('How the data travels', 'way', m.ways), why], 'Review', async d => review(x.conn.id, 'vm_migrate', { ...d, path: x.o.path }, zone, { go_back: () => place(zone, f) }), cancel());
  place(zone, f); choice.focus();
}
async function ifItFails(x) {
  const [zone, { ha: a }] = await placesOf(x, `If the server of ${x.n} fails`);
  if (a.why) return nothing(zone, a.why);
  const f = makeForm([selector('What happens to the VM', 'value', a.choices, a.value), a.note && h('.note.cutoff', {}, a.note)], 'Review', async d => review(x.conn.id, 'vm_ha', { ...d, path: x.o.path }, zone, { go_back: () => place(zone, f) }), cancel());
  place(zone, f); f.querySelector('select').focus();
}

function live(x, draw, wait = 'Reading the VM…') {
  const box = h('.stack', {}, wait && h('.sheet', {}, h('p.muted', {}, wait))), v = currentView();
  api(`connections/${x.conn.id}/vm?path=${encodeURIComponent(x.o.path)}`).then(e => { if (v === currentView() || box.isConnected) place(box, permission(x, e), draw(e)); }).catch(e => place(box, h('.note.bad', {}, e.message)));
  return box;
}
const permission = (x, e) => !e.permissions.vm && ad() && h('.note.cutoff', {}, h('.row.ends', {}, h('span', {}, 'The panel can see this VM, but not change it.'), button('See and grant permissions', 'p', async () => grantPermissions(x.conn))));
/** What can only be known by asking the server at the moment. */
export const now = x => live(x, e => [
  e.question && h('.note.cutoff', {}, h('strong', {}, `The VM is waiting for an answer. Answer it in ${x.conn.type === 'esxi' ? 'the ESXi web interface' : x.conn.platform}.`), h('.mono.small.output', {}, e.question)),
  e.locked && h('.note.cutoff', {}, `${x.conn.platform} has it locked by another task (${e.locked}).`),
  e.pending && h('.note.cutoff', {}, 'There are changes that will apply when it is shut down and powered on.'),
  e.ip.length > 0 && h('.sheet', {}, h('dl.data', {}, h('dt', {}, 'IP'), h('dd', {}, h('span.mono', {}, e.ip.join(', '))))),
  e.type === 'esxi' && e.state === 'powered_on' && !e.tools && h('.note', {}, 'VMware Tools does not respond inside the VM. Without it, it cannot be shut down in an orderly way from outside and its IP is not visible.')], null);

// ---------- snapshots ----------
/** ESXi gives the date as text, in universal time and with the month first. */
const when = f => { const m = /^(\d+)\/(\d+)\/(\d+) (\d+):(\d+):(\d+)$/.exec(f || ''); return m ? when_text(Date.UTC(m[3], m[1] - 1, m[2], m[4], m[5], m[6]) / 1000) : typeof f === 'number' ? when_text(f) : f || '—'; };
function createSnapshot(x) {
  const t = x.conn.type, px = t === 'proxmox', mem = x.conn.snapshot_memory, on = x.o.state === 'powered_on', checkbox = (n, t, ex, a = {}) => h('label.tick', {}, h('input', { type: 'checkbox', name: n, ...a }), h('span', {}, t, h('span.muted.small', {}, ' ' + ex)));
  ask(x.conn.id, `Take a snapshot of ${x.n}`, 'snap_create', [field('Name', 'name', { required: true, maxLength: px ? 40 : 80, autocomplete: 'off', placeholder: px ? 'before-update' : 'Before updating' }, px ? 'Letters, numbers and hyphens, starting with a letter.' : null), x.conn.snapshot_description !== false && field('Description', 'description', { maxLength: 200, placeholder: 'optional' }),
    on && !lxc(x) && mem === 'choice' && checkbox('memory', 'Also save the memory', 'when reverting, the VM is still running where it was'), on && t === 'esxi' && checkbox('still', 'Leave the disks in a consistent state', 'requires VMware Tools; cannot be combined with the memory')], d => ({ ...d, path: x.o.path }));
}
export const snapshotsPage = x => live(x, e => [op() && e.permissions.vm && h('.row', {}, button('Take snapshot', 'p', async () => createSnapshot(x))),
  h('.sheet.without', {}, e.snapshots.length ? table(['Snapshot', 'Created', 'Memory', ''], e.snapshots.map(s => {
    const n = h('.snap', {}, h('strong', {}, s.name), s.current && badge('You are here', 'good'), s.description && h('.muted.small', {}, s.description)); n.style.setProperty('--n', s.level);
    return h('tr', {}, h('td', {}, n), h('td.nw', {}, when(s.when_text)), h('td', {}, s.memory ? 'Saved' : 'No'),
      h('td', {}, ad() && e.permissions.vm && h('.row', {}, mini('Revert to this', () => vm(x, 'snap_revert', 'Revert to a snapshot', { snapshot: s.id })), mini('Delete', () => vm(x, 'snap_delete', 'Delete a snapshot', { snapshot: s.id }), true))));
  })) : h('.empty.muted', {}, 'It has no snapshots.')),
  h('p.muted.small', {}, 'A snapshot is for undoing a recent change. It is not a backup, and those kept for a long time fill up the storage.')]);

// ---------- configuration ----------
const networks = (o, r) => { const l = o.networks.map(y => y.name || y); return selector('Network', 'network', l.map(y => [y, y]), r); };
const vlan = (px, v) => px && field('VLAN', 'vlan', { type: 'number', min: 0, max: 4094, value: v || 0 }, '0 is untagged.');
const standby = () => selector('Space', 'standby', [['thin', 'Grows as it is used'], ['whole', 'Reserve everything from the start']], 'thin');
const isos = (o, v) => selector('ISO image', 'iso', [['', o.isos.length ? 'None' : 'There is no ISO in the storages'], ...o.isos.map(i => [i.id, i.name])], v, o.iso_help);
export const configPage = x => live(x, e => {
  const px = e.type !== 'esxi', only = !has(x, 'vm_edit'), ed = ad() && e.permissions.vm && !only, cont = e.kind === 'lxc', c = x.conn.id, L = d => ({ ...d, path: x.o.path }), opc = () => api(`connections/${c}/vm-options${px ? '?node=' + encodeURIComponent(e.node) : ''}`);
  const stopped = !px && e.state !== 'powered_off', running = e.state !== 'powered_off', later = running && x.conn.ops && !only && !stopped, may = k => has(x, k) && !(later && !(e.state === 'powered_on' && x.conn.live.includes(k)));
  const change = () => ask(c, `Change ${e.name}`, 'vm_edit', [field('Name', 'name', { required: true, value: e.name, maxLength: 79 }), h('.two', {}, field('vCPU', 'cpus', { type: 'number', min: 1, required: true, value: e.cpus }), !px && field('Cores per socket', 'cores_per_socket', { type: 'number', min: 1, required: true, value: e.cores_per_socket }, 'How the system sees them.')), memory(e.ram_mb)], d => L(toMb(d)));
  const B = (k, t, f, p) => ed && !stopped && may(k) && mini(t, f, p);
  return [only && ad() && h('.note', {}, `The panel does not change the configuration of the VMs of ${x.conn.platform} yet. It shows what they have.`), ed && stopped && h('.note', {}, `To change anything here, shut down the VM first. ESXi does not allow these settings to be changed while the VM is ${{ powered_on: 'running', suspended: 'suspended' }[e.state] || 'in this state'}.`), ed && later && h('.note', {}, e.state === 'powered_on' && x.conn.live.length ? 'While the VM is running, only what has a button here can be changed. The rest needs it powered off.' : 'To change anything here, power off the VM first.'),
    h('.sheet.without', {}, head('Processor and memory', B('vm_edit', 'Change', change)), h('.inside', {}, h('dl.data', {}, [['vCPU', `${e.cpus}` + (px || e.cores_per_socket === 1 ? '' : ` (${e.cpus / e.cores_per_socket} × ${e.cores_per_socket} cores)`)], ['Memory', ram(e.ram_mb)], ['System', system(e.so)], !cont && ['Boot', e.firmware === 'efi' ? 'UEFI' : 'BIOS']].filter(Boolean).map(([a, b]) => [h('dt', {}, a), h('dd', {}, b)])))),
    h('.sheet.without', {}, head('Disks', !cont && B('disk_add', 'Add disk', async () => { const o = px && await opc(); ask(c, 'Add a disk', 'disk_add', [field('Size in GB', 'disk_gb', { type: 'number', min: 1, required: true, value: 40 }), px ? selector('Storage', 'storage_name', o.storages.map(a => [a.name, a.total === 0 ? a.name : `${a.name}, ${size_text(a.free_space)} free`])) : standby()], L); })),
      e.disks.length ? table(['Disk', 'Size', 'File', ''], e.disks.map(d => h('tr', {}, h('td.nw', {}, h('strong', {}, d.key), d.rdm && badge('physical')), h('td.num', {}, size_text(d.bytes)), h('td', {}, h('span.mono.small', {}, d.file)),
        h('td', {}, !d.rdm && h('.row', {}, B('disk_expand', 'Expand', () => ask(c, `Expand ${d.key}`, 'disk_expand', [field('New size in GB', 'disk_gb', { type: 'number', min: Math.floor(d.bytes / GIB) + 1, required: true, value: Math.floor(d.bytes / GIB) + 10 }, `It has ${size_text(d.bytes)} now. It can only grow.`)], y => L({ ...y, key: d.key }))), !cont && B('disk_remove', 'Remove', () => vm(x, 'disk_remove', 'Remove a disk', { key: d.key }), true)))))) : h('.empty.muted', {}, 'It has no disks.')),
    h('.sheet.without', {}, head('Network adapters', !cont && B('nic_add', 'Add adapter', async () => { const o = await opc(); ask(c, 'Add a network adapter', 'nic_add', [networks(o), vlan(x.conn.vlan)], L); })),
      e.nics.length ? table(['NIC', 'Network', 'Model', 'MAC', ''], e.nics.map(n => h('tr', {}, h('td.nw', {}, h('strong', {}, n.key)), h('td', {}, n.network || '—', n.vlan > 0 && h('.muted.small', {}, `VLAN ${n.vlan}`)), h('td.nw', {}, n.model), h('td.mono.small.nw', {}, n.mac || 'at power on'),
        h('td', {}, h('.row', {}, B('nic_network', 'Change network', async () => { const o = await opc(); ask(c, `Network of ${n.key}`, 'nic_network', [networks(o, n.network), vlan(x.conn.vlan, n.vlan)], y => L({ ...y, key: n.key })); }), B('nic_remove', 'Remove', () => vm(x, 'nic_remove', 'Remove a network adapter', { key: n.key }), true)))))) : h('.empty.muted', {}, 'It has no network adapters.')),
    !cont && h('.sheet.without', {}, head('CD', B('cd_set', e.cd?.iso ? 'Change or eject' : 'Insert an ISO', async () => { const o = await opc(); ask(c, 'VM CD', 'cd_set', [isos(o, e.cd?.iso)], L); })), h('.inside', {}, e.cd?.iso ? h('span.mono.small', {}, e.cd.iso) : h('span.muted', {}, 'Empty.')))];
});
const memory = mb => { const g = mb % 1024 === 0; return h('.two', {}, field('Memory', 'ram', { type: 'number', min: 1, required: true, value: g ? mb / 1024 : mb }), selector('Unit', 'unit', [['GB', 'GB'], ['MB', 'MB']], g ? 'GB' : 'MB')); };
const toMb = ({ ram: r, unit, ...d }) => ({ ...d, ram_mb: unit === 'GB' ? r * 1024 : +r });

// ---------- create ----------
export async function newVm(c, node) {
  const zone = h('div', {}, h('p.muted', {}, 'Reading the server…')), guide = h('ol.guide'), d = dialog('New virtual machine', h('p.muted', {}, `On ${node || c.name}`), guide, zone), px = c.type !== 'esxi', x = { cpus: 2, cores_per_socket: 1, ram_mb: 4096, disk_gb: 40 }; d.classList.add('wide');
  const en = n => place(guide, ['System', 'Resources', 'Network and CD', 'Review'].map((t, i) => h('li', { 'aria-current': i === n ? 'step' : null, className: i < n ? 'already' : '' }, t)));
  const put = (n, ...y) => { en(n); place(zone, y); zone.querySelector('input,select')?.focus(); }, back = f => button('Back', '', async () => f());
  let o, ready; const read = async n => { o = await api(`connections/${c.id}/vm-options${px && n ? '?node=' + encodeURIComponent(n) : ''}`); x.node = o.node; };
  // ----- Linux, ready to use -----
  const G = ['System', 'Resources', 'Network', 'Access', 'Review'], enR = n => place(guide, G.map((t, i) => h('li', { 'aria-current': i === n ? 'step' : null, className: i < n ? 'already' : '' }, t)));
  const putR = (n, ...y) => { put(0, ...y); enR(n); }, tick = (n, t, yes, ex) => h('label.tick', {}, h('input', { type: 'checkbox', name: n, checked: !!yes }), h('span', {}, t, ex && h('span.muted.small', {}, ' ' + ex)));
  const kindOf = () => { place(guide); place(zone, makeForm([h('.types', {}, [['ready', 'vm', 'Linux, ready to use', 'The panel downloads the official image, checks it, and the VM starts already configured: user, IP and disks.'], ['iso', 'ds', 'Empty, or with an ISO', 'You install the system yourself on its screen. For Windows and any other.']].map(([k, ic, t, ex]) => h('label.type', {}, h('input', { type: 'radio', name: 'kind', value: k, required: true, checked: k === (x.kind || 'ready') }), icon(ic), h('span', {}, h('strong', {}, t), h('span.muted.small', {}, ex)))))],
    'Next', async (_, f) => { x.kind = f.querySelector('[name=kind]:checked').value; x.kind === 'ready' ? r1() : one(); }, cancel())); };
  const r1 = () => putR(0, makeForm([px && o.nodes.length > 1 && selector(o.node_label || 'Node', 'node', o.nodes.map(n => [n, n]), x.node), field('Name', 'name', { required: true, maxLength: px ? 63 : 79, value: x.name || '', autocomplete: 'off' }, 'Also the name inside the system, with hyphens instead of what it does not accept.'), selector('System', 'system', o.ready.map(y => [y.id, y.name]), x.system, 'Downloaded once from its maker, and checked against its published checksum. The panel needs internet the first time.')],
    'Next', async y => { Object.assign(x, y); if (px && y.node && y.node !== o.node) await read(y.node); r2(); }, back(kindOf), cancel()));
  const r2 = () => {
    const rows = h('.stack.tight', {}), row = (v = {}) => { const l = h('.row', {}, h('input', { type: 'number', min: 1, required: true, value: v.gb || 20, 'aria-label': 'Size in GB', 'data-gb': '' }), h('span', {}, 'GB in'), h('input', { value: v.mount ?? '/data', placeholder: 'unformatted', 'aria-label': 'Folder', 'data-mount': '', autocomplete: 'off' }), button('Remove', 'mini', async () => l.remove())); l.classList.add('disk-row'); return l; };
    (x.extra_disks || []).forEach(v => rows.append(row(v)));
    putR(1, makeForm([h('.two', {}, field('vCPU', 'cpus', { type: 'number', min: 1, max: o.threads || null, required: true, value: x.cpus }, o.threads ? `The server has ${o.threads} threads.` : null), memory(x.ram_mb)), selector(px ? 'Storage for the disks' : 'Datastore', 'storage_name', o.storages.map(a => [a.name, a.total === 0 ? a.name : `${a.name}, ${size_text(a.free_space)} free`]), x.storage_name), field('System disk in GB', 'disk_gb', { type: 'number', min: 10, required: true, value: x.disk_gb }),
      h('fieldset.options', {}, h('legend', {}, 'More disks'), rows, h('.row', {}, button('Add a disk', 'mini', async () => rows.append(row({ mount: rows.children.length ? '' : '/data' })))), h('small.muted', {}, 'They are formatted and mounted in that folder. Without a folder, they are left as they are.'))],
      'Next', async y => { Object.assign(x, toMb(y)); x.extra_disks = [...rows.children].map(l => ({ gb: +l.querySelector('[data-gb]').value, mount: l.querySelector('[data-mount]').value.trim() })); r3(); }, back(r1), cancel()));
  };
  const r3 = () => {
    const fixed = h('.stack', {}, h('.two', {}, field('IP with its prefix', 'ip', { value: x.ip || '', placeholder: '10.0.0.60/24', autocomplete: 'off' }, 'Check that it is free.'), field('Gateway', 'gateway_ip', { value: x.gateway_ip || '', placeholder: '10.0.0.1', autocomplete: 'off' })), h('.two', {}, field('DNS', 'dns', { value: x.dns || '', placeholder: '10.0.0.1, 1.1.1.1', autocomplete: 'off' }), field('Search domain', 'search', { value: x.search || '', placeholder: 'optional', autocomplete: 'off' })));
    const s = selector('IP address', 'how', [['dhcp', 'Automatic, by DHCP'], ['static', 'Fixed']], x.how || 'dhcp', null, { onchange: ev => { fixed.hidden = ev.target.value !== 'static'; } }); fixed.hidden = (x.how || 'dhcp') !== 'static';
    putR(2, makeForm([networks({ networks: [...o.networks] }, x.network || o.networks.map(y => y.name || y).find(y => !/management/i.test(y))), vlan(c.vlan, x.vlan), s, fixed], 'Next', async y => { if (y.how === 'static' && !y.ip.trim()) throw Object.assign(Error('Enter the IP with its prefix, or choose DHCP.'), { field: 'ip' }); Object.assign(x, y, { dhcp: y.how !== 'static' }); r4(); }, back(r2), cancel()));
  };
  const r4 = () => {
    const pass = field('Password', 'guest_password', { type: 'password', autocomplete: 'new-password' }, 'At least 10 characters. The panel does not keep it.'), show = v => { pass.hidden = v !== 'typed'; }; show(x.access || 'generated');
    putR(3, makeForm([field('User', 'username', { required: true, maxLength: 31, value: x.username || '', placeholder: 'ana', autocomplete: 'off', autocapitalize: 'off', spellcheck: false }, 'In lower case. It can act as administrator with sudo; root is left without a password.'),
      selector('How to get in', 'access', [['generated', 'With a password the panel makes up, shown once'], ['typed', 'With a password I type'], ['key', 'Only with an SSH key']], x.access || 'generated', null, { onchange: ev => show(ev.target.value) }), pass,
      h('label.field', {}, 'Public SSH keys', h('textarea', { name: 'ssh_keys', value: x.ssh_keys || '', placeholder: 'ssh-ed25519 AAAA…, one per line', spellcheck: false })), field('Time zone', 'timezone', { value: x.timezone ?? Intl.DateTimeFormat().resolvedOptions().timeZone, autocomplete: 'off' }),
      tick('tools', px ? 'Install the QEMU agent' : 'Install VMware Tools (open-vm-tools)', x.tools ?? true, 'so that the panel sees its IP and can shut it down in order; the VM needs internet, unless its image already brings it')], 'Review', async y => {
      const { guest_password: secret, ...rest } = y; Object.assign(x, rest); const { kind, how, so, iso, firmware, cores_per_socket: _, ...z } = x; await review(c.id, 'vm_install', { ...z, ...(y.access === 'typed' ? { guest_password: secret } : {}) }, zone, { go_back: r4, text: 'Create' }); enR(4); }, back(r3), cancel()));
  };

  // ----- empty, or with an ISO -----
  const one = () => put(0, makeForm([px && o.nodes.length > 1 && selector(o.node_label || 'Node', 'node', o.nodes.map(n => [n, n]), x.node), field('Name', 'name', { required: true, maxLength: px ? 63 : 79, value: x.name || '', autocomplete: 'off' }, c.ops ? null : px ? 'Letters, numbers, dots and hyphens.' : null), selector('System you are going to install', 'so', o.systems, x.so, 'It decides which virtual disks and adapters it gets.'), selector('Boot', 'firmware', [['efi', 'UEFI, the usual choice today'], ['bios', 'BIOS, for old systems']], x.firmware || 'efi')],
    'Next', async y => { Object.assign(x, y); if (px && y.node && y.node !== o.node) await read(y.node); two(); }, ready && back(kindOf), cancel()));
  const two = () => put(1, makeForm([h('.two', {}, field('vCPU', 'cpus', { type: 'number', min: 1, max: o.threads || null, required: true, value: x.cpus }, o.threads ? `The server has ${o.threads} threads.` : null), !px && field('Cores per socket', 'cores_per_socket', { type: 'number', min: 1, required: true, value: x.cores_per_socket })), memory(x.ram_mb),
    selector(px ? 'Storage for the disk' : 'Datastore', 'storage_name', o.storages.map(a => [a.name, a.total === 0 ? a.name : `${a.name}, ${size_text(a.free_space)} free`]), x.storage_name), h('.two', {}, field('Disk in GB', 'disk_gb', { type: 'number', min: 1, required: true, value: x.disk_gb }), !px && standby())], 'Next', async y => { Object.assign(x, toMb(y)); three(); }, back(one), cancel()));
  const three = () => put(2, makeForm([networks({ networks: [...o.networks] }, x.network || o.networks.map(y => y.name || y).find(y => !/management/i.test(y))), vlan(c.vlan, x.vlan), isos(o, x.iso)], 'Review', async y => { Object.assign(x, y); const z = { ...x }; await review(c.id, 'vm_create', z, zone, { go_back: three, text: 'Create' }); en(3); }, back(two), cancel()));
  try {
    await read(node);
    if (px && !o.permissions.vm) return place(zone, h('p', {}, 'The panel cannot create VMs on this Proxmox yet.'), h('.row', {}, button('See and grant permissions', 'p', async () => { d.close(); await grantPermissions(c); }), cancel()));
    if (!o.storages.length) return place(zone, h('.note.bad', {}, 'There is no storage where the disk can be kept. Add one first.'));
    ready = o.ready.length > 0; ready ? kindOf() : one();
  } catch (e) { place(zone, h('.note.bad', {}, e.message), cancel('Close')); }
}

// ---------- screen ----------
const openScreen = x => { location.hash = '#/screen?' + new URLSearchParams({ c: x.conn.id, r: x.o.path }); };
let connected = null;
export async function screen(_, pair) {
  const c = (await api('connections')).find(y => String(y.id) === pair.get('c')), v = c?.inventory?.vms.find(y => y.path === pair.get('r'));
  if (!v) throw Error('That VM is no longer in the panel.');
  const { default: RFB } = await import('./novnc/core/rfb.js');
  const canvas = h('.canvas'), cur = h('span.muted', { role: 'status' }, 'Connecting…'), here = currentView(), other_one = h('span'), frame = h('.screen', {});
  const release = () => { const r = connected; connected = null; try { r?.disconnect(); } catch { /* it was already closed */ } };
  const connect = async () => {
    release(); cur.textContent = 'Connecting…'; place(canvas);
    const p = await api(`connections/${c.id}/console`, { path: v.path });
    place(other_one, p.web && h('a.button', { href: p.web, target: '_blank', rel: 'noopener noreferrer' }, 'Open in the ESXi web interface'));
    if (here !== currentView()) return;
    const w = new WebSocket(`wss://${location.host}/api/screen/${p.ticket_id}`, ['binary']); let reason = '';
    w.addEventListener('close', e => { reason = e.reason || (e.code === 4403 ? 'The panel did not allow access: the permission expired or your session ended.' : ''); });
    const r = new RFB(canvas, w, { shared: true, ...(p.password ? { credentials: { password: p.password } } : {}) });
    connected = r; r.scaleViewport = true; r.background = 'transparent'; r.focusOnClick = true;
    r.addEventListener('connect', () => { cur.textContent = 'Connected. Click on the screen to type.'; r.focus(); });
    r.addEventListener('securityfailure', () => { cur.textContent = 'The server did not accept access to the screen.'; });
    r.addEventListener('disconnect', e => { if (connected === r) { connected = null; cur.textContent = reason || (e.detail.clean ? 'Disconnected.' : 'The connection was cut. Press "Reconnect".'); } });
  };
  const B = (t, f) => button(t, '', async () => f());
  frame.append(h('.row.ends', {}, h('.headline', {}, icon('vm', 'on'), h('div', {}, h('h1', {}, v.name, sim(c.demo)), cur)), h('.row', {}, B('Ctrl+Alt+Del', () => connected?.sendCtrlAltDel()), B('Full screen', () => canvas.requestFullscreen()), B('Reconnect', connect), other_one, h('a.button', { href: '#/inventory?' + new URLSearchParams({ o: `vm:${c.id}:${v.path}`, v: 'hosts' }) }, 'Back to the VM'))), canvas);
  addEventListener('hashchange', release, { once: true });
  setTimeout(() => connect().catch(e => { cur.textContent = e.message; }));
  return frame;
}
