// A server's network and storage: what is there now, and forms that always end in "this is what is going to be done".
import { h, place, api, button, field, selector, makeForm, dialog, cancel, notice, table, can, gb, go, askRoot, currentView } from './app.js';
import { icon } from './icons.js';
import { addBucket } from './bucket.js';

const ad = () => can('admin');
const badge = (t, c) => h('span.badge' + (c ? '.' + c : ''), {}, t);
const vlan = n => n === 4095 ? 'all VLANs' : n ? `VLAN ${n}` : 'no VLAN';
const speedText = n => n >= 1000 ? `${(n / 1000).toLocaleString(undefined)} Gb/s` : `${n} Mb/s`;
const checkedValues = (f, n) => [...f.querySelectorAll(`[name="${n}"]:checked`)].map(x => x.value);
const checkbox = (n, v, t, yes, ex) => h('label.tick', {}, h('input', { type: 'checkbox', name: n, value: v, checked: !!yes }), h('span', {}, t, ex && h('span.muted.small', {}, ' ' + ex)));
const group = (t, ...c) => h('fieldset.options', {}, h('legend', {}, t), c);
const head = (t, ...b) => h('.head.row.ends', {}, h('h2', {}, t), h('.row', {}, b));
const mini = (t, f, danger) => button(t, 'mini' + (danger ? '.danger' : ''), async () => f());

// ---------- review, apply and follow ----------
const END = { done: ['Done', 'good'], failed: ['It could not be done. What had been changed has been undone.', 'bad'], undone: ['It undid itself', 'cutoff'], uncertain: ['Not confirmed: check the server', 'bad'] };
export const stepList = (steps, step, cur) => h('ol.steps', {}, steps.map((p, i) => h('li' + (step > i ? '.already' : step === i && cur ? '.' + cur : ''), {}, h('span', {}, p.text))));
/** The password the panel made up for a new VM: it can be seen once. */
export const guestPassword = id => { const z = h('span', {}); place(z, button('See the password', 'p', async () => { const p = await api(`changes/${id}/password`, {}); place(z, h('.note.good', {}, h('div', {}, 'User ', h('b.mono', {}, p.username), ', password ', h('b.mono', {}, p.password)), h('.row', {}, mini('Copy the password', async () => { await navigator.clipboard.writeText(p.password); notice('Copied.'); }), h('span.muted.small', {}, 'It is not shown again.')))); })); return z; };
/** Shows the plan in the area, applies it if confirmed and follows the result. */
export async function review(cid, op, data, zone, { go_back, then, text } = {}) {
  const c = await api(`connections/${cid}/changes`, { op, data });
  const list = (step, cur) => stepList(c.steps, step, cur);
  const commands = h('details', {}, h('summary', {}, 'See the exact commands'), h('pre.order', {}, c.steps.map(p => p.order).join('\n')));
  const follow = async () => {
    let r = c, v = currentView();
    const draw = () => place(zone, h('.stack', { 'aria-live': 'polite' }, h('h3', {}, c.title), list(r.step, 'now'), r.doing && h('p', {}, r.doing),
      h('p.muted.small', {}, c.risk && r.step >= c.steps.length ? 'Checking that the panel can get into the server again…' : c.risk ? 'If the panel loses contact with the server, the server undoes it by itself in a minute.' : 'You can close this window: the change goes on and stays in the activity log.')));
    draw();
    while (['prepared', 'applying'].includes(r.state)) {
      await new Promise(s => setTimeout(s, 700));
      if (!zone.isConnected) { if (r.state === 'applying') notice('The change is still in progress. See the result in Activity log.'); return; }
      const n = await api('changes/' + c.id, undefined, 'GET', true).catch(() => r); if (n.step !== r.step || n.state !== r.state || n.doing !== r.doing) { r = n; draw(); }
    }
    const [t, k] = c.no_undo && r.state === 'failed' ? ['It could not be done', 'bad'] : END[r.state], good = r.state === 'done', dlg = zone.closest('dialog');
    if (!dlg.dataset.touched) { dlg.dataset.touched = '1'; dlg.addEventListener('close', () => { if (v === currentView()) go(); }); }
    place(zone, h('.stack', { 'aria-live': 'polite' }, h('h3', {}, c.title), list(good ? c.steps.length : r.state === 'undone' ? 0 : r.step, good || r.state === 'undone' ? '' : 'bad'), h('.note.' + k, {}, h('strong', {}, t), r.output && h('.mono.small.output', {}, r.output)),
      r.password && guestPassword(c.id),
      h('.row', {}, good && then ? button('Continue', 'p', then) : h('button.button.p', { type: 'button', onclick: () => dlg.close() }, 'Close'), !good && go_back && button('Back to the details', '', go_back))));
  };
  place(zone, h('.stack', {}, h('h3', {}, c.title), list(-1), commands, c.warnings.length > 0 && h('.note' + (c.risk || c.erases ? '.cutoff' : ''), {}, c.warnings.length === 1 ? c.warnings[0] : h('ul.tight', {}, c.warnings.map(a => h('li', {}, a)))),
    makeForm([c.confirm && field(c.confirm.asks, 'confirmation', { required: true, autocomplete: 'off', spellcheck: false })], text || (c.erases ? 'Confirm and apply' : 'Apply'),
      async d => { await api(`changes/${c.id}/apply`, d); follow().catch(e => notice(e.message, true)); }, go_back && button('Back', '', go_back), cancel())));
  zone.querySelector('[name=confirmation]')?.focus();
}
/** Dialog with a form that leads to the review when submitted. Going back keeps what was typed. */
export function ask(cid, title, op, fields, read = d => d, wide) {
  const zone = h('div'), d = dialog(title, zone); if (wide) d.classList.add('wide');
  const f = makeForm(fields, 'Review', async (x, form) => review(cid, op, read(x, form), zone, { go_back: () => place(zone, f) }), cancel());
  place(zone, f); f.querySelector('input:not([type=checkbox]):not([type=radio]),select')?.focus();
  return f;
}
/** Without a form: straight to the review. */
export async function direct(cid, title, op, data) { const z = h('div'), d = dialog(title, z); await review(cid, op, data, z).catch(e => { d.close(); throw e; }); }

async function loaded(x, draw) {
  const c = x.conn || x.o, box = h('.stack', {}, h('.sheet', {}, h('p.muted', {}, 'Reading the server\'s configuration…'))), v = currentView();
  api(`connections/${c.id}/config`).then(e => { if (v === currentView() || box.isConnected) place(box, draw(c, e)); }).catch(e => place(box, h('.note.bad', {}, e.message)));
  return box;
}
const deVcenter = e => (e.vcenter || e.vds?.length > 0) && h('.note.cutoff', {}, e.vcenter ? `This server is managed by a vCenter (${e.vcenter}). It is better to make the network changes there. ` : '', e.vds?.length > 0 && `It has distributed switches (${e.vds.join(', ')}): the panel does not touch them.`);

// ==================== ESXi: network ====================
const nicText = n => n.link ? speedText(n.speed) : 'no link';
function diagram(e, s) {
  const gs = e.groups.filter(g => g.switch === s.name), nic = u => e.nics.find(n => n.name === u) || { name: u };
  const role = u => s.actives.includes(u) ? 'active' : s.standby.includes(u) ? 'standby' : 'unused';
  return h('.diagram', {}, h('.side-a', {}, gs.length ? gs.map(g => h('.plug', {}, h('span', {}, icon('network'), h('strong', {}, g.name), h('span.muted.small', {}, ' ' + vlan(g.vlan))), h('span.small', {}, g.vmk.map(k => badge(`${k} · ${e.vmk.find(v => v.name === k)?.ip || 'no IP'}`, 'good'))),
    ad() && h('.row.tight', {}, mini('VLAN', () => ask(e.cid, `Change the VLAN of ${g.name}`, 'portgroup_edit', [field('VLAN', 'vlan', { type: 'number', min: 0, max: 4095, required: true, value: g.vlan }, '0 is untagged. 4095 lets all of them through to the VM.')], d => ({ ...d, name: g.name }))), !g.management && mini('Delete', () => direct(e.cid, 'Delete port group', 'portgroup_delete', { name: g.name }), true)))) : h('p.muted.small', {}, 'No port groups.')),
  h('.trunk', { 'aria-hidden': 'true' }), h('.side-b', {}, s.uplinks.length ? s.uplinks.map(u => h('.plug' + (nic(u).link ? '.live' : ''), {}, h('span', {}, icon('nic'), h('strong', {}, u), h('span.muted.small', {}, ` ${nicText(nic(u))}, ${role(u)}`)))) : h('p.muted.small', {}, 'No NICs: internal traffic only.')));
}
/** The switch's NICs, in order, each one active, standby or out. */
function machine(e, s) {
  const order = [...(s?.actives || []), ...(s?.standby || []), ...(s?.unused || [])], free_ones = e.nics.filter(n => !n.switch || n.switch === s?.name).sort((a, b) => (order.indexOf(a.name) + 99) % 99 - (order.indexOf(b.name) + 99) % 99 || a.name.localeCompare(b.name, 'en', { numeric: true }));
  const l = h('.nics', {}, free_ones.length ? free_ones.map(n => h('.row', { 'data-nic': n.name }, h('button.button.mini', { type: 'button', 'aria-label': `Move ${n.name} up`, title: 'Move up', onclick: ev => { const f = ev.target.closest('[data-nic]'); f.previousElementSibling?.before(f); } }, '↑'),
    h('span.grows', {}, h('strong', {}, n.name), h('span.muted.small', {}, ` ${nicText(n)}, ${n.model}`)), h('select.mini', { 'aria-label': `Use of ${n.name}` }, [['', 'Do not use'], ['actives', 'Active'], ['standby', 'Standby']].map(([v, t]) => h('option', { value: v, selected: v === (s?.actives.includes(n.name) ? 'actives' : s?.standby.includes(n.name) ? 'standby' : '') }, t))))) : h('p.muted', {}, 'No NICs left.'));
  return { node: group('Physical NICs', l, h('small.muted', {}, 'Standby NICs come in if the active ones fail. The order matters if you choose "Fixed order".')), read: () => { const r = { actives: [], standby: [] }; l.querySelectorAll('[data-nic]').forEach(f => { const v = f.querySelector('select').value; if (v) r[v].push(f.dataset.nic); }); return r; } };
}
function formSwitch(e, s) {
  const t = machine(e, s), adv = [h('.two', {}, field('MTU', 'mtu', { type: 'number', min: 1280, max: 9000, required: true, value: s?.mtu || 1500 }, '1500 is the usual value. 9000 for storage, if the whole network supports it.'), selector('NIC teaming', 'teaming', Object.entries(e.teaming), s?.teaming || 'portid'))];
  ask(e.cid, s ? `Change ${s.name}` : 'New switch', s ? 'switch_edit' : 'switch_create', [!s && field('Name', 'name', { required: true, maxLength: 31, value: 'vSwitch' + [...Array(99).keys()].find(i => !e.switches.some(y => y.name === 'vSwitch' + i)) }), t.node, adv], d => ({ ...d, name: s?.name || d.name, ...t.read() }), true);
}
const chooseSwitch = e => selector('Switch', 'switch', e.switches.map(s => [s.name, s.name]), e.switches.at(-1)?.name);
const ipFields = v => { const f = h('.two', {}, field('IP', 'ip', { placeholder: '10.0.20.11', autocomplete: 'off', value: v?.ip || '' }), field('Netmask', 'netmask', { value: v?.netmask || '255.255.255.0', autocomplete: 'off' }));
  const c = checkbox('dhcp', '1', 'Request the IP by DHCP', v?.type === 'dhcp'), i = c.querySelector('input'), p = () => { f.hidden = i.checked; }; i.addEventListener('change', p); p(); return [f, c]; };
function formVmk(e, v) {
  ask(e.cid, v ? `Change ${v.name}` : 'New server interface', v ? 'vmk_edit' : 'vmk_create', [!v && h('p.muted', {}, 'It is an IP of the ESXi host itself: to reach a storage array or an NFS server, or for vMotion.'), !v && h('.two', {}, field('Name of its network', 'group', { required: true, maxLength: 60, placeholder: 'Storage' }, 'A port group with this name is created.'), chooseSwitch(e), field('VLAN', 'vlan', { type: 'number', min: 0, max: 4095, value: 0 }, '0 is untagged.')),
    ...ipFields(v), field('MTU', 'mtu', { type: 'number', min: 1280, max: 9000, required: true, value: v?.mtu || 1500 }), !v && h('details', {}, h('summary', {}, 'Services that use it'), h('.stack.tight', {}, Object.entries(e.services).map(([k, t]) => checkbox('services', k, t))), h('small.muted', {}, 'For iSCSI and NFS none needs to be ticked.'))],
  (d, f) => ({ ...d, name: v?.name, services: checkedValues(f, 'services') }));
}
function formNic(e, n) {
  ask(e.cid, `Configure ${n.name}`, 'nic_edit', [h('dl.data', {}, [['Model', n.model], ['MAC', n.mac], ['Now', nicText(n)], ['Switch', n.switch || 'none']].map(([a, b]) => [h('dt', {}, a), h('dd', {}, b)])),
    selector('Speed', 'speed', [['auto', 'Automatic'], ['1000', '1 Gb/s fixed'], ['2500', '2.5 Gb/s fixed'], ['5000', '5 Gb/s fixed'], ['10000', '10 Gb/s fixed'], ['25000', '25 Gb/s fixed'], ['40000', '40 Gb/s fixed'], ['50000', '50 Gb/s fixed'], ['100000', '100 Gb/s fixed'], ['100', '100 Mb/s fixed']], n.auto ? 'auto' : n.speed, 'Automatic is recommended. The MTU and the active or standby use are chosen on the switch.')], d => ({ ...d, name: n.name }));
}
function networkEsxi(c, e) {
  e.cid = c.id;
  return [deVcenter(e), ad() && h('.row', {}, button('New switch', 'p', async () => formSwitch(e)), button('New port group', '', async () => ask(c.id, 'New port group', 'portgroup_create', [field('Name', 'name', { required: true, maxLength: 60 }, 'The network you will choose in the VMs.'), h('.two', {}, chooseSwitch(e), field('VLAN', 'vlan', { type: 'number', min: 0, max: 4095, value: 0 }, '0 is untagged.'))])), button('New server interface', '', async () => formVmk(e))),
    e.switches.map(s => h('.sheet.without', {}, h('.head.row.ends', {}, h('.row', {}, h('h2', {}, s.name), s.management && badge('Carries management', 'cutoff'), h('span.muted.small', {}, `MTU ${s.mtu}. ${e.teaming[s.teaming]}`)), ad() && h('.row', {}, mini('Edit', () => formSwitch(e, s)), !s.management && mini('Delete', () => direct(c.id, 'Delete switch', 'switch_delete', { name: s.name }), true))), diagram(e, s))),
    h('.sheet.without', {}, head('Server interfaces'), table(['Interface', 'IP', 'Network', 'MTU', 'Services', ''], e.vmk.map(v => h('tr', {}, h('td.nw', {}, h('strong', {}, v.name)), h('td', {}, v.ip || '—', h('.muted.small', {}, v.type === 'dhcp' ? 'by DHCP' : v.netmask)), h('td', {}, v.group || v.vds), h('td.num', {}, v.mtu), h('td', {}, v.labels.map(t => e.services[t] || t).join(', ') || '—'),
      h('td', {}, v.management ? h('span.muted.small', {}, 'Protected: the panel comes in through it') : ad() && h('.row', {}, mini('Edit', () => formVmk(e, v)), mini('Delete', () => direct(c.id, 'Delete interface', 'vmk_delete', { name: v.name }), true))))))),
    h('.sheet.without', {}, head('Physical NICs'), table(['NIC', 'Link', 'MTU', 'Switch', 'Model', 'MAC', ''], e.nics.map(n => h('tr', {}, h('td.nw', {}, h('strong', {}, n.name)), h('td', {}, badge(nicText(n), n.link ? 'good' : ''), h('.muted.small', {}, n.auto ? 'automatic' : 'fixed')), h('td.num', {}, n.mtu), h('td.nw', {}, n.switch || 'free_space'), h('td', {}, n.model, h('.muted.small', {}, n.controller)), h('td.nw', {}, h('span.mono.small', {}, n.mac)), h('td', {}, ad() && mini('Configure', () => formNic(e, n)))))))];
}

// ==================== ESXi: storage ====================
const USAGE = { free_space: ['No partitions', 'good'], boot: ['ESXi boot disk', ''], datastore: ['Datastore', ''], partitions: ['Has partitions', 'cutoff'], out: ['Offline', 'bad'] };
const kind = d => d.local ? `Local${d.ssd ? ', SSD' : ''}` : `LUN ${d.lun ?? '?'}, ${{ iscsi: 'iSCSI', fc: 'fiber' }[d.transport] || d.transport || 'SAN'}`;
const chap = () => h('details', {}, h('summary', {}, 'The array asks for user and secret (CHAP)'), h('.two', {}, field('CHAP user', 'chap_user', { autocomplete: 'off' }), field('CHAP secret', 'chap_password', { type: 'password', autocomplete: 'new-password' }, '12 to 16 characters. The panel does not store it.')));
const arrayFields = () => [h('.two', {}, field('Array address', 'address', { required: true, placeholder: '10.0.30.10', autocomplete: 'off' }, 'The IP of its iSCSI port.'), field('Port', 'port', { type: 'number', required: true, value: 3260 }))];
const iqn = t => h('.stack.tight', {}, h('span.muted.small', {}, 'Name of this server (IQN), to authorize it on the array:'), h('.row', {}, h('code', {}, t), mini('Copy', async () => { await navigator.clipboard.writeText(t); notice('Copied.'); })));
function storageEsxi(c, e) {
  e.cid = c.id; const i = e.iscsi;
  return [deVcenter(e), ad() && h('.row', {}, button('Add storage', 'p', async () => wizard(c)), button('Find new disks', '', async () => direct(c.id, 'Find new disks', 'rescan_now', {}))),
    h('.sheet.without', {}, head('Datastores'), table(['Name', 'Type', 'Free', 'Capacity', 'Located on', ''], e.datastores.map(d => h('tr', {}, h('td.nw', {}, h('strong', {}, d.name), !d.mounted && badge('not mounted', 'cutoff')), h('td', {}, d.type), h('td.num', {}, gb(d.free_space)), h('td.num', {}, gb(d.total)), h('td', {}, h('span.mono.small', {}, d.remote || d.disks.join(', ') || '—')), h('td', {}, ad() && mini(d.remote ? 'Remove' : 'Delete', () => direct(c.id, d.remote ? 'Remove datastore' : 'Delete datastore', 'ds_remove', { name: d.name }), true)))))),
    h('.sheet.stack', {}, h('.row.ends', {}, h('.row', {}, h('h2', {}, 'iSCSI storage arrays'), badge(i.is_active ? 'Enabled' : 'Disabled', i.is_active ? 'good' : '')), ad() && (i.is_active ? button('Connect array', '', async () => ask(c.id, 'Connect array', 'iscsi_target', [...arrayFields(), chap()])) : button('Enable iSCSI', '', async () => direct(c.id, 'Enable iSCSI', 'iscsi_enable', {})))),
      i.is_active ? [i.iqn && iqn(i.iqn), i.targets.length ? h('ul.plain', {}, i.targets.map(t => h('li.row.ends', {}, h('span.mono', {}, t), ad() && mini('Remove', () => direct(c.id, 'Remove array', 'iscsi_remove', { name: t }), true)))) : h('p.muted', {}, 'No storage array connected yet.')] : h('p.muted', {}, 'Enable it to use LUNs from a storage array over the network.')),
    h('.sheet.without', {}, head('Disks and LUNs the server sees'), table(['Disk', 'Kind', 'Capacity', 'Use', ''], e.disks.map(d => h('tr', {}, h('td', {}, h('strong', {}, d.model || d.name), h('.mono.small.muted', {}, d.id)), h('td.nw', {}, kind(d)), h('td.num', {}, gb(d.total)), h('td', {}, badge(...USAGE[d.usage]), d.datastores.length > 0 && h('.small', {}, d.datastores.join(', '))), h('td', {}, ad() && d.usage === 'free_space' && mini('Create datastore', () => wizard(c, { type: d.local ? 'disk' : 'lun', disk: d.id })))))))];
}

// ---------- wizard ----------
const TYPES = { lun: ['ds', 'LUN of a storage array', 'A disk on the network, over iSCSI or fibre. Several servers can share it.'], disk: ['disk', 'Local disk', 'A disk in this server. The others do not see it.'], nfs: ['ungrouped', 'NFS folder', 'A folder on a NAS or another server. Nothing is formatted.'], s3: ['buckets', 'S3 bucket', 'From Amazon, MinIO or another. For ISO images, templates and backups, not for VM disks.'] };
const picker = (l, cabs, row, usable, value) => h('.picker', {}, table(['', ...cabs], l.map(x => h('tr' + (usable(x) ? '' : '.powered_off'), { onclick: ev => { const r = ev.currentTarget.querySelector('input'); if (!r.disabled) r.checked = true; } }, h('td', {}, h('input', { type: 'radio', name: 'chosen', value: x.id, required: true, disabled: !usable(x), checked: value === x.id && usable(x), 'aria-label': `Choose ${x.id}` })), row(x)))));

const usagePx = u => badge({ partitions: 'Has partitions', mounted: 'In use' }[u] || u || 'Unused', u ? '' : 'good');

/** Add storage, step by step: type, device, name and review. */
export function wizard(c, previous = {}) {
  const zone = h('div'), guide = h('ol.guide'), d = dialog('Add storage', h('p.muted', {}, `On ${c.name}`), guide, zone), px = c.type === 'proxmox', x = { ...previous }; d.classList.add('wide');
  let e;
  const en = n => place(guide, ['Type', x.type === 'nfs' ? 'Folder' : x.type === 'disk' ? 'Disk' : 'LUN', 'Name', 'Review'].map((t, i) => h('li', { 'aria-current': i === n ? 'step' : null, className: i < n ? 'already' : '' }, t)));
  const put = (...n) => { place(zone, h('.stack', {}, n)); zone.querySelector('input:checked,input:not([type=hidden]):not([disabled]),button')?.focus(); };
  const read = async () => { put(h('p.muted', {}, 'Reading the server…')); e = await api(`connections/${c.id}/config`); };
  const failure = err => { put(h('.note.bad', {}, err.message), h('.row', {}, button('Back', '', async () => type()), cancel())); };
  const step = f => async () => { try { await f(); } catch (err) { failure(err); } };
  const type = () => { en(0); put(makeForm([h('.types', {}, Object.entries(TYPES).map(([k, [ic, t, ex]]) => h('label.type', {}, h('input', { type: 'radio', name: 'type', value: k, required: true, checked: k === (x.type || 'lun') }), icon(ic), h('span', {}, h('strong', {}, t), h('span.muted.small', {}, ex)))))], 'Next', async (_, f) => { x.type = checkedValues(f, 'type')[0]; delete x.disk; if (x.type === 's3') { d.close(); return addBucket(c); } step(where)(); }, cancel())); };
  const back = f => button('Back', '', async () => step(f)());
  const where = async () => { en(1); await read(); return x.type === 'nfs' ? nfs() : px ? (x.type === 'disk' ? diskPx() : lunPx()) : disk(); };
  const permissions = q => px && !e.permissions[q] && [h('p', {}, 'The panel can only read on this Proxmox. Give it write permissions first.'), h('.row', {}, button('See and grant permissions', 'p', async () => { d.close(); await grantPermissions(c); }), back(type), cancel())];
  // ----- ESXi -----
  const disk = () => {
    const lun = x.type === 'lun', l = e.disks.filter(y => y.local !== lun).sort((a, b) => (b.usage === 'free_space') - (a.usage === 'free_space') || a.lun - b.lun), i = e.iscsi;
    put(l.length ? makeForm([picker(l, ['Disk', 'Kind', 'Capacity', 'Use'], y => [h('td', {}, h('strong', {}, y.model || y.name), h('.mono.small.muted', {}, y.id)), h('td.nw', {}, kind(y)), h('td.num', {}, gb(y.total)), h('td', {}, badge(...USAGE[y.usage]), y.datastores.length > 0 && h('.small', {}, y.datastores.join(', ')))], y => y.usage === 'free_space', x.disk),
      h('p.muted.small', {}, 'Only disks without partitions can be chosen. When reviewing, the panel reads the disk, and refuses to format it if it finds data.')], 'Next', async (_, f) => { x.disk = checkedValues(f, 'chosen')[0]; x.size_text = l.find(y => y.id === x.disk).total; name(); }, back(type), cancel())
      : [h('p', {}, lun ? 'This server does not see any LUN yet.' : 'There are no more local disks.'), h('.row', {}, back(type), cancel())],
    lun && h('.note', {}, h('.row.ends', {}, h('span', {}, 'The LUN is on an iSCSI array that does not appear here'), h('.row', {}, i.is_active ? mini('Connect array', array) : mini('Enable iSCSI', () => review(c.id, 'iscsi_enable', {}, zone, { go_back: step(where), then: step(async () => { await read(); array(); }) })), mini('Search again', () => review(c.id, 'rescan_now', {}, zone, { go_back: step(where), then: step(where) }))))));
  };
  const array = () => put(h('h3', {}, 'Connect a storage array'), e.iscsi.iqn && iqn(e.iscsi.iqn), makeForm([...arrayFields(), chap()], 'Review', async y => review(c.id, 'iscsi_target', y, zone, { go_back: array, then: step(where) }), back(where), cancel()));
  // ----- Proxmox -----
  const node = () => (e.nodes.find(n => !n.off) || {}).name;
  const diskPx = () => {
    const missing = permissions('disks'); if (missing) return put(missing);
    const l = e.nodes.flatMap(n => n.disks.map(y => ({ ...y, id: `${n.name}|${y.id}`, node: n.name, real: y.id })));
    put(makeForm([picker(l, ['Disk', 'Node', 'Capacity', 'Use'], y => [h('td', {}, h('strong', {}, y.model || y.path), h('.mono.small.muted', {}, `${y.path}, serial ${y.serial || '?'}`)), h('td', {}, y.node), h('td.num', {}, gb(y.total)), h('td', {}, usagePx(y.usage))], y => !y.usage, x.chosen)], 'Next', async (_, f) => { x.chosen = checkedValues(f, 'chosen')[0]; const y = l.find(z => z.id === x.chosen); Object.assign(x, { disk: y.real, node: y.node, size_text: y.total }); name(); }, back(type), cancel()));
  };
  const lunPx = async () => {
    const missing = permissions('storage_name'); if (missing) return put(missing);
    const cs = e.storages.filter(a => a.type === 'iscsi'); if (!cs.length) return arrayPx();
    put(h('p.muted', {}, 'Asking the arrays…'));
    const l = (await Promise.all(cs.map(a => api(`connections/${c.id}/browse`, { what: 'lun', node: node(), storage_name: a.name }).then(r => r.map(y => ({ ...y, array: a.name }))).catch(er => { notice(`${a.name}: ${er.message}`, true); return []; })))).flat();
    put(l.length ? makeForm([picker(l, ['LUN', 'Array', 'Capacity', 'Use'], y => [h('td', {}, h('strong', {}, `LUN ${y.lun}`), h('.mono.small.muted', {}, y.id.split(':').slice(1).join(':'))), h('td', {}, y.array), h('td.num', {}, gb(y.total)), h('td', {}, y.used ? badge(y.used) : badge('Free in Proxmox', 'good'))], y => !y.used, x.lun), h('p.muted.small', {}, 'Proxmox does not show here whether a LUN has data. It checks when preparing it, and refuses if there is any.')], 'Next', async (_, f) => { x.lun = checkedValues(f, 'chosen')[0]; x.node = node(); name(); }, back(type), cancel())
      : [h('p', {}, 'The connected arrays offer no LUN to this Proxmox.'), h('.row', {}, back(type), cancel())], h('.note', {}, h('.row.ends', {}, h('span', {}, 'The LUN is on another array'), mini('Connect another array', arrayPx))));
  };
  const arrayPx = () => put(h('h3', {}, 'Connect an iSCSI array'), makeForm(arrayFields(), 'Search', async y => {
    const ds = await api(`connections/${c.id}/browse`, { ...y, what: 'iscsi', node: node() });
    if (!ds.length) throw Error('That array offers no target to this Proxmox.');
    put(h('h3', {}, 'Connect an iSCSI array'), makeForm([selector('Target', 'target', ds.map(z => [z.target, z.target])), field('Name in Proxmox', 'name', { required: true, placeholder: 'array', maxLength: 40 }, 'Letters, numbers and hyphens.')], 'Review', async z => review(c.id, 'iscsi_create', { ...y, ...z }, zone, { go_back: arrayPx, then: step(where) }), button('Back', '', async () => arrayPx()), cancel()));
  }, back(type), cancel()));
  // ----- common -----
  const usage = (ops, yes) => group('What it will be used for', ops.map(([k, t]) => checkbox('content', k, t, yes.includes(k))));
  const nfs = () => {
    const missing = permissions('storage_name'); if (missing) return put(missing);
    const out_path = h('div'), f = makeForm([h('.two', {}, field('NFS server', 'server_name', { required: true, placeholder: '10.0.30.20', autocomplete: 'off', value: x.nfs?.server_name || '' }), field('Folder', 'path', { required: true, placeholder: '/volumen1/vm', autocomplete: 'off', value: x.nfs?.path || '' })), out_path,
      !px && [selector('Version', 'version', [['3', 'NFS 3'], ['4.1', 'NFS 4.1']], x.nfs?.version || '3', 'The same on all servers. Do not mix both on one folder: it would damage the VMs.'), checkbox('read_only', '1', 'Read-only', x.nfs?.read_only, 'for example, for ISO images')]], 'Next', async y => { x.nfs = y; name(); },
    px && button('See which folders it offers', '', async () => { const l = await api(`connections/${c.id}/browse`, { what: 'nfs', node: node(), server_name: f.elements.server_name.value }); place(out_path, l.length ? h('.row', {}, l.map(y => mini(y.path, () => { f.elements.path.value = y.path; }))) : h('p.muted', {}, 'It offers none to this Proxmox.')); }), back(type), cancel());
    put(f);
  };
  const name = () => {
    en(2); const n = x.type === 'nfs';
    put(makeForm([field('Name of the ' + (px ? 'storage' : 'datastore'), 'name', { required: true, maxLength: px ? 40 : 42, value: x.name || '', autocomplete: 'off' }, px ? 'Letters, numbers and hyphens, starting with a letter.' : n ? 'Use the same name on all the servers of the cluster.' : 'The one you will see when creating VMs.'),
      px && x.type === 'disk' && selector('How to prepare it', 'mode', [['lvmthin', 'LVM-Thin: VM disks, with snapshots'], ['directory', 'ext4 folder: disks, backups and ISO images']], x.mode), px && x.type === 'lun' && usage([['images', 'VM disks'], ['rootdir', 'Containers']], ['images', 'rootdir']), px && n && usage([['images', 'VM disks'], ['rootdir', 'Containers'], ['iso', 'ISO images'], ['backup', 'Backups'], ['vztmpl', 'Templates']], ['images', 'iso', 'backup']),
      !px && !n && h('dl.data', {}, h('dt', {}, 'Format'), h('dd', {}, 'VMFS 6, with the whole disk'), h('dt', {}, 'Size'), h('dd', {}, gb(x.size_text || e.disks.find(y => y.id === x.disk)?.total || 0)))], 'Review', async (y, f) => {
      Object.assign(x, y); const conn = checkedValues(f, 'content');
      const [op, data] = n ? ['nfs_create', { ...x.nfs, name: y.name, content: conn }] : !px ? ['vmfs_create', { disk: x.disk, name: y.name }] : x.type === 'disk' ? ['disk_create', { node: x.node, disk: x.disk, name: y.name, mode: y.mode }] : ['lvm_create', { node: x.node, lun: x.lun, name: y.name, content: conn }];
      await review(c.id, op, data, zone, { go_back: name, text: n ? 'Add' : 'Format and add' }); en(3);
    }, back(where), cancel()));
  };
  if (x.disk) { en(1); step(async () => { await read(); name(); })(); } else type();
}

// ==================== Proxmox ====================
export async function grantPermissions(c) {
  const p = await api(`connections/${c.id}/permissions`), zone = h('div'), all_items = Object.values(p.has).every(Boolean), some = Object.values(p.has).some(Boolean);
  const d = dialog(`Permissions on ${c.name}`, h('p', {}, all_items ? 'The panel can already write on this Proxmox.' : (some ? 'The panel lacks permissions for part of what it can do. ' : 'Right now the panel only reads. ') + 'To manage networks, storage and VMs it needs these permissions, and no others:'),
    h('dl.data.permissions', {}, p.ready.map(x => [h('dt', {}, h('strong', {}, x.privilege), h('.mono.small', {}, x.where)), h('dd', {}, x.purpose)])),
    h('p.muted.small', {}, `They are given to the token ${p.user} and to its user, with the panel's own roles. It cannot create users, change permissions or get into the nodes' console.`), zone, h('details', {}, h('summary', {}, 'I prefer to do it myself in the Proxmox console'), h('pre.order', {}, all_items ? p.remove : p.order))); d.classList.add('wide');
  const perform = q => async x => { const { done } = await api(`connections/${c.id}/permissions`, { ...x, remove: q }); d.close(); notice(done.join(' ')); go(); };
  const draw = q => place(zone, c.demo ? h('.row', {}, button(q ? 'Back to read-only' : 'Grant permissions', q ? 'danger' : 'p', perform(q)), cancel()) : askRoot('proxmox', q ? 'Back to read-only' : 'Grant permissions', perform(q), '', cancel()));
  all_items ? place(zone, h('.row', {}, button('Back to read-only', 'danger', async () => draw(true)), cancel('Close'))) : draw(false);
}
const permissionsBar = (c, e) => ad() && (Object.values(e.permissions).every(Boolean) ? h('.row.ends', {}, h('span.muted.small', {}, 'The panel can manage the networks, the storage and the VMs of this Proxmox.'), mini('Permissions', () => grantPermissions(c)))
  : h('.note.cutoff', {}, h('.row.ends', {}, h('span', {}, Object.values(e.permissions).some(Boolean) ? 'The panel lacks permissions on this Proxmox.' : 'The panel can only read on this Proxmox.'), button('Grant write permissions', 'p', async () => grantPermissions(c)))));
const KIND = { bridge: 'Bridge', bond: 'Bond', vlan: 'VLAN', eth: 'NIC', OVSBridge: 'OVS bridge', OVSBond: 'OVS bond', OVSIntPort: 'OVS port' };
function formNetwork(c, e, n, cl, r) {
  const N = n.name, firstFree = (max, base) => base + [...Array(max).keys()].find(i => !n.networks.some(y => y.name === base + i));
  const valid = n.networks.filter(y => (cl === 'bond' ? ['eth'] : ['eth', 'bond', 'vlan']).includes(y.type) && ((!y.inside && !y.management && !y.cidr) || y.inside === r?.name));
  const ports = group(cl === 'bond' ? 'Bond NICs' : 'NICs it connects', valid.length ? valid.map(y => checkbox('ports', y.name, y.name, r?.ports.includes(y.name), y.type === 'eth' ? (y.active ? '' : 'no link') : KIND[y.type])) : h('p.muted', {}, 'No NICs left.'));
  const common = [cl !== 'bond' && field('Node IP on this network', 'cidr', { placeholder: 'optional, for example 10.0.20.12/24', value: r?.cidr || '', autocomplete: 'off' }, cl === 'bridge' ? 'Only if Proxmox itself has to use it. The VMs do not need it.' : null), h('.two', {}, field('MTU', 'mtu', { type: 'number', min: 1280, max: 9216, value: r?.mtu || '', placeholder: '1500' }), field('Comment', 'remark', { maxLength: 100, value: (r?.comments || '').trim() }))];
  const over = n.networks.filter(y => ['eth', 'bond', 'bridge'].includes(y.type));
  const own = { bridge: [ports, checkbox('vlan_aware', '1', 'Accepts VLANs', r ? r.bridge_vlan_aware : true, 'so each VM chooses its own')], eth: [], vlan: r ? [] : [h('.two', {}, selector('On', 'over', over.map(y => [y.name, `${y.name} (${KIND[y.type]})`])), field('VLAN', 'vlan', { type: 'number', min: 1, max: 4094, required: true }))],
    bond: [ports, selector('Mode', 'mode', Object.entries(e.bond), r?.bond_mode || 'active-backup'), selector('Traffic spread', 'teaming', [['layer2', 'By MAC'], ['layer2+3', 'By MAC and IP'], ['layer3+4', 'By IP and port']], r?.bond_xmit_hash_policy || 'layer2+3', 'It only matters with LACP and with the hash spread.')] }[cl];
  ask(c.id, r ? `Configure ${r.name}` : { bridge: 'New bridge', bond: 'New bond', vlan: 'New VLAN' }[cl], r ? 'network_edit' : 'network_create', [h('p.muted', {}, `On node ${N}`), !r && cl !== 'vlan' && field('Name', 'name', { required: true, value: cl === 'bond' ? firstFree(99, 'bond') : firstFree(999, 'vmbr') }), ...own, ...common], (x, f) => ({ ...x, name: r?.name || x.name, kind: cl, node: N, ports: checkedValues(f, 'ports') }));
}
const nodeNetwork = (c, e, n) => n.off ? h('.note.cutoff', {}, `${n.name} is powered off.`) : h('.sheet.without', {}, head(`Network of ${n.name}`, ad() && e.permissions.network && [mini('New bridge', () => formNetwork(c, e, n, 'bridge')), mini('New bond', () => formNetwork(c, e, n, 'bond')), mini('New VLAN', () => formNetwork(c, e, n, 'vlan'))]),
  n.pending && h('.note.cutoff.attached', {}, 'There are network changes made in Proxmox that have not been applied. Apply or discard them there before changing anything here.'),
  table(['Interface', 'Kind', 'Status', 'On', 'IP', 'MTU', ''], [...n.networks].sort((a, b) => Object.keys(KIND).indexOf(a.type) - Object.keys(KIND).indexOf(b.type) || a.name.localeCompare(b.name)).map(r => h('tr', {}, h('td', {}, h('strong', {}, r.name), r.comments && h('.muted.small', {}, r.comments.trim())), h('td.nw', {}, KIND[r.type], !!r.bridge_vlan_aware && h('.muted.small', {}, 'accepts VLANs')), h('td', {}, badge(r.active ? 'Active' : 'Inactive', r.active ? 'good' : '')), h('td', {}, r.ports.join(', ') || (r.inside ? `in ${r.inside}` : '—')), h('td.nw', {}, r.cidr || '—'), h('td.num', {}, r.mtu || '1500'),
    h('td', {}, r.management ? h('span.muted.small', {}, 'Protected: the panel comes in through it') : ad() && e.permissions.network && ['bridge', 'bond', 'vlan', 'eth'].includes(r.type) && h('.row', {}, mini('Configure', () => formNetwork(c, e, n, r.type, r)), r.type !== 'eth' && mini('Delete', () => direct(c.id, `Delete ${r.name}`, 'network_delete', { node: n.name, name: r.name }), true)))))));
const TA = { dir: 'Folder', lvm: 'LVM', lvmthin: 'LVM-Thin', nfs: 'NFS', iscsi: 'iSCSI array', zfspool: 'ZFS', cifs: 'SMB', pbs: 'PBS backups', rbd: 'Ceph', cephfs: 'CephFS' };
const CONT = { images: 'VM disks', rootdir: 'containers', iso: 'ISO', backup: 'backups', vztmpl: 'templates', snippets: 'snippets', import: 'imports' };
const storagePx = (c, e) => [permissionsBar(c, e), ad() && h('.row', {}, button('Add storage', 'p', async () => wizard(c))),
  h('.sheet.without', {}, head('Storage'), table(['Name', 'Type', 'Used for', 'Located on', 'Nodes', ''], e.storages.map(a => h('tr', {}, h('td.nw', {}, h('strong', {}, a.name), a.disabled && badge('disabled')), h('td.nw', {}, TA[a.type] || a.type), h('td', {}, a.content.split(',').filter(k => CONT[k]).map(k => CONT[k]).join(', ') || (a.type === 'iscsi' ? 'give its LUNs' : '—')), h('td', {}, h('span.mono.small', {}, a.base || a.where), a.target && h('.mono.small.muted', {}, a.target)), h('td', {}, a.nodes || 'all_items'), h('td', {}, ad() && e.permissions.storage_name && !['local', 'local-lvm', 'local-zfs'].includes(a.name) && mini('Remove', () => direct(c.id, `Remove ${a.name}`, 'storage_remove', { name: a.name }), true)))))),
  e.nodes.filter(n => !n.off).map(n => h('.sheet.without', {}, head(`Disks of ${n.name}`), n.disks.length ? table(['Disk', 'Kind', 'Capacity', 'Use'], n.disks.map(d => h('tr', {}, h('td', {}, h('strong', {}, d.model || d.path), h('.mono.small.muted', {}, `${d.path}, serial ${d.serial || '?'}`)), h('td', {}, d.type.toUpperCase()), h('td.num', {}, gb(d.total)), h('td', {}, usagePx(d.usage))))) : h('.empty.muted', {}, 'No disk could be read.')))];

/** The networks for the VMs of the platforms that only have that: which there are, a new one, and deleting one. */
export async function lansPage(x) {
  const c = x.conn || x.o, box = h('.stack', {}, h('.sheet', {}, h('p.muted', {}, 'Reading the networks of the server…'))), v = currentView();
  const add = e => {
    const where = selector('Where it goes', 'on', e.on.map(y => [y.id, y.name])), number = field('VLAN', 'vlan', { type: 'number', min: 0, max: 4094, value: 0 }, '0 is without VLAN.'), choice = where.querySelector('select');
    const draw = () => { number.hidden = !e.on.find(y => y.id === choice.value)?.vlan; }; choice.addEventListener('change', draw); draw();
    ask(c.id, 'New network', 'net_create', [field('Name', 'name', { required: true, autocomplete: 'off', maxLength: 80 }, e.name_help), where, number, e.extra && field(e.extra.label, 'extra', { required: true, autocomplete: 'off', value: e.extra.known[0] || '' }, e.extra.help), e.note && h('p.muted.small', {}, e.note)], d => ({ ...d, vlan: number.hidden ? 0 : Number(d.vlan) }));
  };
  api(`connections/${c.id}/networks`).then(e => { if (v === currentView() || box.isConnected) place(box, h('.stack', {}, head('Networks', ad() && e.on.length > 0 && button('New network', 'p', async () => add(e))),
    h('.sheet.without', {}, e.networks.length ? table(['Network', 'VLAN', 'Where it goes', 'VMs', ''], e.networks.map(n => h('tr', {}, h('td', {}, h('strong', {}, n.name)), h('td.num', {}, n.vlan || 'untagged'), h('td', {}, n.on || '—'), h('td.num', {}, n.vms.length),
      h('td', {}, ad() && !n.keep && !n.vms.length ? mini('Delete', () => direct(c.id, 'Delete a network', 'net_delete', { id: n.id }), true) : n.keep && h('span.muted.small', {}, n.keep[0].toUpperCase() + n.keep.slice(1) + '.'))))) : h('.empty.muted', {}, 'There are no networks yet.')))); }).catch(e => place(box, h('.note.bad', {}, e.message)));
  return box;
}
export const networkPage = x => loaded(x, (c, e) => e.type === 'esxi' ? networkEsxi(c, e) : [permissionsBar(c, e), e.nodes.filter(n => x.t !== 'node' || n.name === x.n).map(n => nodeNetwork(c, e, n))]);
export const storagePage = x => loaded(x, (c, e) => e.type === 'esxi' ? storageEsxi(c, e) : storagePx(c, e));
/** From a cluster or the whole tree: first, on which server. */
export function addStorage(hosts) {
  if (hosts.length === 1) return wizard(hosts[0].o);
  const d = dialog('Add storage', makeForm([selector('Server', 'k', hosts.map(y => [y.k, y.n]), null, 'A LUN is formatted only once, from one server. When it finishes, the panel makes the others of the cluster see it. An NFS is added on each server.')], 'Next', async ({ k }) => { d.close(); wizard(hosts.find(y => y.k === k).o); }, cancel()));
}
