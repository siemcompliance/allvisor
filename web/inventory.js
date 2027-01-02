// Inventory as a tree: datacenters, clusters, servers, VMs, storage and networks.
import { h, place, api, button, field, makeForm, dialog, cancel, confirmDialog, notice, table, header, can, sim, power, ram, gb, when_text, go,
  addServer, prepareServer, removeServer } from './app.js';
import { icon } from './icons.js';
import { haPage } from './ha.js';
import { networkPage, lansPage, storagePage, addStorage } from './config.js';
import { vmActions, now, newVm, configPage, snapshotsPage, system } from './vm.js';

const VIEWS = [['hosts', 'Servers', 'host'], ['vms', 'Virtual machines', 'vm'], ['ds', 'Storage', 'ds'], ['networks', 'Networks', 'network']];
const TYPE = { root: 'Everything the panel sees', datacenter: 'Datacenter', cluster: 'Cluster', host: 'Server', node: 'Node', vm: 'Virtual machine', ds: 'Storage', network: 'Network', ungrouped: 'Ungrouped' };
const saved = JSON.parse(localStorage.getItem('tree') || '[]');
const closed = new Set(Array.isArray(saved) ? saved : []);
let filter = '', scroll = 0, focus = null;
const has = (c, o) => !c.ops || c.ops.includes(o);
const total_sum = (l, f) => l.reduce((a, x) => a + (f(x) || 0), 0);
const order = (a, b) => a.n.localeCompare(b.n, 'en', { numeric: true, sensitivity: 'base' });
const link = (o, v, p) => '#/inventory?' + new URLSearchParams({ o, v, ...(p ? { p } : {}) });

// ---------- model ----------
function model({ datacenters, clusters }, conn) {
  const all_items = new Map(), enroll = x => { all_items.set(x.k, x); return x; };
  const node = (t, id, n, more) => enroll({ k: t + ':' + id, t, n, children: [], hosts: [], vms: [], ds: [], networks: [], ...more });
  const root = node('root', '', 'All servers');
  const C = new Map(datacenters.map(c => [c.id, node('datacenter', c.id, c.name, { o: c, demo: c.demo })]));
  const K = new Map(clusters.map(c => [c.id, node('cluster', c.id, c.name, { o: c, parent: C.get(c.datacenter_id), demo: C.get(c.datacenter_id).demo })]));
  let ungrouped = null;
  for (const k of K.values()) k.parent.children.push(k);
  for (const c of conn) {
    const up = K.get(c.cluster_id) || C.get(c.datacenter_id) || (ungrouped ||= node('ungrouped', '', 'Ungrouped'));
    const datacenter = K.get(c.cluster_id)?.parent || up, inv = c.inventory;
    const x = node('host', c.id, c.name, { o: c, parent: up, datacenter, demo: c.demo, cur: c.error ? 'bad' : c.maintenance ? 'maint' : null });
    up.children.push(x);
    const line = [x, up, ...(datacenter !== up ? [datacenter] : []), root];
    line.forEach(l => l.hosts.push(x));
    const nodes = new Map();
    if (c.nodes) for (const e of inv?.machines || []) {
      const y = node('node', `${c.id}:${e.name}`, e.name, { o: e, conn: c, parent: x, datacenter, demo: c.demo, cur: e.is_powered_on === false ? 'bad' : null, hosts: [x] });
      nodes.set(e.name, y); x.children.push(y);
    }
    const dsn = new Map();
    for (const d of inv?.datastores || []) {
      const uid = d.uuid || (d.common ? `px${c.id}:${d.common}` : `${c.id}:${d.name}`), id = `${datacenter.k}|${uid}`;
      const y = all_items.get('ds:' + id) || node('ds', id, d.common || d.name, { o: d, datacenter, demo: c.demo });
      if (!y.hosts.includes(x)) y.hosts.push(x);
      dsn.set(d.name, y);
      for (const l of [...line, ...(d.node && nodes.has(d.node) ? [nodes.get(d.node)] : [])]) if (!l.ds.includes(y)) l.ds.push(y);
    }
    const netn = new Map();
    for (const r of inv?.networks || []) {
      const id = `${datacenter.k}|${r.name}`, y = all_items.get('network:' + id) || node('network', id, r.name, { datacenter, vlans: new Set(), demo: c.demo });
      y.vlans.add(r.vlan); if (!y.hosts.includes(x)) y.hosts.push(x);
      netn.set(r.name, y); for (const l of line) if (!l.networks.includes(y)) l.networks.push(y);
    }
    for (const v of inv?.vms || []) {
      const en = nodes.get(c.type === 'proxmox' ? v.ds : v.node), y = node('vm', `${c.id}:${v.path || v.ds + '/' + v.folder}`, v.name,
        { o: v, conn: c, parent: en || x, host: x, datacenter, demo: c.demo, cur: { powered_on: 'on', suspended: 'sus' }[v.state] });
      (en || x).children.push(y); en?.vms.push(y);
      line.forEach(l => l.vms.push(y));
      const d = dsn.get(v.ds); if (d) { d.vms.push(y); y.ds.push(d); }
      for (const r of v.networks || []) { const z = netn.get(r); if (z) { z.vms.push(y); y.networks.push(z); } }
    }
  }
  root.children = [...C.values(), ...(ungrouped ? [ungrouped] : [])];
  for (const x of all_items.values()) if (x.t !== 'root') x.children.sort((a, b) => (a.t === 'cluster' ? 0 : 1) - (b.t === 'cluster' ? 0 : 1) || order(a, b));
  for (const x of all_items.values()) for (const l of ['hosts', 'vms', 'ds', 'networks']) x[l].sort(order);
  const times = {}; for (const x of all_items.values()) if (x.t === 'ds') times[x.datacenter.k + x.n] = (times[x.datacenter.k + x.n] || 0) + 1;
  for (const x of all_items.values()) if (x.t === 'ds' && times[x.datacenter.k + x.n] > 1) x.n += ` (${x.hosts.map(y => y.n).join(', ')})`;
  return { all_items, root };
}
const childrenOf = (x, v) => v === 'hosts' ? x.children : x.t === 'root' ? x.children : x.t === 'datacenter' || x.t === 'ungrouped' ? x[v] : [];
const stateIcon = x => icon(x.t === 'node' ? 'host' : x.t, x.cur);

// ---------- tree ----------
function tree(m, sel, v) {
  const box = h('ul.tree', { role: 'tree', 'aria-label': 'Inventory' }); let q = '';
  const matches = x => !q || x.n.toLowerCase().includes(q) || childrenOf(x, v).some(matches);
  const draw = (x, level, inside) => {
    if (!inside && !matches(x)) return null;
    const everything = inside || (q && x.n.toLowerCase().includes(q)), hs = childrenOf(x, v), ab = hs.length > 0 && (q ? true : !closed.has(x.k));
    const word = { on: 'running', sus: 'suspended', bad: 'with an error', maint: 'in maintenance' }[x.cur];
    const a = h('a.branch', { role: 'treeitem', href: link(x.k, v), 'aria-level': level, 'aria-selected': String(x === sel), 'data-k': x.k, tabIndex: x === sel ? 0 : -1,
      title: x.n + (word ? ', ' + word : ''), ...(hs.length ? { 'aria-expanded': String(ab) } : {}) },
    h('span.turn', { onclick: ev => { ev.preventDefault(); ev.stopPropagation(); fold(x); } }, hs.length ? icon('open_session') : null), stateIcon(x), h('span.nam', {}, x.n),
    ['datacenter', 'cluster', 'ungrouped'].includes(x.t) && h('span.account', {}, v === 'hosts' ? x.hosts.length : x[v].length));
    a.style.setProperty('--n', level - 1);
    if (can('admin') && x.t === 'host' && v === 'hosts') { a.draggable = true; a.addEventListener('dragstart', ev => ev.dataTransfer.setData('text/x-server_name', x.o.id)); } else a.draggable = false;
    if (can('admin') && ['datacenter', 'cluster', 'ungrouped'].includes(x.t)) {
      a.addEventListener('dragover', ev => { if (ev.dataTransfer.types.includes('text/x-server_name')) { ev.preventDefault(); a.classList.add('loose'); } });
      a.addEventListener('dragleave', () => a.classList.remove('loose'));
      a.addEventListener('drop', ev => { ev.preventDefault(); a.classList.remove('loose'); locate(ev.dataTransfer.getData('text/x-server_name'), x).catch(e => notice(e.message, true)); });
    }
    return h('li', { role: 'none' }, a, ab && h('ul', { role: 'group' }, hs.map(y => draw(y, level + 1, everything))));
  };
  const render = () => { q = filter.trim().toLowerCase(); place(box, draw(m.root, 1, false) || h('li.muted.small.nothing', {}, 'Nothing matches the filter.')); if (!box.querySelector('[tabindex="0"]')) { const p = box.querySelector('.branch'); if (p) p.tabIndex = 0; } };
  const fold = x => { closed.has(x.k) ? closed.delete(x.k) : closed.add(x.k); localStorage.setItem('tree', JSON.stringify([...closed])); render(); box.querySelector(`[data-k="${CSS.escape(x.k)}"]`)?.focus(); };
  box.addEventListener('keydown', ev => {
    const l = [...box.querySelectorAll('.branch')], i = l.indexOf(document.activeElement); if (i < 0) return;
    const x = m.all_items.get(l[i].dataset.k), ab = l[i].getAttribute('aria-expanded');
    let d = { ArrowDown: l[i + 1], ArrowUp: l[i - 1], Home: l[0], End: l.at(-1) }[ev.key];
    if (ev.key === 'ArrowRight') { if (ab === 'false') { ev.preventDefault(); return fold(x); } if (ab === 'true') d = l[i + 1]; }
    if (ev.key === 'ArrowLeft') { if (ab === 'true') { ev.preventDefault(); return fold(x); } const n = +l[i].getAttribute('aria-level'); d = l.slice(0, i).reverse().find(y => +y.getAttribute('aria-level') < n); }
    if (d) { ev.preventDefault(); l.forEach(y => { y.tabIndex = -1; }); d.tabIndex = 0; d.focus(); }
  });
  box.addEventListener('click', ev => { focus = ev.target.closest('.branch')?.dataset.k; });
  render();
  return { box, render };
}

// ---------- actions ----------
async function locate(id, x) {
  await api(`connections/${id}/locate`, x.t === 'cluster' ? { cluster_id: x.o.id } : x.t === 'datacenter' ? { datacenter_id: x.o.id } : {});
  notice('Server moved in the panel. Nothing changes on the server.'); go();
}
const askName = (title, text, value, perform) => { const d = dialog(title, makeForm([field('Name', 'name', { required: true, maxLength: 60, value: value || '' })], text, async x => { await perform(x); d.close(); go(); }, cancel())); };
const newDatacenter = () => askName('New datacenter', 'Create', '', async x => { const { id } = await api('datacenters', x); location.hash = link('datacenter:' + id, 'hosts'); });
const newCluster = c => askName(`New cluster in ${c.n}`, 'Create', '', async x => { const { id } = await api('clusters', { ...x, datacenter_id: c.o.id }); location.hash = link('cluster:' + id, 'hosts'); });
function move(x, m) {
  const ops = [['', 'Ungrouped'], ...[...m.all_items.values()].filter(y => (y.t === 'datacenter' || y.t === 'cluster') && !!y.demo === !!x.demo).map(y => [y.k, y.t === 'datacenter' ? y.n : `${y.parent.n} > ${y.n}`]).sort((a, b) => a[1].localeCompare(b[1], 'en'))];
  const d = dialog(`Move ${x.n}`, makeForm([h('label.field', {}, 'New place', h('select', { name: 'a' }, ops.map(([v, t]) => h('option', { value: v, selected: v === x.parent.k }, t))), h('small', {}, 'It only changes how the panel arranges it. The VMs stay where they are.'))],
    'Move', async ({ a }) => { await locate(x.o.id, m.all_items.get(a) || { t: 'ungrouped' }); d.close(); }, cancel()));
}
async function erase(x) {
  const cen = x.t === 'datacenter';
  if (!await confirmDialog(`Delete ${x.n}`, cen ? 'The datacenter and its clusters are deleted. Their servers stay in the panel, ungrouped, and the VMs are not touched.' : `The cluster is deleted. Its servers go to ${x.parent.n} and the VMs are not touched.`, 'Delete', true)) return;
  await api(`${cen ? 'datacenters' : 'clusters'}/${x.o.id}/erase`, {}); location.hash = link(cen ? 'root:' : x.parent.k, 'hosts'); go();
}
function actions(x, m) {
  const ad = can('admin'), B = (t, f, c = '') => button(t, c, async () => f());
  const read = () => B(x.hosts.length > 1 ? 'Refresh all' : 'Refresh', async () => { await Promise.all(x.hosts.map(y => api(`connections/${y.o.id}/refresh_now`, {}))); go(); });
  const name = r => B('Rename', () => askName(`Rename ${x.n}`, 'Save', x.n, d => api(`${r}/${x.o.id}/name`, d)));
  switch (x.t) {
    case 'root': return [x.hosts.length > 0 && read(), ad && B('Add server', () => addServer()), ad && B('New datacenter', newDatacenter, 'p')];
    case 'datacenter': return [x.hosts.length > 0 && read(), ad && !x.demo && B('Add server', () => addServer({ datacenter_id: x.o.id })), ad && name('datacenters'), ad && !x.demo && B('Delete', () => erase(x), 'danger'), ad && B('New cluster', () => newCluster(x), 'p')];
    case 'cluster': return [x.hosts.length > 0 && read(), ad && name('clusters'), ad && x.hosts.some(y => !y.o.ops) && B('Add storage', () => addStorage(x.hosts)), ad && B('Delete', () => erase(x), 'danger'), ad && !x.demo && B('Add server', () => addServer({ cluster_id: x.o.id }), 'p')];
    case 'host': return [read(), ad && !x.o.error && has(x.o, 'vm_create') && B('New VM', () => newVm(x.o), 'p'), ad && !x.o.ops && B('Add storage', () => addStorage([x])), ad && B('Move to…', () => move(x, m)), ad && !x.demo && [(!x.o.ops || x.o.has_password) && B(x.o.ops ? `Change the ${x.o.credential}` : 'Prepare access', () => prepareServer(x.o)), B('Remove', () => removeServer(x.o), 'danger')]];
    case 'node': return [ad && has(x.conn, 'vm_create') && x.cur !== 'bad' && B('New VM', () => newVm(x.conn, x.n), 'p')];
    case 'vm': return vmActions(x);
    default: return null;
  }
}

// ---------- sheets ----------
const bar = (label_text, used_at, total, f, note) => h('.measure', {}, h('.row.ends', {}, h('strong', {}, label_text), h('span.num', {}, total ? `${f(used_at)} of ${f(total)}` : 'no data')),
  h('.bar', { role: 'img', 'aria-label': total ? `${Math.round(used_at / total * 100)} %` : 'no data' }, (() => { const b = h('div'); const p = total ? Math.min(100, used_at / total * 100) : 0; b.style.width = p + '%'; if (p > 85) b.className = 'height'; return b; })()), note && h('small.muted', {}, note));
const figure = (ic, n, t) => h('.datum', {}, icon(ic), h('div', {}, h('b', {}, n), h('span', {}, t)));
const data = l => h('dl.data', {}, l.filter(x => x && x[1]).map(([a, b]) => [h('dt', {}, a), h('dd', {}, b)]));
function measures(x) {
  const on = x.vms.filter(v => v.o.state === 'powered_on'), eq = x.t === 'node' ? [x.o] : x.hosts.flatMap(y => y.o.inventory?.machines || []);
  const total = total_sum(x.ds, d => d.o.total), cores_per_socket = total_sum(eq, e => e.cores_per_socket);
  return h('.sheet.measures', {}, bar('Memory', total_sum(on, v => v.o.ram_mb), total_sum(eq, e => e.ram_mb), ram, 'RAM assigned to running VMs.'),
    h('.measure', {}, h('.row.ends', {}, h('strong', {}, 'Processor'), h('span.num', {}, `${total_sum(on, v => v.o.cpus)} vCPUs on ${cores_per_socket} ${cores_per_socket === 1 ? 'thread' : 'threads'}`)), h('small.muted', {}, 'vCPUs of running VMs.')),
    bar('Storage', total - total_sum(x.ds, d => d.o.free_space), total, gb, 'Each shared storage is counted once.'));
}
const listOf = (l, empty, head, row) => h('.sheet.without', {}, l.length ? table(head, l.map(x => h('tr', {}, row(x)))) : h('.empty.muted', {}, empty));
const PARTS = {
  servers: ['Servers', (x, v) => listOf(x.hosts, 'There are no servers here yet.', ['Server', 'Status', 'Platform', 'VMs on', 'Assigned RAM', 'Read'], y => {
    const on = y.vms.filter(z => z.o.state === 'powered_on'); return [h('td', {}, ref(y, v)), h('td', {}, y.o.error ? h('span.badge.bad', {}, 'Error') : h('span.badge.good', {}, 'Connected')), h('td', {}, y.o.inventory?.version || '—'),
      h('td.num', {}, `${on.length} of ${y.vms.length}`), h('td.num', {}, ram(total_sum(on, z => z.o.ram_mb))), h('td.no', {}, when_text(y.o.updated))]; })],
  vms: ['Virtual machines', (x, v) => listOf(x.vms, 'There are no virtual machines here.', ['Virtual machine', 'Status', 'Server', 'Storage', 'CPU', 'RAM'], y =>
    [h('td', {}, ref(y, v)), h('td', {}, power(y.o.state)), h('td', {}, ref(y.parent, v)), h('td', {}, y.ds[0] ? ref(y.ds[0], v) : '—'), h('td.num', {}, y.o.cpus), h('td.num', {}, ram(y.o.ram_mb))])],
  ds: ['Storage', (x, v) => listOf(x.ds, 'No storage has been read.', ['Storage', 'Type', 'Free', 'Capacity', 'Seen by', 'VMs'], y =>
    [h('td', {}, ref(y, v)), h('td', {}, y.o.s3 ? 'S3 bucket' : y.o.type || '—'), h('td.num', {}, y.o.total ? gb(y.o.free_space) : '—'), h('td.num', {}, y.o.total ? gb(y.o.total) : '—'), h('td', {}, y.hosts.length > 1 ? h('span.badge.good', {}, `${y.hosts.length} servers`) : y.hosts[0].n), h('td.num', {}, y.vms.length)])],
  ha: ['High availability', x => haPage(x)],
  storage_name: ['Storage', x => storagePage(x)],
  network: ['Network', x => networkPage(x)],
  lans: ['Networks', x => lansPage(x)],
  snapshots: ['Snapshots', x => snapshotsPage(x)],
  config: ['Configuration', x => configPage(x)],
  networks: ['Networks', (x, v) => listOf(x.networks, 'No network has been read.', ['Network', 'VLAN', 'Present on', 'VMs'], y =>
    [h('td', {}, ref(y, v)), h('td.num', {}, [...y.vlans].map(n => n || 'untagged').join(', ')), h('td', {}, y.hosts.map(z => z.n).join(', ')), h('td.num', {}, y.vms.length)])],
};
const ref = (x, v) => h('a.object', { href: link(x.k, v) }, stateIcon(x), h('span', {}, x.n));
function summary(x, v) {
  const o = x.o, failures = x.hosts.filter(y => y.o.error && x.t !== 'vm' && x.t !== 'ds' && x.t !== 'network').map(y => h('.note.bad', {}, x.t !== 'host' && h('strong', {}, y.n + ': '), y.o.error));
  if (x.t === 'vm') return [h('.sheet', {}, data([['Status', power(o.state)], ['Server', ref(x.parent, v)], ['System', system(o.so)], ['CPU', `${o.cpus} vCPUs`], ['Memory', ram(o.ram_mb)], o.disks != null && ['Disks', String(o.disks)],
    ['Storage', x.ds[0] && ref(x.ds[0], v)], ['Networks', x.networks.length ? h('.row', {}, x.networks.map(r => ref(r, v))) : (o.networks || []).join(', ')], ['File', x.conn.type === 'esxi' && h('span.mono', {}, o.path)], [x.conn.type === 'proxmox' ? 'Proxmox HA' : 'High availability', o.ha]])), now(x)];
  if (x.t === 'ds') return [o.total > 0 && h('.sheet.measures', {}, bar('Used', o.total - o.free_space, o.total, gb)), h('.sheet', {}, data([['Type', o.s3 ? 'S3 bucket, for ISO images, templates and backups' : o.type], ['Identifier', o.uuid && h('span.mono', {}, o.uuid)], ['Shared', x.hosts.length > 1 ? `Yes, seen by ${x.hosts.length} servers` : 'No, only seen by ' + x.hosts[0].n]])), PARTS.servers[1](x, v)];
  if (x.t === 'network') return [PARTS.servers[1](x, v)];
  if (x.t === 'host' || x.t === 'node') { const c = x.t === 'host' ? o : x.conn, e = x.t === 'host' ? c.inventory?.machines[0] : o;
    return [failures, measures(x), h('.sheet', {}, data([['Platform', c.inventory?.version], x.t === 'node' && ['Connection', ref(x.parent, v)], c.type !== 'proxmox' && ['Hardware', [e?.vendor, e?.model].filter(Boolean).join(' ')], ['Processor', e?.cpu], ['Memory', e?.ram_mb && ram(e.ram_mb)], ['Serial number', e?.serial],
      ['Address', !c.demo && h('span.mono', {}, `${c.address}:${c.port}`)], ['Identity', h('span.mono.small', {}, c.fingerprint)], ['Last read', when_text(c.updated)]]))]; }
  if (!x.hosts.length) return [h('.sheet', {}, h('.empty', {}, h('h2', {}, x.t === 'root' ? 'There are no servers yet' : 'It is empty'), h('p', {}, can('admin') ? (x.t === 'root' ? 'Create a datacenter and add your first server.' : 'Add a server, or drag one that is already in the tree here.') : 'Ask an administrator to add servers.')))];
  const on = x.vms.filter(y => y.o.state === 'powered_on').length;
  return [failures, h('.sheet.digits', {}, x.t === 'root' && figure('datacenter', x.children.filter(y => y.t === 'datacenter').length, 'datacenters'), x.t === 'datacenter' && figure('cluster', x.children.filter(y => y.t === 'cluster').length, 'clusters'),
    figure('host', x.hosts.length, x.hosts.length === 1 ? 'server_name' : 'servers'), figure('vm', `${on} of ${x.vms.length}`, 'VMs on'), figure('ds', x.ds.length, 'storages'), figure('network', x.networks.length, 'networks')), measures(x), PARTS.servers[1](x, v)];
}
const TABS = { root: ['servers', 'vms', 'ds', 'networks'], datacenter: ['servers', 'vms', 'ds', 'networks'], cluster: ['ha', 'servers', 'vms', 'ds', 'networks'], ungrouped: ['servers', 'vms', 'ds', 'networks'], host: ['vms', 'storage_name', 'network'], node: ['vms', 'ds', 'network'], vm: ['snapshots', 'config'], ds: ['vms'], network: ['vms'] };

export async function inventory(_, pair) {
  const [cen, conn] = await Promise.all([api('datacenters'), api('connections')]), m = model(cen, conn);
  const v = VIEWS.some(x => x[0] === pair.get('v')) ? pair.get('v') : 'hosts', x = m.all_items.get(pair.get('o')) || m.root, ps = (x.conn || x.o)?.ops ? TABS[x.t].flatMap(k => ({ storage_name: x.t === 'host' ? ['ds'] : [], network: x.t === 'host' ? [(x.conn || x.o).ops.includes('net_create') ? 'lans' : 'networks'] : [] })[k] || [k]) : TABS[x.t], p = ps.includes(pair.get('p')) ? pair.get('p') : '';
  for (let y = x.parent; y; y = y.parent) closed.delete(y.k);
  const { box, render } = tree(m, x, v), q = h('input', { type: 'search', placeholder: 'Filter by name', 'aria-label': 'Filter the tree', value: filter, oninput: () => { filter = q.value; render(); } });
  const roll = h('.roll', {}, box); roll.addEventListener('scroll', () => { scroll = roll.scrollTop; });
  setTimeout(() => { roll.scrollTop = scroll; const a = box.querySelector('[aria-selected=true]'); if (focus === x.k) a?.focus({ preventScroll: true }); const r = a?.getBoundingClientRect(), z = roll.getBoundingClientRect(); if (r && (r.top < z.top || r.bottom > z.bottom)) a.scrollIntoView({ block: 'center' }); });
  const content = p ? await PARTS[p][1](x, v) : summary(x, v);
  const way = []; for (let y = x.parent || (x.datacenter !== x && x.datacenter); y; y = y.parent) way.unshift(y); if (x !== m.root) way.unshift(m.root);
  return h('.inv', {}, h('aside.panel-tree', {}, h('.views', { role: 'group', 'aria-label': 'Tree view' }, VIEWS.map(([k, t, ic]) => h('a', { href: link(x.k, k, p), title: t, 'aria-label': t, 'aria-current': k === v ? 'true' : null }, icon(ic)))), h('.search', {}, q), roll),
    h('section.detail', {}, h('nav.way', { 'aria-label': 'Where it is' }, way.map((y, n) => [n > 0 && h('span', { 'aria-hidden': 'true' }, '/'), h('a', { href: link(y.k, v) }, y.n)])),
      h('.row.ends', {}, h('.headline', {}, stateIcon(x), h('div', {}, h('h1', {}, x.n, sim(x.demo)), h('span.muted', {}, TYPE[x.t]))), h('.row', {}, actions(x, m))),
      ps.length > 0 && h('nav.tabs', { 'aria-label': 'Sections' }, ['', ...ps].map(k => h('a', { href: link(x.k, v, k), 'aria-current': k === p ? 'page' : null }, k ? PARTS[k][0] : 'Overview'))),
      content));
}
