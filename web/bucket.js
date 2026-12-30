// S3 buckets as storage: the wizard that creates the gateway, its state and its changes.
import { h, place, api, button, field, selector, makeForm, dialog, cancel, table, header, can, sim, gb, when_text, go, currentView } from './app.js';
import { icon } from './icons.js';
import { grantPermissions } from './config.js';

const ad = () => can('admin');
const badge = (t, c) => h('span.badge' + (c ? '.' + c : ''), {}, t);
const checkedValues = (f, n) => [...f.querySelectorAll(`[name="${n}"]:checked`)].map(x => x.value);
const checkbox = (n, v, t, yes, ex) => h('label.tick', {}, h('input', { type: 'checkbox', name: n, value: v, checked: !!yes }), h('span', {}, t, ex && h('span.muted.small', {}, ' ' + ex)));
const countOf = (n, one, several) => n === 1 ? `1 ${one}` : `${n} ${several}`;
const shortSize = b => b >= 1e9 ? gb(b) : `${Math.max(1, Math.round(b / 1e6))} MB`;
const wait = ms => new Promise(s => setTimeout(s, ms));
const stepList = (steps, step, cur) => h('ol.steps', {}, steps.map((t, i) => h('li' + (step > i ? '.already' : step === i && cur ? '.' + cur : ''), {}, h('span', {}, t))));
const PROV = [['AWS', 'Amazon S3'], ['Minio', 'MinIO'], ['Wasabi', 'Wasabi'], ['Cloudflare', 'Cloudflare R2'], ['Ceph', 'Ceph'], ['Other', 'Other S3-compatible']];

/** The minimum the key needs, to paste into Amazon or anything else that understands its policies. */
const policy = (bucket, read) => JSON.stringify({ Version: '2012-10-17', Statement: [
  { Effect: 'Allow', Action: ['s3:ListBucket'], Resource: `arn:aws:s3:::${bucket}` },
  { Effect: 'Allow', Action: ['s3:GetObject', ...(read ? [] : ['s3:PutObject', 's3:DeleteObject', 's3:AbortMultipartUpload'])], Resource: `arn:aws:s3:::${bucket}/*` }] }, null, 2);

/** The bucket fields. With "b", those of a gateway that already has one. */
function bucketFields(x, inherits) {
  const aws = p => p === 'AWS';
  const dir = field('Address', 'address', { value: x.address || '', autocomplete: 'off', spellcheck: false, placeholder: 'https://s3.example.these:9000' }, 'Without the bucket name.');
  const reg = field('Region', 'region', { value: x.region || '', autocomplete: 'off', spellcheck: false, placeholder: 'eu-south-2' });
  const cur = h('div', {}, checkbox('path', '1', 'The bucket goes in the path', x.path, 'like https://server/bucket, and not in the name'));
  const pol = h('pre.order'), draw = f => { const e = f.elements, n = e.provider.value; dir.hidden = aws(n); e.address.required = !aws(n); e.region.required = aws(n); cur.hidden = n !== 'Other'; pol.textContent = policy(e.bucket.value.trim() || 'BUCKET-NAME', e.read_only.checked); };
  const c = [h('.two', {}, selector('Which S3 it is', 'provider', PROV, x.provider || 'AWS'), reg), dir,
    h('.two', {}, field('Bucket', 'bucket', { required: true, value: x.bucket || '', autocomplete: 'off', spellcheck: false }, 'It must already exist.'), field('Folder inside the bucket', 'prefix', { value: x.prefix || '', autocomplete: 'off', spellcheck: false, placeholder: 'optional' }, 'Empty: the whole bucket.')),
    h('.two', {}, field('Access key', 'key_id', { required: true, value: x.key_id || '', autocomplete: 'off', spellcheck: false }), field('Secret key', 'password', { type: 'password', required: !inherits, value: x.password || '', autocomplete: 'new-password' }, inherits ? 'Empty: it keeps the one it already has.' : 'It is stored only inside the gateway.')),
    checkbox('read_only', '1', 'Read-only', x.read_only, 'nobody will be able to write or delete in the bucket'),
    h('details', {}, h('summary', {}, 'Which permissions the key needs'), h('p.muted.small', {}, 'Create a key only for this, limited to this bucket. On Amazon and MinIO this policy works:'), pol),
    h('details', {}, h('summary', {}, 'Own certificate and other settings'), h('.stack', {}, h('label.field', {}, 'Certificate authority (PEM)', h('textarea', { name: 'ca_pem', value: x.ca_pem || '', spellcheck: false, placeholder: '-----BEGIN CERTIFICATE-----' }), h('small', {}, x.has_ca ? 'It already has one. Empty: it stays the same.' : 'Only if the S3 uses a certificate that is not public.')), cur))];
  return { c, draw };
}
const withBucket = (f, draw) => { f.addEventListener('input', () => draw(f)); draw(f); return f; };

/** Add a bucket: the bucket, the VM, the hosts and the review. */
export async function addBucket(previous) {
  const conn = (await api('connections')).filter(c => c.inventory && !c.ops), zone = h('div'), guide = h('ol.guide'), d = dialog('Add an S3 bucket', guide, zone); d.classList.add('wide');
  if (!conn.length) return place(zone, h('p', {}, 'Add a server in Connections first.'), h('.row', {}, cancel('Close')));
  const x = { disk_gb: 100, connection: String(previous?.id || conn[0].id) }; let o, hosts = null;
  const en = n => place(guide, ['Bucket', 'Gateway', 'Hosts', 'Review'].map((t, i) => h('li', { 'aria-current': i === n ? 'step' : null, className: i < n ? 'already' : '' }, t)));
  const put = (n, ...y) => { en(n); place(zone, h('.stack', {}, y)); zone.querySelector('input:not([type=checkbox]),select')?.focus(); };
  const back = f => button('Back', '', async () => f()), its_own = () => conn.find(c => String(c.id) === x.connection);

  const one = () => {
    const { c, draw } = bucketFields(x);
    put(0, h('.note', {}, 'The panel creates a small VM that publishes the bucket over NFS to the hosts you choose. It is good for ISO images, templates and backups. Not for the disks of running VMs.'),
      withBucket(makeForm(c, 'Next', async y => { Object.assign(x, y); await two(); }, cancel()), draw));
  };
  const two = async () => {
    const c = its_own(), px = c.type === 'proxmox';
    put(1, h('p.muted', {}, `Reading ${c.name}…`));
    const changes = h('.row', {}, back(one), cancel()), sel = selector('Server', 'connection', conn.map(y => [y.id, y.name + (y.demo ? ' (simulated)' : '')]), x.connection, 'The VM is created here.', { onchange: ev => { x.connection = ev.target.value; delete x.node; delete x.storage_name; delete x.network; hosts = null; two(); } });
    try { o = await api(`gateways/options?connection=${c.id}${px && x.node ? '&node=' + encodeURIComponent(x.node) : ''}`); } catch (e) { return put(1, sel, h('.note.bad', {}, e.message), changes); }
    if (!o.permissions) return put(1, sel, h('p', {}, 'The panel lacks permissions on this Proxmox to upload the image, create the VM and add the storage.'), h('.row', {}, button('See and grant permissions', 'p', async () => { d.close(); await grantPermissions(c); }), back(one), cancel()));
    const sto = [...o.storages].sort((a, b) => b.free_space - a.free_space); x.node = o.node;
    if (!sto.length) return put(1, sel, h('.note.bad', {}, 'This server has no storage where the gateway\'s disk can be kept.'), changes);
    const base = o.network && o.network.split('/')[0].split('.').slice(0, 3).join('.') + '.', long = o.network && o.network.split('/')[1];
    const names = o.networks.map(y => y.name || y);
    put(1, makeForm([h('.two', {}, sel, px && o.nodes.length > 1 && selector('Node', 'node', o.nodes.map(n => [n, n]), x.node, null, { onchange: ev => { x.node = ev.target.value; two(); } })),
      field('Name', 'name', { required: true, maxLength: 30, value: x.name || (x.bucket || '').toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/^[^a-z]+|-+$/g, '').slice(0, 30), autocomplete: 'off', spellcheck: false }, 'The name of the VM and of the storage you will see on the hosts.'),
      h('.two', {}, selector('Network', 'network', names.map(n => [n, n]), x.network || (px ? names[0] : names.find(n => !/management/i.test(n)))), field('Free IP with its prefix', 'ip', { required: true, value: x.ip || '', placeholder: base ? `${base}60/${long}` : '10.0.0.60/24', autocomplete: 'off' }, base ? `Preferably in ${o.network}, the management network of ${c.name}.` : 'Fixed, and reachable from the hosts.')),
      h('.two', {}, field('Network gateway', 'gateway_ip', { value: x.gateway_ip || '', placeholder: base ? base + '1' : '', autocomplete: 'off' }, 'To reach the S3. Empty if it is on the same network.'), field('DNS', 'dns', { value: x.dns || '', placeholder: base ? base + '1' : '1.1.1.1', autocomplete: 'off' })),
      h('.two', {}, selector(px ? 'Storage for its disk' : 'Datastore for its disk', 'storage_name', sto.map(a => [a.name, `${a.name}, ${gb(a.free_space)} free`]), x.storage_name), field('Disk in GB', 'disk_gb', { type: 'number', min: 8, max: 4096, required: true, value: x.disk_gb }, 'Larger than the largest file you are going to copy.')),
      px && field('VLAN', 'vlan', { type: 'number', min: 1, max: 4094, value: x.vlan || '', placeholder: 'no VLAN' })], 'Next', async y => { Object.assign(x, y); three(); }, back(one), cancel()));
  };
  const three = () => {
    const c = its_own(), l = conn.filter(y => !!y.demo === !!c.demo); hosts ||= [x.connection];
    put(2, makeForm([h('fieldset.options', {}, h('legend', {}, 'Where to connect it'), l.map(y => checkbox('hosts', String(y.id), y.name, hosts.includes(String(y.id)), y.type === 'esxi' ? 'as a datastore' : 'as a storage, on all its nodes'))),
      h('p.muted.small', {}, 'Only these hosts will be able to read and write on it. You can change them later.')], 'Review', async (_, f) => { hosts = checkedValues(f, 'hosts'); const data = { ...x, hosts }; revision(data, await api('gateways/prepare', data)); }, back(two), cancel()));
  };
  const revision = (data, r) => put(3, h('h3', {}, r.title), stepList(r.steps.map(p => p.text), -1), h('details', {}, h('summary', {}, 'See the exact commands'), h('pre.order', {}, r.steps.map(p => p.order).join('\n'))),
    h('.note.cutoff', {}, h('ul.tight', {}, r.warnings.map(a => h('li', {}, a)))),
    makeForm([], 'Create the gateway', async () => { const { id } = await api('gateways', data); delete x.password; place(guide); await follow(id, zone, one); }, back(three), cancel()));
  one();
}

/** Follows a job to the end, inside a dialog. */
async function follow(id, zone, go_back) {
  const v = currentView(), dlg = zone.closest('dialog'); dlg.addEventListener('close', () => { if (v === currentView()) go(); }, { once: true });
  let p, txt = '';
  for (;;) {
    const n = await api('gateways/' + id, undefined, 'GET', true).catch(e => { if (e.state === 404) return { ...p, state: 'removed', step: 99, output: '', bad: false }; return p; });
    if (n) p = n;
    if (p && p.state !== 'working') break;
    if (p && txt !== String(p.step)) { txt = String(p.step); place(zone, h('.stack', { 'aria-live': 'polite' }, h('h3', {}, `${p.task}: ${p.name}`), stepList(p.steps, p.step, 'now'), h('p.muted.small', {}, 'You can close this window: it goes on by itself, and you will see the result in S3 buckets.'))); }
    await wait(700); if (!zone.isConnected) return;
  }
  place(zone, h('.stack', { 'aria-live': 'polite' }, h('h3', {}, `${p.task}: ${p.name}`), stepList(p.steps, p.bad ? p.step : 99, 'bad'), h('.note.' + (p.bad ? 'bad' : 'good'), {}, h('strong', {}, p.bad ? 'It could not be finished' : 'Done'), p.output && h('.output', {}, p.output)),
    h('.row', {}, h('button.button.p', { type: 'button', onclick: () => dlg.close() }, 'Close'), p.bad && p.state === 'failed' && go_back && button('Back to the details', '', async () => { await api(`gateways/${id}/remove`, { confirmation: p.name }); go_back(); }))));
}

// ---------- changes ----------
function changeBucket(p) {
  const z = h('div'), missing = p.state === 'incomplete'; dialog(missing ? `Finish ${p.name}` : `Bucket of ${p.name}`, z).classList.add('wide');
  const { c, draw } = bucketFields({ ...p.bucket, has_ca: p.ca_pem }, !missing);
  place(z, withBucket(makeForm([!missing && p.last?.pending_count > 0 && h('.note.cutoff', {}, 'There are files waiting to upload. If you change the bucket or the folder, wait for them to finish.'), ...c], missing ? 'Test and finish' : 'Test and save', async y => {
    if (!y.ca_pem) delete y.ca_pem;
    await api(`gateways/${p.id}/bucket`, y); await follow(p.id, z);
  }, cancel()), draw));
}
async function changeHosts(p) {
  const conn = (await api('connections')).filter(c => c.inventory && !c.ops && !!c.demo === !!p.demo), z = h('div'), has = p.hosts.filter(y => y.ok).map(y => y.id); dialog(`Hosts of ${p.name}`, z);
  place(z, makeForm([h('fieldset.options', {}, h('legend', {}, 'Where it is connected'), conn.map(y => checkbox('hosts', String(y.id), y.name, p.hosts.some(k => k.id === y.id), has.includes(y.id) ? '' : 'not connected'))),
    h('p.muted.small', {}, 'When it is removed from a host, the bucket and its files are not touched. It cannot be removed if a VM on that host has one of its ISO images inserted.')], 'Apply', async (_, f) => { await api(`gateways/${p.id}/hosts`, { hosts: checkedValues(f, 'hosts').map(Number) }); await follow(p.id, z); }, cancel()));
}
function refresh_now(p) {
  const z = h('div'); dialog(`Update ${p.name}`, z);
  place(z, h('p', {}, `It goes from version ${p.version} to ${p.newer_version}. The hosts lose this storage for about a minute. Whatever is still waiting to upload is kept.`), makeForm([], 'Refresh', async () => { await api(`gateways/${p.id}/image`, {}); await follow(p.id, z); }, cancel()));
}
function remove(p) {
  const z = h('div'); dialog(`Remove ${p.name}`, z);
  if (p.state === 'failed') return place(z, h('p', {}, 'It was never created. It is only deleted from this list.'), makeForm([], 'Remove', async () => { await api(`gateways/${p.id}/remove`, { confirmation: p.name }); z.closest('dialog').close(); go(); }, cancel()));
  const f = makeForm([h('p', {}, 'It is disconnected from the hosts and the VM is deleted. The bucket and what has already been uploaded are not touched.'), field(`Type ${p.name} to confirm`, 'confirmation', { required: true, autocomplete: 'off', spellcheck: false }),
    checkbox('accept_loss', '1', 'I accept losing whatever has not been uploaded', false)], 'Remove the gateway', async y => { await api(`gateways/${p.id}/remove`, y); await follow(p.id, z); }, cancel());
  f.querySelector('button.p').className = 'button danger'; place(z, f);
}

// ---------- page ----------
function nic(p) {
  const u = p.last || {}, b = p.bucket, working = p.state === 'working', bad = p.warnings.some(a => a.bad), B = (t, f, c = '') => button(t, c, async () => f(p));
  const cur = working ? ['Working', 'cutoff'] : p.state === 'failed' ? ['Not created', 'bad'] : p.state === 'uncertain' ? ['Not confirmed', 'bad'] : p.state === 'incomplete' ? ['To be finished', 'cutoff'] : bad ? ['With problems', 'bad'] : ['Working', 'good'];
  const D = (t, ...v) => [h('dt', {}, t), h('dd', {}, v)], reads = u.seen_ones || {};
  return h('.sheet.stack', { 'aria-label': p.name }, h('.row.ends', {}, h('.headline', {}, icon('buckets', p.state === 'ready' && !bad ? 'on' : bad || p.state === 'failed' ? 'bad' : null), h('div', {}, h('h2', {}, p.name, sim(p.demo)), h('.muted', {}, `${PROV.find(y => y[0] === b.provider)[1]}, bucket ${b.bucket}${b.prefix ? '/' + b.prefix : ''}`))), badge(...cur)),
    p.warnings.map(a => h('.note.' + (a.bad ? 'bad' : 'cutoff'), {}, a.text)), !working && p.bad && h('.note', {}, h('strong', {}, `${p.task}: `), h('span.output', {}, p.output)),
    working ? stepList(p.steps, p.step, 'now') : p.state !== 'failed' && h('dl.data', {},
      p.state === 'ready' && !u.without && u.total && D('To upload', u.pending_count ? `${countOf(u.pending_count, 'file', 'files')}, ${shortSize(u.pending_bytes)}` : 'Nothing, everything is in the bucket'),
      D('Hosts', p.hosts.length ? p.hosts.map(y => h('div', {}, y.name, ' ', !y.ok && badge('not connected', 'cutoff'), h('span.muted.small', {}, ` ${y.ips.join(', ')}`, y.ok && y.ips.some(i => reads[i]) && `, last time ${when_text(Math.max(...y.ips.map(i => reads[i] || 0)))}`))) : 'None'),
      b.read_only && D('Use', 'Read-only'), D('VM', `On ${p.server_name}, IP ${p.ip}, ${p.disk_gb} GB disk`), D('Version', p.version, p.newer_version && h('span.muted', {}, `, there is a new one (${p.newer_version})`))),
    p.state === 'ready' && u.queue?.length > 0 && table(['Uploading', 'Size', 'Status'], u.queue.slice(0, 8).map(y => h('tr', {}, h('td', {}, y.name), h('td.num', {}, shortSize(y.bytes)), h('td', {}, y.uploading ? 'Uploading' : y.attempts ? `${countOf(y.attempts, 'failed attempt', 'failed attempts')}` : 'Waiting')))),
    ad() && !working && h('.row', {}, p.state === 'incomplete' && B('Finish', changeBucket, 'p'), p.state === 'ready' && [B('Hosts', changeHosts), B('Change bucket or key', changeBucket)], p.newer_version && ['ready', 'incomplete'].includes(p.state) && B('Refresh', refresh_now), B('Remove', remove, 'danger')));
}
export async function bucketsPage() {
  const v = currentView(), z = h('.stack'), read = () => api('gateways', undefined, 'GET', true); let txt = '';
  const draw = l => { const t = JSON.stringify(l, (k, y) => ['seen', 'since', 'seen_ones', 'free_space'].includes(k) ? undefined : y); if (t === txt) return; txt = t; const a = z.contains(document.activeElement) ? [...z.querySelectorAll('button')].indexOf(document.activeElement) : -1;
    place(z, l.length ? l.map(nic) : h('.sheet.stack', {}, h('h2', {}, 'No buckets yet'), h('p.muted', {}, 'Connect a bucket from Amazon S3, MinIO or another compatible one to store ISO images, templates and backups. The panel creates the VM that acts as a bridge and connects it to your ESXi and Proxmox hosts.'), ad() && h('.row', {}, button('Add an S3 bucket', 'p', async () => addBucket())))); z.querySelectorAll('button')[a]?.focus(); };
  draw(await read());
  (async () => { while (v === currentView()) { await wait(4000); if (v !== currentView()) break; try { draw(await read()); } catch { /* it is retried */ } } })();
  return [header('S3 buckets', 'Storage for ISO images, templates and backups, through a small VM.', ad() && button('Add an S3 bucket', 'p', async () => addBucket())), z];
}
