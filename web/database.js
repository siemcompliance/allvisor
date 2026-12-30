// Settings of the database: where the data is, moving it to PostgreSQL and back, and the copies of the panel that share it.
import { h, place, api, button, field, makeForm, dialog, cancel, notice, table, header, when_text, go } from './app.js';

const ago = s => s < 60 ? `${s} s ago` : `${Math.round(s / 60)} min ago`;
const COMMANDS = "CREATE ROLE allvisor LOGIN PASSWORD 'choose-a-long-one';\nCREATE DATABASE allvisor OWNER allvisor;";

function move() {
  const zone = h('div'), d = dialog('Move the data to PostgreSQL', zone);
  let kept = {}, print = '';
  const fail = err => { throw err; };
  const attempt = async (path, data) => {
    try { return await api('database/' + path, data); }
    catch (err) { if (err.code !== 'certificate') return fail(err); certificate(data, err.fingerprint); throw Error('cancelled'); }
  };
  const first = () => place(zone, h('.stack', {}, h('p', {}, 'Accounts, passkeys, servers, clusters, log and everything else are copied and checked row by row. Only then does the panel start using PostgreSQL. The current file is not touched, so you can go back.'),
    h('details', {}, h('summary', {}, 'What to prepare in PostgreSQL'), h('.stack.tight', {}, h('p.small', {}, 'An empty database, version 12 or later, with "ssl" turned on if possible. As its administrator:'), h('pre.order', {}, COMMANDS))),
    makeForm([h('.two', {}, field('Server', 'host', { required: true, value: kept.host || '', placeholder: 'db.company.local', autocomplete: 'off' }, 'Several, separated by commas, if it has replicas: the one that accepts writes is used.'),
      field('Port', 'port', { type: 'number', required: true, min: 1, max: 65535, value: kept.port || 5432 }),
      field('Database', 'database', { required: true, value: kept.database || 'allvisor', autocomplete: 'off' }), field('User', 'user', { required: true, value: kept.user || 'allvisor', autocomplete: 'off' })),
      field('Password', 'password', { type: 'password', required: true, value: kept.password || '', autocomplete: 'new-password' }, 'It is stored encrypted on this computer.'),
      h('details', {}, h('summary', {}, 'Its certificate is signed by an internal authority'), h('label.field', {}, 'Authority certificate (PEM)', h('textarea', { name: 'ca', value: kept.ca || '', placeholder: '-----BEGIN CERTIFICATE-----' }))),
      h('details', { open: !!kept.sslmode }, h('summary', {}, 'It does not have "ssl" turned on'), h('label.tick', {}, h('input', { type: 'checkbox', name: 'clear', checked: !!kept.sslmode }),
        h('span', {}, 'Connect without encryption', h('span.muted.small', {}, ' Whoever can see that network can read the data of the panel, and perhaps the password of the database, and could change what travels. Only for a closed network.'))))],
    'Check', async ({ clear, ...x }) => { if (clear) x.sslmode = 'disable'; kept = x; print = ''; const r = await attempt('test', x); confirm(r); }, cancel())));
  const certificate = (data, f) => place(zone, h('.stack', {}, h('p', {}, `The certificate of ${data.host} is not signed by any authority this computer knows. Compare its SHA-256 fingerprint with the one on the server:`),
    h('pre.order', {}, f.match(/../g).join(':')), h('p.small.muted', {}, 'On the server: openssl x509 -in server.crt -noout -fingerprint -sha256'),
    h('.row', {}, button('It is the same: continue', 'p', async () => { print = f; confirm(await attempt('test', { ...kept, fingerprint: f })); }), h('button.button', { type: 'button', onclick: first }, 'Back'))));
  const confirm = r => {
    if (!r.empty) return place(zone, h('.stack', {}, h('.note.bad', {}, 'That database already has data from another installation. Nothing has been changed.'), h('.row', {}, h('button.button', { type: 'button', onclick: first }, 'Back'))));
    place(zone, h('.stack', {}, h('.note' + (kept.sslmode ? '.cutoff' : '.good'), {}, `Connected to PostgreSQL ${r.version} ${kept.sslmode ? 'WITHOUT encryption' : 'with encryption'}. The database is empty.`),
      h('p', {}, 'While the data is moved, the panel waits; it usually takes a few seconds. Nothing is touched on your servers or your VMs.'),
      h('ul', {}, h('li', {}, 'The panel will not work without PostgreSQL. High availability will not either.'), h('li', {}, 'Do not put PostgreSQL on a VM of a cluster this panel protects: if its server fails, the panel fails with it and nobody starts the VMs.'),
        h('li', {}, 'The key of the saved passwords is not in the database. Keep a copy of it in another place.')),
      h('.row', {}, button('Move the data', 'p', async () => { const n = await attempt('postgresql', { ...kept, fingerprint: print }); d.close(); notice(`Done: ${n.users} accounts, ${n.connections} servers, ${n.rows} rows in all, checked one by one.`); go(); }), cancel())));
  };
  first();
}

async function invite(container) {
  const r = await api('database/invite', {}), url = URL.createObjectURL(new Blob([r.file], { type: 'application/json' }));
  const d = dialog('Add another copy', h('p', {}, 'Download this file and take it to the other computer. It has the key of the saved passwords and the access to PostgreSQL, encrypted with this phrase, which is not shown again:'),
    h('pre.order', {}, r.phrase), h('p', {}, 'Send the phrase by another route. In the folder of the panel on the other computer:'), h('pre.order', {}, container ? 'docker compose run --rm -v ./allvisor-join.json:/join.json:ro allvisor join /join.json' : './start.sh join allvisor-join.json'),
    h('p.small.muted', {}, (container ? '' : 'On Windows, start.cmd instead of ./start.sh. ') + 'The file works for 24 hours: delete it afterwards.'),
    h('.row', {}, h('a.button.p', { href: url, download: 'allvisor-join.json' }, 'Download the file'), cancel('Close')));
  d.addEventListener('close', () => URL.revokeObjectURL(url));
}

function back(x) {
  dialog('Bring the data back to a file', h('p', {}, 'Today\'s data is copied to a file on this computer and checked row by row. PostgreSQL is not erased.'), x.original && h('p', {}, 'The file from before moving is kept, with its date in the name.'),
    h('.row', {}, button('Bring it back', 'p', async b => { const n = await api('database/sqlite', {}); b.closest('dialog').close(); notice(`Done: ${n.rows} rows moved and checked.`); go(); }), cancel()));
}

export async function databasePage() {
  const x = await api('database'), pg = x.type === 'postgresql', skew = x.copies.filter(c => Math.abs(c.skew) > 5);
  return [header('Database', 'Where the panel keeps its data, and the copies of the panel that share it.'),
    h('.sheet.stack', {}, h('.row.ends', {}, h('h2', {}, pg ? `PostgreSQL ${x.server}` : 'SQLite: a file on this computer'), x.fixed ? h('span.badge', {}, 'Set by a file') : pg ? button('Back to a file…', '', async () => back(x), { disabled: x.copies.length > 1 }) : button('Move to PostgreSQL…', 'p', async () => move())),
      pg ? h('dl.data', {}, h('dt', {}, 'Server'), h('dd.mono', {}, x.host.split(',').map(s => /:\d+$/.test(s) ? s.trim() : `${s.trim()}:${x.port}`).join(', ')), h('dt', {}, 'Database'), h('dd', {}, `${x.database}, user ${x.user}`),
        h('dt', {}, 'Encryption'), h('dd', {}, { fingerprint: 'TLS, with the certificate you accepted', authority: 'TLS, with your authority', system: 'TLS', none: 'None' }[x.verified]))
        : [h('p', {}, 'Nothing to install or maintain. It is enough for one copy of the panel. PostgreSQL is only needed to have several copies working at once, or if you prefer to keep the data on your own database server.'), h('p.mono.small', {}, x.file)],
      x.fixed && h('.note', {}, 'The database is decided by ', h('span.mono', {}, x.fixed), ', which the panel only reads. To use another one, change that file and open the panel again.'),
      x.note && h('.note.bad', {}, x.note),
      x.clear && h('.note.cutoff', {}, 'The connection to PostgreSQL is not encrypted. Whoever can see that network can read the data of the panel, and perhaps the password of the database, and could change what travels. Turn on "ssl" in PostgreSQL to avoid it.'),
      h('.note.cutoff', {}, h('strong', {}, 'Keep a copy of the key in another place. '), 'The saved passwords can only be read with ', h('span.mono', {}, x.key), pg ? '. It is not in PostgreSQL, so a copy of the database alone is not enough. Do not keep them together.' : '. A copy of the data without it is not enough.')),
    pg && h('.sheet.without', {}, h('.head.row.ends', {}, h('h2', {}, 'Copies of the panel'), button('Add a copy…', '', () => invite(x.container))),
      table(['Name', 'Version', 'Status', 'Open since', ''], x.copies.map(c => h('tr', {}, h('td', {}, h('strong', {}, c.name), c.me && h('span.muted', {}, ' (you are here)')), h('td', {}, c.version),
        h('td', {}, c.leaving ? h('span.badge', {}, 'Closed') : c.late ? h('span.badge.bad', {}, `No news since ${ago(c.silent)}`) : h('span.badge.good', {}, 'Working')), h('td.no', {}, when_text(c.started)),
        h('td', {}, c.watches && h('span.badge', { title: 'High availability and gateways are watched by one copy at a time. If it stops, another one takes over.' }, 'Watches the servers')))))),
    pg && skew.length > 0 && h('.note.cutoff', {}, `The clock of ${skew.map(c => c.name).join(', ')} differs from the database's by more than 5 seconds. Set it by NTP: the 6-digit codes and the sessions depend on it.`),
    pg && x.copies.length > 1 && !x.proxies.length && h('.note.cutoff', {}, 'There are several copies, but this one has no balancer configured (ALLVISOR_PROXIES).')];
}
