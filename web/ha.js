// High availability of a cluster: requirements, what would happen if each server fails, priorities and alerts.
import { h, place, api, button, field, makeForm, dialog, cancel, confirmDialog, notice, table, can, when_text, ram, go, currentView } from './app.js';
import { icon } from './icons.js';

const MODE = { off: ['Off', '', 'The panel does not monitor this cluster.'], confirm: ['Warn and ask for confirmation', 'cutoff', 'If a server fails, the panel warns and prepares the spread. You decide whether its VMs are started on another one.'],
  auto: ['Automatic', 'good', 'If a server fails, the panel powers it off through its controller and, once it is known to be off, starts its VMs on another one.'] };
const STATE = { alive: ['Running', 'good'], suspicion: ['Not responding', 'cutoff'], down: ['Down', 'bad'], isolated: ['On, without network', 'cutoff'], panel: ['Only the panel cannot see it', 'cutoff'], uncertain: ['Not confirmed', 'cutoff'], no_ssh: ['No SSH', 'cutoff'], maintenance: ['In maintenance', ''] };
const INC = { waiting: 'Waiting for your decision', isolating: 'Powering the server off', starting: 'Starting its VMs', done: 'VMs started', partial: 'Partly started', duplicated: 'VM powered on at two servers', closed: 'Closed' };
const STEP = { pending: '', starting: 'powering on', powered_on: 'running', failure: 'did not power on', no_space: 'not possible', excluded: 'excluded' };
const FAILURES = [['', 'All good'], ['fall', 'Loses power'], ['fall+', 'Loses power, and its controller does not respond either'], ['isolated', 'On, but without network'], ['panel', 'Only the panel lost sight of it'], ['ssh', 'On, with SSH hung']];
const badge = ([t, c]) => h('span.badge' + (c ? '.' + c : ''), {}, t);

const teaming = pl => table(['Virtual machine', 'RAM', 'Priority', 'Would start on'], pl.map(p => h('tr', {}, h('td', {}, p.name), h('td.num', {}, ram(p.ram_mb)), h('td', {}, p.priority), h('td', {}, p.a ? h('span', {}, p.a, STEP[p.state] && ` (${STEP[p.state]})`) : '', p.reason && h('span.small' + (p.a ? '.muted' : ''), {}, ' ' + p.reason)))));

/** Card of an incident, with what can be done. */
export function incident(i, conf) {
  const ab = i.state !== 'closed', serio = ['waiting', 'duplicated', 'partial'].includes(i.state), decide = ['waiting', 'partial'].includes(i.state) && can('admin');
  const ask = off_state => { const d = dialog(`Start the VMs of ${i.server_name}`, off_state
    ? h('.note.bad', {}, h('strong', {}, 'Check it at the server itself, not over the network. '), 'If it is still on, its VMs would end up running in two places and their disks would be damaged.')
    : h('.note.cutoff', {}, `The panel will cut the power of ${i.server_name} through its controller. It will only start the VMs if the controller confirms that it is off.`),
  makeForm([off_state && h('label.tick', {}, h('input', { type: 'checkbox', name: 'declared_off', required: true }), h('span', {}, `I have checked that ${i.server_name} is off and will not turn on again by itself.`)),
    field(`Type "${i.server_name}" to confirm`, 'name', { required: true, autocomplete: 'off' })], off_state ? 'Start its VMs' : 'Power it off and start its VMs', async x => { await api(`incidents/${i.id}/bring_up`, { name: x.name, declared_off: !!x.declared_off }); d.close(); notice('In progress. The alert updates by itself.'); go(); }, cancel())); };
  return h('.sheet.stack' + (serio ? '.alert' : ''), {}, h('.row.ends', {}, h('h3', {}, `${i.server_name}: ${INC[i.state].toLowerCase()}`), h('span.muted.small', {}, when_text(i.created))),
    i.reason && h('p', {}, i.reason), ab && i.evidence.length > 0 && h('.small.muted', {}, 'What has been checked: ' + i.evidence.join(' ')),
    i.plan.length ? teaming(i.plan) : ab && conf?.if_down?.length > 0 && teaming(conf.if_down),
    (decide || i.state === 'duplicated') && h('.row', {}, decide && conf?.bmc && button('Power it off and start its VMs', 'p', async () => ask(false)), decide && i.verdict !== 'isolated' && button('It is off: start its VMs', conf?.bmc ? '' : 'p', async () => ask(true)),
      i.state !== 'waiting' && can('admin') && button('Mark as reviewed', '', async () => { await api(`incidents/${i.id}/close`, {}); go(); })));
}

function configure(k, d) {
  const f = dialog('High availability', makeForm([h('fieldset.options', {}, h('legend', {}, 'What the panel does if a server fails'), Object.entries(MODE).map(([v, [t, , ex]]) => h('label.tick', {}, h('input', { type: 'radio', name: 'mode', value: v, checked: v === d.mode }), h('span', {}, h('strong', {}, t), h('br'), h('span.muted.small', {}, ex))))),
    field('Seconds without a reply before acting', 'wait', { type: 'number', min: 30, max: 900, required: true, value: d.wait }, 'Lower reacts sooner, but a short cut may look like a failure.')],
  'Save', async (_, form) => {
    const x = { mode: form.querySelector('[name=mode]:checked').value, wait: +form.elements.wait.value };
    try { await api('ha/' + k, x); } catch (e) {
      if (e.code !== 'database') throw e;
      if (!await confirmDialog('The database is inside this cluster', `${e.message} Move PostgreSQL to another machine, or give it its own redundancy on servers that do not fail together.`, 'Turn it on anyway', true)) throw Error('cancelled');
      await api('ha/' + k, { ...x, accept_database: true });
    }
    f.close(); go();
  }, cancel()));
}
function bmc_box(x) {
  const zone = h('div'), d = dialog(`Controller of ${x.name}`, zone);
  place(zone, h('.stack', {}, h('p', {}, 'This server\'s iDRAC, iLO or similar. It is used to really power it off before starting its VMs on another one. It must support Redfish.'),
    makeForm([h('.two', {}, field('Address', 'address', { required: true, autocomplete: 'off', value: x.bmc?.address || '' }), field('Port', 'port', { type: 'number', required: true, value: 443 }))], 'Continue', async y => {
      const { fingerprint } = await api('bmc/identity', y);
      place(zone, h('.stack', {}, h('p', {}, `${y.address} identifies itself like this. Compare it with the certificate you see in its web interface:`), h('pre.order', {}, fingerprint),
        makeForm([field('User', 'user', { required: true, autocomplete: 'off', value: x.bmc?.user || '' }, 'Better one just for the panel, with permission to power on and off.'), field('Password', 'password', { type: 'password', required: true, autocomplete: 'off' }, 'It is stored encrypted on this computer.')], 'It matches, check and save',
          async z => { const r = await api(`connections/${x.id}/bmc`, { ...y, ...z, fingerprint }); d.close(); notice(`It is the controller of ${x.name}${r.model ? ` (${r.model})` : ''}. Nothing has been powered off.`); go(); }, cancel('It does not match'))));
    }, x.bmc && button('Remove', 'danger', async () => { await api(`connections/${x.id}/bmc/remove`, {}); d.close(); go(); }), cancel())));
}

export async function haPage(x) {
  const other = x.hosts.find(y => y.o.ops)?.o.platform;
  if (other) return h('.sheet.stack', {}, h('h2', {}, 'High availability is not available here yet'), h('p', {}, `For now the panel only offers it between ESXi hosts, and this cluster has ${other}. If that platform has its own, keep using it.`));
  if (x.hosts.some(y => y.o.type === 'proxmox')) return h('.sheet.stack', {}, h('h2', {}, 'Proxmox already has its own high availability'), h('p', {}, 'It is better to use its own than to duplicate it: enable it in Proxmox, under Datacenter > HA. It needs at least three votes in the cluster. The panel shows on each VM whether it is protected.'));
  const k = x.o.id, box = h('.stack'), v = currentView(), ad = can('admin'); let before = '';
  const draw = d => {
    const ab = d.incidents.filter(i => i.state !== 'closed'), ce = d.incidents.filter(i => i.state === 'closed'), [t, c, ex] = MODE[d.mode], how_many = l => l.filter(p => p.a).length;
    place(box, ab.map(i => incident(i, (y => y && { bmc: y.bmc || y.demo, if_down: y.if_down })(d.hosts.find(y => y.id === i.connection_id)))),
      h('.sheet.stack', {}, h('.row.ends', {}, h('.row', {}, h('h2', {}, 'High availability'), badge([t, c])), ad && button('Configure', 'p', async () => configure(k, d))), h('p', {}, ex),
        h('p.muted.small', {}, (d.several ? 'One of the open copies of the panel watches; if it stops, another one takes over in less than a minute. ' : 'It only works with the panel open and the computer awake. ') + (d.on_postgresql ? 'Without its PostgreSQL database the panel starts nothing: keep it off the VMs of this cluster. ' : '') + 'When a server fails, its VMs boot again on another one: whatever they had in memory is lost. Do not enable it if vSphere HA already protects these servers.'),
        h('ul.requirements', {}, d.requirements.map(r => h('li' + (r.ok ? '.yes' : r.auto ? '.auto' : '.no'), {}, icon(r.ok ? 'good' : 'missing'), h('span', {}, r.text, !r.ok && r.auto && h('span.muted', {}, ' Only needed in automatic mode.'))))),
        d.mode === 'off' && h('p.muted.small', {}, 'The network and the heartbeat are checked when monitoring is enabled. Start with "Warn and ask for confirmation".')),
      h('.sheet.without', {}, h('.head', {}, h('h2', {}, 'If each server fails')), table(['Server', 'Status', 'Its running VMs', 'Controller', ''], d.hosts.map(y => h('tr', {}, h('td.nw', {}, h('strong', {}, y.name)), h('td', {}, y.state ? badge(STATE[y.state]) : y.maintenance ? badge(STATE.maintenance) : '—', y.detail && y.state !== 'alive' && h('.small.muted', {}, y.detail)),
        h('td', {}, y.if_down.length ? h('button.link', { type: 'button', onclick: () => { const g = dialog(`If ${y.name} fails`, h('p', {}, 'It is a calculation with what is there now. It changes nothing.'), h('.sheet.without', {}, teaming(y.if_down)), h('.row', {}, cancel('Close'))); g.classList.add('wide'); } }, `${how_many(y.if_down)} of ${y.if_down.length} would start`) : 'It has none'),
        h('td', {}, y.demo ? 'simulated' : y.bmc ? h('span.mono', {}, y.bmc.address) : 'not configured'),
        h('td', {}, h('.row', {}, ad && !y.demo && button('Controller', 'mini', async () => bmc_box(y)), ad && button(y.maintenance ? 'End maintenance' : 'Maintenance', 'mini', async () => { await api(`connections/${y.id}/maintenance`, { yes: !y.maintenance }); go(); }),
          ad && y.demo && h('select.mini', { 'aria-label': `Simulate a failure on ${y.name}`, onchange: ev => { const f = ev.target.value; api('demo/failure', { connection: y.id, failure: f.replace('+', ''), no_bmc: f.endsWith('+') }).then(() => notice('Failure simulated. See how the panel reacts.')).catch(e => notice(e.message, true)); } }, FAILURES.map(([a, b]) => h('option', { value: a, selected: a === y.failure }, a ? 'Simulate: ' + b.toLowerCase() : b))))))))),
      h('.sheet.without', {}, h('.head', {}, h('h2', {}, 'Virtual machines')), d.vms.length ? table(['Virtual machine', 'Server', 'Storage', 'Start order'], d.vms.map(m => h('tr', {}, h('td', {}, m.name, !m.powered_on && h('span.muted.small', {}, ' powered off')), h('td', {}, m.server_name), h('td', {}, m.protected ? badge(['Others see it', 'good']) : badge(['Only its server', 'bad'])),
        h('td', {}, h('select.mini', { 'aria-label': `Priority of ${m.name}`, disabled: !ad, onchange: ev => api(`ha/${k}/priority`, { vm: m.vm, priority: ev.target.value }).then(() => notice('Saved.')).catch(e => notice(e.message, true)) }, [['high', 'First'], ['medium', 'Normal'], ['low', 'Last'], ['never', 'Do not start']].map(([a, b]) => h('option', { value: a, selected: a === m.priority }, b))))))) : h('.empty.muted', {}, 'There are no virtual machines.')),
      ce.length > 0 && h('.stack', {}, h('h2', {}, 'Previous alerts'), ce.slice(0, 5).map(i => incident(i))));
  };
  const read = async () => { const d = await api('ha/' + k, undefined, 'GET', true), j = JSON.stringify(d, (a, b) => a === 'seen' ? 0 : b); if (j !== before && document.activeElement?.tagName !== 'SELECT') { before = j; draw(d); } };
  await read();
  (async () => { for (;;) { await new Promise(r => setTimeout(r, 2500)); if (v !== currentView()) return; await read().catch(() => {}); } })();
  return box;
}
