// AI assistants: their accesses, what they may do by themselves, and approving what they ask for after seeing the exact plan.
import { h, place, api, button, field, selector, makeForm, dialog, cancel, confirmDialog, notice, table, header, can, sim, when_text, range_text, go, currentView, me } from './app.js';
import { stepList, guestPassword } from './config.js';

const ad = () => can('admin'), badge = (t, c) => h('span.badge' + (c ? '.' + c : ''), {}, t), wait = ms => new Promise(ok => setTimeout(ok, ms));
const STATE = { waiting: ['Waits for a person', 'cutoff'], running: ['In progress', ''], done: ['Done', 'good'], failed: ['Failed', 'bad'], uncertain: ['Not confirmed', 'bad'], rejected: ['Rejected', ''], expired: ['Expired', ''] };
const ROLE = { viewer: 'Read-only', operator: 'Operator', admin: 'Administrator' };
const copy = (t, text = 'Copy') => button(text, 'mini', async () => { await navigator.clipboard.writeText(t); notice('Copied.'); });
const code = t => h('.stack.tight', {}, h('pre.order', {}, t), h('.row', {}, copy(t)));

// ---------- a request ----------
export async function openRequest(id) {
  const zone = h('div', {}, h('p.muted', {}, 'Reading…')), d = dialog('What the assistant asks for', zone), v = currentView(); d.classList.add('wide');
  d.addEventListener('close', () => { if (v === currentView()) { if (location.hash.includes('?r=')) location.hash = '#/ai'; else go(); } });
  const failed = e => place(zone, h('.stack', {}, h('.note.bad', {}, e.message), h('.row', {}, cancel('Close'))));
  const who = r => h('.stack.tight', {}, h('p', {}, h('b', {}, r.access), `, the assistant of ${r.user}, asked for this on ${when_text(r.created)}. `, sim(r.demo)),
    r.purpose && h('.note', {}, h('span.muted.small', {}, 'What the assistant says it is for. The panel cannot check it:'), h('div', {}, r.purpose)));
  const reject = r => button('Reject', 'danger', async () => {
    place(zone, h('.stack', {}, h('h3', {}, r.title), makeForm([field('Reason', 'reason', { maxLength: 300, placeholder: 'optional; the assistant reads it' })], 'Reject', async x => { await api(`ai/requests/${id}/reject`, x); d.close(); notice('Rejected. Nothing was done.'); }, button('Back', '', async () => { await start(); }))));
  });
  const review = async (r, secret) => {
    place(zone, h('.stack', {}, who(r), h('p.muted', { 'aria-live': 'polite' }, r.migrates ? 'Checking both servers and the VM. It takes about a minute…' : 'Working out the plan with what the server has now…')));
    const p = await api(`ai/requests/${id}/review`, secret); let more = null;
    if (p.job_id) {
      let j; do { await wait(1200); if (!zone.isConnected) return; j = await api('jobs/' + p.job_id, undefined, 'GET', true); } while (j.state === 'running');
      if (j.state !== 'correct') return place(zone, h('.stack', {}, who(r), h('.note.bad', {}, h('strong', {}, 'The check does not pass, so it cannot be migrated.'), h('.mono.small.output', {}, (j.output || '').slice(-1500))), h('.row', {}, reject(r), cancel('Close'))));
      more = h('.note.good', {}, 'The check passes. ', j.foreseen && `Expected pause: ${range_text(j.foreseen)}. `, h('a', { href: '#/migrations/' + p.job_id, target: '_blank' }, 'See the check'));
    }
    place(zone, h('.stack', {}, who(r), h('h3', {}, p.title), p.server_name && h('p.muted', {}, `On ${p.server_name}`), stepList(p.steps, -1), more,
      p.steps.some(x => x.order) && h('details', {}, h('summary', {}, 'See the exact commands'), h('pre.order', {}, p.steps.map(x => x.order).join('\n'))),
      p.warnings.length > 0 && h('.note' + (p.risk || p.erases ? '.cutoff' : ''), {}, p.warnings.length === 1 ? p.warnings[0] : h('ul.tight', {}, p.warnings.map(a => h('li', {}, a)))),
      makeForm([p.confirm && field(p.confirm.asks, 'confirmation', { required: true, autocomplete: 'off', spellcheck: false })], p.erases ? 'Approve and delete' : 'Approve',
        async x => { await api(`ai/requests/${id}/approve`, { ...x, ...secret, reviewed: p.change_id || p.job_id || null }); follow().catch(failed); }, reject(r), cancel('Decide later'))));
    zone.querySelector('[name=confirmation]')?.focus();
  };
  const follow = async () => {
    for (;;) {
      const r = await api('ai/requests/' + id, undefined, 'GET', true), [t, k] = STATE[r.state];
      if (r.state !== 'running') {
        const c = r.change_id && r.state === 'done' ? await api('changes/' + r.change_id).catch(() => null) : null;
        return place(zone, h('.stack', { 'aria-live': 'polite' }, who(r), h('h3', {}, r.title), r.plan.steps?.length > 0 && stepList(r.plan.steps, r.state === 'done' ? 99 : -1), h('.note' + (k ? '.' + k : ''), {}, h('strong', {}, t), r.decided && ` · decided by ${r.decided}`, r.reason && h('.mono.small.output', {}, r.reason)),
          h('.row', {}, c?.password && guestPassword(r.change_id), r.job_id && h('a.button', { href: '#/migrations/' + r.job_id }, 'See the job'), cancel('Close'))));
      }
      place(zone, h('.stack', { 'aria-live': 'polite' }, who(r), h('h3', {}, r.title), stepList(r.plan.steps || [], r.step ?? 0, 'now'), r.doing && h('p', {}, r.doing), h('p.muted.small', {}, 'You can close this window: it goes on by itself.')));
      await wait(1000); if (!zone.isConnected) return;
    }
  };
  const start = async () => {
    const r = await api('ai/requests/' + id);
    if (r.state !== 'waiting') return follow();
    if (!can('operator')) return place(zone, h('.stack', {}, who(r), h('h3', {}, r.title), stepList(r.plan.steps, -1), h('.row', {}, reject(r), cancel('Close'))));
    if (!r.needs.length) return review(r, {});
    place(zone, h('.stack', {}, who(r), h('h3', {}, r.title), stepList(r.plan.steps, -1), h('p', {}, 'The assistant never sees what you type here.'),
      makeForm(r.needs.map(n => field(n.label, n.name, { type: 'password', required: true, autocomplete: 'new-password' }, n.name === 'guest_password' ? 'At least 10 characters.' : null)), 'See the exact plan', async x => { await review(r, x); }, reject(r), cancel('Decide later'))));
  };
  await start().catch(failed);
}

// ---------- accesses ----------
function setup(x, token) {
  const local = x.local, t = token || 'avm_…';
  const small = (...y) => h('p.muted.small', {}, ...y), ca = x.own_ca ? ' --ca /path/to/allvisor-ca.pem' : '';
  const files = h('.row', {}, h('a.button.mini', { href: '/static/allvisor-mcp.py', download: 'allvisor-mcp.py' }, 'Download the connector'), x.own_ca && h('a.button.mini', { href: '/api/ai/authority.pem', download: 'allvisor-ca.pem' }, 'Download the authority file'));
  const http = `claude mcp add --transport http allvisor ${x.url} --header "Authorization: Bearer ${t}"`, program = `claude mcp add allvisor -e ALLVISOR_MCP_TOKEN=${t} -- python3 /path/to/allvisor-mcp.py ${x.url}${ca}`;
  return h('.stack', {}, x.own_ca && h('.note', {}, h('p', {}, 'This panel has a certificate of its own authority, which most clients do not trust. The connector solves it: save these two files on the computer of the assistant, which needs Python 3.8 or later.'), files),
    h('h3', {}, 'Claude Code'), code(x.own_ca ? program : http), x.own_ca && small('It can also connect without the connector, with --transport http, if NODE_EXTRA_CA_CERTS holds the path of the authority file when it is opened.'),
    h('h3', {}, 'Any other client that starts a program'), !x.own_ca && small('For clients that cannot connect over HTTP with a fixed token, or that do not trust your certificate: then add --ca and the file of your authority.'), !x.own_ca && files, small('Many read their settings in this form. If yours does not, give it the same command, arguments and variable:'),
    code(JSON.stringify({ mcpServers: { allvisor: { command: 'python3', args: ['/path/to/allvisor-mcp.py', x.url, ...(x.own_ca ? ['--ca', '/path/to/allvisor-ca.pem'] : [])], env: { ALLVISOR_MCP_TOKEN: t } } } }, null, 2)),
    h('h3', {}, 'Any other client that connects over HTTP'), small('Transport: Streamable HTTP. Without OAuth: a fixed header.'), code(`${x.url}\nAuthorization: Bearer ${t}`),
    local && h('p.muted.small', {}, 'This panel only listens on this computer, so the assistant must run here too.'),
    h('p.muted.small', {}, 'Assistants that run in the cloud, like the ones on a web page, cannot reach a panel inside your network. Do not open it to the internet for that.'));
}
function newAccess(x) {
  const zone = h('div'), d = dialog('New access for an assistant', zone), order = ['viewer', 'operator', 'admin'];
  place(zone, makeForm([field('Name', 'name', { required: true, maxLength: 40, placeholder: 'Claude on my laptop', autocomplete: 'off' }, 'To recognize it in the activity log.'),
    selector('What it can do', 'role', order.slice(0, order.indexOf(me.role) + 1).map(r => [r, { viewer: 'Read-only: see everything, change nothing', operator: 'Operator: power VMs, snapshots and migrations', admin: 'Administrator: everything the panel allows assistants' }[r]]), 'viewer', 'Never more than you. If your role goes down, so does this one.'),
    selector('It lasts', 'days', [[1, '1 day'], [7, '1 week'], [30, '30 days'], [90, '90 days'], [365, '1 year']], x.days)], 'Create', async y => {
    const { token } = await api('ai/access', { ...y, days: +y.days }); d.classList.add('wide');
    place(zone, h('.stack', {}, h('.note.cutoff', {}, 'Copy it now: it is not shown again. Whoever has it can act as you, within these limits.'), code(token), setup(x, token), h('.row', {}, cancel('Done'))));
    d.addEventListener('close', () => go());
  }, cancel()));
}
function rules(x) {
  const d = dialog('What assistants may do', makeForm([h('label.tick', {}, h('input', { type: 'checkbox', name: 'enabled', checked: x.enabled }), h('span', {}, 'Let assistants connect', h('span.muted.small', {}, ' with the access each user creates'))),
    h('fieldset.options', {}, h('legend', {}, 'Without asking a person'), x.categories.map(([k, t]) => h('label.tick', {}, h('input', { type: 'checkbox', name: 'allow:' + k, checked: x.allow.includes(k) }), h('span', {}, t)))),
    h('p.muted.small', {}, 'Whatever is not ticked waits for a person to see the plan and approve it. Deleting, reverting, pulling the plug, migrating, high availability, buckets, and the network and storage of the servers always wait: they cannot be ticked.'),
    h('p.muted.small', {}, 'Bear in mind that an assistant can be misled by text it reads, for example in the name or notes of a VM.')], 'Save', async y => {
    await api('ai/policy', { enabled: y.enabled, allow: x.categories.map(c => c[0]).filter(k => y['allow:' + k]) }); d.close(); notice('Saved.'); go();
  }, cancel()));
}

const rows = l => l.map(r => h('tr', {}, h('td.nw', {}, when_text(r.created)), h('td', {}, h('strong', {}, r.title), sim(r.demo), h('.muted.small', {}, [r.server, `${r.access}, of ${r.user}`].filter(Boolean).join(' · '))), h('td.nw', {}, badge(...STATE[r.state]), r.alone && h('.muted.small', {}, 'by the rules')),
  h('td', {}, button(r.state === 'waiting' ? 'Review' : 'View', 'mini' + (r.state === 'waiting' ? '.p' : ''), async () => openRequest(r.id)))));

export async function aiPage(_, pair) {
  const x = await api('ai'), waiting = x.requests.filter(r => r.state === 'waiting'), others = x.requests.filter(r => r.state !== 'waiting'), v = currentView(), id = pair.get('r');
  if (id) setTimeout(() => openRequest(id));
  (async () => { const print = l => JSON.stringify(l.map(r => [r.id, r.state])); while (v === currentView()) { await wait(5000); if (v !== currentView() || document.querySelector('dialog[open]')) continue; const n = await api('ai', undefined, 'GET', true).catch(() => null); if (n && v === currentView() && !document.querySelector('dialog[open]') && print(n.requests) !== print(x.requests)) return go(); } })();
  return [header('AI assistants', 'Ask an assistant for what this panel can do. You approve it here.', ad() && button('Rules', '', async () => rules(x)), button('New access', 'p', async () => newAccess(x), { disabled: !x.enabled })),
    !x.enabled && h('.note', {}, h('.row.ends', {}, h('span', {}, 'It is turned off: no assistant can connect.' + (ad() ? '' : ' An administrator has to turn it on.')), ad() && button('Turn on', 'p', async () => rules({ ...x, enabled: true })))),
    waiting.length > 0 && h('.sheet.without', {}, h('.head', {}, h('h2', {}, 'Waiting for you')), table(['Asked', 'What', 'State', ''], rows(waiting))),
    h('.sheet.without', {}, h('.head.row.ends', {}, h('h2', {}, 'Accesses'), x.enabled && button('How to connect', 'mini', async () => { dialog('How to connect an assistant', setup(x), h('.row', {}, cancel('Close'))).classList.add('wide'); })),
      x.accesses.length ? table(['Name', 'Can', 'Expires', 'Last used', ''], x.accesses.map(a => h('tr', {}, h('td', {}, h('strong', {}, a.name), !a.mine && h('.muted.small', {}, a.owner)), h('td', {}, badge(ROLE[a.role])), h('td.nw', {}, a.expired ? badge('Expired', 'bad') : when_text(a.expires)), h('td', {}, a.seen ? when_text(a.seen) : 'never', a.ip && h('.mono.small.muted', {}, a.ip)),
        h('td', {}, button('Revoke', 'mini.danger', async () => { if (await confirmDialog(`Revoke ${a.name}`, 'It stops working at once, and what it had asked for and is still waiting is rejected.', 'Revoke', true)) { await api(`ai/access/${a.id}/revoke`, {}); go(); } })))))
        : h('.empty.muted', {}, 'No assistant has access yet.')),
    h('.sheet.without', {}, h('.head', {}, h('h2', {}, 'What they have asked for')), others.length ? table(['Asked', 'What', 'State', ''], rows(others)) : h('.empty.muted', {}, 'Nothing yet.'))];
}
