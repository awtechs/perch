import { Store, type Job } from '../store.js';
import { password, factor } from '../auth/forms.js';
import { escape, field, page } from './views.js';
const time = (at: number) => new Date(at).toISOString().slice(0, 19).replace('T', ' ') + ' UTC';
function card(store: Store, j: Job, name: string, csrf: string) {
  const history = store
    .history(j.id)
    .map(
      (e) =>
        `<p><small>${time(e.at)} · ${escape(e.actor)} · ${escape(e.event.replaceAll('_', ' '))}</small></p>`,
    )
    .join('');
  const actions =
    j.status === 'pending'
      ? `<p>Expires at ${time(j.created + 600000)}</p>
 <form method="post" action="/approvals/${j.id}">${field(csrf)}${j.target_mode==='root'?'<p class="danger">Root access: this command can change the entire target server. Fresh owner authentication required.</p>'+password+factor:''}<div class="actions"><button name="decision" value="once">Approve once</button><button formnovalidate class="danger" name="decision" value="deny">Deny</button></div>
 ${j.target_mode==='local'?`<details><summary>Save a recurring approval</summary><p>This client can run the exact command in this directory for up to ${j.timeout}s without asking again. Files it calls may change.</p><button name="decision" value="always">Always allow this command</button></details>`:''}</form>`
      : j.status==='approved'?`<form method="post" action="/approvals/${j.id}">${field(csrf)}<button class="danger" name="decision" value="deny">Revoke unused approval</button></form>`:'';
  return `<article><div class="row"><strong>${escape(name)}</strong><span class="tag ${j.status}">${j.status}</span></div>
 <small>${time(j.created)}</small><pre class="cmd">${escape(j.command)}</pre>
 <p>Target <code>${escape(j.target_id)}</code> · <strong>${escape(j.target_mode)}</strong> · ${escape(j.target_label)}</p><small>Directory <code>${escape(j.cwd)}</code> · Timeout ${j.timeout}s${j.exit_code !== null ? ' · Exit ' + j.exit_code : ''}${j.approval_kind === 'rule' ? ' · Saved rule' : ''}</small>
 ${j.status === 'pending' ? '<p>Client ID <code>' + escape(j.client_id) + '</code></p>' : ''}${actions}
 ${j.output ? `<details><summary>Output${j.output_truncated ? ' (truncated)' : ''}</summary><pre>${escape(j.output)}</pre></details>` : ''}
 <details><summary>Activity</summary><p>Client <code>${escape(j.client_id)}</code></p>${history}</details></article>`;
}
export function dashboard(store: Store, csrf: string, filter: string, version: string) {
  const names = new Map(store.clients().map((c) => [c.id, c.name]));
  const all = store.queue();
  const pending = all.filter((j) => j.status === 'pending');
  const live = all.filter((j) => ['approved', 'running'].includes(j.status));
  const history = all.filter((j) => !live.includes(j) && !pending.includes(j));
  const sets = [pending, live, history],
    labels = ['Pending', 'Active', 'History'];
  const views = ['pending', 'active', 'history'];
  const index = views.indexOf(filter);
  const jobs = index < 0 ? [...pending, ...live, ...history] : sets[index];
  const tabs = ['All', ...labels]
    .map(
      (label, i) =>
        `<a ${i === index + 1 ? 'aria-current="page"' : ''} href="/approvals?view=${views[i - 1] ?? 'all'}">${label}</a>`,
    )
    .join('');
  return page(
    `<h1>Commands</h1><div class="row"><small>Perch v${escape(version)} · Latest 100 plus open requests</small><a class="button secondary" href="/approvals?view=${views[index] ?? 'all'}">Refresh</a></div>
 <div class="stats">${sets.map((s, i) => `<a href="/approvals?view=${views[i]}">${labels[i]}<strong>${s.length}</strong></a>`).join('')}</div>
 <div class="tabs">${tabs}</div>${jobs.map((j) => card(store, j, names.get(j.client_id) ?? j.client_id, csrf)).join('') || '<section><h2>Nothing here yet</h2><p>Refresh after requesting a command from a connected client.</p></section>'}`,
    'approvals',
    csrf,
  );
}
export function rulesPage(store: Store, csrf: string) {
  const names = new Map(store.clients().map((c) => [c.id, c.name]));
  return page(
    `<h1>Saved rules</h1><p>Only matching commands from the listed client run automatically. Revoking a rule also cancels unused approvals from it.</p>
 ${
   store
     .rules()
     .map(
       (
         r,
       ) => `<article><strong>${escape(names.get(r.client_id) ?? 'Client')}</strong><p><code>${escape(r.client_id)}</code></p><pre class="cmd">${escape(r.command)}</pre><p>Directory <code>${escape(r.cwd)}</code> · Up to ${r.max_timeout}s</p>
 <details><summary>Revoke rule</summary><form method="post" action="/rules/${r.id}/revoke">${field(csrf)}<button class="danger">Confirm revocation</button></form></details></article>`,
     )
     .join('') || '<section>No saved rules. Approve commands individually.</section>'
 }`,
    'rules',
    csrf,
  );
}
