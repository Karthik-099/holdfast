import { useState, type FormEvent } from 'react'
import { api, type Notifier, type NotifierFormat, type Org, type Role, type Token, type User } from '../api'
import { useAuth } from '../auth'
import { ErrorBox, PageHead, Secret, ago, useAction, useApi } from '../ui'

export default function Settings() {
  const { can } = useAuth()
  return (
    <>
      <PageHead title="Settings" />
      <div className="stack">
        {can('admin') && <OrgSettings />}
        {can('admin') && <Users />}
        <Tokens />
        {can('admin') && <Notifiers />}
      </div>
    </>
  )
}

function OrgSettings() {
  const org = useApi(() => api.get<Org>('/org'))
  const act = useAction()
  if (!org.data) return null
  const patch = (body: Partial<Org>) => act.run(async () => { await api.patch('/org', body); await org.reload() })
  const o = org.data
  const link = `${location.origin}/trust/${o.trust_slug}`
  return (
    <div className="card">
      <h2>Organisation · {o.name}</h2>
      <ErrorBox error={act.error} />
      <label className="check">
        <input type="checkbox" checked={o.four_eyes} onChange={() => patch({ four_eyes: !o.four_eyes })} disabled={act.busy} />
        Four-eyes approval: the person who requests a run cannot approve it
      </label>
      <h3 style={{ marginTop: 18 }}>Trust centre</h3>
      <p className="sub" style={{ marginTop: -4 }}>A public page with aggregate assurance only (score, held/breached counts, frameworks, attestation count). Never names assets, prompts or findings.</p>
      <form className="row" style={{ alignItems: 'flex-end' }} onSubmit={e => { e.preventDefault(); patch({ trust_slug: new FormData(e.currentTarget).get('slug') as string }) }}>
        <label className="field" style={{ flex: 1 }}>Page address<input name="slug" defaultValue={o.trust_slug} pattern="[a-z0-9][a-z0-9-]{1,62}" placeholder="acme" /></label>
        <button disabled={act.busy}>Save address</button>
        <label className="check" style={{ paddingBottom: 8 }}>
          <input type="checkbox" checked={o.trust_enabled} disabled={act.busy || !o.trust_slug} onChange={() => patch({ trust_enabled: !o.trust_enabled })} />Published
        </label>
      </form>
      {o.trust_enabled && o.trust_slug && <p className="trust-link"><a href={link} target="_blank" rel="noreferrer">{link}</a></p>}
    </div>
  )
}

const roles: Role[] = ['admin', 'approver', 'operator', 'viewer', 'auditor']
const roleHelp: Record<Role, string> = {
  admin: 'everything, incl. users, clusters, kill switch', approver: 'approve runs, create schedules',
  operator: 'request runs, API tokens', viewer: 'read only', auditor: 'read only (evidence and audit log)',
}

function Users() {
  const { me } = useAuth()
  const users = useApi(() => api.get<User[]>('/users'))
  const [f, setF] = useState({ email: '', name: '', password: '', role: 'viewer' as Role })
  const act = useAction()
  const add = async (e: FormEvent) => {
    e.preventDefault()
    if (await act.run(() => api.post('/users', f))) {
      setF({ email: '', name: '', password: '', role: 'viewer' })
      users.reload()
    }
  }
  const update = (u: User, patch: Partial<User>) => act.run(async () => { await api.patch(`/users/${u.id}`, patch); await users.reload() })
  return (
    <div className="card">
      <h2>Users</h2>
      <ErrorBox error={act.error} />
      <table>
        <thead><tr><th>Name</th><th>Email</th><th>Role</th><th>Status</th></tr></thead>
        <tbody>
          {users.data?.map(u => (
            <tr key={u.id}>
              <td>{u.name}</td>
              <td>{u.email}</td>
              <td>
                {u.id === me?.user_id ? u.role : (
                  <select value={u.role} onChange={e => update(u, { role: e.target.value as Role })} style={{ width: 140 }} aria-label={`Role for ${u.email}`}>
                    {roles.map(r => <option key={r}>{r}</option>)}
                  </select>
                )}
              </td>
              <td>{u.id !== me?.user_id && <button className="small" onClick={() => update(u, { disabled: !u.disabled })}>{u.disabled ? 'Enable' : 'Disable'}</button>}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <form className="row" style={{ marginTop: 14, alignItems: 'flex-end' }} onSubmit={add}>
        <label className="field" style={{ flex: 1 }}>Name<input required value={f.name} onChange={e => setF({ ...f, name: e.target.value })} /></label>
        <label className="field" style={{ flex: 1.4 }}>Email<input type="email" required value={f.email} onChange={e => setF({ ...f, email: e.target.value })} /></label>
        <label className="field" style={{ flex: 1.2 }}>Initial password<input type="password" required minLength={12} value={f.password} onChange={e => setF({ ...f, password: e.target.value })} autoComplete="new-password" /></label>
        <label className="field" style={{ flex: 1 }}>Role
          <select value={f.role} onChange={e => setF({ ...f, role: e.target.value as Role })}>{roles.map(r => <option key={r} value={r}>{r}</option>)}</select>
        </label>
        <button className="primary" disabled={act.busy}>Add user</button>
      </form>
      <p className="muted" style={{ marginBottom: 0 }}>{roles.map(r => `${r}: ${roleHelp[r]}`).join(' · ')}</p>
    </div>
  )
}

function Tokens() {
  const { can } = useAuth()
  const tokens = useApi(() => api.get<Token[]>('/tokens'))
  const [name, setName] = useState('')
  const [days, setDays] = useState(90)
  const [fresh, setFresh] = useState<string | null>(null)
  const act = useAction()
  const add = async (e: FormEvent) => {
    e.preventDefault()
    const res = await act.run(() => api.post<{ token: string }>('/tokens', { name, days }))
    if (res) { setFresh(res.token); setName(''); tokens.reload() }
  }
  const revoke = (t: Token) => act.run(async () => { await api.del(`/tokens/${t.id}`); await tokens.reload() })
  return (
    <div className="card">
      <h2>API tokens</h2>
      <p className="sub" style={{ marginTop: -6, marginBottom: 12 }}>For CI pipelines and automation. A token has your role.</p>
      <ErrorBox error={act.error} />
      {fresh && <div style={{ marginBottom: 12 }}><Secret label="New API token." value={fresh} /></div>}
      {tokens.data?.length ? (
        <table>
          <thead><tr><th>Name</th><th>Expires</th><th>Last used</th><th></th></tr></thead>
          <tbody>{tokens.data.map(t => (
            <tr key={t.id}><td>{t.name}</td><td>{ago(t.expires_at)}</td><td>{ago(t.last_used_at)}</td>
              <td><button className="small ghost-danger" onClick={() => revoke(t)}>Revoke</button></td></tr>
          ))}</tbody>
        </table>
      ) : <p className="muted">No API tokens.</p>}
      {can('operator') && (
        <form className="row" style={{ marginTop: 14, alignItems: 'flex-end' }} onSubmit={add}>
          <label className="field" style={{ flex: 2 }}>Name<input required value={name} onChange={e => setName(e.target.value)} placeholder="github-actions" /></label>
          <label className="field" style={{ flex: 1 }}>Valid for (days)<input type="number" min={1} max={365} value={days} onChange={e => setDays(Number(e.target.value))} /></label>
          <button className="primary" disabled={act.busy}>Create token</button>
        </form>
      )}
    </div>
  )
}

function Notifiers() {
  const list = useApi(() => api.get<Notifier[]>('/notifiers'))
  const blank = { name: '', url: '', only_breaches: true, format: 'generic' as NotifierFormat, posture_alerts: true }
  const [f, setF] = useState(blank)
  const act = useAction()
  const add = async (e: FormEvent) => {
    e.preventDefault()
    if (await act.run(() => api.post('/notifiers', f))) { setF(blank); list.reload() }
  }
  const remove = (n: Notifier) => act.run(async () => { await api.del(`/notifiers/${n.id}`); await list.reload() })
  return (
    <div className="card">
      <h2>Notifications</h2>
      <p className="sub" style={{ marginTop: -6, marginBottom: 12 }}>Webhooks receive an event when a run completes and when discovery finds a new high-severity risk (posture drift). Slack and Teams get formatted messages; generic JSON suits PagerDuty, Jira automation or a SIEM. Delivered at least once, with retries.</p>
      <ErrorBox error={act.error} />
      {list.data?.length ? (
        <table>
          <thead><tr><th>Name</th><th>URL</th><th>Format</th><th>Sends</th><th></th></tr></thead>
          <tbody>{list.data.map(n => (
            <tr key={n.id}><td>{n.name}</td><td className="mono" style={{ wordBreak: 'break-all' }}>{n.url}</td><td>{n.format}</td><td>{n.only_breaches ? 'breaches only' : 'all results'}{n.posture_alerts && ' · drift alerts'}</td>
              <td><button className="small ghost-danger" onClick={() => remove(n)}>Delete</button></td></tr>
          ))}</tbody>
        </table>
      ) : <p className="muted">No webhooks.</p>}
      <form className="row" style={{ marginTop: 14, alignItems: 'flex-end' }} onSubmit={add}>
        <label className="field" style={{ flex: 1 }}>Name<input required value={f.name} onChange={e => setF({ ...f, name: e.target.value })} placeholder="security-alerts" /></label>
        <label className="field" style={{ flex: 2.5 }}>HTTPS URL<input type="url" required value={f.url} onChange={e => setF({ ...f, url: e.target.value })} placeholder="https://hooks.slack.com/…" /></label>
        <label className="field">Format<select value={f.format} onChange={e => setF({ ...f, format: e.target.value as NotifierFormat })}>
          <option value="generic">Generic JSON</option><option value="slack">Slack</option><option value="teams">Microsoft Teams</option></select></label>
        <label className="check" style={{ paddingBottom: 8 }}><input type="checkbox" checked={f.only_breaches} onChange={e => setF({ ...f, only_breaches: e.target.checked })} />Breaches only</label>
        <label className="check" style={{ paddingBottom: 8 }}><input type="checkbox" checked={f.posture_alerts} onChange={e => setF({ ...f, posture_alerts: e.target.checked })} />Drift alerts</label>
        <button className="primary" disabled={act.busy}>Add webhook</button>
      </form>
    </div>
  )
}
