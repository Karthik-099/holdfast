import { useState, type FormEvent } from 'react'
import { api, type Connector, type ConnectorCategory, type ConnectorKind, type Notifier, type NotifierFormat, type Org, type Role, type Token, type User } from '../api'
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
        {can('admin') && <Connectors />}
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
      {o.trust_enabled && o.trust_slug && <p className="trust-link"><a href={link} target="_blank" rel="noopener noreferrer">{link}</a></p>}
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
    <div className="card" data-tour="notifications">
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

const categories: { id: ConnectorCategory; title: string; help: string }[] = [
  { id: 'ticketing', title: 'Issue trackers', help: 'A new finding opens an issue with the evidence and fix guidance. A run that holds comments and closes it; a regression reopens it.' },
  { id: 'chatops', title: 'Chat approvals', help: 'Runs awaiting approval are posted with Approve and Reject buttons. The Slack user must map to a Holdfast approver; four-eyes still applies.' },
  { id: 'paging', title: 'Paging', help: 'Findings at or above the severity page on-call and resolve when fixed. Tripwire use always pages.' },
  { id: 'siem', title: 'SIEM and log export', help: 'Every event (runs, approvals, findings, tripwires, audit log) is streamed in batches, with retries.' },
]
const severities = ['critical', 'high', 'medium', 'low'] as const

function Connectors() {
  const kinds = useApi(() => api.get<ConnectorKind[]>('/connectors/kinds'))
  const list = useApi(() => api.get<Connector[]>('/connectors'))
  const [adding, setAdding] = useState<ConnectorCategory | null>(null)
  const [tests, setTests] = useState<Record<string, { ok: boolean; message: string }>>({})
  const act = useAction()
  const label = (kind: string) => kinds.data?.find(k => k.kind === kind)?.label ?? kind
  const test = (c: Connector) => act.run(async () => {
    const res = await api.post<{ ok: boolean; message: string }>(`/connectors/${c.id}/test`)
    setTests(t => ({ ...t, [c.id]: res }))
    await list.reload()
  })
  const toggle = (c: Connector) => act.run(async () => { await api.patch(`/connectors/${c.id}`, { enabled: !c.enabled }); await list.reload() })
  const setSev = (c: Connector, min_severity: string) => act.run(async () => { await api.patch(`/connectors/${c.id}`, { min_severity }); await list.reload() })
  const remove = (c: Connector) => confirm(`Delete connector ${c.name}? Queued events for it are dropped.`) &&
    act.run(async () => { await api.del(`/connectors/${c.id}`); await list.reload() })
  return (
    <div className="card" data-tour="connectors">
      <h2>Connectors</h2>
      <p className="sub" style={{ marginTop: -6, marginBottom: 12 }}>Make findings actionable where your team already works. Credentials are encrypted and never shown again; events are delivered from a queue with retries, so a vendor outage never blocks Holdfast.</p>
      <ErrorBox error={act.error ?? kinds.error ?? list.error} />
      <div className="stack">
        {categories.map(cat => {
          const items = list.data?.filter(c => c.category === cat.id) ?? []
          return (
            <section key={cat.id}>
              <div className="spread"><h3 style={{ margin: 0 }}>{cat.title}</h3>
                {adding !== cat.id && <button className="small" onClick={() => setAdding(cat.id)}>Add</button>}</div>
              <p className="muted" style={{ marginTop: 4 }}>{cat.help}</p>
              {items.length > 0 && (
                <div className="table-wrap"><table>
                  <thead><tr><th>Name</th><th>Service</th>{cat.id !== 'siem' && cat.id !== 'chatops' && <th>Min. severity</th>}<th>Status</th><th></th></tr></thead>
                  <tbody>{items.map(c => (
                    <tr key={c.id}>
                      <td>{c.name}{!c.enabled && <span className="muted"> (paused)</span>}
                        {c.interactivity_url && <div className="hint">Interactivity URL: <span className="mono" style={{ wordBreak: 'break-all' }}>{c.interactivity_url}</span></div>}</td>
                      <td>{label(c.kind)}</td>
                      {cat.id !== 'siem' && cat.id !== 'chatops' && <td>
                        <select value={c.min_severity} onChange={e => setSev(c, e.target.value)} aria-label={`Minimum severity for ${c.name}`} style={{ width: 110 }}>
                          {severities.map(v => <option key={v}>{v}</option>)}</select></td>}
                      <td style={{ maxWidth: 360 }}>
                        {tests[c.id] ? <span style={tests[c.id].ok ? undefined : { color: 'var(--breached)' }}>{tests[c.id].ok ? '✓ ' : '✕ '}{tests[c.id].message}</span>
                          : c.last_status ? <span style={c.last_status === 'ok' ? undefined : { color: 'var(--breached)' }}>{c.last_status === 'ok' ? '✓ ' : '✕ '}{c.last_message} <span className="muted">· {ago(c.last_checked_at)}</span></span>
                          : <span className="muted">Not tested yet</span>}
                        {c.pending > 0 && <div className="hint">{c.pending} event{c.pending === 1 ? '' : 's'} queued</div>}
                      </td>
                      <td style={{ whiteSpace: 'nowrap' }}>
                        <button className="small" disabled={act.busy} onClick={() => test(c)}>Send test</button>{' '}
                        <button className="small" disabled={act.busy} onClick={() => toggle(c)}>{c.enabled ? 'Pause' : 'Resume'}</button>{' '}
                        <button className="small ghost-danger" disabled={act.busy} onClick={() => remove(c)}>Delete</button>
                      </td>
                    </tr>
                  ))}</tbody>
                </table></div>
              )}
              {adding === cat.id && kinds.data && (
                <AddConnector kinds={kinds.data.filter(k => k.category === cat.id)} onCancel={() => setAdding(null)}
                  onSaved={async () => { setAdding(null); await list.reload() }} />
              )}
            </section>
          )
        })}
      </div>
    </div>
  )
}

function AddConnector({ kinds, onCancel, onSaved }: { kinds: ConnectorKind[]; onCancel: () => void; onSaved: () => void }) {
  const [kind, setKind] = useState(kinds[0]?.kind ?? '')
  const [name, setName] = useState('')
  const [cfg, setCfg] = useState<Record<string, string>>({})
  const spec = kinds.find(k => k.kind === kind)
  const [sev, setSev] = useState<string>(spec?.category === 'paging' ? 'critical' : 'high')
  const act = useAction()
  if (!spec) return null
  const save = async (e: FormEvent) => {
    e.preventDefault()
    const config = Object.fromEntries(Object.entries(cfg).filter(([k, v]) => v !== '' && spec.fields.some(f => f.key === k)))
    if (await act.run(() => api.post('/connectors', { kind, name, config, min_severity: sev }))) onSaved()
  }
  return (
    <form className="card stack" style={{ marginTop: 10 }} onSubmit={save}>
      <ErrorBox error={act.error} />
      <div className="row" style={{ alignItems: 'flex-end' }}>
        <label className="field" style={{ flex: 1 }}>Service
          <select value={kind} onChange={e => { setKind(e.target.value); setCfg({}) }}>{kinds.map(k => <option key={k.kind} value={k.kind}>{k.label}</option>)}</select></label>
        <label className="field" style={{ flex: 1 }}>Name<input required maxLength={100} value={name} onChange={e => setName(e.target.value)} placeholder={`${kind}-security`} /></label>
        {(spec.category === 'ticketing' || spec.category === 'paging') && (
          <label className="field">Minimum severity<select value={sev} onChange={e => setSev(e.target.value)}>{severities.map(v => <option key={v}>{v}</option>)}</select></label>
        )}
      </div>
      <p className="muted" style={{ margin: 0 }}>{spec.help}</p>
      <div className="row" style={{ flexWrap: 'wrap', alignItems: 'flex-start' }}>
        {spec.fields.map(f => (
          <label key={f.key} className="field" style={{ flex: '1 1 260px' }}>{f.label}{f.required ? ' *' : ''}
            {f.options ? (
              <select value={cfg[f.key] ?? ''} onChange={e => setCfg({ ...cfg, [f.key]: e.target.value })}>
                <option value="">default ({f.options[0]})</option>{f.options.map(o => <option key={o}>{o}</option>)}</select>
            ) : (
              <input required={f.required} type={f.secret ? 'password' : 'text'} autoComplete={f.secret ? 'new-password' : 'off'} placeholder={f.placeholder}
                value={cfg[f.key] ?? ''} onChange={e => setCfg({ ...cfg, [f.key]: e.target.value })} />
            )}
            {f.help && <span className="hint">{f.help}</span>}
          </label>
        ))}
      </div>
      <div className="row">
        <button className="primary" disabled={act.busy}>Save connector</button>
        <button type="button" onClick={onCancel}>Cancel</button>
        <span className="muted">Save, then use Send test to check the settings.</span>
      </div>
    </form>
  )
}
