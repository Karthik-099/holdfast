// Super-admin console: every organisation on this Holdfast instance (GET /sys/orgs is refused for everyone else).
import { useState, type FormEvent } from 'react'
import { api, type SysOrg } from '../api'
import { useAuth } from '../auth'
import { ErrorBox, Loading, PageHead, Secret, ago, useAction, useApi } from '../ui'

const blank = { name: '', email: '', admin: '' }

export default function Orgs() {
  const { me } = useAuth()
  const orgs = useApi(() => api.get<SysOrg[]>('/sys/orgs'))
  const [f, setF] = useState(blank)
  const [invite, setInvite] = useState<{ org: SysOrg; email: string; name: string } | null>(null)
  const [secret, setSecret] = useState<{ label: string; value: string } | null>(null)
  const act = useAction()
  const create = async (e: FormEvent) => {
    e.preventDefault()
    const res = await act.run(() => api.post<{ id: string; admin_password?: string }>('/sys/orgs', { name: f.name, admin: { email: f.email, name: f.admin } }))
    if (!res) return
    setSecret(res.admin_password ? { label: `Initial password for ${f.email}: send it over a secure channel.`, value: res.admin_password } : null)
    setF(blank); orgs.reload()
  }
  const suspend = (o: SysOrg) => confirm(`${o.suspended ? 'Reactivate' : 'Suspend'} ${o.name}?${o.suspended ? '' : ' Its users are signed out and its tokens stop working.'}`) &&
    act.run(async () => { await api.patch(`/sys/orgs/${o.id}`, { suspended: !o.suspended }); await orgs.reload() })
  const sendInvite = async (e: FormEvent) => {
    e.preventDefault()
    if (!invite) return
    const res = await act.run(() => api.post<{ id: string; password?: string }>(`/sys/orgs/${invite.org.id}/admins`, { email: invite.email, name: invite.name }))
    if (!res) return
    setSecret(res.password ? { label: `Initial password for ${invite.email}: send it over a secure channel.`, value: res.password } : null)
    setInvite(null); orgs.reload()
  }
  if (!me?.superadmin) return <PageHead title="Organisations" sub="Only super-admins (identity.superadmins in the server config) can manage organisations." />
  return (
    <>
      <PageHead title="Organisations" sub="Every tenant on this instance. Data is isolated per organisation by row-level security; super-admins manage tenants here but do not see inside them." />
      <div className="stack">
        <ErrorBox error={act.error} />
        {secret && <div className="card"><Secret label={secret.label} value={secret.value} /></div>}
        {!orgs.data ? <Loading error={orgs.error} /> : (
          <div className="card table-wrap"><table>
            <thead><tr><th>Organisation</th><th>Users</th><th>Admins</th><th>Agents</th><th>Status</th><th>Created</th><th></th></tr></thead>
            <tbody>{orgs.data.map(o => (
              <tr key={o.id}><td>{o.name}{o.id === me.org_id && <span className="muted"> (yours)</span>}</td><td>{o.users}</td><td>{o.admins}</td><td>{o.agents}</td>
                <td>{o.suspended ? <span className="badge error">suspended</span> : <span className="badge HELD">active</span>}</td><td>{ago(o.created_at)}</td>
                <td style={{ whiteSpace: 'nowrap' }}>
                  <button className="small" onClick={() => setInvite({ org: o, email: '', name: '' })}>Add admin</button>{' '}
                  {o.id !== me.org_id && <button className={`small ${o.suspended ? '' : 'ghost-danger'}`} disabled={act.busy} onClick={() => suspend(o)}>{o.suspended ? 'Reactivate' : 'Suspend'}</button>}
                </td></tr>
            ))}</tbody>
          </table></div>
        )}
        {invite && (
          <form className="card row" style={{ alignItems: 'flex-end' }} onSubmit={sendInvite}>
            <strong style={{ alignSelf: 'center' }}>New admin for {invite.org.name}</strong>
            <label className="field" style={{ flex: 1 }}>Name<input required value={invite.name} onChange={e => setInvite({ ...invite, name: e.target.value })} /></label>
            <label className="field" style={{ flex: 1.4 }}>Email<input type="email" required value={invite.email} onChange={e => setInvite({ ...invite, email: e.target.value })} /></label>
            <button className="primary" disabled={act.busy}>Add admin</button><button type="button" onClick={() => setInvite(null)}>Cancel</button>
          </form>
        )}
        <form className="card row" style={{ alignItems: 'flex-end' }} onSubmit={create}>
          <h2 style={{ flexBasis: '100%', margin: 0 }}>New organisation</h2>
          <label className="field" style={{ flex: 1 }}>Organisation name<input required maxLength={100} value={f.name} onChange={e => setF({ ...f, name: e.target.value })} placeholder="Globex Ltd" /></label>
          <label className="field" style={{ flex: 1 }}>First admin's name<input required value={f.admin} onChange={e => setF({ ...f, admin: e.target.value })} /></label>
          <label className="field" style={{ flex: 1.4 }}>First admin's email<input type="email" required value={f.email} onChange={e => setF({ ...f, email: e.target.value })} placeholder="it-admin@globex.test" /></label>
          <button className="primary" disabled={act.busy}>Create organisation</button>
        </form>
        <p className="muted">With single sign-on on, new admins sign in through the identity provider; otherwise they get a generated initial password shown here once.</p>
      </div>
    </>
  )
}
