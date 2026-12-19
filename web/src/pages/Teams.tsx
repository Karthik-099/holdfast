import { useState, type FormEvent } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { api, type Agent, type Cluster, type Role, type Team, type TeamDetail, type TeamMember, type TeamResourceKind, type User } from '../api'
import { useAuth } from '../auth'
import { Empty, ErrorBox, Loading, PageHead, ago, useAction, useApi } from '../ui'

const roles: Role[] = ['admin', 'approver', 'operator', 'viewer', 'auditor']

export default function Teams() {
  const { can } = useAuth()
  const teams = useApi(() => api.get<Team[]>('/teams'))
  const [f, setF] = useState({ name: '', description: '' })
  const act = useAction()
  const nav = useNavigate()
  const add = async (e: FormEvent) => {
    e.preventDefault()
    const res = await act.run(() => api.post<{ id: string }>('/teams', f))
    if (res) nav(`/teams/${res.id}`)
  }
  return (
    <>
      <PageHead title="Teams" sub="Group people and the agents, clusters, schedules and canaries they own. A member's team role applies to the team's resources; team-scoped users see only org-wide resources and their teams' resources." />
      <div className="stack">
        {!teams.data ? <Loading error={teams.error} /> : !teams.data.length ? <Empty>No teams yet.{can('admin') && ' Create one below, or map identity-provider groups to teams in the server config.'}</Empty> : (
          <div className="card table-wrap"><table>
            <thead><tr><th>Team</th><th>Members</th><th>Agents</th><th>Source</th><th>Your role</th><th>Created</th></tr></thead>
            <tbody>{teams.data.map(t => (
              <tr key={t.id}><td><Link to={`/teams/${t.id}`}>{t.name}</Link>{t.description && <div className="hint">{t.description}</div>}</td>
                <td>{t.members}</td><td>{t.agents}</td><td>{t.source === 'idp' ? 'identity provider' : t.source}</td><td>{t.my_role ?? <span className="muted">—</span>}</td><td>{ago(t.created_at)}</td></tr>
            ))}</tbody>
          </table></div>
        )}
        {can('admin') && (
          <form className="card row" style={{ alignItems: 'flex-end' }} onSubmit={add}>
            <h2 style={{ flexBasis: '100%', margin: 0 }}>New team</h2>
            <ErrorBox error={act.error} />
            <label className="field" style={{ flex: 1 }}>Name<input required maxLength={100} value={f.name} onChange={e => setF({ ...f, name: e.target.value })} placeholder="payments-ai" /></label>
            <label className="field" style={{ flex: 2 }}>Description<input maxLength={500} value={f.description} onChange={e => setF({ ...f, description: e.target.value })} placeholder="Owns the payments and refunds agents" /></label>
            <button className="primary" disabled={act.busy}>Create team</button>
          </form>
        )}
      </div>
    </>
  )
}

export function TeamDetailPage() {
  const { id = '' } = useParams()
  const { can } = useAuth()
  const admin = can('admin')
  const team = useApi(() => api.get<TeamDetail>(`/teams/${id}`), [id])
  const act = useAction()
  const nav = useNavigate()
  if (!team.data) return <Loading error={team.error} />
  const t = team.data
  const run = (fn: () => Promise<unknown>) => act.run(async () => { await fn(); await team.reload() })
  const rename = () => { const name = prompt('Team name', t.name); if (name && name !== t.name) run(() => api.patch(`/teams/${id}`, { name })) }
  const remove = () => confirm(`Delete team ${t.name}? Move its resources out first.`) && act.run(async () => { await api.del(`/teams/${id}`); nav('/teams') })
  return (
    <>
      <PageHead title={t.name} sub={<>{t.description || 'No description.'} {t.source === 'idp' && <span className="badge">from identity provider</span>}</>}>
        <Link className="btn" to="/teams">All teams</Link>
        {admin && <><button onClick={rename}>Rename</button><button className="ghost-danger" onClick={remove}>Delete</button></>}
      </PageHead>
      <ErrorBox error={act.error} />
      <div className="stack">
        <Members team={t} admin={admin} run={run} busy={act.busy} />
        <Resources team={t} admin={admin} run={run} busy={act.busy} />
      </div>
    </>
  )
}

type Act = (fn: () => Promise<unknown>) => Promise<unknown>

function Members({ team, admin, run, busy }: { team: TeamDetail; admin: boolean; run: Act; busy: boolean }) {
  const users = useApi(() => admin ? api.get<User[]>('/users') : Promise.resolve([] as User[]), [admin])
  const [add, setAdd] = useState({ user: '', role: 'operator' as Role })
  const setRole = (m: TeamMember, role: Role) => run(() => api.put(`/teams/${team.id}/members/${m.user_id}`, { role }))
  const scoped = (m: TeamMember) => run(() => api.put(`/users/${m.user_id}/access`, { team_scoped: !m.team_scoped }))
  const drop = (m: TeamMember) => confirm(`Remove ${m.email} from ${team.name}?`) && run(() => api.del(`/teams/${team.id}/members/${m.user_id}`))
  const candidates = (users.data ?? []).filter(u => !u.disabled && !team.members_list.some(m => m.user_id === u.id))
  return (
    <div className="card">
      <h2>Members</h2>
      {team.members_list.length ? (
        <div className="table-wrap"><table>
          <thead><tr><th>Member</th><th>Team role</th><th>Org role</th><th>Source</th><th title="Sees only org-wide resources and their teams' resources">Team-scoped</th>{admin && <th></th>}</tr></thead>
          <tbody>{team.members_list.map(m => (
            <tr key={m.user_id}>
              <td>{m.name}<div className="hint">{m.email}</div></td>
              <td>{admin ? <select value={m.role} disabled={busy} onChange={e => setRole(m, e.target.value as Role)} aria-label={`Team role for ${m.email}`} style={{ width: 130 }}>{roles.map(r => <option key={r}>{r}</option>)}</select> : m.role}</td>
              <td>{m.org_role}</td>
              <td>{m.source === 'idp' ? 'identity provider' : m.source}</td>
              <td><label className="check"><input type="checkbox" checked={m.team_scoped} disabled={!admin || busy} onChange={() => scoped(m)} aria-label={`Limit ${m.email} to their teams`} />{m.team_scoped ? 'yes' : 'no'}</label></td>
              {admin && <td><button className="small ghost-danger" disabled={busy} onClick={() => drop(m)}>Remove</button></td>}
            </tr>
          ))}</tbody>
        </table></div>
      ) : <p className="muted">No members yet.</p>}
      {admin && (
        <form className="row" style={{ marginTop: 14, alignItems: 'flex-end' }} onSubmit={e => { e.preventDefault(); if (add.user) run(() => api.put(`/teams/${team.id}/members/${add.user}`, { role: add.role })).then(() => setAdd({ ...add, user: '' })) }}>
          <label className="field" style={{ flex: 2 }}>User
            <select required value={add.user} onChange={e => setAdd({ ...add, user: e.target.value })}>
              <option value="">Choose a user…</option>{candidates.map(u => <option key={u.id} value={u.id}>{u.name} ({u.email})</option>)}</select></label>
          <label className="field">Team role<select value={add.role} onChange={e => setAdd({ ...add, role: e.target.value as Role })}>{roles.map(r => <option key={r}>{r}</option>)}</select></label>
          <button className="primary" disabled={busy || !add.user}>Add member</button>
        </form>
      )}
      <p className="muted" style={{ marginBottom: 0 }}>Members synced from the identity provider are updated on their next sign-in or SCIM push; a manual change here overrides the synced role.</p>
    </div>
  )
}

function Resources({ team, admin, run, busy }: { team: TeamDetail; admin: boolean; run: Act; busy: boolean }) {
  const agents = useApi(() => admin ? api.get<Agent[]>('/agents') : Promise.resolve([] as Agent[]), [admin])
  const clusters = useApi(() => admin ? api.get<Cluster[]>('/clusters') : Promise.resolve([] as Cluster[]), [admin])
  const [pick, setPick] = useState('')
  const owned = new Set(team.resources.map(r => r.kind + ':' + r.id))
  const options = [
    ...(agents.data ?? []).map(a => ({ kind: 'agent' as TeamResourceKind, id: a.id, name: a.name })),
    ...(clusters.data ?? []).map(c => ({ kind: 'cluster' as TeamResourceKind, id: c.id, name: c.name })),
  ].filter(o => !owned.has(o.kind + ':' + o.id))
  const assign = (e: FormEvent) => {
    e.preventDefault()
    const [kind, rid] = pick.split(':')
    if (kind && rid) run(() => api.put(`/teams/${team.id}/resources/${kind}/${rid}`, {})).then(() => setPick(''))
  }
  const unassign = (kind: string, rid: string, name: string) => confirm(`Make ${kind} ${name} org-wide again? Its runs, findings and schedules move with it.`) &&
    run(() => api.del(`/teams/${team.id}/resources/${kind}/${rid}`))
  return (
    <div className="card">
      <h2>Resources</h2>
      <p className="sub" style={{ marginTop: -6, marginBottom: 12 }}>Assigning an agent or cluster moves its runs, evidence, findings and schedules into the team. Assigning it to another team moves it there.</p>
      {team.resources.length ? (
        <table>
          <thead><tr><th>Kind</th><th>Name</th>{admin && <th></th>}</tr></thead>
          <tbody>{team.resources.map(r => (
            <tr key={r.kind + r.id}><td>{r.kind}</td><td>{r.kind === 'agent' ? <Link to={`/agents/${r.id}`}>{r.name}</Link> : r.name}</td>
              {admin && <td><button className="small" disabled={busy} onClick={() => unassign(r.kind, r.id, r.name)}>Unassign</button></td>}</tr>
          ))}</tbody>
        </table>
      ) : <p className="muted">Nothing assigned: the team's members work with org-wide resources.</p>}
      {admin && (
        <form className="row" style={{ marginTop: 14, alignItems: 'flex-end' }} onSubmit={assign}>
          <label className="field" style={{ flex: 1 }}>Agent or cluster
            <select required value={pick} onChange={e => setPick(e.target.value)}>
              <option value="">Choose…</option>
              {options.map(o => <option key={o.kind + o.id} value={`${o.kind}:${o.id}`}>{o.kind}: {o.name}</option>)}
            </select></label>
          <button className="primary" disabled={busy || !pick}>Assign to team</button>
        </form>
      )}
    </div>
  )
}
