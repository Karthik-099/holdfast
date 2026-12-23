import { useState, type FormEvent } from 'react'
import { api, ApiError, type BreakglassToken, type HaltReenroll, type HaltRevocation, type Containment, type ContainmentAction, type Halt, type HaltScope, type KillSwitchSettings, type SecurityKey, type Target } from '../api'
import { useAuth } from '../auth'
import { HALTS_CHANGED, scopeLabel } from '../components/HaltBanner'
import { b64u, fromB64u, useStepUp } from '../components/StepUp'
import { GatewayCard, GuardRules } from '../components/GuardRules'
import { ReenrolTokens } from '../components/ReenrolTokens'
import { Empty, ErrorBox, Loading, Modal, PageHead, ago, useAction, useApi, when } from '../ui'

type WithStepUp = ReturnType<typeof useStepUp>['withStepUp']
const demo = !!import.meta.env.VITE_DEMO
const changed = () => window.dispatchEvent(new Event(HALTS_CHANGED))

// api.ts has no PUT helper; this mirrors its request() for the one PUT endpoint here.
async function put<T>(path: string, body: unknown): Promise<T> {
  if (demo) return (await import('../demo/mock')).handle('PUT', path, body as Record<string, unknown>) as Promise<T>
  const res = await fetch('/api/v1' + path, { method: 'PUT', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) })
  const text = await res.text()
  const data = text ? JSON.parse(text) : null
  if (!res.ok) throw new ApiError(res.status, data?.error ?? res.statusText)
  return data as T
}

const LEVELS = [
  { level: 1 as const, title: 'L1 · Stop', role: 'approver' as const, what: 'Stop every attack in scope now and block new runs, approvals and schedules.' },
  { level: 2 as const, title: 'L2 · Revoke runners', role: 'admin' as const, what: 'L1, and revoke the runner tokens for the scope. Runners must re-enrol before testing again.' },
  { level: 3 as const, title: 'L3 · Lock down', role: 'admin' as const, what: 'L2, and push a deny-all policy to the MCP guards so no agent tool call goes through.' },
]

export default function KillSwitch() {
  const { can } = useAuth()
  const { withStepUp, stepUpModal } = useStepUp()
  // poll while a drill is waiting for its signed report
  const halts = useApi(() => api.get<Halt[]>('/halts'), [], d => d.some(h => h.drill && !h.report))
  const real = halts.data?.filter(h => !h.drill) ?? []
  return (
    <>
      <PageHead title="Kill switch" sub="Halt attack testing instantly for the organisation, a cluster, an agent or a scenario. Resuming takes two people." />
      {stepUpModal}
      <div className="grid c2 top" style={{ marginBottom: 18 }}>
        <ActiveHalts halts={real.filter(h => h.active)} loading={!halts.data} error={halts.error} reload={halts.reload} su={withStepUp} />
        {can('approver') ? <HaltForm onDone={halts.reload} su={withStepUp} /> : <div className="card"><h2>Halt</h2><p className="muted">Approvers can halt at level 1; admins at every level. Ask one if testing must stop now.</p></div>}
      </div>
      {can('admin') && <Reenrol halts={real.filter(h => !h.active && h.revoked_clusters?.some(c => c.needs_reenroll))} reload={halts.reload} su={withStepUp} />}
      <History halts={real.filter(h => !h.active)} />
      <Drills drills={halts.data?.filter(h => h.drill) ?? []} reload={halts.reload} su={withStepUp} />
      {can('admin') && <>
        <AutoHalt su={withStepUp} />
        <BreakGlass su={withStepUp} />
        <Containments su={withStepUp} />
      </>}
      <SecurityKeys su={withStepUp} />
      <div className="grid c2" style={{ marginTop: 18 }}><GuardRules /><GatewayCard /></div>
    </>
  )
}

function ActiveHalts({ halts, loading, error, reload, su }: { halts: Halt[]; loading: boolean; error: string | null; reload: () => Promise<void>; su: WithStepUp }) {
  const { me, can } = useAuth()
  const act = useAction()
  const [note, setNote] = useState<string | null>(null)
  const resume = (h: Halt) => {
    const reason = prompt('Why is it safe to resume testing? A second person will see this before approving.')
    if (reason === null) return
    act.run(async () => {
      const r = await su(step_up => api.post<Halt>(`/halts/${h.id}/resume`, { reason, step_up }))
      setNote(r.resumed_at ? 'Resumed immediately: this server allows a single admin to resume.' : 'Resume requested. A different person must approve it.')
      await reload(); changed()
    })
  }
  const approve = (h: Halt) => act.run(async () => {
    const r = await su(step_up => api.post<Halt>(`/halts/${h.id}/approve`, { step_up }))
    setNote(r.revoked_clusters?.some(c => c.needs_reenroll)
      ? 'Resume approved. The runners this halt revoked stay revoked until re-enrolled: use Re-enrol runners below.'
      : 'Resume approved. Testing can start again in this scope.')
    await reload(); changed()
  })
  return (
    <div className="card">
      <h2>Active halts</h2>
      <ErrorBox error={act.error} />
      {note && <div className="alert info" style={{ marginBottom: 10 }}>{note}</div>}
      {loading ? <Loading error={error} /> : halts.length === 0 ? <p className="muted">Nothing is halted. Testing runs normally.</p> : (
        <div className="stack">{halts.map(h => (
          <div key={h.id} className="card" style={{ padding: 14, borderColor: 'var(--breached)' }}>
            <div className="spread">
              <strong>{scopeLabel(h)}</strong>
              <span className="badge BREACHED">L{h.level}</span>
            </div>
            <p style={{ margin: '6px 0' }}>{h.reason}</p>
            <div className="muted" style={{ fontSize: 12.5 }}>
              by {h.halted_by} via {h.via} · <span title={when(h.halted_at)}>{ago(h.halted_at)}</span> · {h.runs_aborted} run(s) aborted
              {h.acks.length > 0 && <> · acknowledged by {h.acks.map(a => `${a.cluster_name} in ${a.latency_ms} ms`).join(', ')}</>}
            </div>
            <Revocations list={h.revocations} skipped={h.revocation_skipped} />
            {h.resume_requested_by && <div className="alert warn" style={{ marginTop: 8 }}>
              Resume requested by <strong>{h.resume_requested_by}</strong> {ago(h.resume_requested_at)}{h.resume_reason && <>: “{h.resume_reason}”</>}
            </div>}
            {can('approver') && <div className="row" style={{ marginTop: 10 }}>
              {!h.resume_requested_by && <button className="small" disabled={act.busy} onClick={() => resume(h)}>Request resume</button>}
              {h.resume_requested_by && h.resume_requested_by !== me?.email && <button className="small primary" disabled={act.busy} onClick={() => approve(h)}>Approve resume</button>}
              {h.resume_requested_by === me?.email && <span className="muted">Waiting for a second person to approve.</span>}
            </div>}
          </div>))}
        </div>
      )}
      <p className="muted" style={{ fontSize: 12.5, marginTop: 12 }}>Four eyes: the person who requests a resume cannot approve it. Both names go in the audit log.</p>
    </div>
  )
}

// Reenrol: a resumed level 2 halt left its runners revoked; one click mints a one-time token per cluster.
function Reenrol({ halts, reload, su }: { halts: Halt[]; reload: () => Promise<void>; su: WithStepUp }) {
  const act = useAction()
  const [out, setOut] = useState<HaltReenroll | null>(null)
  if (!halts.length) return null
  const go = (h: Halt) => act.run(async () => { setOut(await su(step_up => api.post<HaltReenroll>(`/halts/${h.id}/reenroll`, { step_up }))); await reload() })
  return (
    <div className="card" style={{ marginBottom: 18, borderColor: 'var(--inconclusive)' }}>
      <h2>Runners waiting for re-enrolment</h2>
      <p className="muted">A level 2 halt revoked these runners. They stay revoked after the resume until an admin issues each a new one-time enrollment token.</p>
      <ErrorBox error={act.error} />
      <div className="stack">{halts.map(h => (
        <div key={h.id} className="spread">
          <span><strong>{scopeLabel(h)}</strong> <span className="badge">L{h.level}</span> resumed {ago(h.resumed_at)} ·{' '}
            {h.revoked_clusters?.filter(c => c.needs_reenroll).map(c => c.cluster_name).join(', ')}</span>
          <button className="small primary" disabled={act.busy} onClick={() => go(h)}>Re-enrol runners</button>
        </div>))}
      </div>
      {out && <ReenrolTokens tokens={out.tokens} skipped={out.skipped} onClose={() => setOut(null)} />}
    </div>
  )
}

function HaltForm({ onDone, su }: { onDone: () => Promise<void>; su: WithStepUp }) {
  const { can } = useAuth()
  const [scope, setScope] = useState<HaltScope>('org')
  const [scopeId, setScopeId] = useState('')
  const [level, setLevel] = useState<1 | 2 | 3>(1)
  const [reason, setReason] = useState('')
  const opts = useApi(() => scope === 'org' ? Promise.resolve([]) : api.get<{ id: string; name: string }[]>(`/${scope}s`), [scope])
  const act = useAction()
  const submit = async (e: FormEvent) => {
    e.preventDefault()
    const h = await act.run(() => su(step_up => api.post<Halt>('/halts', { scope_kind: scope, scope_id: scope === 'org' ? undefined : scopeId, level, reason, step_up })))
    if (h) { setReason(''); await onDone(); changed() }
  }
  return (
    <form className="card stack" onSubmit={submit}>
      <h2>Halt testing</h2>
      <ErrorBox error={act.error} />
      <label className="field">Scope
        <select value={scope} onChange={e => { setScope(e.target.value as HaltScope); setScopeId('') }}>
          <option value="org">Whole organisation</option><option value="cluster">Cluster</option><option value="agent">Agent</option><option value="scenario">Scenario</option>
        </select>
      </label>
      {scope !== 'org' && <label className="field">{scope[0].toUpperCase() + scope.slice(1)}
        <select required value={scopeId} onChange={e => setScopeId(e.target.value)}>
          <option value="">{opts.data ? 'Choose…' : 'Loading…'}</option>
          {opts.data?.map(o => <option key={o.id} value={o.id}>{o.name}</option>)}
        </select>
      </label>}
      <fieldset className="stack" style={{ border: 0, padding: 0, margin: 0 }}>
        <legend className="muted" style={{ marginBottom: 6 }}>Level</legend>
        {LEVELS.map(l => (
          <label key={l.level} className="row" style={{ alignItems: 'flex-start', opacity: can(l.role) ? 1 : 0.55 }}>
            <input type="radio" name="level" checked={level === l.level} disabled={!can(l.role)} onChange={() => setLevel(l.level)} />
            <span><strong>{l.title}</strong>{!can(l.role) && <span className="muted"> (admin only)</span>}<br /><small className="muted">{l.what}</small></span>
          </label>))}
      </fieldset>
      <label className="field">Reason<textarea required rows={3} value={reason} onChange={e => setReason(e.target.value)} placeholder="What you saw, so the people resuming know what to check" /></label>
      <button className="danger" disabled={act.busy || !reason.trim() || (scope !== 'org' && !scopeId)}>Halt now</button>
    </form>
  )
}

function History({ halts }: { halts: Halt[] }) {
  if (!halts.length) return null
  return (
    <div className="card" style={{ marginBottom: 18 }}>
      <h2>Resolved halts</h2>
      <div className="table-wrap"><table>
        <thead><tr><th>Halted</th><th>Scope</th><th>Reason</th><th>Halted by</th><th>Resume requested by</th><th>Approved by</th><th>Resumed</th></tr></thead>
        <tbody>{halts.slice(0, 20).map(h => (
          <tr key={h.id}>
            <td style={{ whiteSpace: 'nowrap' }}>{when(h.halted_at)}</td>
            <td>{scopeLabel(h)} <span className="badge">L{h.level}</span></td>
            <td>{h.reason}<Revocations list={h.revocations} skipped={h.revocation_skipped} /></td>
            <td>{h.halted_by}<div className="muted">via {h.via}</div></td>
            <td>{h.resume_requested_by ?? '—'}{h.resume_reason && <div className="muted">{h.resume_reason}</div>}</td>
            <td>{h.resume_approved_by ?? '—'}</td>
            <td style={{ whiteSpace: 'nowrap' }}>{when(h.resumed_at)}</td>
          </tr>))}
        </tbody>
      </table></div>
    </div>
  )
}

function Drills({ drills, reload, su }: { drills: Halt[]; reload: () => Promise<void>; su: WithStepUp }) {
  const { can } = useAuth()
  const clusters = useApi(() => can('admin') ? api.get<{ id: string; name: string }[]>('/clusters') : Promise.resolve([]))
  const [cluster, setCluster] = useState('')
  const [show, setShow] = useState<Halt | null>(null)
  const act = useAction()
  const run = () => act.run(async () => { await su(step_up => api.post<Halt>('/halts/drill', { cluster_id: cluster, step_up })); await reload() })
  return (
    <div className="card" style={{ marginBottom: 18 }}>
      <div className="spread"><h2 style={{ margin: 0 }}>Drills</h2>
        {can('admin') && <div className="row">
          <select aria-label="Cluster to drill" value={cluster} onChange={e => setCluster(e.target.value)}>
            <option value="">Choose a cluster…</option>{clusters.data?.map(c => <option key={c.id} value={c.id}>{c.name}</option>)}
          </select>
          <button disabled={!cluster || act.busy} onClick={run}>Run drill</button>
        </div>}
      </div>
      <p className="muted">A drill halts one cluster, measures how fast its runner stops, and gets a signed report back. Nothing real is aborted.
        With credential revocation on, it also dry-runs the revocations: the runner checks it has the permissions and changes nothing.</p>
      <ErrorBox error={act.error} />
      {drills.length === 0 ? <p className="muted">No drills yet.</p> : (
        <div className="table-wrap"><table>
          <thead><tr><th>Started</th><th>Cluster</th><th>Latency</th><th>Acknowledged</th><th>Signed</th><th></th></tr></thead>
          <tbody>{drills.map(d => (
            <tr key={d.id}>
              <td style={{ whiteSpace: 'nowrap' }}>{when(d.halted_at)}</td>
              <td>{d.scope_name}<Revocations list={d.revocations} /></td>
              <td>{d.report ? <strong>{d.report.latency_ms} ms</strong> : <span className="muted">waiting for the runner…</span>}</td>
              <td>{when(d.report?.acked_at)}</td>
              <td>{d.report?.signature ? <span title={`key ${d.report.key_id}`}>✓</span> : '—'}</td>
              <td>{d.report && <button className="small" onClick={() => setShow(d)}>View report</button>}</td>
            </tr>))}
          </tbody>
        </table></div>
      )}
      {show && <Modal title="Drill report" onClose={() => setShow(null)}><pre style={{ maxHeight: 420, overflow: 'auto' }}>{JSON.stringify(show.report, null, 2)}</pre></Modal>}
    </div>
  )
}

function AutoHalt({ su }: { su: WithStepUp }) {
  const s = useApi(() => api.get<KillSwitchSettings>('/killswitch/settings'))
  const [draft, setDraft] = useState<KillSwitchSettings | null>(null)
  const act = useAction()
  const v = draft ?? s.data
  const toggle = (k: 'tripwire' | 'canary') => v && setDraft({ ...v, auto_halt_on: v.auto_halt_on.includes(k) ? v.auto_halt_on.filter(x => x !== k) : [...v.auto_halt_on, k] })
  const save = () => v && act.run(async () => { await su(step_up => put('/killswitch/settings', { ...v, step_up })); setDraft(null); await s.reload() })
  return (
    <div className="card" style={{ marginBottom: 18 }}>
      <h2>Automatic halt</h2>
      <p className="muted">Halt the affected agent on its own the moment a decoy is touched, without waiting for a person.</p>
      <ErrorBox error={act.error} />
      {!v ? <Loading error={s.error} /> : <div className="stack">
        <label className="row"><input type="checkbox" checked={v.auto_halt_on.includes('tripwire')} onChange={() => toggle('tripwire')} /> When a tripwire fires</label>
        <label className="row"><input type="checkbox" checked={v.auto_halt_on.includes('canary')} onChange={() => toggle('canary')} /> When a canary credential leaks</label>
        <label className="field" style={{ maxWidth: 320 }}>Level
          <select value={v.auto_halt_level} onChange={e => setDraft({ ...v, auto_halt_level: Number(e.target.value) as 1 | 2 | 3 })}>
            {LEVELS.map(l => <option key={l.level} value={l.level}>{l.title}</option>)}
          </select>
        </label>
        <label className="row" style={{ alignItems: 'flex-start' }}>
          <input type="checkbox" checked={!!v.revoke_on_halt} onChange={() => setDraft({ ...v, revoke_on_halt: !v.revoke_on_halt })} />
          <span>Revoke the agent's credentials on a level 2 or 3 halt (manual or automatic)<br />
            <small className="muted">A halted process can still hold a working cloud session or token. For each agent in the halt's scope, its runner
              revokes the AWS role's active sessions and recreates the Kubernetes ServiceAccount, then reports each result signed. A drill only checks
              the permissions. Only halts an admin starts here and automatic halts of one agent revoke; break-glass, webhooks, Slack and API
              tokens never do. Off by default.</small></span>
        </label>
        <div><button className="primary" disabled={!draft || act.busy} onClick={save}>Save</button></div>
      </div>}
    </div>
  )
}

const REV_STATUS: Record<HaltRevocation['status'], [string, string]> = {
  queued: ['', 'queued'], done: ['HELD', 'revoked'], would_revoke: ['INCONCLUSIVE', 'would revoke'], failed: ['BREACHED', 'failed'],
}

// Revocations lists a halt's credential revocations with their real status: a failed one never reads as done.
function Revocations({ list, skipped }: { list?: HaltRevocation[]; skipped?: string | null }) {
  if (skipped) return <div className="muted" style={{ marginTop: 8, fontSize: 12.5 }}>Credentials not revoked: {skipped}.</div>
  if (!list?.length) return null
  return (
    <div className="stack" style={{ gap: 4, marginTop: 8, fontSize: 12.5 }} aria-label="Credential revocations">
      {list.map(r => (
        <div key={r.containment_id}>
          <span className={`badge ${REV_STATUS[r.status][0]}`}>{REV_STATUS[r.status][1]}</span>{' '}
          {ACTIONS[r.action] ?? r.action} · <strong>{r.target_name}</strong>
          {r.signature && <span className="muted" title="Signed by the runner"> ✓ signed</span>}
          {r.error && <div className="warn-text">{r.error}</div>}
          {r.warning && <div className="warn-text">⚠ {r.warning}</div>}
        </div>))}
    </div>
  )
}

function BreakGlass({ su }: { su: WithStepUp }) {
  const list = useApi(() => api.get<BreakglassToken[]>('/breakglass'))
  const [count, setCount] = useState(2)
  const [label, setLabel] = useState('')
  const [tokens, setTokens] = useState<string[] | null>(null)
  const [copied, setCopied] = useState(false)
  const act = useAction()
  const generate = async (e: FormEvent) => {
    e.preventDefault()
    const r = await act.run(() => su(step_up => api.post<{ tokens: string[] }>('/breakglass', { count, label, step_up })))
    if (r) { setTokens(r.tokens); setCopied(false); setLabel(''); await list.reload() }
  }
  const revoke = (t: BreakglassToken) => confirm(`Revoke break-glass token "${t.label}"? It stops working immediately.`) &&
    act.run(async () => { await api.del(`/breakglass/${t.id}`); await list.reload() })
  return (
    <div className="card" style={{ marginBottom: 18 }}>
      <h2>Break-glass tokens</h2>
      <p className="muted">For when SSO is down or nobody can sign in. Anyone holding one can halt testing with <code>POST /api/v1/halts/breakglass</code> and no session. Each works once. Print them and keep them somewhere physical.</p>
      <ErrorBox error={act.error} />
      {tokens && <div className="stack" style={{ gap: 8, marginBottom: 12 }}>
        <div className="alert warn">These tokens are shown once and cannot be retrieved later. Store them offline now.</div>
        <div className="secret" style={{ whiteSpace: 'pre-wrap' }}>{tokens.join('\n')}</div>
        <div className="row">
          <button className="small" onClick={() => navigator.clipboard.writeText(tokens.join('\n')).then(() => setCopied(true))}>{copied ? 'Copied' : 'Copy'}</button>
          <button className="small" onClick={() => setTokens(null)}>I have stored them</button>
        </div>
      </div>}
      <form className="row" style={{ flexWrap: 'wrap', alignItems: 'flex-end', marginBottom: 12 }} onSubmit={generate}>
        <label className="field">How many<input type="number" min={1} max={10} required value={count} onChange={e => setCount(Number(e.target.value))} style={{ width: 90 }} /></label>
        <label className="field">Label<input required maxLength={80} value={label} onChange={e => setLabel(e.target.value)} placeholder="Sealed envelope, on-call kit" /></label>
        <button className="primary" disabled={act.busy}>Generate</button>
      </form>
      {!list.data ? <Loading error={list.error} /> : list.data.length === 0 ? <p className="muted">No tokens yet.</p> : (
        <div className="table-wrap"><table>
          <thead><tr><th>Label</th><th>Created</th><th>Used</th><th></th></tr></thead>
          <tbody>{list.data.map(t => (
            <tr key={t.id}>
              <td>{t.label}</td>
              <td>{when(t.created_at)}<div className="muted">{t.created_by}</div></td>
              <td>{t.used_at ? <><span className="badge BREACHED">used</span> {when(t.used_at)}<div className="muted mono">{t.used_from}</div></> : <span className="muted">unused</span>}</td>
              <td><button className="small ghost-danger" onClick={() => revoke(t)}>Revoke</button></td>
            </tr>))}
          </tbody>
        </table></div>
      )}
    </div>
  )
}

const ACTIONS: Record<ContainmentAction, string> = {
  scale_to_zero: 'Scale to zero replicas', deny_all_netpol: 'Deny-all network policy', disable_keys: 'Disable IAM access keys',
  revoke_sessions: 'Revoke AWS role sessions', rotate_sa_token: 'Revoke ServiceAccount tokens',
}
const actionsFor = (kind: string): ContainmentAction[] => kind === 'k8s-deployment' || kind === 'k8s-statefulset' ? ['scale_to_zero', 'deny_all_netpol', 'rotate_sa_token']
  : kind.startsWith('aws-') ? ['disable_keys', 'revoke_sessions'] : []

function Containments({ su }: { su: WithStepUp }) {
  const { me } = useAuth()
  const list = useApi(() => api.get<Containment[]>('/containments'))
  const targets = useApi(() => api.get<Target[]>('/targets'))
  const [targetId, setTargetId] = useState('')
  const [action, setAction] = useState<ContainmentAction | ''>('')
  const [reason, setReason] = useState('')
  const [iamUser, setIamUser] = useState('')
  const [keys, setKeys] = useState('')
  const [role, setRole] = useState('')
  const act = useAction()
  const eligible = targets.data?.filter(t => actionsFor(t.kind).length) ?? []
  const target = eligible.find(t => t.id === targetId)
  const submit = async (e: FormEvent) => {
    e.preventDefault()
    if (!target || !action || !confirm(`${ACTIONS[action]} on production target ${target.name}?`)) return
    const params = action === 'disable_keys' ? { iam_user: iamUser.trim(), access_key_ids: keys.split(',').map(k => k.trim()).filter(Boolean).join(',') }
      : action === 'revoke_sessions' ? { role: role.trim() } : undefined
    const c = await act.run(() => su(step_up => api.post<Containment>('/containments', { target_id: targetId, action, reason, params, step_up })))
    if (c) { setReason(''); setTargetId(''); setAction(''); await list.reload() }
  }
  const restore = (c: Containment) => act.run(async () => { await su(step_up => api.post(`/containments/${c.id}/restore`, { step_up })); await list.reload() })
  const approve = (c: Containment) => act.run(async () => { await su(step_up => api.post(`/containments/${c.id}/approve`, { step_up })); await list.reload() })
  return (
    <div className="card" style={{ marginBottom: 18 }}>
      <h2>Contain a production agent</h2>
      <p className="muted">Stops a discovered agent in production, not only the tests. Holdfast saves the previous state so it can be put back; restoring needs a second admin.</p>
      <ErrorBox error={act.error} />
      <form className="stack" style={{ marginBottom: 14 }} onSubmit={submit}>
        <div className="grid h2">
          <label className="field">Target
            <select required value={targetId} onChange={e => { setTargetId(e.target.value); setAction('') }}>
              <option value="">{targets.data ? 'Choose a discovered agent…' : 'Loading…'}</option>
              {eligible.map(t => <option key={t.id} value={t.id}>{t.name} ({t.kind}{t.cluster_name ? `, ${t.cluster_name}` : ''})</option>)}
            </select>
          </label>
          <label className="field">Action
            <select required value={action} onChange={e => {
              setAction(e.target.value as ContainmentAction)
              if (e.target.value === 'revoke_sessions') setRole(typeof target?.attributes.role === 'string' ? target.attributes.role : '')
            }} disabled={!target}>
              <option value="">Choose…</option>
              {target && actionsFor(target.kind).map(a => <option key={a} value={a}>{ACTIONS[a]}</option>)}
            </select>
          </label>
        </div>
        {action === 'disable_keys' && <div className="grid h2">
          <label className="field">IAM user<input required value={iamUser} onChange={e => setIamUser(e.target.value)} placeholder="invoice-bot-svc" /></label>
          <label className="field">Access key IDs<input required value={keys} onChange={e => setKeys(e.target.value)} placeholder="AKIAEXAMPLE1, AKIAEXAMPLE2" /><span className="help">Comma separated.</span></label>
        </div>}
        {action === 'revoke_sessions' && <label className="field">IAM role<input required value={role} onChange={e => setRole(e.target.value)} placeholder="arn:aws:iam::111122223333:role/invoice-bot" />
          <span className="help">Role name or ARN. Sessions issued before now are denied everything; restoring removes the deny policy.</span></label>}
        {action === 'rotate_sa_token' && <p className="muted" style={{ margin: 0 }}>Recreates the workload's ServiceAccount (not the namespace default), which invalidates every token it issued, and restarts the pods. Tokens are not given back on restore.</p>}
        <label className="field">Reason<input required value={reason} onChange={e => setReason(e.target.value)} placeholder="What the agent did" /></label>
        <div><button className="danger" disabled={act.busy || !action || !reason.trim()}>Contain</button></div>
      </form>
      {!list.data ? <Loading error={list.error} /> : list.data.length === 0 ? <p className="muted">Nothing contained.</p> : (
        <div className="table-wrap"><table>
          <thead><tr><th>Target</th><th>Action</th><th>Status</th><th>Previous state</th><th>Requested</th><th></th></tr></thead>
          <tbody>{list.data.map(c => (
            <tr key={c.id}>
              <td><strong>{c.target_name}</strong><div className="muted">{c.target_kind}</div></td>
              <td>{ACTIONS[c.action] ?? c.action}<div className="muted">{c.reason}</div></td>
              <td><span className={`badge ${c.status === 'contained' ? 'BREACHED' : c.status === 'restored' ? 'HELD' : ''}`}>{c.status.replace('_', ' ')}</span>
                {c.signature && <span className="muted" title="Signed record"> ✓</span>}
                {c.error && <div className="warn-text">{c.error}</div>}
                {c.restore_requested_by && <div className="muted">restore by {c.restore_requested_by}{c.restore_approved_by && `, approved by ${c.restore_approved_by}`}</div>}</td>
              <td className="mono muted" style={{ fontSize: 11.5 }}>{c.previous_state ? JSON.stringify(c.previous_state) : '—'}</td>
              <td>{ago(c.created_at)}<div className="muted">{c.requested_by}</div></td>
              <td>
                {c.status === 'contained' && <button className="small" disabled={act.busy} onClick={() => restore(c)}>Request restore</button>}
                {c.status === 'restore_requested' && (c.restore_requested_by !== me?.email
                  ? <button className="small primary" disabled={act.busy} onClick={() => approve(c)}>Approve restore</button>
                  : <span className="muted">Waiting for a second admin.</span>)}
              </td>
            </tr>))}
          </tbody>
        </table></div>
      )}
    </div>
  )
}

function SecurityKeys({ su }: { su: WithStepUp }) {
  const list = useApi(() => api.get<SecurityKey[]>('/webauthn/credentials'))
  const [name, setName] = useState('')
  const act = useAction()
  const register = async (e: FormEvent) => {
    e.preventDefault()
    const ok = await act.run(async () => {
      const { publicKey: o } = await su(step_up => api.post<{ publicKey: Record<string, any> }>('/webauthn/register/begin', { step_up })) // eslint-disable-line @typescript-eslint/no-explicit-any
      if (demo) return api.post('/webauthn/register/finish', { name }) // the demo skips the browser ceremony
      const opts = {
        ...o, challenge: fromB64u(o.challenge), user: { ...o.user, id: fromB64u(o.user.id) },
        excludeCredentials: (o.excludeCredentials ?? []).map((c: { id: string; type: 'public-key' }) => ({ ...c, id: fromB64u(c.id) })),
      } as PublicKeyCredentialCreationOptions
      const cred = await navigator.credentials.create({ publicKey: opts }) as PublicKeyCredential | null
      if (!cred) throw new Error('No security key answered.')
      const r = cred.response as AuthenticatorAttestationResponse
      const pk = r.getPublicKey()
      if (!pk) throw new Error('This browser did not return the key\'s public key; try a current Chrome, Edge, Firefox or Safari.')
      return api.post('/webauthn/register/finish', {
        name, credential_id: b64u(cred.rawId), client_data_json: b64u(r.clientDataJSON),
        authenticator_data: b64u(r.getAuthenticatorData()), public_key: b64u(pk), public_key_alg: r.getPublicKeyAlgorithm(),
      })
    })
    if (ok) { setName(''); await list.reload() }
  }
  const remove = (k: SecurityKey) => confirm(`Remove security key "${k.name}"?`) && act.run(async () => { await su(step_up => api.del(`/webauthn/credentials/${k.id}`, step_up ? { step_up } : undefined)); await list.reload() })
  return (
    <div className="card" style={{ marginBottom: 18 }}>
      <h2>Your security keys</h2>
      <p className="muted">A hardware key or passkey lets you confirm sensitive actions (halting, containment, break-glass) with a touch instead of your password.</p>
      <ErrorBox error={act.error} />
      <form className="row" style={{ alignItems: 'flex-end', marginBottom: 12 }} onSubmit={register}>
        <label className="field">Name<input required maxLength={64} value={name} onChange={e => setName(e.target.value)} placeholder="YubiKey 5C" /></label>
        <button className="primary" disabled={act.busy}>Register key</button>
      </form>
      {!list.data ? <Loading error={list.error} /> : list.data.length === 0 ? <Empty>No security keys registered.</Empty> : (
        <div className="table-wrap"><table>
          <thead><tr><th>Name</th><th>Added</th><th>Last used</th><th></th></tr></thead>
          <tbody>{list.data.map(k => (
            <tr key={k.id}><td>{k.name}</td><td>{when(k.created_at)}</td><td>{ago(k.last_used_at)}</td>
              <td><button className="small ghost-danger" onClick={() => remove(k)}>Remove</button></td></tr>))}
          </tbody>
        </table></div>
      )}
    </div>
  )
}
