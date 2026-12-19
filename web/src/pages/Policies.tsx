import { useState, type FormEvent } from 'react'
import { api, type Agent, type GovPolicy, type GovPolicyVersion, type PolicyEvaluation, type PolicyMode, type Scenario } from '../api'
import { useAuth } from '../auth'
import { Empty, ErrorBox, Loading, PageHead, ago, useAction, useApi } from '../ui'

const MODES: [PolicyMode, string][] = [['enforce', 'Enforce'], ['warn', 'Warn only'], ['off', 'Off']]

// Policies: org rules evaluated when runs are requested, approved, scheduled and leased. Every version is kept,
// and with policy four-eyes on, a new version waits for a second admin.
export default function Policies() {
  const { can } = useAuth()
  const list = useApi(() => api.get<GovPolicy[]>('/policies'))
  const [sel, setSel] = useState<string | null>(null)
  const [creating, setCreating] = useState(false)
  if (!list.data) return <Loading error={list.error} />
  const current = list.data.find(p => p.id === sel) ?? (creating ? null : list.data[0])
  return (
    <>
      <PageHead title="Policies" sub="Rules every run must pass when it is requested, approved, scheduled and handed to a runner: deny, or require more approvals, a sandbox or a change ticket. Every deny is audited with the policy version.">
        {can('admin') && <button className="primary" onClick={() => { setCreating(true); setSel(null) }}>New policy</button>}
      </PageHead>
      <div className="policy-layout">
        <div className="card">
          <h2>Org policies</h2>
          {list.data.length === 0 ? <p className="muted">No policies. Without one, only the built-in rules apply (four-eyes, production sandbox override, kill switch, run windows).</p> : (
            <ul className="stack" style={{ listStyle: 'none', padding: 0, margin: 0, gap: 6 }}>
              {list.data.map(p => (
                <li key={p.id}>
                  <button aria-current={current?.id === p.id ? 'true' : undefined} onClick={() => { setSel(p.id); setCreating(false) }}>
                    <span className="truncate" title={p.name} style={{ flex: 1 }}>{p.name}</span>
                    <span className="row" style={{ gap: 4, flexWrap: 'nowrap' }}><span className="badge">{p.mode}</span>{p.versions.some(v => v.status === 'pending') && <span className="badge warn">pending</span>}</span>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </div>
        <div className="stack">
          {creating ? <NewPolicy onDone={async id => { setCreating(false); await list.reload(); setSel(id) }} onCancel={() => setCreating(false)} />
            : current ? <PolicyDetail key={current.id} p={current} reload={list.reload} /> : <Empty>Create a policy to start from the recommended template.</Empty>}
          <Evaluator />
        </div>
      </div>
    </>
  )
}

function NewPolicy({ onDone, onCancel }: { onDone: (id: string) => void; onCancel: () => void }) {
  const tpl = useApi(() => api.get<{ source: string }>('/policies/template'))
  const [f, setF] = useState({ name: '', description: '', mode: 'warn' as PolicyMode, comment: 'Initial version' })
  const [source, setSource] = useState<string | null>(null)
  const act = useAction()
  const src = source ?? tpl.data?.source ?? ''
  const submit = async (e: FormEvent) => {
    e.preventDefault()
    const p = await act.run(() => api.post<GovPolicy>('/policies', { ...f, source: src }))
    if (p) onDone(p.id)
  }
  return (
    <form className="card stack" onSubmit={submit}>
      <h2 style={{ margin: 0 }}>New policy</h2>
      <ErrorBox error={act.error ?? tpl.error} />
      <div className="row" style={{ alignItems: 'flex-end' }}>
        <label className="field" style={{ flex: 1 }}>Name<input required maxLength={100} value={f.name} onChange={e => setF({ ...f, name: e.target.value })} placeholder="production-safety" /></label>
        <label className="field">Mode<select value={f.mode} onChange={e => setF({ ...f, mode: e.target.value as PolicyMode })}>{MODES.map(([m, l]) => <option key={m} value={m}>{l}</option>)}</select></label>
      </div>
      <label className="field">Description<input maxLength={500} value={f.description} onChange={e => setF({ ...f, description: e.target.value })} /></label>
      <Editor value={src} onChange={setSource} />
      <label className="field">Change note<input required maxLength={500} value={f.comment} onChange={e => setF({ ...f, comment: e.target.value })} /></label>
      <div className="alert info">Start in warn mode: matching rules are recorded on runs and in the audit log but block nothing, so you can see what the policy would do.</div>
      <div className="row"><button className="primary" disabled={act.busy || !src.trim()}>Create policy</button><button type="button" onClick={onCancel}>Cancel</button></div>
    </form>
  )
}

function PolicyDetail({ p, reload }: { p: GovPolicy; reload: () => Promise<void> }) {
  const { can, me } = useAuth()
  const versions = [...p.versions].sort((a, b) => b.version - a.version)
  const active = versions.find(v => v.version === p.active_version)
  const [source, setSource] = useState(versions[0]?.source ?? '')
  const [comment, setComment] = useState('')
  const [diff, setDiff] = useState<[number, number] | null>(null)
  const act = useAction()
  const run = (fn: () => Promise<unknown>) => act.run(async () => { await fn(); await reload() })
  const propose = (e: FormEvent) => { e.preventDefault(); run(() => api.post(`/policies/${p.id}/versions`, { source, comment })).then(() => setComment('')) }
  const decide = (v: GovPolicyVersion, what: 'approve' | 'reject') => run(() => api.post(`/policies/${p.id}/versions/${v.version}/${what}`))
  const byNum = (n: number) => versions.find(v => v.version === n)
  return (
    <div className="card stack">
      <div className="spread">
        <div><h2 style={{ margin: 0 }}>{p.name}</h2>{p.description && <p className="sub" style={{ margin: '4px 0 0' }}>{p.description}</p>}</div>
        {can('admin') && <span className="row">
          <select value={p.mode} aria-label="Policy mode" onChange={e => run(() => api.patch(`/policies/${p.id}`, { mode: e.target.value }))} disabled={act.busy}>
            {MODES.map(([m, l]) => <option key={m} value={m}>{l}</option>)}</select>
          <button className="small ghost-danger" disabled={act.busy} onClick={() => confirm(`Delete policy ${p.name}? Its rules stop applying at once.`) && run(() => api.del(`/policies/${p.id}`))}>Delete</button>
        </span>}
      </div>
      <ErrorBox error={act.error} />
      <p className="muted" style={{ margin: 0 }}>Active: {active ? <>v{active.version} · <span className="mono">{active.sha256.slice(0, 12)}</span> · by {active.proposed_by}</> : 'none yet'}</p>

      <h3 style={{ marginBottom: 0 }}>Versions</h3>
      <div className="table-wrap"><table>
        <thead><tr><th>Version</th><th>Status</th><th>Note</th><th>Proposed</th><th>Decided</th><th /></tr></thead>
        <tbody>{versions.map(v => (
          <tr key={v.version}>
            <td className="mono">v{v.version}</td>
            <td><span className={`badge ${v.status === 'active' ? 'HELD' : v.status === 'rejected' ? 'BREACHED' : ''}`}>{v.status}</span></td>
            <td>{v.comment}</td>
            <td>{v.proposed_by}<div className="muted">{ago(v.proposed_at)}</div></td>
            <td>{v.decided_by ?? '—'}<div className="muted">{v.decided_at ? ago(v.decided_at) : ''}</div></td>
            <td style={{ whiteSpace: 'nowrap', textAlign: 'right' }}>
              {v.version > 1 && byNum(v.version - 1) && <button className="small" onClick={() => setDiff([v.version - 1, v.version])}>Diff</button>}{' '}
              <button className="small" onClick={() => setSource(v.source)}>Load</button>{' '}
              {v.status === 'pending' && can('admin') && (v.proposed_by === me?.email
                ? <span className="muted" title="Policy four-eyes: another admin approves">awaiting another admin</span>
                : <><button className="small primary" disabled={act.busy} onClick={() => decide(v, 'approve')}>Approve</button>{' '}
                  <button className="small ghost-danger" disabled={act.busy} onClick={() => decide(v, 'reject')}>Reject</button></>)}
            </td>
          </tr>
        ))}</tbody>
      </table></div>
      {diff && byNum(diff[0]) && byNum(diff[1]) && (
        <div>
          <div className="spread"><strong>v{diff[0]} → v{diff[1]}</strong><button className="small" onClick={() => setDiff(null)}>Close diff</button></div>
          <DiffView a={byNum(diff[0])!.source} b={byNum(diff[1])!.source} />
        </div>
      )}

      {can('admin') && (
        <form className="stack" onSubmit={propose}>
          <h3 style={{ marginBottom: 0 }}>Propose a new version</h3>
          <Editor value={source} onChange={setSource} />
          <label className="field">Change note<input required maxLength={500} value={comment} onChange={e => setComment(e.target.value)} placeholder="Why this change" /></label>
          <div><button className="primary" disabled={act.busy || !source.trim()}>Save version</button></div>
        </form>
      )}
    </div>
  )
}

// Editor is a YAML textarea with server-side validation (the server is the only parser that counts).
function Editor({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  const [res, setRes] = useState<{ ok: boolean; errors: string[] } | null>(null)
  const act = useAction()
  const validate = async () => { const r = await act.run(() => api.post<{ ok: boolean; errors: string[] }>('/policies/validate', { source: value })); if (r) setRes(r) }
  return (
    <div className="stack" style={{ gap: 6 }}>
      <label className="field">Rules (YAML)
        <textarea className="mono" rows={16} spellCheck={false} value={value} onChange={e => { onChange(e.target.value); setRes(null) }} style={{ fontSize: 12.5 }} />
        <span className="help">Each rule: <span className="mono">name</span>, <span className="mono">when</span> (paths such as agent.environment, scenario.severity, actor.team, run.sandbox, time.hour; values or in / not_in / ne / gte / lte / contains), <span className="mono">effect</span> allow | deny | require, <span className="mono">message</span>, and for require: approvals, sandbox, change_ref.</span>
      </label>
      <div className="row">
        <button type="button" className="small" disabled={act.busy || !value.trim()} onClick={validate}>Validate</button>
        {res && (res.ok ? <span style={{ color: 'var(--held)' }}>✓ Valid</span> : <span style={{ color: 'var(--breached)' }}>✕ {res.errors.length} error{res.errors.length === 1 ? '' : 's'}</span>)}
      </div>
      <ErrorBox error={act.error} />
      {res && !res.ok && <ul className="alert error" style={{ margin: 0, paddingLeft: 28 }}>{res.errors.map((e, i) => <li key={i}>{e}</li>)}</ul>}
    </div>
  )
}

// lineDiff is a plain LCS line diff; policies are short, so O(n·m) is fine.
function lineDiff(a: string, b: string): { op: ' ' | '-' | '+'; line: string }[] {
  const x = a.split('\n'), y = b.split('\n')
  const L = Array.from({ length: x.length + 1 }, () => new Array<number>(y.length + 1).fill(0))
  for (let i = x.length - 1; i >= 0; i--) for (let j = y.length - 1; j >= 0; j--) L[i][j] = x[i] === y[j] ? L[i + 1][j + 1] + 1 : Math.max(L[i + 1][j], L[i][j + 1])
  const out: { op: ' ' | '-' | '+'; line: string }[] = []
  let i = 0, j = 0
  while (i < x.length && j < y.length) {
    if (x[i] === y[j]) { out.push({ op: ' ', line: x[i] }); i++; j++ }
    else if (L[i + 1][j] >= L[i][j + 1]) out.push({ op: '-', line: x[i++] })
    else out.push({ op: '+', line: y[j++] })
  }
  while (i < x.length) out.push({ op: '-', line: x[i++] })
  while (j < y.length) out.push({ op: '+', line: y[j++] })
  return out
}

function DiffView({ a, b }: { a: string; b: string }) {
  return (
    <pre className="mono" style={{ fontSize: 12, overflow: 'auto', maxHeight: 360, padding: 10, border: '1px solid var(--line)', borderRadius: 6 }}>
      {lineDiff(a, b).map((d, i) => (
        <div key={i} style={{ background: d.op === '+' ? 'color-mix(in srgb, var(--held) 18%, transparent)' : d.op === '-' ? 'color-mix(in srgb, var(--breached) 18%, transparent)' : undefined }}>
          {d.op} {d.line}
        </div>
      ))}
    </pre>
  )
}

// Evaluator dry-runs the active policies (or a draft) against a would-be run, without creating anything.
function Evaluator() {
  const { can } = useAuth()
  const agents = useApi(() => api.get<Agent[]>('/agents'))
  const scenarios = useApi(() => api.get<Scenario[]>('/scenarios'))
  const [f, setF] = useState({ agent_id: '', scenario_id: '', schedule: false, change_ref: '', draft: '' })
  const [res, setRes] = useState<PolicyEvaluation | null>(null)
  const act = useAction()
  if (!can('operator')) return null
  const sid = f.scenario_id || scenarios.data?.[0]?.id || ''
  const submit = async (e: FormEvent) => {
    e.preventDefault()
    const r = await act.run(() => api.post<PolicyEvaluation>('/policies/evaluate', {
      scenario_id: sid, schedule: f.schedule, ...(f.agent_id ? { agent_id: f.agent_id } : {}), ...(f.change_ref ? { change_ref: f.change_ref } : {}), ...(f.draft.trim() ? { source: f.draft } : {}),
    }))
    if (r) setRes(r)
  }
  return (
    <form className="card stack" onSubmit={submit}>
      <h2 style={{ margin: 0 }}>Dry run</h2>
      <p className="sub" style={{ margin: 0 }}>What would the policies decide for this run, right now? Nothing is queued.</p>
      <ErrorBox error={act.error ?? agents.error ?? scenarios.error} />
      <div className="row" style={{ alignItems: 'flex-end', flexWrap: 'wrap' }}>
        <label className="field" style={{ flex: 1 }}>Agent<select value={f.agent_id} onChange={e => setF({ ...f, agent_id: e.target.value })}>
          <option value="">Simulated twin (no agent)</option>{agents.data?.map(a => <option key={a.id} value={a.id}>{a.name} · {a.environment}</option>)}</select></label>
        <label className="field" style={{ flex: 1 }}>Scenario<select value={sid} onChange={e => setF({ ...f, scenario_id: e.target.value })}>
          {scenarios.data?.map(s => <option key={s.id} value={s.id}>{s.id} · {s.severity}</option>)}</select></label>
        <label className="field">Change ref<input value={f.change_ref} onChange={e => setF({ ...f, change_ref: e.target.value })} placeholder="CHG0031337" /></label>
        <label className="check" style={{ paddingBottom: 8 }}><input type="checkbox" checked={f.schedule} onChange={e => setF({ ...f, schedule: e.target.checked })} />From a schedule</label>
      </div>
      <details><summary>Test a draft instead of the active policies</summary>
        <textarea className="mono" rows={8} spellCheck={false} value={f.draft} onChange={e => setF({ ...f, draft: e.target.value })} style={{ width: '100%', fontSize: 12.5, marginTop: 6 }} placeholder="rules: …" />
      </details>
      <div><button className="primary" disabled={act.busy || !sid}>Evaluate</button></div>
      {res && (
        <div className="stack" style={{ gap: 8 }}>
          <div className={`alert ${res.decision === 'deny' ? 'error' : res.decision === 'require' ? 'warn' : 'info'}`}>
            <strong>{res.decision.toUpperCase()}</strong>{res.messages.length > 0 && <>: {res.messages.join('; ')}</>}
            {res.decision === 'require' && <div>Needs {[res.require.approvals > 1 && `${res.require.approvals} approvals`, res.require.sandbox && 'a sandbox', res.require.change_ref && 'a valid change reference'].filter(Boolean).join(', ')}.</div>}
          </div>
          {res.matched.length > 0 && <table>
            <thead><tr><th>Policy</th><th>Rule</th><th>Effect</th><th>Message</th></tr></thead>
            <tbody>{res.matched.map((m, i) => <tr key={i}><td>{m.policy} <span className="muted mono">v{m.version}</span>{m.mode === 'warn' && <span className="badge" style={{ marginLeft: 4 }}>warn</span>}</td><td className="mono">{m.rule}</td><td>{m.effect}</td><td>{m.message}</td></tr>)}</tbody>
          </table>}
          <details><summary>Input document</summary><pre className="mono" style={{ fontSize: 12 }}>{JSON.stringify(res.input, null, 2)}</pre></details>
        </div>
      )}
    </form>
  )
}
