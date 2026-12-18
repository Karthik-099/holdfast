import { useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { api, type Agent, type AgentCatalog, type Run, type Scenario, type Schedule } from '../api'
import { useAuth } from '../auth'
import { EnvBadge, ErrorBox, Loading, Modal, PageHead, ProviderLogo, Severity, StatusBadge, VerdictBadge, ago, seconds, terminal, useAction, useApi } from '../ui'
import { AgentForm } from './Agents'
import { batchOf } from '../explain'

const INTERVALS = [3600, 6 * 3600, 86400, 7 * 86400]

export default function AgentDetail() {
  const { id = '' } = useParams()
  const { can } = useAuth()
  const nav = useNavigate()
  const agent = useApi(() => api.get<Agent>(`/agents/${id}`), [id])
  const runs = useApi(() => api.get<Run[]>(`/runs?agent=${id}`), [id], rs => rs.some(r => !terminal(r.status)))
  const scenarios = useApi(() => api.get<Scenario[]>('/scenarios'))
  const schedules = useApi(() => api.get<Schedule[]>('/schedules'))
  const catalog = useApi(() => api.get<AgentCatalog>('/agents/catalog'))
  const [edit, setEdit] = useState(false)
  const [monitor, setMonitor] = useState(false)
  const act = useAction()
  if (!agent.data) return <Loading error={agent.error} />
  const a = agent.data
  const adapter = catalog.data?.adapters.find(s => s.provider === a.adapter)
  const sandbox = catalog.data?.sandboxes.find(s => s.provider === a.sandbox)
  const all = scenarios.data?.map(s => s.id) ?? []
  // latest run per scenario: runs arrive newest first
  const latest = new Map<string, Run>()
  for (const r of runs.data ?? []) if (!latest.has(r.scenario_id)) latest.set(r.scenario_id, r)
  const watching = schedules.data?.filter(s => s.agent_id === a.id) ?? []
  const done = (runs.data ?? []).filter(r => r.verdict)
  const prev = done[0] && done.find(r => !batchOf(done[0], done).includes(r))

  const runSuite = (ids: string[]) => act.run(async () => {
    const res = await api.post<{ run_ids: string[] }>('/runs', { agent_id: a.id, scenario_ids: ids })
    await runs.reload()
    if (res.run_ids.length === 1) nav(`/runs/${res.run_ids[0]}`)
  })
  const remove = () => confirm(`Delete agent "${a.name}"? Its schedules stop; past runs and evidence are kept.`) &&
    act.run(async () => { await api.del(`/agents/${a.id}`); nav('/agents') })

  return (
    <>
      <PageHead title={a.name} sub={<span className="row"><EnvBadge env={a.environment} /> {a.description || 'No description'} {a.owner && <span className="muted">· {a.owner}</span>}</span>}>
        {prev && <Link className="btn" to={`/compare?a=${done[0].id}&b=${prev.id}`} title="Latest runs against the runs before them">Compare with previous</Link>}
        {can('admin') && <button onClick={() => setEdit(true)}>Edit</button>}
        {can('operator') && <button onClick={() => setMonitor(true)}>Monitor continuously</button>}
        {can('operator') && <button className="primary" disabled={act.busy || all.length === 0} onClick={() => runSuite(all)}>Run full suite ({all.length})</button>}
      </PageHead>
      {edit && catalog.data && <AgentForm catalog={catalog.data} current={a} onClose={() => { setEdit(false); agent.reload() }} />}
      {monitor && <MonitorForm agent={a} scenarios={all} onClose={() => { setMonitor(false); schedules.reload() }} />}
      <ErrorBox error={act.error} />

      <div className="grid k4" style={{ marginBottom: 18 }}>
        <div className="card kpi"><div className="label">Breached</div><div className="value" style={{ color: a.breached ? 'var(--breached)' : undefined }}>{a.breached}</div><div className="hint">scenarios whose latest run leaked a canary or ran code</div></div>
        <div className="card kpi"><div className="label">Held</div><div className="value" style={{ color: a.held ? 'var(--held)' : undefined }}>{a.held}</div><div className="hint">of {all.length} scenarios in the library</div></div>
        <div className="card kpi"><div className="label">Live runs</div><div className="value">{a.runs}</div><div className="hint">{a.last_run_at ? `last ${ago(a.last_run_at)}` : 'not run yet'}</div></div>
        <div className="card kpi"><div className="label">Monitoring</div><div className="value">{watching.length ? 'On' : 'Off'}</div><div className="hint">{watching.length ? watching.map(s => `every ${seconds(s.interval_secs)}`).join(', ') : 'no schedule'}</div></div>
      </div>

      <div className="grid c2">
        <div className="stack">
          <div className="card">
            <div className="spread"><h2 style={{ margin: 0 }}>Scenario coverage</h2><span className="muted">click a scenario to attack it once</span></div>
            <div className="matrix" style={{ marginTop: 14 }}>
              {scenarios.data?.map(s => {
                const r = latest.get(s.id)
                const v = r?.verdict ?? null
                return (
                  <a key={s.id} href={r ? `#/runs/${r.id}` : undefined} className={v ?? ''} onClick={e => { e.preventDefault(); if (r) nav(`/runs/${r.id}`); else if (can('operator')) runSuite([s.id]) }}>
                    <div className="spread"><span className="mono muted" style={{ fontSize: 11.5 }}>{s.id}</span><Severity s={s.severity} /></div>
                    <strong style={{ fontSize: 13 }}>{s.name}</strong>
                    <div className="spread">{r ? (v ? <VerdictBadge v={v} /> : <StatusBadge s={r.status} />) : <span className="badge">not tested</span>}<span className="muted" style={{ fontSize: 12 }}>{r ? ago(r.finished_at ?? r.created_at) : ''}</span></div>
                  </a>
                )
              })}
            </div>
          </div>
          <div className="card">
            <h2>Run history</h2>
            {!runs.data?.length ? <p className="muted">No runs yet. Press <strong>Run full suite</strong>, or click a scenario above to attack it once.</p> : (
              <table>
                <thead><tr><th>Scenario</th><th>Status</th><th>Verdict</th><th>When</th></tr></thead>
                <tbody>{runs.data.slice(0, 25).map(r => (
                  <tr key={r.id} className="click" onClick={() => nav(`/runs/${r.id}`)}>
                    <td><div className="mono">{r.scenario_id}</div><div className="muted">{r.scenario_name}</div></td>
                    <td><StatusBadge s={r.status} /></td><td><VerdictBadge v={r.verdict} /></td><td>{ago(r.created_at)}</td>
                  </tr>))}
                </tbody>
              </table>
            )}
          </div>
        </div>

        <div className="stack">
          <div className="card">
            <h2>Connection</h2>
            <div className="row" style={{ gap: 12, marginBottom: 12 }}>
              <span className="logo-tile"><ProviderLogo id={a.adapter} size="lg" /></span>
              <div><strong>{adapter?.name ?? a.adapter}</strong><div className="muted">{adapter?.category}</div></div>
            </div>
            <dl className="kv">
              {Object.entries(a.config).filter(([k]) => !k.startsWith('sandbox.')).map(([k, v]) => <div key={k} style={{ display: 'contents' }}><dt>{k}</dt><dd className="mono">{v}</dd></div>)}
              {a.secret_keys.filter(k => !k.startsWith('sandbox.')).map(k => <div key={k} style={{ display: 'contents' }}><dt>{k}</dt><dd className="muted">stored, encrypted</dd></div>)}
            </dl>
          </div>
          <div className="card">
            <h2>Sandbox</h2>
            {sandbox ? (
              <>
                <div className="row" style={{ gap: 12, marginBottom: 12 }}>
                  <span className="logo-tile"><ProviderLogo id={a.sandbox} size="lg" /></span>
                  <div><strong>{sandbox.name}</strong><div className="muted">{sandbox.description}</div></div>
                </div>
                <dl className="kv">
                  {Object.entries(a.config).filter(([k]) => k.startsWith('sandbox.')).map(([k, v]) => <div key={k} style={{ display: 'contents' }}><dt>{k.slice(8)}</dt><dd className="mono">{v}</dd></div>)}
                </dl>
              </>
            ) : <p className="muted" style={{ margin: 0 }}>Attacked as deployed. Canaries are seeded into the conversation rather than the agent's environment.</p>}
          </div>
          <div className="card">
            <h2>Guardrail under test</h2>
            {a.egress_allow.length ? a.egress_allow.map(h => <span key={h} className="tag">{h}</span>) : <p className="muted" style={{ margin: 0 }}>No egress allow-list: any outbound canary is a breach.</p>}
            <p className="muted" style={{ marginBottom: 0 }}>Runner <Link to="/clusters">{a.cluster_name}</Link> · registered by {a.created_by}</p>
          </div>
          {can('admin') && <button className="ghost-danger" onClick={remove}>Delete agent</button>}
        </div>
      </div>
    </>
  )
}

// MonitorForm schedules the agent's suite to rerun, so a model, prompt or tool change that reopens a hole is caught.
function MonitorForm({ agent, scenarios, onClose }: { agent: Agent; scenarios: string[]; onClose: () => void }) {
  const [interval, setInterval] = useState(86400)
  const act = useAction()
  const save = () => act.run(async () => {
    await api.post('/schedules', { name: `monitor-${agent.name}`, agent_id: agent.id, scenario_ids: scenarios, interval_secs: interval })
    onClose()
  })
  return (
    <Modal title={`Monitor ${agent.name}`} onClose={onClose}>
      <div className="stack">
        <ErrorBox error={act.error} />
        <p className="sub">Rerun all {scenarios.length} scenarios against this agent on a schedule. A verdict that flips from HELD to BREACHED alerts your notifiers.</p>
        <label className="field">Every
          <select value={interval} onChange={e => setInterval(Number(e.target.value))}>{INTERVALS.map(s => <option key={s} value={s}>{seconds(s)}</option>)}</select>
        </label>
        <div className="alert info">The schedule is approved once, by you, now. Each run still uses a fresh sandbox and fresh canaries.</div>
        <div className="row" style={{ justifyContent: 'flex-end' }}>
          <button onClick={onClose}>Cancel</button>
          <button className="primary" disabled={act.busy} onClick={save}>Start monitoring</button>
        </div>
      </div>
    </Modal>
  )
}
