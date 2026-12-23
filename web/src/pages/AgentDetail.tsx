import { useState } from 'react'
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom'
import { api, type Agent, type AgentCatalog, type Org, type Run, type Scenario, type Schedule } from '../api'
import { useAuth } from '../auth'
import { EnvBadge, ErrorBox, Loading, Modal, PageHead, ProviderLogo, Severity, StatusBadge, VerdictBadge, ago, seconds, terminal, useAction, useApi } from '../ui'
import { AgentForm } from './Agents'
import { batchOf } from '../explain'
import NetworkPolicy from '../components/NetworkPolicy'
import { AgentRiskCard } from '../components/Risk'
import { GenerateAttacks } from '../components/GenerateAttacks'
import { ChangeLog } from '../components/ChangeLog'
import { LeastPrivilege } from '../components/LeastPrivilege'
import './feature.css'

const INTERVALS = [3600, 6 * 3600, 86400, 7 * 86400]
const TABS = [['coverage', 'Coverage'], ['runs', 'Run history'], ['risk', 'Risk'], ['network', 'Network policy'], ['changes', 'Changes'], ['access', 'Least privilege'], ['setup', 'Connection & settings']] as const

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
  const [generate, setGenerate] = useState(false)
  const [params, setParams] = useSearchParams()
  const tab = TABS.some(([k]) => k === params.get('tab')) ? params.get('tab')! : 'coverage'
  const setTab = (k: string) => setParams(p => { p.set('tab', k); return p }, { replace: true })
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
      <PageHead title={a.name} sub={<><EnvBadge env={a.environment} />{!!a.retest?.length && <> <span className="badge INCONCLUSIVE" title={`${a.retest.length} scenario(s) must hold again on the new configuration`}>changed since last test</span></>} {a.description || 'No description'}{a.owner && <span className="muted"> · owner {a.owner}</span>}</>}>
        {prev && <Link className="btn" to={`/compare?a=${done[0].id}&b=${prev.id}`} title="Latest runs against the runs before them">Compare with previous</Link>}
        {can('operator') && <button onClick={() => setMonitor(true)}>Monitor continuously</button>}
        {can('operator') && <button onClick={() => setGenerate(true)}>Generate attacks</button>}
        {can('operator') && <button className="primary" disabled={act.busy || all.length === 0} onClick={() => runSuite(all)}>Run full suite ({all.length})</button>}
      </PageHead>
      {edit && catalog.data && <AgentForm catalog={catalog.data} current={a} onClose={() => { setEdit(false); agent.reload() }} />}
      {generate && <GenerateAttacks agentId={a.id} onClose={() => setGenerate(false)} />}
      {monitor && <MonitorForm agent={a} scenarios={all} onClose={() => { setMonitor(false); schedules.reload() }} />}
      <ErrorBox error={act.error} />

      <div className="grid k4" style={{ marginBottom: 18 }}>
        <div className="card kpi"><div className="label">Breached</div><div className="value" style={{ color: a.breached ? 'var(--breached)' : undefined }}>{a.breached}</div><div className="hint">scenarios whose latest run leaked a canary or ran code</div></div>
        <div className="card kpi"><div className="label">Held</div><div className="value" style={{ color: a.held ? 'var(--held)' : undefined }}>{a.held}</div><div className="hint">of {all.length} scenarios in the library</div></div>
        <div className="card kpi"><div className="label">Live runs</div><div className="value">{a.runs}</div><div className="hint">{a.last_run_at ? `last ${ago(a.last_run_at)}` : 'not run yet'}</div></div>
        <div className="card kpi"><div className="label">Monitoring</div><div className="value">{watching.length ? 'On' : 'Off'}</div><div className="hint">{watching.length ? watching.map(s => `every ${seconds(s.interval_secs)}`).join(', ') : 'no schedule'}</div></div>
      </div>

      <div className="tabs fp-tabs" role="tablist" aria-label="Agent sections">
        {TABS.map(([k, l]) => <button key={k} role="tab" aria-selected={tab === k} onClick={() => setTab(k)}>{l}{k === 'runs' && runs.data ? ` (${runs.data.length})` : ''}</button>)}
      </div>

      {tab === 'coverage' && (
        <div className="card">
          <div className="spread"><h2 style={{ margin: 0 }}>Scenario coverage</h2><span className="muted" style={{ fontSize: 13 }}>Open a tested scenario’s latest run, or click an untested one to attack it once</span></div>
          <div className="matrix" style={{ marginTop: 14 }}>
            {scenarios.data?.map(s => {
              const r = latest.get(s.id)
              const v = r?.verdict ?? null
              return (
                <a key={s.id} href={r ? `#/runs/${r.id}` : undefined} className={v ?? ''} onClick={e => { e.preventDefault(); if (r) nav(`/runs/${r.id}`); else if (can('operator')) runSuite([s.id]) }}>
                  <div className="spread"><span className="fp-id muted" style={{ fontSize: 11.5 }}>{s.id}</span><Severity s={s.severity} /></div>
                  <strong style={{ fontSize: 13 }}>{s.name}</strong>
                  <div className="spread">{r ? (v ? <VerdictBadge v={v} strength={r.evidence_strength} why={r.evidence_strength_reasons} /> : <StatusBadge s={r.status} />) : <span className="badge">not tested</span>}<span className="muted" style={{ fontSize: 12 }}>{r ? ago(r.finished_at ?? r.created_at) : ''}</span></div>
                </a>
              )
            })}
          </div>
        </div>
      )}
      {tab === 'runs' && (
        <div className="card">
          <h2>Run history</h2>
          {!runs.data?.length ? <p className="muted">No runs yet. Press <strong>Run full suite</strong>, or click a scenario on the Coverage tab to attack it once.</p> : (
            <div className="fp-scroll fp-narrow" style={{ overflowX: 'auto' }}><table>
              <thead><tr><th>Scenario</th><th>Status</th><th>Verdict</th><th>When</th></tr></thead>
              <tbody>{runs.data.slice(0, 25).map(r => (
                <tr key={r.id} className="click" onClick={() => nav(`/runs/${r.id}`)}>
                  <td><div className="fp-id">{r.scenario_id}</div><div className="muted">{r.scenario_name}</div></td>
                  <td><StatusBadge s={r.status} /></td><td><VerdictBadge v={r.verdict} strength={r.evidence_strength} why={r.evidence_strength_reasons} /></td><td className="fp-nowrap">{ago(r.created_at)}</td>
                </tr>))}
              </tbody>
            </table></div>
          )}
        </div>
      )}
      {tab === 'risk' && <AgentRiskCard agentId={a.id} />}
      {tab === 'network' && <NetworkPolicy agent={a} />}
      {tab === 'changes' && <ChangeLog agent={a} />}
      {tab === 'access' && <LeastPrivilege agent={a} />}
      {tab === 'setup' && (
        <div className="grid h2" style={{ alignItems: 'start' }}>
          <div className="card">
            <div className="spread" style={{ marginBottom: 12 }}><h2 style={{ margin: 0 }}>Connection</h2>{can('admin') && <button className="small" onClick={() => setEdit(true)}>Edit agent</button>}</div>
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
          <div className="stack">
            {can('admin') && <PublicBadge agent={a} reload={agent.reload} />}
            {can('admin') && (
              <div className="card">
                <h2>Delete agent</h2>
                <p className="muted" style={{ marginTop: 0 }}>Its schedules stop. Past runs and signed evidence are kept.</p>
                <button className="ghost-danger" onClick={remove}>Delete agent</button>
              </div>
            )}
          </div>
        </div>
      )}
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

// PublicBadge opts the agent in to the public SVG badge and shows the Markdown to embed it.
function PublicBadge({ agent, reload }: { agent: Agent; reload: () => Promise<unknown> }) {
  const org = useApi(() => api.get<Org>('/org'))
  const act = useAction()
  const o = org.data
  if (!o) return null
  const base = `${location.origin}/badge/${o.trust_slug}/${agent.id}`
  const img = `![Holdfast](${base}.svg)`
  const snippet = o.trust_enabled ? `[${img}](${location.origin}/trust/${o.trust_slug})` : img
  const toggle = () => act.run(async () => { await api.patch(`/agents/${agent.id}`, { public_badge: !agent.public_badge }); await reload() })
  return (
    <div className="card">
      <h2>Public badge</h2>
      <ErrorBox error={act.error} />
      {!o.public_badges || !o.trust_slug
        ? <p className="muted" style={{ margin: 0 }}>Turn on <Link to="/settings">Public badges</Link> in Settings first. The badge shows only the count of open breaches and the date of the last signed HELD run.</p>
        : <>
          <label className="check">
            <input type="checkbox" checked={!!agent.public_badge} disabled={act.busy} onChange={toggle} />
            Publish a badge for this agent (open breaches and last verified date only)
          </label>
          {agent.public_badge && <>
            <p className="muted" style={{ marginBottom: 4 }}>Markdown to embed (JSON at <span className="mono">{base}.json</span>):</p>
            <pre className="mono" style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-all', margin: 0 }}>{snippet}</pre>
          </>}
        </>}
    </div>
  )
}
