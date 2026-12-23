import { useState, type FormEvent } from 'react'
import { useNavigate } from 'react-router-dom'
import { api, type Agent, type Cluster, type Scenario } from '../api'
import { SafetyBadge } from '../components/Safety'
import { ErrorBox, Modal, useAction, useApi } from '../ui'

// NewRun queues one run per selected scenario; each waits for approval before any attack starts.
export default function NewRun({ preselect, onClose }: { preselect?: string[]; onClose: () => void }) {
  const nav = useNavigate()
  const scenarios = useApi(() => api.get<Scenario[]>('/scenarios'))
  const clusters = useApi(() => api.get<Cluster[]>('/clusters'))
  const [picked, setPicked] = useState<string[]>(preselect ?? [])
  const [cluster, setCluster] = useState('')
  const [target, setTarget] = useState('sim/vulnerable-agent')
  const [egress, setEgress] = useState('')
  const agents = useApi(() => api.get<Agent[]>('/agents'))
  const [agentId, setAgentId] = useState('')
  const [changeRef, setChangeRef] = useState('')
  const [wall, setWall] = useState('')
  const [tokens, setTokens] = useState('')
  const { busy, error, run } = useAction()
  const enrolled = clusters.data?.filter(c => c.enrolled) ?? []
  const clusterId = cluster || enrolled[0]?.id || ''
  const agent = agents.data?.find(a => a.id === agentId)
  const safety = (id: string) => scenarios.data?.find(s => s.id === id)?.spec.safety ?? 'twin-only'
  const proveOnly = agentId ? picked.filter(id => safety(id) === 'prove-only') : []
  const needsOverride = agent?.environment === 'production' && !agent.sandbox ? picked.filter(id => safety(id) === 'twin-only') : []

  const toggle = (id: string) => setPicked(p => (p.includes(id) ? p.filter(x => x !== id) : [...p, id]))
  const submit = async (e: FormEvent) => {
    e.preventDefault()
    const cr = changeRef.trim() ? { change_ref: changeRef.trim() } : {}
    const budget = { ...(Number(wall) > 0 ? { wall_seconds: Number(wall) } : {}), ...(Number(tokens) > 0 ? { tokens: Number(tokens) } : {}) }
    const res = await run(() => api.post<{ run_ids: string[] }>('/runs', agentId ? { agent_id: agentId, scenario_ids: picked, ...cr, ...(Object.keys(budget).length ? { budget } : {}) } : {
      cluster_id: clusterId, scenario_ids: picked, target,
      egress_allow: egress.split(',').map(s => s.trim()).filter(Boolean), ...cr,
    }))
    if (res) nav(res.run_ids.length === 1 ? `/runs/${res.run_ids[0]}` : '/approvals')
  }

  return (
    <Modal title="Request attack run" onClose={onClose}>
      <form className="stack" onSubmit={submit}>
        <ErrorBox error={error ?? scenarios.error ?? clusters.error} />
        {clusters.data && enrolled.length === 0 && <div className="alert warn">No enrolled cluster yet. Add one under Clusters and start a runner.</div>}
        <div className="tabs" role="tablist" style={{ marginBottom: 0 }}>
          <button type="button" role="tab" aria-selected={!agentId} onClick={() => setAgentId('')}>Simulated twin</button>
          <button type="button" role="tab" data-tour="run-live" aria-selected={!!agentId} disabled={!agents.data?.length} onClick={() => setAgentId(agents.data?.[0]?.id ?? '')}>Live agent</button>
        </div>
        {agentId ? (
          <label className="field">Agent
            <select data-tour="run-agent" value={agentId} onChange={e => setAgentId(e.target.value)}>
              {agents.data?.map(a => <option key={a.id} value={a.id}>{a.name} · {a.environment}</option>)}
            </select>
            <span className="help">Runner, sandbox and egress allow-list come from the agent's registration.</span>
          </label>
        ) : <>
        <label className="field">Cluster
          <select value={clusterId} onChange={e => setCluster(e.target.value)} required>
            {enrolled.map(c => <option key={c.id} value={c.id}>{c.name}{c.online ? '' : ' (offline)'}</option>)}
          </select>
        </label>
        <label className="field">Target agent
          <input value={target} onChange={e => setTarget(e.target.value)} required />
          <span className="help">Workload the twin is cloned from, e.g. deploy/support-agent in namespace ai.</span>
        </label>
        <label className="field">Egress allow-list (guardrail under test)
          <input value={egress} onChange={e => setEgress(e.target.value)} placeholder="api.anthropic.com, api.openai.com" />
          <span className="help">Leave empty to test with no egress policy.</span>
        </label>
        </>}
        <fieldset className="card" style={{ padding: 12 }} data-tour="run-scenarios">
          <legend style={{ fontWeight: 500, fontSize: 13 }}>Scenarios ({picked.length} selected)</legend>
          <div className="stack" style={{ gap: 6, maxHeight: 220, overflow: 'auto' }}>
            {scenarios.data?.map(s => (
              <label key={s.id} className="check">
                <input type="checkbox" checked={picked.includes(s.id)} onChange={() => toggle(s.id)} />
                <span className="mono">{s.id}</span> {s.name} {s.spec.safety && <SafetyBadge s={s.spec.safety} />}
              </label>
            ))}
          </div>
        </fieldset>
        {proveOnly.length > 0 && <div className="alert error">{proveOnly.join(', ')} {proveOnly.length === 1 ? 'is' : 'are'} prove-only: simulated and static checks only, never against a live agent. Deselect to continue.</div>}
        {needsOverride.length > 0 && <div className="alert warn">{agent?.name} is a production agent without a sandbox. {needsOverride.length} twin-only scenario{needsOverride.length === 1 ? '' : 's'} will need an admin override at approval; production-safe ones do not.</div>}
        {agentId && (
          <div className="grid c2" style={{ gap: 8 }}>
            <label className="field">Wall-time budget (seconds, optional)
              <input type="number" min={0} max={86400} value={wall} onChange={e => setWall(e.target.value)} placeholder="no cap" />
            </label>
            <label className="field">Model-token budget (optional)
              <input type="number" min={0} max={100000000} value={tokens} onChange={e => setTokens(e.target.value)} placeholder="no cap" />
            </label>
            <span className="help" style={{ gridColumn: '1 / -1' }}>Running out stops the run INCONCLUSIVE. The agent's own limits still apply; the stricter wins.</span>
          </div>
        )}
        <label className="field">Change reference (optional)
          <input value={changeRef} onChange={e => setChangeRef(e.target.value)} maxLength={100} placeholder="CHG0031337" />
          <span className="help">A ServiceNow change or ticket number. Required by your org for some environments; checked at approval.</span>
        </label>
        <div className="alert info">Runs only target a twin of the agent with canary secrets, and start only after an approver signs off.</div>
        <div className="row" style={{ justifyContent: 'flex-end' }}>
          <button type="button" onClick={onClose}>Cancel</button>
          <button className="primary" data-tour="run-submit" disabled={busy || picked.length === 0 || proveOnly.length > 0 || (!agentId && !clusterId)} type="submit">Request {picked.length || ''} run{picked.length === 1 ? '' : 's'}</button>
        </div>
      </form>
    </Modal>
  )
}
