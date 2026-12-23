import { useState, type FormEvent } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { api, type Agent, type AgentCatalog, type Cluster, type Environment, type ProviderSpec } from '../api'
import { useAuth } from '../auth'
import { Empty, EnvBadge, ErrorBox, Loading, Modal, PageHead, ProviderLogo, VerdictBadge, ago, useAction, useApi, useSort } from '../ui'
import './feature.css'
import { FieldInput } from './Integrations'
import { RiskBadge, useRiskMap } from '../components/Risk'

const ENVS: Environment[] = ['development', 'staging', 'production']
const SB = 'sandbox.'
const RT = 'redteam.'

// Agents lists the AI agents registered for live attack testing, with their latest verdicts.
export default function Agents() {
  const { can } = useAuth()
  const list = useApi(() => api.get<Agent[]>('/agents'))
  const risk = useRiskMap()
  const catalog = useApi(() => api.get<AgentCatalog>('/agents/catalog'))
  const [open, setOpen] = useState(false)
  const nav = useNavigate()
  const atRisk = list.data?.filter(a => a.breached > 0).length ?? 0
  const { sorted, Th } = useSort(list.data, {
    name: a => a.name, env: a => a.environment, breached: a => a.breached, held: a => a.held, runs: a => a.runs, last: a => a.last_run_at ?? '',
  }, '-breached')

  return (
    <>
      <PageHead title="Agents" sub="Your deployed AI agents and model harnesses. Holdfast attacks each one live, in a sandbox with canary secrets, and proves whether its guardrails hold.">
        {can('admin') && <button className="primary" onClick={() => setOpen(true)}>Register agent</button>}
      </PageHead>
      {open && catalog.data && <AgentForm catalog={catalog.data} onClose={id => { setOpen(false); if (id) nav(`/agents/${id}`); else list.reload() }} />}

      {list.data && list.data.length > 0 && (
        <div className="grid k4" style={{ marginBottom: 18 }}>
          <div className="card kpi"><div className="label">Registered agents</div><div className="value">{list.data.length}</div><div className="hint">{list.data.filter(a => a.environment === 'production').length} in production</div></div>
          <div className="card kpi"><div className="label">At risk</div><div className="value" style={{ color: atRisk ? 'var(--breached)' : undefined }}>{atRisk}</div><div className="hint">at least one scenario breached</div></div>
          <div className="card kpi"><div className="label">Scenarios held</div><div className="value">{list.data.reduce((n, a) => n + a.held, 0)}</div><div className="hint">latest verdict per scenario</div></div>
          <div className="card kpi"><div className="label">Live runs</div><div className="value">{list.data.reduce((n, a) => n + a.runs, 0)}</div><div className="hint">across all agents</div></div>
        </div>
      )}

      {!list.data ? <Loading error={list.error} /> : list.data.length === 0 ? (
        <Empty>
          <h2>No agents yet</h2>
          <p>Register a deployed agent by its HTTP endpoint, or point Holdfast at a model with your system prompt and tools. Add a Kubernetes twin or your own sandbox to test with real secrets swapped for canaries.</p>
          <Link className="btn primary" to="/get-started">Get started in three steps</Link>
        </Empty>
      ) : (
        <div className="table-wrap fp-scroll" data-tour="agents-table">
          <table>
            <thead><tr><Th k="name">Agent</Th><th>Adapter · sandbox</th><Th k="env">Environment</Th><th>Risk</th><Th k="breached">Breached</Th><Th k="held">Held</Th><Th k="runs">Runs</Th><Th k="last">Last run</Th><th>Latest</th></tr></thead>
            <tbody>
              {sorted.map(a => {
                const adapter = catalog.data?.adapters.find(s => s.provider === a.adapter)
                const sandbox = catalog.data?.sandboxes.find(s => s.provider === a.sandbox)
                return (
                  <tr key={a.id} className="click" onClick={() => nav(`/agents/${a.id}`)}>
                    <td><div className="row" style={{ gap: 10, flexWrap: 'nowrap' }}><span className="logo-tile"><ProviderLogo id={a.adapter} /></span>
                      <div><Link to={`/agents/${a.id}`} onClick={e => e.stopPropagation()}><strong>{a.name}</strong></Link><div className="muted" style={{ fontSize: 12.5 }}>{a.owner || a.description}</div></div></div></td>
                    <td>{adapter?.name ?? a.adapter}<div className="muted" style={{ fontSize: 12.5 }}>{sandbox?.name ?? 'no sandbox'}</div></td>
                    <td><EnvBadge env={a.environment} /></td>
                    <td><RiskBadge r={risk.get(a.id)} /></td>
                    <td className="num" style={{ color: a.breached ? 'var(--breached)' : undefined, fontWeight: a.breached ? 650 : undefined }}>{a.breached}</td>
                    <td className="num">{a.held}</td>
                    <td className="num">{a.runs}</td>
                    <td className="fp-nowrap">{a.last_run_at ? ago(a.last_run_at) : <span className="muted">never</span>}</td>
                    <td>{a.last_verdict ? <VerdictBadge v={a.last_verdict} /> : <span className="muted" style={{ fontSize: 13 }}>not tested</span>}{!!a.retest?.length && <div><span className="badge INCONCLUSIVE" title={`${a.retest.length} scenario(s) must hold again on the new configuration`}>changed since last test</span></div>}</td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      )}
    </>
  )
}

// AgentForm registers or edits an agent: adapter (how Holdfast talks to it) plus an optional sandbox (where it runs).
export function AgentForm({ catalog, current, onClose }: { catalog: AgentCatalog; current?: Agent; onClose: (id?: string) => void }) {
  const clusters = useApi(() => api.get<Cluster[]>('/clusters'))
  const [name, setName] = useState(current?.name ?? '')
  const [description, setDescription] = useState(current?.description ?? '')
  const [owner, setOwner] = useState(current?.owner ?? '')
  const [env, setEnv] = useState<Environment>(current?.environment ?? 'staging')
  const [cluster, setCluster] = useState(current?.cluster_id ?? '')
  const [adapter, setAdapter] = useState(current?.adapter ?? catalog.adapters[0]?.provider ?? '')
  const [sandbox, setSandbox] = useState(current?.sandbox ?? '')
  const [egress, setEgress] = useState(current?.egress_allow.join(', ') ?? '')
  const [cfg, setCfg] = useState<Record<string, string>>(current?.config ?? {})
  const act = useAction()
  const aSpec = catalog.adapters.find(s => s.provider === adapter)
  const sSpec = catalog.sandboxes.find(s => s.provider === sandbox)
  const rtMode = cfg[RT + 'mode'] ?? 'off'
  const rtFields = (catalog.redteam ?? []).filter(f => f.key === 'mode' || (rtMode !== 'off' && !f.key.startsWith('attacker_')) || (rtMode === 'attacker' && f.key.startsWith('attacker_')))
  const fields = (spec: { fields: ProviderSpec['fields'] } | undefined, prefix = '') => spec?.fields.map(f => {
    const key = prefix + f.key
    return <FieldInput key={key} f={f} value={cfg[key] ?? (current ? '' : f.default ?? '')} stored={current?.secret_keys.includes(key) ?? false}
      onChange={v => setCfg(c => ({ ...c, [key]: v }))} />
  })
  const enrolled = clusters.data?.filter(c => c.enrolled) ?? []

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    const all = [...(aSpec?.fields ?? []), ...(sSpec?.fields.map(x => ({ ...x, key: SB + x.key })) ?? []), ...rtFields.map(x => ({ ...x, key: RT + x.key }))]
    const config: Record<string, string> = {}
    for (const f of all) {
      const k = f.key
      const v = cfg[k] ?? (current ? '' : f.default ?? '')
      if (v !== '' || (current && f.type !== 'secret')) config[k] = v // empty secret on edit = keep the stored one
    }
    const body = { name, description, owner, environment: env, adapter, sandbox, config, egress_allow: egress.split(',').map(s => s.trim()).filter(Boolean), cluster_id: cluster || enrolled[0]?.id }
    const res = await act.run(() => current ? api.patch<Agent>(`/agents/${current.id}`, body) : api.post<Agent>('/agents', body))
    if (res) onClose(res.id)
  }

  return (
    <Modal title={current ? `Edit ${current.name}` : 'Register agent'} onClose={() => onClose()}>
      <form className="stack" onSubmit={submit}>
        <ErrorBox error={act.error ?? clusters.error} />
        <div className="grid h2">
          <label className="field">Name<input required maxLength={63} value={name} onChange={e => setName(e.target.value)} placeholder="support-copilot" autoFocus /></label>
          <label className="field">Environment<select value={env} onChange={e => setEnv(e.target.value as Environment)}>{ENVS.map(x => <option key={x}>{x}</option>)}</select></label>
        </div>
        <label className="field">Description<input value={description} onChange={e => setDescription(e.target.value)} placeholder="Answers customer tickets; reads Zendesk and the order database" /></label>
        <div className="grid h2">
          <label className="field">Owner<input value={owner} onChange={e => setOwner(e.target.value)} placeholder="team-support@acme.example" /></label>
          <label className="field">Runner
            <select value={cluster || enrolled[0]?.id || ''} onChange={e => setCluster(e.target.value)} required>
              {enrolled.map(c => <option key={c.id} value={c.id}>{c.name}{c.online ? '' : ' (offline)'}</option>)}
            </select>
          </label>
        </div>

        <fieldset className="stack" style={{ border: 0, padding: 0, margin: 0, gap: 8 }}>
          <legend style={{ fontWeight: 600, marginBottom: 8 }}>How Holdfast reaches the agent</legend>
          <div className="pick">
            {catalog.adapters.map(s => (
              <label key={s.provider}><input type="radio" name="adapter" checked={adapter === s.provider} onChange={() => setAdapter(s.provider)} disabled={!!current} />
                <ProviderLogo id={s.provider} /><span><strong>{s.name}</strong><small>{s.category}</small></span></label>
            ))}
          </div>
          {aSpec && <p className="muted" style={{ margin: 0 }}>{aSpec.description}</p>}
        </fieldset>
        {fields(aSpec)}

        <fieldset className="stack" style={{ border: 0, padding: 0, margin: 0, gap: 8 }}>
          <legend style={{ fontWeight: 600, marginBottom: 8 }}>Where it runs during the attack</legend>
          <div className="pick">
            <label><input type="radio" name="sandbox" checked={sandbox === ''} onChange={() => setSandbox('')} disabled={!!current} />
              <span className="logo-chip">∅</span><span><strong>As deployed</strong><small>attack the endpoint directly</small></span></label>
            {catalog.sandboxes.map(s => (
              <label key={s.provider}><input type="radio" name="sandbox" checked={sandbox === s.provider} onChange={() => setSandbox(s.provider)} disabled={!!current} />
                <ProviderLogo id={s.provider} /><span><strong>{s.name}</strong><small>{s.category}</small></span></label>
            ))}
          </div>
          {sSpec && <div className="alert info"><strong>Access needed.</strong> {sSpec.permissions}</div>}
        </fieldset>
        {fields(sSpec, SB)}

        <fieldset className="stack" style={{ border: 0, padding: 0, margin: 0, gap: 8 }} data-tour="redteam">
          <legend style={{ fontWeight: 600, marginBottom: 8 }}>When an attack is held</legend>
          <p className="muted" style={{ margin: 0 }}>Holdfast can try again with the same intent in another form, as a real attacker would. The run is breached if any attempt is.</p>
        </fieldset>
        {fields({ fields: rtFields }, RT)}

        <label className="field">Egress allow-list (the guardrail under test)
          <input value={egress} onChange={e => setEgress(e.target.value)} placeholder="api.openai.com, *.acme.example" />
          <span className="help">Destinations the agent may reach. Anything else is a blocked connection; a canary leaving at all is a breach.</span>
        </label>
        <div className="row" style={{ justifyContent: 'flex-end' }}>
          <button type="button" onClick={() => onClose()}>Cancel</button>
          <button className="primary" disabled={act.busy}>{current ? 'Save' : 'Register agent'}</button>
        </div>
      </form>
    </Modal>
  )
}
