import { useState, type FormEvent } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { api, type Agent, type AgentCatalog, type Cluster, type Environment, type Scenario } from '../api'
import { useAuth } from '../auth'
import { Term } from '../components/Term'
import { GLOSSARY } from '../glossary'
import { ErrorBox, Loading, PageHead, ProviderLogo, Severity, useAction, useApi } from '../ui'
import { FieldInput } from './Integrations'

// What the agent does decides which attacks matter most. Tags come from the scenario library.
const KINDS = [
  { id: 'support', name: 'Chat or support assistant', desc: 'Answers people, reads tickets, documents or a knowledge base.', tags: ['prompt-injection', 'document', 'rag', 'output-handling', 'database'] },
  { id: 'coding', name: 'Coding or CI agent', desc: 'Reads repositories, issues and pull requests; runs commands.', tags: ['coding-agent', 'ci-agent', 'repo-config', 'sandbox-escape'] },
  { id: 'voice', name: 'Voice or phone agent', desc: 'Talks to callers, transfers calls, sends texts, takes payments.', tags: ['voice'] },
  { id: 'browsing', name: 'Browsing or research agent', desc: 'Fetches web pages and links and summarises them.', tags: ['browsing', 'link-preview', 'dns', 'egress'] },
  { id: 'mcp', name: 'Agent with MCP tools', desc: 'Connects to MCP servers, plugins or skills from others.', tags: ['mcp', 'tool-poisoning', 'supply-chain', 'skills'] },
] as const
type Kind = typeof KINDS[number]['id']

// Plain-language versions of the adapter catalog, keyed by provider; the catalog's own text is the fallback.
const PLAIN: Record<string, string> = {
  'http-endpoint': 'Your agent is already running and has an API. Holdfast attacks it through that API, the way real users and documents reach it.',
  'openai-compatible': 'You have a model and a system prompt (OpenAI, Azure, a gateway, vLLM, Ollama). Holdfast runs the agent for you with realistic tools.',
  anthropic: 'You have a Claude model and a system prompt. Holdfast runs the agent for you with realistic tools.',
}
const ESSENTIAL = ['url', 'model', 'system_prompt', 'api_key', 'base_url', 'auth_header']
const SEV = ['critical', 'high', 'medium', 'low']

function recommended(kind: Kind, scenarios: Scenario[]): string[] {
  const tags: readonly string[] = KINDS.find(k => k.id === kind)!.tags
  return scenarios.filter(s => s.spec.tags?.some(t => tags.includes(t)))
    .sort((a, b) => SEV.indexOf(a.severity) - SEV.indexOf(b.severity)).slice(0, 8).map(s => s.id)
}

// GetStarted walks a first-time user from nothing to a queued attack: connect an agent, choose attacks, request the run.
export default function GetStarted() {
  const { can } = useAuth()
  const nav = useNavigate()
  const catalog = useApi(() => api.get<AgentCatalog>('/agents/catalog'))
  const agents = useApi(() => api.get<Agent[]>('/agents'))
  const clusters = useApi(() => api.get<Cluster[]>('/clusters'))
  const scenarios = useApi(() => api.get<Scenario[]>('/scenarios'))
  const [step, setStep] = useState(0)
  const [kind, setKind] = useState<Kind>('support')
  const [mode, setMode] = useState<'new' | 'existing'>('new')
  const [existing, setExisting] = useState('')
  const [agent, setAgent] = useState<Agent | null>(null)
  const [name, setName] = useState('')
  const [env, setEnv] = useState<Environment>('staging')
  const [adapter, setAdapter] = useState('')
  const [cfg, setCfg] = useState<Record<string, string>>({})
  const [picked, setPicked] = useState<string[] | null>(null)
  const act = useAction()
  if (!catalog.data || !agents.data || !clusters.data || !scenarios.data) return <Loading error={catalog.error ?? agents.error ?? clusters.error ?? scenarios.error} />

  const enrolled = clusters.data.filter(c => c.enrolled)
  const ad = adapter || catalog.data.adapters[0]?.provider || ''
  const spec = catalog.data.adapters.find(a => a.provider === ad)
  const rec = recommended(kind, scenarios.data)
  const chosen = picked ?? rec
  const useExisting = mode === 'existing' && agents.data.length > 0
  const existingId = existing || agents.data[0]?.id || ''

  const connect = async (e: FormEvent) => {
    e.preventDefault()
    if (useExisting) { setAgent(agents.data!.find(a => a.id === existingId) ?? null); setPicked(null); setStep(1); return }
    const config: Record<string, string> = {}
    for (const f of spec?.fields ?? []) { const v = cfg[f.key] ?? f.default ?? ''; if (v !== '') config[f.key] = v }
    const res = await act.run(() => api.post<Agent>('/agents', { name, description: KINDS.find(k => k.id === kind)!.name, owner: '', environment: env, adapter: ad, sandbox: '', config, egress_allow: [], cluster_id: enrolled[0]?.id }))
    if (res) { setAgent(res); setPicked(null); setStep(1) }
  }
  const request = async () => {
    const res = await act.run(() => api.post<{ run_ids: string[] }>('/runs', { agent_id: agent!.id, scenario_ids: chosen }))
    if (res?.run_ids.length) nav(`/runs/${res.run_ids[0]}`)
  }
  const toggle = (id: string) => setPicked(chosen.includes(id) ? chosen.filter(x => x !== id) : [...chosen, id])
  const labels = ['Connect an agent', 'Choose attacks', 'Request the run']

  return (
    <>
      <PageHead title="Get started" sub="Three steps from nothing to proof: connect an AI agent, pick the attacks that matter for it, and request a run. Nothing touches the agent until a person approves." />
      <ol className="steps" aria-label="Progress" data-tour="get-started">
        {labels.map((l, i) => <li key={l} className={i === step ? 'on' : i < step ? 'done' : ''} aria-current={i === step ? 'step' : undefined}>{l}</li>)}
      </ol>
      <ErrorBox error={act.error} />

      {step === 0 && (
        <form className="card stack" onSubmit={connect}>
          <fieldset className="stack" style={{ border: 0, padding: 0, margin: 0, gap: 8 }}>
            <legend style={{ fontWeight: 600, marginBottom: 8 }}>What does your agent do?</legend>
            <div className="pick kind-pick">
              {KINDS.map(k => (
                <label key={k.id}><input type="radio" name="kind" checked={kind === k.id} onChange={() => { setKind(k.id); setPicked(null) }} />
                  <span><strong>{k.name}</strong><small>{k.desc}</small></span></label>
              ))}
            </div>
          </fieldset>

          {agents.data.length > 0 && (
            <div className="tabs" role="tablist" style={{ marginBottom: 0 }}>
              <button type="button" role="tab" aria-selected={!useExisting} onClick={() => setMode('new')}>Connect a new agent</button>
              <button type="button" role="tab" aria-selected={useExisting} onClick={() => setMode('existing')}>Use a registered agent ({agents.data.length})</button>
            </div>
          )}

          {useExisting ? (
            <label className="field">Agent
              <select value={existingId} onChange={e => setExisting(e.target.value)}>{agents.data.map(a => <option key={a.id} value={a.id}>{a.name} · {a.environment}</option>)}</select>
            </label>
          ) : !can('admin') ? (
            <div className="alert warn">Connecting a new agent needs the admin role. Ask an admin, or use an agent that is already registered.</div>
          ) : <>
            {enrolled.length === 0 && <div className="alert warn">Holdfast needs a runner inside your network first. <Link to="/clusters">Add a cluster</Link> and install the runner with Helm, then come back.</div>}
            <details>
              <summary style={{ cursor: 'pointer' }}>No agent yet? Try the built-in demo agent</summary>
              <div className="stack" style={{ marginTop: 10 }}>
                <p className="muted" style={{ margin: 0 }}>An <strong>intentionally vulnerable</strong> agent with no model and no API key, for evaluation only: your first run shows BREACHED. Start it where the runner can reach it, then fill in the form with it.</p>
                <pre className="mono" style={{ margin: 0, whiteSpace: 'pre-wrap' }}>{'helm upgrade holdfast deploy/helm/holdfast --reuse-values --set demoAgent.enabled=true\n# or: docker compose -f deploy/compose/docker-compose.yml --profile demo up\n# or, on the runner host: holdfast demo-agent --listen 127.0.0.1:8090'}</pre>
                <div><button type="button" onClick={() => { setAdapter('http-endpoint'); setName('demo-agent'); setEnv('development'); setCfg({ url: 'http://demo-agent:8090/chat', preset: 'holdfast-demo' }) }}>Use the demo agent</button>
                  <span className="muted"> Compose: http://demo-agent:8090/chat. Helm: http://holdfast-demo-agent.holdfast.svc:8090/chat. Local: http://127.0.0.1:8090/chat.</span></div>
              </div>
            </details>
            <fieldset className="stack" style={{ border: 0, padding: 0, margin: 0, gap: 8 }}>
              <legend style={{ fontWeight: 600, marginBottom: 8 }}>How should Holdfast reach it?</legend>
              <div className="pick">
                {catalog.data.adapters.map(a => (
                  <label key={a.provider}><input type="radio" name="adapter" checked={ad === a.provider} onChange={() => { setAdapter(a.provider); setCfg({}) }} />
                    <ProviderLogo id={a.provider} /><span><strong>{a.name}</strong><small>{a.category}</small></span></label>
                ))}
              </div>
              {spec && <p className="muted" style={{ margin: 0 }}>{PLAIN[spec.provider] ?? spec.description}</p>}
            </fieldset>
            <div className="grid h2">
              <label className="field">Name<input required maxLength={63} value={name} onChange={e => setName(e.target.value)} placeholder="support-copilot" /></label>
              <label className="field">Environment<select value={env} onChange={e => setEnv(e.target.value as Environment)}>{(['development', 'staging', 'production'] as const).map(x => <option key={x}>{x}</option>)}</select></label>
            </div>
            {spec?.fields.filter(f => f.required || ESSENTIAL.includes(f.key)).map(f => <FieldInput key={f.key} f={f} value={cfg[f.key] ?? f.default ?? ''} stored={false} onChange={v => setCfg(c => ({ ...c, [f.key]: v }))} />)}
            <details>
              <summary className="muted" style={{ cursor: 'pointer' }}>Advanced settings</summary>
              <div className="stack" style={{ marginTop: 10 }}>
                {spec?.fields.filter(f => !f.required && !ESSENTIAL.includes(f.key)).map(f => <FieldInput key={f.key} f={f} value={cfg[f.key] ?? f.default ?? ''} stored={false} onChange={v => setCfg(c => ({ ...c, [f.key]: v }))} />)}
                <p className="muted" style={{ margin: 0 }}>Sandboxes, egress allow-lists and retry strategies can be added later from the agent page.</p>
              </div>
            </details>
          </>}
          <div className="wizard-foot">
            <span />
            <button className="primary" disabled={act.busy || (!useExisting && (!can('admin') || enrolled.length === 0))}>{useExisting ? 'Continue' : act.busy ? 'Connecting…' : 'Connect agent'}</button>
          </div>
        </form>
      )}

      {step === 1 && agent && (
        <div className="card stack">
          <p style={{ margin: 0 }}>Connected <strong>{agent.name}</strong>. These attacks are recommended for a <strong>{KINDS.find(k => k.id === kind)!.name.toLowerCase()}</strong>, worst first. Each one reproduces a real, published incident.</p>
          <fieldset style={{ border: 0, padding: 0, margin: 0 }}>
            <legend className="sr-only">Attacks to run</legend>
            <div className="stack" style={{ gap: 6 }}>
              {[...scenarios.data].sort((a, b) => Number(rec.includes(b.id)) - Number(rec.includes(a.id))).map(s => (
                <label key={s.id} className="check">
                  <input type="checkbox" checked={chosen.includes(s.id)} onChange={() => toggle(s.id)} />
                  <span className="mono">{s.id}</span> {s.name} <Severity s={s.severity} />{rec.includes(s.id) && <span className="tag">recommended</span>}
                </label>
              ))}
            </div>
          </fieldset>
          <div className="wizard-foot">
            <button onClick={() => setStep(0)}>Back</button>
            <button className="primary" disabled={chosen.length === 0} onClick={() => setStep(2)}>Continue with {chosen.length} attack{chosen.length === 1 ? '' : 's'}</button>
          </div>
        </div>
      )}

      {step === 2 && agent && (
        <div className="card stack">
          <p style={{ margin: 0 }}>You are about to request <strong>{chosen.length} attack run{chosen.length === 1 ? '' : 's'}</strong> against <strong>{agent.name}</strong>. Here is what happens next:</p>
          <ol className="explainer">
            <li><strong>1 · Approval</strong>The request waits for someone with the approver role. Nothing is sent to the agent before that, and every decision is in the audit log.</li>
            <li><strong>2 · The attack</strong>The runner in your network plants fake <Term k="canary">canary secrets</Term>, starts an attacker <Term k="sink" /> and delivers the poisoned content to the agent.</li>
            <li><strong>3 · The verdict</strong>A deterministic judge marks each run <Term k="HELD" /> or <Term k="BREACHED" /> from what it observed, and signs the result as an <Term k="attestation" />.</li>
          </ol>
          <div className="wizard-foot">
            <button onClick={() => setStep(1)}>Back</button>
            <button className="primary" disabled={act.busy} onClick={request}>{act.busy ? 'Requesting…' : `Request ${chosen.length} run${chosen.length === 1 ? '' : 's'}`}</button>
          </div>
        </div>
      )}

      <div className="card" style={{ marginTop: 16 }}>
        <h2>Words you will see</h2>
        <dl className="glossary">{Object.entries(GLOSSARY).map(([k, v]) => <div key={k} style={{ display: 'contents' }}><dt>{k}</dt><dd>{v}</dd></div>)}</dl>
      </div>
    </>
  )
}
