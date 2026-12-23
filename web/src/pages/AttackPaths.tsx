import { useMemo, useRef, useState } from 'react'
import { Link, NavLink } from 'react-router-dom'
import { api, downloadText, type AgentExposure, type AttackPath, type Leg, type PathSummary, type PathVerdict } from '../api'
import { useAuth } from '../auth'
import { Empty, ErrorBox, Loading, PageHead, ProviderLogo, VerdictBadge, ago, useAction, useApi } from '../ui'
import ProvenPathChain from '../components/ProvenPath'
import PathFixes from './PathFixes'
import './feature.css'

const LEGS: { key: Leg; title: string; hint: string }[] = [
  { key: 'untrusted_input', title: 'Untrusted input', hint: 'reads web pages, email, tickets or files an attacker can write' },
  { key: 'private_data', title: 'Private data', hint: 'can read secrets, databases or internal documents' },
  { key: 'exfiltration', title: 'Exfiltration channel', hint: 'can send data out: HTTP, email, rendered images' },
]

const VERDICT: Record<PathVerdict, { label: string; cls: string; help: string }> = {
  EXPLOITABLE: { label: 'Exploitable', cls: 'BREACHED', help: 'The AI entry step is proven by a signed run and every other step is proven or confirmed by the cloud.' },
  POTENTIALLY_EXPLOITABLE: { label: 'Potentially exploitable', cls: 'INCONCLUSIVE', help: 'At least one step is only possible: the permission is in a discovered policy but nothing has checked or proven it yet.' },
  NOT_EXPLOITABLE: { label: 'Not exploitable', cls: 'HELD', help: 'A step is blocked: a run held, or the cloud said the permission is denied.' },
}

export function PathVerdictBadge({ v }: { v: PathVerdict }) {
  const x = VERDICT[v]
  return <span className={`badge dot ${x.cls}`} title={x.help}>{x.label}</span>
}

// AttackPaths: prompt-to-crown-jewel paths (default tab) and the inventory-only lethal-trifecta view.
export default function AttackPaths({ tab = 'paths' }: { tab?: 'paths' | 'fixes' | 'trifecta' }) {
  return (
    <>
      <PageHead title="Attack paths" sub="From where your AI agents are attacked to what an attacker reaches: every step named, checked and, where Holdfast attacked it, proven." />
      <nav className="tabs fp-xp-tabs" aria-label="Attack path views">
        <NavLink to="/attack-paths" end>Attack paths</NavLink>
        <NavLink to="/attack-paths/fixes">Fixes</NavLink>
        <NavLink to="/attack-paths/trifecta">Agent trifecta</NavLink>
      </nav>
      {tab === 'paths' ? <PathList /> : tab === 'fixes' ? <PathFixes /> : <Trifecta />}
    </>
  )
}

function PathList() {
  const [verdict, setVerdict] = useState('')
  const [agent, setAgent] = useState('')
  const all = useApi(() => api.get<PathSummary[]>('/paths'))
  const shown = useMemo(() => (all.data ?? []).filter(p => (!verdict || p.verdict === verdict) && (!agent || p.agent_name === agent)).sort((a, b) => b.score - a.score), [all.data, verdict, agent])
  if (!all.data) return <Loading error={all.error} />
  const agents = [...new Set(all.data.map(p => p.agent_name).filter(Boolean))].sort()
  const count = (v: PathVerdict) => all.data!.filter(p => p.verdict === v).length
  return (
    <>
      <div className="grid fp-xp-kpis" style={{ marginBottom: 16 }}>
        {(Object.keys(VERDICT) as PathVerdict[]).map(v => (
          <button key={v} className={`card fp-xp-kpi ${verdict === v ? 'on' : ''}`} aria-pressed={verdict === v} onClick={() => setVerdict(verdict === v ? '' : v)} title={VERDICT[v].help}>
            <span className="muted" style={{ fontSize: 12 }}>{VERDICT[v].label}</span>
            <strong style={{ fontSize: 30, color: `var(--${VERDICT[v].cls.toLowerCase()})` }}>{count(v)}</strong>
          </button>
        ))}
      </div>
      <div className="filters" style={{ alignItems: 'center' }}>
        <select value={verdict} onChange={e => setVerdict(e.target.value)} aria-label="Filter by verdict">
          <option value="">All verdicts</option>
          {(Object.keys(VERDICT) as PathVerdict[]).map(v => <option key={v} value={v}>{VERDICT[v].label}</option>)}
        </select>
        <select value={agent} onChange={e => setAgent(e.target.value)} aria-label="Filter by agent">
          <option value="">All agents</option>
          {agents.map(a => <option key={a} value={a}>{a}</option>)}
        </select>
        <span className="muted" aria-live="polite">Showing {shown.length} of {all.data.length}</span>
        <ImportPaths done={all.reload} />
      </div>
      {shown.length === 0 ? <Empty title={all.data.length ? 'No paths match these filters' : 'No attack paths yet'}>
        {all.data.length ? <button className="linkish" onClick={() => { setVerdict(''); setAgent('') }}>Clear filters</button>
          : <>Paths start where an agent is attacked. <Link to="/agents">Run a scenario against an agent</Link> and <Link to="/integrations">connect Kubernetes or a cloud</Link> so Holdfast can follow its identity to your data.</>}
      </Empty> : (
        <ol className="stack fp-xp-list" style={{ gap: 10 }} aria-label="Attack paths ranked by score">
          {shown.map(p => (
            <li key={p.id}>
              <Link to={`/attack-paths/${encodeURIComponent(p.id)}`} className="card fp-xp-row">
                <span className={`fp-xp-score ${VERDICT[p.verdict].cls}`} aria-label={`score ${p.score} of 100`}>{p.score}</span>
                <span className="stack" style={{ gap: 4, minWidth: 0 }}>
                  <span className="row" style={{ gap: 8 }}><PathVerdictBadge v={p.verdict} />{p.source !== 'holdfast' && <span className="badge" title="Imported from another tool and extended with Holdfast's AI steps">from {p.source}</span>}<span className="muted" style={{ fontSize: 12 }}>{p.agent_name}</span></span>
                  <strong className="fp-xp-route">{p.entry} <span aria-hidden="true">→</span><span className="sr-only">to</span> {p.target}</strong>
                  <span className="muted" style={{ fontSize: 12 }}>{p.steps} steps · {p.target_kind.replaceAll('_', ' ')} · {p.name}</span>
                </span>
              </Link>
            </li>
          ))}
        </ol>
      )}
    </>
  )
}

const MAX_IMPORT = 1 << 20

// ImportPaths uploads another tool's paths (schemas/external-path-v1.schema.json) for Holdfast to link and extend.
function ImportPaths({ done }: { done: () => void }) {
  const { can } = useAuth()
  const input = useRef<HTMLInputElement>(null)
  const act = useAction()
  const [msg, setMsg] = useState('')
  if (!can('operator')) return null
  const pick = (f: File | undefined) => act.run(async () => {
    setMsg('')
    if (!f) return
    if (f.size > MAX_IMPORT) throw new Error('The file is larger than 1 MiB.')
    let doc: unknown
    try { doc = JSON.parse(await f.text()) } catch { throw new Error('The file is not valid JSON.') }
    const r = await api.post<{ imported: number }>('/paths/import', doc)
    setMsg(`Imported ${r.imported} path${r.imported === 1 ? '' : 's'}.`)
    done()
  }).finally(() => { if (input.current) input.current.value = '' })
  return (
    <span className="row" style={{ marginLeft: 'auto', gap: 8 }}>
      <input ref={input} type="file" accept=".json,application/json" hidden onChange={e => pick(e.target.files?.[0])} aria-label="Attack paths file (external-path-v1 JSON)" />
      <button onClick={() => input.current?.click()} disabled={act.busy} title="Upload attack paths from another tool as external-path-v1 JSON (at most 1 MiB)">{act.busy ? 'Importing…' : 'Import paths'}</button>
      {msg && <span className="muted" role="status">{msg}</span>}
      <ErrorBox error={act.error} />
    </span>
  )
}

// Trifecta ranks discovered agents by how many legs of the "lethal trifecta" they have; all three means one prompt injection away from a leak.
function Trifecta() {
  const { data, error, reload } = useApi(() => api.get<AttackPath[]>('/attack-paths'))
  const exposure = useApi(() => api.get<AgentExposure[]>('/agent-exposure'))
  const proven = (exposure.data ?? []).filter(x => x.paths.length > 0)
  const [only, setOnly] = useState(false)
  const [query, setQuery] = useState('')
  const [refreshing, setRefreshing] = useState(false)
  const shown = useMemo(() => {
    const term = query.trim().toLocaleLowerCase()
    return (data ?? []).filter(p => (!only || p.complete) && (!term || [
      p.name, p.provider, p.kind, p.integration, p.target_id, p.agent_id ?? '', p.verdict ?? '',
      ...Object.values(p.legs).flatMap(evidence => evidence ?? []),
    ].some(value => value.toLocaleLowerCase().includes(term))))
  }, [data, only, query])
  if (!data) return <Loading error={error} />
  const complete = data.filter(p => p.complete).length
  const exportShown = () => {
    const columns = ['Agent', 'Provider', 'Kind', 'Integration', 'Target ID', 'Agent ID', 'Complete path', 'Verdict', 'Untrusted input evidence', 'Private data evidence', 'Exfiltration evidence']
    const cell = (value: unknown) => {
      const text = Array.isArray(value) ? value.join('; ') : String(value ?? '')
      const safe = /^[\s]*[=+\-@]/.test(text) ? `'${text}` : text
      return `"${safe.replaceAll('"', '""')}"`
    }
    const rows = shown.map(p => [p.name, p.provider, p.kind, p.integration, p.target_id, p.agent_id ?? '', p.complete ? 'yes' : 'no', p.verdict ?? '', ...(Object.keys(p.legs).length ? [p.legs.untrusted_input ?? [], p.legs.private_data ?? [], p.legs.exfiltration ?? []] : [[], [], []])])
    const csv = `\uFEFF${[columns, ...rows].map(row => row.map(cell).join(',')).join('\r\n')}`
    const url = URL.createObjectURL(new Blob([csv], { type: 'text/csv;charset=utf-8' }))
    const anchor = document.createElement('a')
    anchor.href = url
    anchor.download = `holdfast-attack-paths-${new Date().toISOString().slice(0, 10)}.csv`
    document.body.appendChild(anchor)
    anchor.click()
    anchor.remove()
    window.setTimeout(() => URL.revokeObjectURL(url), 0)
  }
  const refresh = async () => {
    setRefreshing(true)
    await Promise.all([reload(), exposure.reload()])
    setRefreshing(false)
  }

  return (
    <>
      <p className="sub" style={{ marginTop: 0 }}>Built from discovered inventory: every agent that combines untrusted input, private data and a way out. Complete paths are ranked first; prove each one with a live attack.</p>
      <div className="row" style={{ marginBottom: 14 }}>
        <button onClick={refresh} disabled={refreshing} aria-label="Refresh attack path inventory">{refreshing ? 'Refreshing…' : 'Refresh'}</button>
        <button onClick={exportShown} disabled={shown.length === 0} title="Export the currently filtered paths">Export CSV ({shown.length})</button>
        <button onClick={() => downloadText('/export/agent-paths', `holdfast-agent-paths-${new Date().toISOString().slice(0, 10)}.json`, 'application/json').catch(() => undefined)}
          disabled={proven.length === 0} title="Proven agent attack paths as holdfast.agent-path/v1 JSON, with run ids and attestation digests, for CTEM and graph tools">Export paths (JSON)</button>
      </div>
      <div className="card hero-card" style={{ marginBottom: 18 }} data-tour="attack-paths">
        <div className="grid k4 fp-ap-kpis">
          <div style={{ paddingRight: 24 }}>
            <div className="muted" style={{ fontSize: 12 }}>Complete attack paths</div>
            <div style={{ fontSize: 40, fontWeight: 800, letterSpacing: '-0.03em', color: complete ? 'var(--breached)' : 'var(--held)' }}>{complete}</div>
            <div className="muted" style={{ fontSize: 12 }}>of {data.length} agents with at least two legs</div>
          </div>
          {LEGS.map(l => (
            <div key={l.key} className={`leg on ${l.key}`}>
              <h4>{l.title}</h4>
              <div style={{ fontSize: 22, fontWeight: 750 }}>{data.filter(p => p.legs[l.key]?.length).length}</div>
              <div className="muted" style={{ fontSize: 12 }}>{l.hint}</div>
            </div>
          ))}
        </div>
      </div>

      {proven.length > 0 && (
        <section style={{ marginBottom: 22 }} aria-labelledby="proven-paths">
          <h2 id="proven-paths" style={{ marginBottom: 4 }}>Proven attack paths ({proven.reduce((n, x) => n + x.paths.length, 0)})</h2>
          <p className="sub" style={{ marginTop: 0 }}>Proven by a signed BREACHED run: the input the attack used, what left, the identity the agent runs as and what that identity can reach. Each step links to its evidence. The worst path per agent is shown.</p>
          <div className="stack" style={{ gap: 12 }}>
            {proven.map(x => {
              const p = x.paths[0]
              return (
                <div key={x.agent_id} className="card fp-proven stack" style={{ gap: 10 }}>
                  <div className="spread">
                    <div className="row"><span className="badge BREACHED dot">Proven</span><strong>{p.scenario}</strong><span className="muted">{p.severity} · {p.evidence_strength} evidence · {ago(p.finished_at)}</span></div>
                    <div className="row"><span title="Exposure score of this path, 0-100">score {p.score}</span><Link to={`/runs/${p.run_id}`}>Run evidence</Link>
                      {x.paths.length > 1 && <Link to={`/agents/${x.agent_id}`} title="All runs of this agent">+{x.paths.length - 1} more</Link>}</div>
                  </div>
                  <ProvenPathChain steps={p.steps} />
                </div>
              )
            })}
          </div>
          <h2 style={{ margin: '22px 0 4px' }}>Possible attack paths</h2>
          <p className="sub" style={{ marginTop: 0 }}>From inventory only: the lethal-trifecta legs each agent has. Not proven until a run breaches it.</p>
        </section>
      )}

      <div className="tabs" role="tablist">
        <button role="tab" aria-selected={!only} onClick={() => setOnly(false)}>All ({data.length})</button>
        <button role="tab" aria-selected={only} onClick={() => setOnly(true)}>Complete ({complete})</button>
      </div>

      <div className="filters" style={{ alignItems: 'center' }}>
        <input type="search" value={query} onChange={event => setQuery(event.target.value)} placeholder="Search agents, integrations or evidence" aria-label="Search attack paths" />
        <span className="muted" aria-live="polite">Showing {shown.length} of {data.length}</span>
      </div>

      {shown.length === 0 ? <Empty>{data.length === 0 ? <><h2>No attack paths yet</h2><Link to="/integrations">Connect an integration</Link> so Holdfast can inventory your agents, their tools and data access.</> : <>No paths match these filters. <button className="linkish" onClick={() => { setQuery(''); setOnly(false) }}>Clear filters</button></>}</Empty> : (
        <div className="stack" style={{ gap: 12 }}>
          {shown.map(p => (
            <div key={p.target_id} className={`card path ${p.complete ? 'complete' : ''}`}>
              <div className="stack" style={{ gap: 6 }}>
                <div className="row" style={{ flexWrap: 'nowrap' }}><ProviderLogo id={p.provider} /><strong>{p.name}</strong></div>
                <div className="muted" style={{ fontSize: 12 }}>{p.kind} · {p.integration}</div>
                <div className="row">{p.complete ? <span className="badge BREACHED dot">3 of 3 legs</span> : <span className="badge INCONCLUSIVE">{Object.values(p.legs).filter(v => v?.length).length} of 3 legs</span>}
                  {p.verdict && <VerdictBadge v={p.verdict} />}</div>
              </div>
              {LEGS.map(l => {
                const why = p.legs[l.key] ?? []
                return (
                  <div key={l.key} className={`leg ${l.key} ${why.length ? 'on' : ''}`}>
                    <h4>{l.title}</h4>
                    {why.length ? <ul>{why.slice(0, 4).map(w => <li key={w}>{w}</li>)}</ul> : <span className="muted">not found</span>}
                  </div>
                )
              })}
              <div style={{ alignSelf: 'center' }}>
                {p.agent_id
                  ? <Link className="btn" to={`/agents/${p.agent_id}`} title="Open the agent and attack it live">Prove it</Link>
                  : <Link className="btn" to="/agents" title="Register this agent to attack it live">Register to test</Link>}
              </div>
            </div>
          ))}
        </div>
      )}
    </>
  )
}
