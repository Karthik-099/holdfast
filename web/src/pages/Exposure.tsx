import { useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { api, type AgentExposure, type ExposureStatus } from '../api'
import { Empty, EnvBadge, Loading, PageHead, ago, useApi, useSort } from '../ui'
import './feature.css'

const STATUS: Record<ExposureStatus, { label: string; badge: string; hint: string }> = {
  EXPOSED: { label: 'Exposed', badge: 'BREACHED', hint: 'a signed run proved a breach in the last 30 days' },
  HELD: { label: 'Held', badge: 'HELD', hint: 'every tested scenario held, with standard or strong evidence' },
  NOT_ASSESSED: { label: 'Not assessed', badge: 'INCONCLUSIVE', hint: 'no runs, or only inconclusive or weak results: never counted as safe' },
}
const SCORE_HELP = 'Exposure score, 0-100, higher is worse: breach severity (critical 40, high 30, medium 20, low 10) + evidence strength of that breach (strong 20, standard 15, weak 5) + blast radius of what it leaked (critical 25, high 15, medium 8, low 3) + 15 when inventory shows a complete lethal-trifecta path. The breach terms come from the worst breached scenario, so a held or untested agent scores only the trifecta term.'

const csvCell = (value: unknown) => {
  const text = String(value ?? '')
  const safe = /^[\s]*[=+\-@]/.test(text) ? `'${text}` : text
  return `"${safe.replaceAll('"', '""')}"`
}

// Exposure gives each registered agent one verdict, the way exposure-management tools rate a CVE: exposed, held or not assessed.
export default function Exposure() {
  const { data, error } = useApi(() => api.get<AgentExposure[]>('/agent-exposure'))
  const [only, setOnly] = useState<ExposureStatus | null>(null)
  const [query, setQuery] = useState('')
  const filtered = useMemo(() => {
    const term = query.trim().toLocaleLowerCase()
    return (data ?? []).filter(x => (!only || x.status === only) && (!term || [x.name, x.environment, ...Object.keys(x.categories)].some(v => v.toLocaleLowerCase().includes(term))))
  }, [data, only, query])
  const { sorted, Th } = useSort(filtered, {
    name: x => x.name, status: x => ['EXPOSED', 'NOT_ASSESSED', 'HELD'].indexOf(x.status), score: x => x.score,
    scenarios: x => x.scenarios, paths: x => x.paths.length, last: x => x.last_run,
  }, '-score')
  if (!data) return <Loading error={error} />
  const count = (s: ExposureStatus) => data.filter(x => x.status === s).length
  const exportShown = () => {
    const columns = ['Agent', 'Environment', 'Status', 'Score', 'Score parts', 'Scenarios tested', 'Breached', 'Held', 'Not assessed', 'Proven paths', 'Complete trifecta', 'Last run']
    const total = (x: AgentExposure, k: 'breached' | 'held' | 'not_assessed') => Object.values(x.categories).reduce((n, c) => n + c[k], 0)
    const rows = sorted.map(x => [x.name, x.environment, STATUS[x.status].label, x.score, x.score_parts.map(p => `${p.factor} ${p.points}`).join('; '), x.scenarios,
      total(x, 'breached'), total(x, 'held'), total(x, 'not_assessed'), x.paths.length, x.complete_path ? 'yes' : 'no', x.last_run ?? ''])
    const csv = `\uFEFF${[columns, ...rows].map(row => row.map(csvCell).join(',')).join('\r\n')}`
    const url = URL.createObjectURL(new Blob([csv], { type: 'text/csv;charset=utf-8' }))
    const anchor = document.createElement('a')
    anchor.href = url
    anchor.download = `holdfast-agent-exposure-${new Date().toISOString().slice(0, 10)}.csv`
    document.body.appendChild(anchor)
    anchor.click()
    anchor.remove()
    window.setTimeout(() => URL.revokeObjectURL(url), 0)
  }

  return (
    <>
      <PageHead title="Agent exposure" sub="One verdict per agent from its latest run of each scenario in the last 30 days. Exposed is proven by a signed run; anything Holdfast could not prove is not assessed, never safe.">
        <button onClick={exportShown} disabled={sorted.length === 0} title="Export the currently filtered agents">Export CSV ({sorted.length})</button>
      </PageHead>
      <div className="grid k4" style={{ marginBottom: 18 }}>
        {(['EXPOSED', 'HELD', 'NOT_ASSESSED'] as const).map(s => (
          <div key={s} className="kpi card" title={STATUS[s].hint}>
            <div className="label">{STATUS[s].label}</div>
            <div className="value" style={{ color: `var(--${STATUS[s].badge.toLowerCase()})` }}>{count(s)}</div>
            <div className="hint">{STATUS[s].hint}</div>
          </div>
        ))}
        <div className="kpi card"><div className="label">Total agents</div><div className="value">{data.length}</div><div className="hint">registered in this org</div></div>
      </div>

      <div className="tabs" role="tablist" aria-label="Filter by exposure status">
        <button role="tab" aria-selected={!only} onClick={() => setOnly(null)}>All ({data.length})</button>
        {(['EXPOSED', 'HELD', 'NOT_ASSESSED'] as const).map(s => <button key={s} role="tab" aria-selected={only === s} onClick={() => setOnly(s)}>{STATUS[s].label} ({count(s)})</button>)}
      </div>
      <div className="filters" style={{ alignItems: 'center' }}>
        <input type="search" value={query} onChange={e => setQuery(e.target.value)} placeholder="Search agents, environments or input types" aria-label="Search agent exposure" />
        <span className="muted" aria-live="polite">Showing {sorted.length} of {data.length}</span>
      </div>

      {sorted.length === 0 ? <Empty>{data.length === 0 ? <><h2>No agents yet</h2><Link to="/agents">Register an agent</Link> and attack it to get its first exposure verdict.</> : <>No agents match these filters. <button className="linkish" onClick={() => { setQuery(''); setOnly(null) }}>Clear filters</button></>}</Empty> : (
        <div className="card fp-scroll" style={{ padding: 0 }}>
          <table>
            <thead><tr>
              <Th k="name">Agent</Th><Th k="status">Status</Th><Th k="score"><span title={SCORE_HELP}>Score</span></Th><Th k="scenarios">Scenarios</Th>
              <th>By input type</th><Th k="paths">Proven paths</Th><Th k="last">Last run</Th>
            </tr></thead>
            <tbody>{sorted.map(x => (
              <tr key={x.agent_id}>
                <td><Link to={`/agents/${x.agent_id}`}><strong>{x.name}</strong></Link> <EnvBadge env={x.environment} /></td>
                <td><span className={`badge ${STATUS[x.status].badge}`} title={STATUS[x.status].hint}>{STATUS[x.status].label}</span></td>
                <td className="num" title={x.score_parts.map(p => `${p.detail}: +${p.points}`).join('\n') || 'no breach and no complete trifecta path'}><strong>{x.score}</strong></td>
                <td className="num">{x.scenarios}</td>
                <td>{Object.entries(x.categories).map(([k, c]) => (
                  <div key={k} className="fp-nowrap" style={{ fontSize: 12.5 }}><span className="muted">{k}</span> {c.breached > 0 && <span className="badge BREACHED">{c.breached} breached</span>} {c.held > 0 && <span className="badge HELD">{c.held} held</span>} {c.not_assessed > 0 && <span className="badge INCONCLUSIVE">{c.not_assessed} not assessed</span>}</div>
                ))}{x.scenarios === 0 && <span className="muted">not tested</span>}</td>
                <td>{x.paths.length ? <Link to="/attack-paths">{x.paths.length} proven</Link> : x.complete_path ? <span className="muted">possible (3 of 3 legs)</span> : <span className="muted">—</span>}</td>
                <td className="muted fp-nowrap">{x.last_run ? ago(x.last_run) : 'never'}</td>
              </tr>
            ))}</tbody>
          </table>
        </div>
      )}
      <p className="hint" style={{ marginTop: 10 }}>{SCORE_HELP}</p>
    </>
  )
}
