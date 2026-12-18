import { useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { api, type AttackPath, type Leg } from '../api'
import { Empty, Loading, PageHead, ProviderLogo, VerdictBadge, useApi } from '../ui'

const LEGS: { key: Leg; title: string; hint: string }[] = [
  { key: 'untrusted_input', title: 'Untrusted input', hint: 'reads web pages, email, tickets or files an attacker can write' },
  { key: 'private_data', title: 'Private data', hint: 'can read secrets, databases or internal documents' },
  { key: 'exfiltration', title: 'Exfiltration channel', hint: 'can send data out: HTTP, email, rendered images' },
]

// AttackPaths ranks discovered agents by how many legs of the "lethal trifecta" they have; all three means one prompt injection away from a leak.
export default function AttackPaths() {
  const { data, error, reload } = useApi(() => api.get<AttackPath[]>('/attack-paths'))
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
    await reload()
    setRefreshing(false)
  }

  return (
    <>
      <PageHead title="Attack paths" sub="Built from discovered inventory: every agent that combines untrusted input, private data and a way out. Complete paths are ranked first; prove each one with a live attack.">
        <button onClick={refresh} disabled={refreshing} aria-label="Refresh attack path inventory">{refreshing ? 'Refreshing…' : 'Refresh'}</button>
        <button onClick={exportShown} disabled={shown.length === 0} title="Export the currently filtered paths">Export CSV ({shown.length})</button>
      </PageHead>
      <div className="card hero-card" style={{ marginBottom: 18 }} data-tour="attack-paths">
        <div className="grid k4" style={{ gridTemplateColumns: 'auto repeat(3, minmax(0, 1fr))', alignItems: 'center' }}>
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

      <div className="tabs" role="tablist">
        <button role="tab" aria-selected={!only} onClick={() => setOnly(false)}>All ({data.length})</button>
        <button role="tab" aria-selected={only} onClick={() => setOnly(true)}>Complete ({complete})</button>
      </div>

      <div className="filters" style={{ alignItems: 'center' }}>
        <input type="search" value={query} onChange={event => setQuery(event.target.value)} placeholder="Search agents, integrations or evidence" aria-label="Search attack paths" />
        <span className="muted" aria-live="polite">Showing {shown.length} of {data.length}</span>
      </div>

      {shown.length === 0 ? <Empty>{data.length === 0 ? <>No attack paths. <Link to="/integrations">Connect an integration</Link> so Holdfast can inventory your agents, their tools and data access.</> : <>No paths match these filters. <button className="linkish" onClick={() => { setQuery(''); setOnly(false) }}>Clear filters</button></>}</Empty> : (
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
                  ? <Link className="btn primary" to={`/agents/${p.agent_id}`}>Prove it</Link>
                  : <Link className="btn" to="/agents" title="Register this agent to attack it live">Register to test</Link>}
              </div>
            </div>
          ))}
        </div>
      )}
    </>
  )
}
