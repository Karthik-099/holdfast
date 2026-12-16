import { useState } from 'react'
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
  const { data, error } = useApi(() => api.get<AttackPath[]>('/attack-paths'))
  const [only, setOnly] = useState(false)
  if (!data) return <Loading error={error} />
  const shown = only ? data.filter(p => p.complete) : data
  const complete = data.filter(p => p.complete).length

  return (
    <>
      <PageHead title="Attack paths" sub="Built from discovered inventory: every agent that combines untrusted input, private data and a way out. Complete paths are ranked first; prove each one with a live attack." />
      <div className="card hero-card" style={{ marginBottom: 18 }}>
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

      {shown.length === 0 ? <Empty>No attack paths. Connect an integration so Holdfast can inventory your agents, their tools and data access.</Empty> : (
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
