import { useMemo, useState, type CSSProperties, type PointerEvent } from 'react'
import { Link } from 'react-router-dom'
import type { AttackPath, Leg } from '../api'
import { ProviderLogo, VerdictBadge } from '../ui'

type Filter = 'all' | 'complete' | 'exposed'
const legInfo: { key: Leg; label: string }[] = [
  { key: 'untrusted_input', label: 'Untrusted input' },
  { key: 'private_data', label: 'Private data' },
  { key: 'exfiltration', label: 'Exfiltration' },
]

/** A lightweight, keyboard accessible 3D view of live inventory, without a WebGL dependency. */
export default function AttackSurface({ paths }: { paths: AttackPath[] }) {
  const [filter, setFilter] = useState<Filter>('all')
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [tilt, setTilt] = useState({ x: 0, y: 0 })
  const visible = useMemo(() => paths.filter(p => filter === 'all' || (filter === 'complete' ? p.complete : !p.complete)), [paths, filter])
  const selected = visible.find(p => p.target_id === selectedId) ?? visible[0]

  const move = (event: PointerEvent<HTMLDivElement>) => {
    if (event.pointerType === 'touch') return
    const rect = event.currentTarget.getBoundingClientRect()
    setTilt({
      x: Math.max(-5, Math.min(5, (event.clientY - rect.top - rect.height / 2) / 22)),
      y: Math.max(-7, Math.min(7, (rect.width / 2 - (event.clientX - rect.left)) / 24)),
    })
  }

  return (
    <section className="surface-card" aria-labelledby="surface-title">
      <div className="surface-heading">
        <div>
          <div className="section-kicker"><span className="live-dot" /> Exposure map</div>
          <h2 id="surface-title">Your agent attack surface</h2>
          <p>Explore discovered paths across input, data access and egress.</p>
        </div>
        <div className="surface-filters" role="group" aria-label="Filter attack paths">
          {([['all', 'All'], ['complete', 'Complete'], ['exposed', 'Partial']] as const).map(([key, label]) => (
            <button key={key} className={filter === key ? 'selected' : ''} onClick={() => { setFilter(key); setSelectedId(null) }} aria-pressed={filter === key}>{label}</button>
          ))}
        </div>
      </div>

      {paths.length === 0 ? (
        <div className="surface-empty"><div className="surface-empty-icon">◎</div><strong>No discovered paths yet</strong><span>Connect an integration to map agent access and exposure.</span><Link to="/integrations">Set up an integration <span aria-hidden="true">→</span></Link></div>
      ) : (
        <div className="surface-content">
          <div className="surface-stage" onPointerMove={move} onPointerLeave={() => setTilt({ x: 0, y: 0 })}>
            <div className="surface-grid" aria-hidden="true" />
            <div className="surface-orbit orbit-one" aria-hidden="true" />
            <div className="surface-orbit orbit-two" aria-hidden="true" />
            <div className="surface-world" style={{ '--tilt-x': `${tilt.x}deg`, '--tilt-y': `${tilt.y}deg` } as CSSProperties}>
              <svg className="surface-links" viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true">
                {visible.slice(0, 8).map((path, index) => {
                  const angle = (index / Math.max(visible.length, 5)) * Math.PI * 2 - Math.PI / 2
                  const radius = visible.length > 4 ? 37 : 33
                  return <line key={path.target_id} x1="50" y1="50" x2={50 + Math.cos(angle) * radius} y2={50 + Math.sin(angle) * radius} className={path.complete ? 'risk-link' : 'safe-link'} />
                })}
              </svg>
              <div className="surface-core" aria-hidden="true"><span>HF</span><i /></div>
              <div className="surface-core-label">HOLDFast<br /><small>CONTROL PLANE</small></div>
              {visible.slice(0, 8).map((path, index) => {
                const angle = (index / Math.max(visible.length, 5)) * Math.PI * 2 - Math.PI / 2
                const radius = visible.length > 4 ? 37 : 33
                const x = 50 + Math.cos(angle) * radius
                const y = 50 + Math.sin(angle) * radius
                return (
                  <button key={path.target_id} className={`surface-node${path.complete ? ' at-risk' : ''}${selected?.target_id === path.target_id ? ' active' : ''}`}
                    style={{ left: `${x}%`, top: `${y}%`, '--node-index': index } as CSSProperties}
                    onClick={() => setSelectedId(path.target_id)} aria-pressed={selected?.target_id === path.target_id} aria-label={`${path.name}, ${path.complete ? 'complete attack path' : 'partial attack path'}`}>
                    <span className="surface-node-orbit" /><span className="surface-node-dot"><ProviderLogo id={path.provider} /></span><span className="surface-node-name">{path.name}</span>
                  </button>
                )
              })}
              <div className="surface-layers" aria-hidden="true"><span>INVENTORY</span><span>TRUST BOUNDARY</span><span>EGRESS</span></div>
            </div>
            <div className="surface-legend"><span><i className="safe" /> Partial path</span><span><i className="risk" /> Complete path</span></div>
          </div>

          <aside className="surface-detail" aria-live="polite">
            <div className="surface-detail-head"><span className="eyebrow-small">SELECTED AGENT</span><span className={`path-state${selected?.complete ? ' risk' : ''}`}><i />{selected?.complete ? 'Complete path' : 'Partial path'}</span></div>
            {selected ? <>
              <div className="surface-agent"><ProviderLogo id={selected.provider} size="lg" /><div><strong>{selected.name}</strong><span>{selected.kind} · {selected.integration}</span></div></div>
              <div className="surface-legs">
                {legInfo.map(leg => {
                  const evidence = selected.legs[leg.key] ?? []
                  return <div key={leg.key} className={`surface-leg${evidence.length ? ' found' : ''}`}><span className="surface-leg-index">{String(legInfo.indexOf(leg) + 1).padStart(2, '0')}</span><div><strong>{leg.label}</strong><span>{evidence.length ? evidence[0] : 'No exposure found'}</span></div><i aria-label={evidence.length ? 'Found' : 'Not found'}>{evidence.length ? '✓' : '–'}</i></div>
                })}
              </div>
              <div className="surface-detail-foot">{selected.verdict && <span>Last verdict <VerdictBadge v={selected.verdict} /></span>}{selected.agent_id ? <Link to={`/agents/${selected.agent_id}`}>Inspect agent <span aria-hidden="true">→</span></Link> : <Link to="/agents">Register for live testing <span aria-hidden="true">→</span></Link>}</div>
            </> : <div className="muted">No agents match this filter.</div>}
          </aside>
        </div>
      )}
      {paths.length > 8 && <div className="surface-footnote">Showing {Math.min(visible.length, 8)} of {visible.length} paths · <Link to="/attack-paths">Open full attack path inventory →</Link></div>}
    </section>
  )
}
