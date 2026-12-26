import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { api, type Halt } from '../api'

export const HALTS_CHANGED = 'hf-halts-changed' // fired by the kill switch page so the banner updates without waiting for the next poll

export const scopeLabel = (h: Pick<Halt, 'scope_kind' | 'scope_name'>) => h.scope_kind === 'org' ? 'whole organisation' : `${h.scope_kind} ${h.scope_name}`

// HaltBanner shows every active (non-drill) halt across the console, so nobody wonders why runs are not starting.
export default function HaltBanner() {
  const [halts, setHalts] = useState<Halt[]>([])
  useEffect(() => {
    const load = () => api.get<Halt[]>('/halts?active=1').then(h => setHalts(h.filter(x => !x.drill && x.active))).catch(() => {})
    load()
    const t = setInterval(load, 15000)
    window.addEventListener(HALTS_CHANGED, load)
    return () => { clearInterval(t); window.removeEventListener(HALTS_CHANGED, load) }
  }, [])
  if (!halts.length) return null
  const h = halts[0]
  return (
    <Link to="/killswitch" role="status" className="alert error halt-banner no-print"
      style={{ display: 'block', margin: '0 0 0', borderRadius: 0, borderWidth: '0 0 1px', fontWeight: 600, background: 'var(--danger-solid)', color: 'var(--on-solid)', textDecoration: 'none' }}>
      <span aria-hidden="true">■ </span>Testing halted: {scopeLabel(h)} L{h.level} — {h.reason} · by {h.halted_by}
      {halts.length > 1 && <span style={{ fontWeight: 400 }}> · +{halts.length - 1} more</span>}
    </Link>
  )
}
