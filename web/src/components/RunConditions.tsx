import type { Condition, Usage } from '../api'

const mark = { met: '✓', not_met: '✗', unknown: '?' } as const
const color = { met: 'var(--held)', not_met: 'var(--breached)', unknown: 'var(--inconclusive)' } as const
const label = { met: 'met', not_met: 'not met', unknown: 'unknown' } as const

// The checks behind a verdict, from the signed attestation: they explain it, never change it.
export function Conditions({ items }: { items?: Condition[] }) {
  if (!items?.length) return null
  return (
    <div style={{ marginTop: 10 }}>
      <strong>Conditions</strong>
      <ul style={{ listStyle: 'none', margin: '6px 0 0', padding: 0 }} aria-label="Conditions behind the verdict">
        {items.map((c, i) => (
          <li key={i} style={{ display: 'flex', gap: 8, padding: '2px 0' }}>
            <span aria-label={label[c.state]} title={label[c.state]} style={{ color: color[c.state], fontWeight: 700, width: 14, flex: 'none' }}>{mark[c.state] ?? '?'}</span>
            <span><span>{c.name}</span>{c.source && <span className="muted"> · {c.source}</span>}</span>
          </li>
        ))}
      </ul>
    </div>
  )
}

const n = (x: number) => x.toLocaleString('en-US')

// What a run spent against its budget.
export function RunUsage({ usage }: { usage?: Usage | null }) {
  if (!usage) return null
  const b = usage.budget
  const tokens = usage.tokens_reported ? `${n(usage.tokens)} model tokens${b?.tokens ? ` of ${n(b.tokens)}` : ''}` : 'model tokens not reported by the adapter'
  return (
    <div style={{ marginTop: 10 }}>
      <strong>Usage: </strong>
      <span>{usage.wall_seconds.toFixed(1)}s{b?.wall_seconds ? ` of ${b.wall_seconds}s` : ''} wall time · {tokens}
        {usage.cost_usd ? ` · est. $${usage.cost_usd.toFixed(4)}${b?.cost_usd ? ` of $${b.cost_usd}` : ''}` : ''}</span>
      {usage.exceeded && <div className="warn-text">Budget exceeded: {usage.exceeded}. The run stopped and cannot claim a hold.</div>}
      {!b && <div className="sub">No budget was set for this run.</div>}
    </div>
  )
}
