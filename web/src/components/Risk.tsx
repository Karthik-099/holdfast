import { useState } from 'react'
import { Link } from 'react-router-dom'
import { api } from '../api'
import { useAuth } from '../auth'
import type { AgentRisk } from '../fixloop'
import { ErrorBox, Loading, useAction, useApi } from '../ui'

export function RiskBadge({ r }: { r?: Pick<AgentRisk, 'score' | 'level'> | null }) {
  if (!r) return <span className="muted">—</span>
  return <span className={`badge ${r.level}`} title={`Risk ${r.score}/100 (${r.level})`}>{r.score}</span>
}

// Sparkline draws the daily risk scores (0-100) as an inline SVG line.
export function Sparkline({ points, width = 120, height = 28 }: { points: { day: string; score: number }[]; width?: number; height?: number }) {
  if (points.length < 2) return <span className="muted" style={{ fontSize: 12 }}>no trend yet</span>
  const step = width / (points.length - 1)
  const d = points.map((p, i) => `${i ? 'L' : 'M'}${(i * step).toFixed(1)},${(height - (p.score / 100) * height).toFixed(1)}`).join(' ')
  const first = points[0].score, last = points[points.length - 1].score
  return (
    <svg width={width} height={height} role="img" aria-label={`Risk trend from ${first} to ${last} over ${points.length} days`}>
      <path d={d} fill="none" stroke={last > first ? 'var(--breached)' : 'var(--held)'} strokeWidth={1.6} />
    </svg>
  )
}

const TAGS = ['pii', 'phi', 'pci', 'secrets', 'financial', 'source-code']

// AgentRiskCard: the agent's score, how it is made up, its 30-day trend, and (admins) the exposure profile.
export function AgentRiskCard({ agentId }: { agentId: string }) {
  const { can } = useAuth()
  const risk = useApi(() => api.get<AgentRisk>(`/agents/${agentId}/risk`), [agentId])
  const [edit, setEdit] = useState(false)
  const act = useAction()
  if (!risk.data) return <div className="card"><h2>Risk</h2><Loading error={risk.error} /></div>
  const r = risk.data
  const save = (internet_facing: boolean, data_tags: string[]) => act.run(async () => { await api.put(`/agents/${agentId}/risk-profile`, { internet_facing, data_tags }); setEdit(false); await risk.reload() })
  return (
    <div className="card" data-testid="agent-risk">
      <div className="spread"><h2 style={{ margin: 0 }}>Risk <RiskBadge r={r} /></h2><Sparkline points={r.trend} /></div>
      <ErrorBox error={act.error} />
      <table style={{ marginTop: 10 }}>
        <thead><tr><th>Factor</th><th>Value</th><th className="num">Points</th></tr></thead>
        <tbody>{(r.breakdown ?? []).map(f => <tr key={f.factor}><td>{f.factor}<div className="hint">{f.detail}</div></td><td className="mono">{String(f.value)}</td><td className="num">{f.points}</td></tr>)}</tbody>
      </table>
      <p className="hint">Exposure: {r.internet_facing ? 'internet-facing' : 'internal'}{r.data_tags?.length ? ` · data: ${r.data_tags.join(', ')}` : ''}
        {can('admin') && <> · <button className="small" onClick={() => setEdit(!edit)}>{edit ? 'Cancel' : 'Edit exposure'}</button></>}</p>
      {edit && <ProfileForm initial={r} busy={act.busy} onSave={save} />}
    </div>
  )
}

function ProfileForm({ initial, busy, onSave }: { initial: AgentRisk; busy: boolean; onSave: (i: boolean, t: string[]) => void }) {
  const [inet, setInet] = useState(!!initial.internet_facing)
  const [tags, setTags] = useState<string[]>(initial.data_tags ?? [])
  const toggle = (t: string) => setTags(tags.includes(t) ? tags.filter(x => x !== t) : [...tags, t])
  return (
    <div className="stack">
      <label className="row"><input type="checkbox" checked={inet} onChange={e => setInet(e.target.checked)} /> Internet-facing</label>
      <div className="row" role="group" aria-label="Data sensitivity">{TAGS.map(t => <label key={t} className="row" style={{ gap: 4 }}><input type="checkbox" checked={tags.includes(t)} onChange={() => toggle(t)} />{t}</label>)}</div>
      <div><button className="primary small" disabled={busy} onClick={() => onSave(inet, tags)}>Save</button></div>
    </div>
  )
}

// RiskOverviewCard: the riskiest agents with their trend, for the dashboard.
export function RiskOverviewCard() {
  const risk = useApi(() => api.get<AgentRisk[]>('/risk'))
  if (!risk.data) return null
  return (
    <div className="card" data-testid="risk-overview">
      <div className="card-head"><h2>Agent risk</h2><Link to="/agents">All agents</Link></div>
      {risk.data.length === 0 ? <p className="empty-inline">No agents yet. Connect one to see its risk score.</p> : (
        <table><thead><tr><th>Agent</th><th style={{ width: 120 }}>Risk score</th><th style={{ width: 140, textAlign: 'right' }}>Trend</th></tr></thead><tbody>
          {risk.data.slice(0, 5).map(r => (
            <tr key={r.agent_id}><td><Link to={`/agents/${r.agent_id}`}>{r.agent}</Link></td><td><RiskBadge r={r} /> <span className="hint">{r.level}</span></td><td style={{ textAlign: 'right' }}><Sparkline points={r.trend} width={90} height={22} /></td></tr>
          ))}
        </tbody></table>
      )}
    </div>
  )
}

// useRiskMap loads every agent's score once, keyed by agent id, for list badges.
export function useRiskMap() {
  const risk = useApi(() => api.get<AgentRisk[]>('/risk').catch(() => [] as AgentRisk[]))
  return new Map((risk.data ?? []).map(r => [r.agent_id, r]))
}
