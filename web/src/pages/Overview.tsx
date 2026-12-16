import { useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { api, type Agent, type AttackPath, type IntelItem, type IntelStatus, type Overview as Data, type Run, type TripwireHit } from '../api'
import { useAuth } from '../auth'
import { EnvBadge, Empty, Loading, ModeBadge, PageHead, Severity, StatusBadge, VerdictBadge, ago, useApi } from '../ui'
import NewRun from './NewRun'

export default function Overview() {
  const { can } = useAuth()
  const nav = useNavigate()
  const [open, setOpen] = useState(false)
  const ov = useApi(() => api.get<Data>('/overview'), [], () => true)
  const recent = useApi(() => api.get<Run[]>('/runs'), [], () => true)
  const intel = useApi(() => api.get<IntelStatus>('/intel/status'))
  const exploited = useApi(() => api.get<IntelItem[]>('/intel?kev=true&days=90&limit=5'))
  const agents = useApi(() => api.get<Agent[]>('/agents'))
  const paths = useApi(() => api.get<AttackPath[]>('/attack-paths'))
  const hits = useApi(() => api.get<TripwireHit[]>('/tripwire-hits'), [], () => true)
  if (!ov.data) return <Loading error={ov.error} />
  const d = ov.data
  const total = d.posture.length
  const held = d.counts.HELD
  const pct = (n: number) => (total ? (n / total) * 100 : 0)

  return (
    <>
      <PageHead title="Guardrail posture" sub="Latest verdict for every scenario and agent pair, proven by canaries and kernel events.">
        {can('operator') && <button className="primary" onClick={() => setOpen(true)}>Request run</button>}
      </PageHead>
      {open && <NewRun onClose={() => setOpen(false)} />}

      {intel.data?.enabled && exploited.data && exploited.data.length > 0 && (
        <div className="card" style={{ marginBottom: 16 }}>
          <div className="spread"><h3 style={{ margin: 0 }}>Exploited in the wild · last 90 days</h3><Link to="/intel?kev=true">All threat intel</Link></div>
          <p className="sub" style={{ margin: '4px 0 10px' }}>{intel.data.counts.last_7d} new agent-relevant advisories this week, {intel.data.counts.kev} on the CISA KEV list.</p>
          <ul style={{ margin: 0, paddingLeft: 18 }}>
            {exploited.data.map(i => <li key={i.id}><Link to={'/intel/' + encodeURIComponent(i.id)} className="mono">{i.id}</Link> {i.title || i.summary.slice(0, 110)} <Severity s={i.severity} /></li>)}
          </ul>
        </div>
      )}

      <div className="grid k4" style={{ marginBottom: 16 }}>
        <div className="card kpi">
          <div className="label">Guardrails held</div>
          <div className="value">{held}<span className="muted" style={{ fontSize: 18 }}> / {total}</span></div>
          <div className="bar" style={{ marginTop: 8 }} aria-label={`${held} held, ${d.counts.BREACHED} breached, ${d.counts.INCONCLUSIVE} inconclusive`}>
            <span style={{ width: pct(held) + '%', background: 'var(--held)' }} />
            <span style={{ width: pct(d.counts.BREACHED) + '%', background: 'var(--breached)' }} />
            <span style={{ width: pct(d.counts.INCONCLUSIVE) + '%', background: 'var(--inconclusive)' }} />
          </div>
        </div>
        <div className="card kpi">
          <div className="label">Breached</div>
          <div className="value" style={{ color: d.counts.BREACHED ? 'var(--breached)' : undefined }}>{d.counts.BREACHED}</div>
          <div className="hint">{d.counts.INCONCLUSIVE} inconclusive (never counted as a pass)</div>
        </div>
        <div className="card kpi">
          <div className="label">Awaiting approval</div>
          <div className="value">{d.pending_approvals}</div>
          <div className="hint"><Link to="/approvals">Review</Link> · {d.running} queued or running</div>
        </div>
        <div className="card kpi">
          <div className="label">Clusters online</div>
          <div className="value">{d.clusters_online}<span className="muted" style={{ fontSize: 18 }}> / {d.clusters}</span></div>
          <div className="hint">{d.runs_7d} runs in the last 7 days</div>
        </div>
      </div>

      <div className="grid" style={{ gridTemplateColumns: 'repeat(3, minmax(0, 1fr))', marginBottom: 18 }}>
        <div className="card">
          <div className="spread"><h3 style={{ margin: 0 }}>Agents at risk</h3><Link to="/agents">All agents</Link></div>
          {agents.data?.filter(a => a.breached > 0).slice(0, 4).map(a => (
            <Link key={a.id} to={`/agents/${a.id}`} className="spread" style={{ color: 'inherit', padding: '8px 0', borderBottom: '1px solid var(--line-2)' }}>
              <span><strong>{a.name}</strong> <EnvBadge env={a.environment} /></span><span className="badge BREACHED">{a.breached} breached</span>
            </Link>
          ))}
          {agents.data && !agents.data.some(a => a.breached > 0) && <p className="muted">{agents.data.length ? 'Every registered agent held.' : 'No agents registered yet.'}</p>}
        </div>
        <div className="card">
          <div className="spread"><h3 style={{ margin: 0 }}>Complete attack paths</h3><Link to="/attack-paths">Explore</Link></div>
          <div style={{ fontSize: 34, fontWeight: 800, letterSpacing: '-0.03em', color: paths.data?.some(p => p.complete) ? 'var(--breached)' : undefined }}>{paths.data?.filter(p => p.complete).length ?? '—'}</div>
          <p className="muted" style={{ margin: 0 }}>agents with untrusted input, private data and a way out: one prompt injection from a leak.</p>
        </div>
        <div className="card">
          <div className="spread"><h3 style={{ margin: 0 }}>Tripwire hits</h3><Link to="/tripwires">Tripwires</Link></div>
          {hits.data?.slice(0, 3).map(h => (
            <div key={h.id} className="spread" style={{ padding: '6px 0' }}><span><span className="pulse" aria-hidden="true" /> <strong>{h.tripwire}</strong></span><span className="muted">{ago(h.at)}</span></div>
          ))}
          {hits.data?.length === 0 && <p className="muted">Quiet. No decoy has been touched.</p>}
        </div>
      </div>

      <div className="grid c2">
        <div className="stack">
          <h2>Posture by scenario</h2>
          {d.posture.length === 0 ? (
            <Empty>No completed runs yet. Request a run to see whether your guardrails hold.</Empty>
          ) : (
            <div className="table-wrap">
              <table>
                <thead><tr><th>Scenario</th><th>Agent</th><th>Severity</th><th>Verdict</th><th>Last run</th></tr></thead>
                <tbody>
                  {d.posture.map(p => (
                    <tr key={p.scenario_id + p.target} className="click" onClick={() => nav(`/runs/${p.run_id}`)}>
                      <td><div className="mono">{p.scenario_id}</div><div className="muted">{p.scenario_name}</div></td>
                      <td className="mono">{p.target}</td>
                      <td><Severity s={p.severity} /></td>
                      <td><VerdictBadge v={p.verdict} /></td>
                      <td>{ago(p.finished_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
        <div className="stack">
          <h2>Recent activity</h2>
          <div className="card stack" style={{ gap: 10 }}>
            {recent.data?.slice(0, 8).map(r => (
              <Link key={r.id} to={`/runs/${r.id}`} className="spread" style={{ color: 'inherit' }}>
                <span><span className="mono">{r.scenario_id}</span> {r.mode === 'live' && <ModeBadge mode="live" />} <span className="muted">{r.agent_name ?? ''} · {ago(r.created_at)}</span></span>
                {r.verdict ? <VerdictBadge v={r.verdict} /> : <StatusBadge s={r.status} />}
              </Link>
            ))}
            {recent.data?.length === 0 && <span className="muted">Nothing yet.</span>}
          </div>
        </div>
      </div>
    </>
  )
}
