import { useState } from 'react'
import { Link } from 'react-router-dom'
import { Loading, PageHead, ago, useApi, useDebounced } from '../../ui'
import { evalApi, ms, type Conversation } from '../../eval'
import { HistCompare, PassBadge, PlatformBadge, fmt } from '../../components/EvalCharts'

const AGENTS = ['acme-bank-vapi', 'acme-dental-livekit']
const METRICS = ['latency_p95', 'talk_ratio', 'wer', 'hesitation_rate', 'judge:policy_adherence']

// Production monitor: real calls ingested from platform webhooks or egress, scored with the same metrics as the
// simulator, plus drift of each metric against a baseline week.
export default function Production() {
  const [q, setQ] = useState('')
  const [agent, setAgent] = useState('')
  const [cursor, setCursor] = useState('')
  const dq = useDebounced(q)
  const page = useApi(() => evalApi.conversations({ source: 'prod', q: dq, agent_id: agent, cursor }), [dq, agent, cursor])
  const [dAgent, setDAgent] = useState(AGENTS[0])
  const [metric, setMetric] = useState(METRICS[0])
  const drift = useApi(() => evalApi.drift(dAgent, metric), [dAgent, metric])
  const alerts = useApi(() => Promise.all(AGENTS.flatMap(a => METRICS.map(m => evalApi.drift(a, m)))))
  const live = alerts.data?.filter(d => d.drifted) ?? []
  return <>
    <PageHead title="Production monitor" sub="Real calls from your platforms, scored with the same metrics as simulations. Failing calls become regression tests in one click." />
    <div className="grid ov-split ov-block">
      <section className="card" aria-labelledby="drift-h">
        <div className="card-head"><h2 id="drift-h">Drift</h2>
          <div className="row" style={{ gap: 6 }}>
            <select aria-label="Agent" value={dAgent} onChange={e => setDAgent(e.target.value)}>{AGENTS.map(a => <option key={a}>{a}</option>)}</select>
            <select aria-label="Metric" value={metric} onChange={e => setMetric(e.target.value)}>{METRICS.map(m => <option key={m}>{m}</option>)}</select>
          </div>
        </div>
        {!drift.data ? <Loading error={drift.error} /> : <>
          <HistCompare title={`${metric}: baseline week against current week`} bins={drift.data.baseline.bins} a={drift.data.baseline.counts} b={drift.data.current.counts} format={v => fmt(metric, v)} />
          <div className="spread" style={{ marginTop: 6 }}>
            <span className="legend"><span><i style={{ background: 'var(--untested)' }} />Baseline (last week)</span><span><i style={{ background: 'var(--accent)' }} />Current (7 days)</span></span>
            <span className="row" style={{ gap: 8 }}>
              <span className="num" title="Population stability index: above 0.2 is a significant shift">PSI <b>{drift.data.psi.toFixed(3)}</b></span>
              <span className="num" title="Two-sample Kolmogorov-Smirnov p-value">KS p <b>{drift.data.ks_p < 0.001 ? '< 0.001' : drift.data.ks_p.toFixed(3)}</b></span>
              <span className={`badge ${drift.data.drifted ? 'BREACHED' : 'HELD'}`}>{drift.data.drifted ? 'drifted' : 'stable'}</span>
            </span>
          </div>
        </>}
      </section>
      <section className="card" aria-labelledby="alerts-h">
        <div className="card-head"><h2 id="alerts-h">Alerts</h2><span className="hint">PSI &gt; 0.2 and KS p &lt; 0.01</span></div>
        {!alerts.data ? <Loading rows={3} error={alerts.error} /> : live.length === 0 ? <p className="empty-inline">All production metrics are within their baseline.</p> : (
          <ul className="mini-list">{live.map(d => <li key={d.agent_id + d.metric}>
            <span className="title"><button className="linkish mono" onClick={() => { setDAgent(d.agent_id!); setMetric(d.metric) }}>{d.metric}</button> <span className="muted">on</span> {d.agent_id}</span>
            <span className="badge BREACHED">drift</span>
            <span className="meta">PSI {d.psi.toFixed(2)} · KS p {d.ks_p < 0.001 ? '< 0.001' : d.ks_p.toFixed(3)} · notify Slack, PagerDuty, Datadog</span>
          </li>)}</ul>
        )}
      </section>
    </div>
    <div className="filters">
      <input type="search" placeholder="Search transcripts, tags (overlap, frustrated), ids" aria-label="Search production calls" value={q} onChange={e => { setQ(e.target.value); setCursor('') }} />
      <select aria-label="Agent filter" value={agent} onChange={e => { setAgent(e.target.value); setCursor('') }}><option value="">All agents</option>{AGENTS.map(a => <option key={a}>{a}</option>)}</select>
    </div>
    {!page.data ? <Loading error={page.error} /> : page.data.items.length === 0 ? <p className="empty-inline">No calls match.</p> : <>
      <div className="card table-wrap"><table>
        <thead><tr><th>Call</th><th>Agent</th><th>Intent</th><th>Outcome</th><th>Signals</th><th>Latency p95</th><th>Length</th><th>When</th></tr></thead>
        <tbody>{page.data.items.map((c: Conversation) => {
          const und = c.metrics?.some(m => m.undecided)
          const sig = [...new Set(c.turns.flatMap(t => t.tags ?? []).filter(g => !g.startsWith('emotion:neutral')))]
          return <tr key={c.id}>
            <td><Link to={`/eval/calls/${c.id}`} className="mono">{c.id}</Link></td>
            <td><PlatformBadge agent={c.agent_id} /></td><td className="mono">{c.scenario_id}</td>
            <td><PassBadge pass={c.passed} undecided={und} /></td>
            <td><span className="row" style={{ gap: 4 }}>{sig.slice(0, 3).map(g => <span key={g} className="tag">{g.replace(':', ' ')}</span>)}</span></td>
            <td className="num">{ms(c.metrics?.find(m => m.metric === 'latency_p95')?.value)}</td>
            <td className="num">{Math.round((Date.parse(c.ended_at) - Date.parse(c.started_at)) / 1000)}s</td>
            <td>{ago(c.started_at)}</td>
          </tr>
        })}</tbody>
      </table></div>
      <div className="table-foot row" style={{ justifyContent: 'flex-end' }}>
        {cursor && <button className="small" onClick={() => setCursor('')}>First page</button>}
        {page.data.next_cursor && <button className="small" onClick={() => setCursor(page.data!.next_cursor!)}>Next page</button>}
      </div>
    </>}
  </>
}
