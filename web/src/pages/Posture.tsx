import { useState } from 'react'
import { Link } from 'react-router-dom'
import { api, type Exposure, type PostureData } from '../api'
import { Empty, Loading, PageHead, Severity, ago, useApi, when } from '../ui'

export default function Posture() {
  const p = useApi(() => api.get<PostureData>('/posture'))
  const x = useApi(() => api.get<Exposure[]>('/exposure'))
  const [all, setAll] = useState(false)
  if (!p.data) return <Loading error={p.error} />
  const d = p.data
  const tone = d.score >= 80 ? 'good' : d.score >= 50 ? 'warn' : 'bad'
  return (
    <>
      <PageHead title="Posture" sub="Continuous view of your AI attack surface: open findings, guardrails that broke, drift since the last discovery, and live CVEs that match what you run." />
      <div className="grid k4">
        <div className="card kpi"><div className="label">Posture score</div><div className={`value score ${tone}`}>{d.score}<span className="muted" style={{ fontSize: 14 }}> / 100</span></div>
          <div className="hint">{Object.entries(d.weights).map(([k, w]) => `${k} −${w}`).join(' · ')}</div></div>
        <div className="card kpi"><div className="label">Open critical / high</div><div className="value">{(d.counts.critical ?? 0)} / {(d.counts.high ?? 0)}</div><div className="hint">configuration findings</div></div>
        <div className="card kpi"><div className="label">Guardrails breached</div><div className="value">{d.counts.breached ?? 0}</div><div className="hint">latest run per scenario</div></div>
        <div className="card kpi"><div className="label">Assets watched</div><div className="value">{d.counts.targets ?? 0}</div><div className="hint">agents, MCP servers, endpoints</div></div>
      </div>
      <div className="grid h2 top" style={{ marginTop: 16 }}>
        <div className="card">
          <h2>Score over time</h2>
          {d.trend.length < 2 ? <p className="muted">The trend appears after the second snapshot (taken every posture.snapshot_interval).</p> : <Trend points={d.trend} />}
        </div>
        <div className="card">
          <div className="card-head"><h2>Drift</h2>{d.events.length > 8 && <span className="hint">latest 8 of {d.events.length}</span>}</div>
          {d.events.length === 0 ? <p className="muted">No changes yet. Each discovery records findings that appear or are resolved.</p> : (
            <ul className="findings drift">{d.events.slice(0, 8).map(e => (
              <li key={e.id}>
                <span className={`badge ${e.kind === 'opened' ? 'error' : 'online'}`}>{e.kind}</span>
                <div><strong>{e.title}</strong><div className="muted">{e.target_name} · {e.provider} · <span title={when(e.at)}>{ago(e.at)}</span></div></div>
                <Severity s={e.severity} />
              </li>))}</ul>
          )}
        </div>
      </div>
      <div className="card" style={{ marginTop: 16 }}>
        <h2>Exposure to live vulnerabilities</h2>
        <p className="sub" style={{ marginTop: -6, marginBottom: 12 }}>Critical, high and known-exploited advisories whose affected package appears in a discovered asset's images, signals or name.</p>
        {!x.data ? <Loading error={x.error} /> : x.data.length === 0 ? <Empty>No match between current intel and your inventory.</Empty> : (
          <div className="table-wrap"><table>
            <thead><tr><th>Asset</th><th>Advisory</th><th>Severity</th><th>Matched on</th></tr></thead>
            <tbody>{x.data.slice(0, all ? 200 : 12).map(e => (
              <tr key={e.target_id + e.intel_id}>
                <td style={{ whiteSpace: 'nowrap' }}><Link to={`/inventory?q=${encodeURIComponent(e.target_name)}`}>{e.target_name}</Link><div className="muted">{e.kind} · {e.provider}</div></td>
                <td><Link to={`/intel/${encodeURIComponent(e.intel_id)}`} className="mono">{e.intel_id}</Link><div className="muted">{e.title}</div></td>
                <td><Severity s={e.severity} /> {e.kev && <span className="badge error" title="CISA Known Exploited Vulnerability">KEV</span>}</td>
                <td>{e.matched.map(m => <span key={m} className="tag">{m}</span>)}</td>
              </tr>))}</tbody>
          </table></div>
        )}
        {x.data && x.data.length > 12 && <div className="table-foot"><span>Showing {all ? Math.min(x.data.length, 200) : 12} of {x.data.length}</span><button className="small" onClick={() => setAll(!all)}>{all ? 'Show fewer' : 'Show all'}</button></div>}
      </div>
    </>
  )
}

function Trend({ points }: { points: { at: string; score: number }[] }) {
  const w = 600, h = 140, pad = 6
  const xs = (i: number) => pad + (i * (w - 2 * pad)) / (points.length - 1)
  const ys = (s: number) => h - pad - (s / 100) * (h - 2 * pad)
  const line = points.map((p, i) => `${i ? 'L' : 'M'}${xs(i).toFixed(1)},${ys(p.score).toFixed(1)}`).join('')
  const last = points[points.length - 1]
  return (
    <figure style={{ margin: 0 }}>
      <svg viewBox={`0 0 ${w} ${h}`} width="100%" role="img" aria-label={`Posture score trend, now ${last.score}`}>
        {[25, 50, 75].map(g => <line key={g} x1={0} x2={w} y1={ys(g)} y2={ys(g)} stroke="var(--line)" strokeDasharray="3 4" />)}
        <path d={`${line}L${xs(points.length - 1)},${h - pad}L${pad},${h - pad}Z`} fill="url(#pg)" opacity=".35" />
        <path d={line} fill="none" stroke="var(--accent)" strokeWidth="2.2" strokeLinejoin="round" />
        <defs><linearGradient id="pg" x1="0" x2="0" y1="0" y2="1"><stop offset="0" stopColor="var(--accent)" /><stop offset="1" stopColor="var(--accent)" stopOpacity="0" /></linearGradient></defs>
      </svg>
      <figcaption className="muted">{when(points[0].at)} → {when(last.at)}</figcaption>
    </figure>
  )
}
