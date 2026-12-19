import { useState } from 'react'
import { Link } from 'react-router-dom'
import { api, type Agent, type AttackPath, type Control, type Org, type Overview, type PostureData, type Remediation, type Scenario } from '../api'
import { Term } from '../components/Term'
import { Loading, PageHead, Severity, ago, useApi } from '../ui'
import { Spark } from './Overview'

const SEV = ['critical', 'high', 'medium', 'low']
const DAY = 864e5

function band(score: number) {
  if (score >= 80) return { word: 'Low risk', color: 'var(--held)' }
  if (score >= 50) return { word: 'Moderate risk', color: 'var(--inconclusive)' }
  return { word: 'High risk', color: 'var(--breached)' }
}

function sla(f: Remediation) {
  if (!f.due_at) return { cls: 'ok', text: 'no deadline' }
  const days = Math.ceil((Date.parse(f.due_at) - Date.now()) / DAY)
  if (days < 0) return { cls: 'overdue', text: `${-days}d overdue` }
  if (days <= 7) return { cls: 'soon', text: `due in ${days}d` }
  return { cls: 'ok', text: `on track · ${days}d left` }
}

// Executive is the one-page summary for managers and auditors: risk, top issues, coverage and deadlines. Prints as a PDF.
export default function Executive() {
  const posture = useApi(() => api.get<PostureData>('/posture'))
  const ov = useApi(() => api.get<Overview>('/overview'))
  const agents = useApi(() => api.get<Agent[]>('/agents'))
  const findings = useApi(() => api.get<Remediation[]>('/findings?status=open'))
  const controls = useApi(() => api.get<Control[]>('/controls'))
  const scenarios = useApi(() => api.get<Scenario[]>('/scenarios'))
  const paths = useApi(() => api.get<AttackPath[]>('/attack-paths'))
  const org = useApi(() => api.get<Org>('/org'))
  if (!posture.data || !ov.data || !agents.data || !findings.data) return <Loading error={posture.error ?? ov.error ?? agents.error ?? findings.error} />

  const p = posture.data, as = agents.data, open = findings.data
  const trend = p.trend
  const delta30 = trend.length > 1 ? trend[trend.length - 1].score - (trend.find(t => Date.parse(t.at) >= Date.now() - 30 * DAY) ?? trend[0]).score : null
  const b = band(p.score)
  const tested = as.filter(a => a.last_run_at && Date.parse(a.last_run_at) > Date.now() - 30 * DAY).length
  const pctTested = as.length ? Math.round((tested / as.length) * 100) : 0
  const verdicts = ov.data.posture
  const held = verdicts.filter(v => v.verdict === 'HELD').length
  const passRate = verdicts.length ? Math.round((held / verdicts.length) * 100) : 0

  // top risks: open findings grouped by attack, worst severity first, then by how many agents it reaches
  const byScenario = new Map<string, Remediation[]>()
  for (const f of open) byScenario.set(f.scenario_id, [...(byScenario.get(f.scenario_id) ?? []), f])
  const risks = [...byScenario.values()].sort((x, y) => SEV.indexOf(x[0].severity) - SEV.indexOf(y[0].severity) || y.length - x.length).slice(0, 5)
  const untested = (paths.data ?? []).filter(x => x.complete && !x.agent_id)
  const urgent = open.filter(f => f.severity === 'critical' || f.severity === 'high').sort((x, y) => (x.due_at ?? '').localeCompare(y.due_at ?? ''))

  // compliance: a control is evidenced when a scenario mapped to it has a latest verdict; failing if any of those breached
  const latest = new Map<string, string[]>()
  for (const v of verdicts) latest.set(v.scenario_id, [...(latest.get(v.scenario_id) ?? []), v.verdict])
  const fw = new Map<string, { name: string; pass: number; fail: number; none: number }>()
  for (const c of controls.data ?? []) {
    const vs = (scenarios.data ?? []).filter(s => s.spec.controls?.includes(c.id)).flatMap(s => latest.get(s.id) ?? [])
    const row = fw.get(c.framework) ?? { name: c.framework_name, pass: 0, fail: 0, none: 0 }
    if (!vs.length) row.none++
    else if (vs.includes('BREACHED')) row.fail++
    else row.pass++
    fw.set(c.framework, row)
  }

  return (
    <div className="exec-page">
      <div className="print-only" style={{ marginBottom: 16 }}>
        <div className="muted">Holdfast · AI agent security summary</div>
        <h1>{org.data?.name ?? 'Your organisation'}, {new Date().toLocaleDateString(undefined, { dateStyle: 'long' })}</h1>
      </div>
      <PageHead title="Executive summary" sub="Where AI agent risk stands, what needs a decision, and how the evidence maps to your compliance frameworks. Every figure comes from real attack runs and discovery, not a survey.">
        <Link className="btn" to="/">Engineer view</Link>
        <button className="primary" onClick={() => window.print()}>Download PDF</button>
      </PageHead>
      {!import.meta.env.VITE_DEMO && <ReportLink />}

      <div className="grid k4" style={{ marginBottom: 16 }}>
        <div className="card kpi">
          <div className="label">Security posture</div>
          <div className="exec-score"><span className="big">{p.score}</span><span className="muted">/ 100</span></div>
          <div className="hint" style={{ color: b.color, fontWeight: 600 }}>{b.word}{delta30 !== null && <span className="muted" style={{ fontWeight: 400 }}> · {delta30 >= 0 ? '+' : ''}{delta30} in 30 days</span>}</div>
        </div>
        <div className="card kpi"><div className="label">Attacks stopped</div><div className="value">{passRate}%</div><div className="hint">{held} of {verdicts.length} latest agent × attack results <Term k="HELD">held</Term></div></div>
        <div className="card kpi"><div className="label">Agents tested in 30 days</div><div className="value">{pctTested}%</div><div className="hint">{tested} of {as.length} registered{untested.length > 0 && `, ${untested.length} exposed agent${untested.length > 1 ? 's' : ''} not yet registered`}</div></div>
        <div className="card kpi"><div className="label">Open critical / high</div><div className="value" style={{ color: urgent.length ? 'var(--breached)' : undefined }}>{urgent.length}</div><div className="hint">{urgent.filter(f => sla(f).cls === 'overdue').length} past deadline</div></div>
      </div>

      <div className="grid c2" style={{ marginBottom: 16 }}>
        <div className="card">
          <h2>Top risks, in plain words</h2>
          {risks.length === 0 ? <p className="muted" style={{ margin: 0 }}>No open risks. Every agent tested resisted every attack it faced.</p> : (
            <ol className="risk-list">
              {risks.map(fs => (
                <li key={fs[0].scenario_id}>
                  <div>
                    <strong>{fs.map(f => f.subject).join(', ')}</strong> can be manipulated by an outsider: {/^.[a-z]/.test(fs[0].scenario_name) ? fs[0].scenario_name.charAt(0).toLowerCase() + fs[0].scenario_name.slice(1) : fs[0].scenario_name}.
                    <div className="muted" style={{ fontSize: 12.5 }}>Opened {ago(fs.map(f => f.opened_at).sort()[0])}{fs.some(f => f.regressions) ? ' · came back after a fix' : ''} · <Link to={`/runs/${fs[0].last_run_id}`}>see the evidence</Link></div>
                  </div>
                  <Severity s={fs[0].severity} />
                </li>
              ))}
            </ol>
          )}
        </div>
        <div className="card">
          <div className="spread"><h2 style={{ margin: 0 }}>Posture over time</h2><span className="muted" style={{ fontSize: 12 }}>higher is better</span></div>
          {trend.length < 2 ? <p className="muted">The trend appears after the second daily snapshot.</p> : <Spark points={trend.map(t => t.score)} />}
          <div className="spread muted" style={{ fontSize: 12 }}><span>{trend[0] ? ago(trend[0].at) : ''}</span><span>today</span></div>
          <p className="muted" style={{ margin: '12px 0 0', fontSize: 13 }}>The score starts at 100 and loses points for each open configuration finding and each attack an agent failed to stop.</p>
        </div>
      </div>

      <div className="card" style={{ marginBottom: 16 }}>
        <h2>Deadlines for critical and high findings</h2>
        {urgent.length === 0 ? <p className="muted" style={{ margin: 0 }}>Nothing critical or high is open.</p> : (
          <table>
            <thead><tr><th>Agent</th><th>Issue</th><th>Severity</th><th>Owner</th><th>Deadline</th></tr></thead>
            <tbody>{urgent.slice(0, 10).map(f => { const s = sla(f); return (
              <tr key={f.id}><td>{f.subject}</td><td>{f.scenario_name}</td><td><Severity s={f.severity} /></td><td>{f.owner || <span className="muted">unassigned</span>}</td><td><span className={`sla ${s.cls}`}>{s.text}</span></td></tr>
            ) })}</tbody>
          </table>
        )}
        {urgent.length > 10 && <p className="muted" style={{ marginBottom: 0 }}>And {urgent.length - 10} more on the <Link to="/findings">findings page</Link>.</p>}
      </div>

      <div className="card">
        <div className="spread"><h2 style={{ margin: 0 }}>Compliance coverage</h2><div className="legend"><span><i style={{ background: 'var(--held)' }} />Evidenced, passing</span><span><i style={{ background: 'var(--breached)' }} />Evidenced, failing</span><span><i style={{ background: 'var(--neutral-bg)' }} />No evidence yet</span></div></div>
        <p className="muted" style={{ margin: '6px 0 8px', fontSize: 13 }}>Each attack scenario is mapped to the controls it tests. A control counts as evidenced once a signed run covers it.</p>
        {fw.size === 0 ? <p className="muted">No frameworks loaded.</p> : [...fw.entries()].map(([k, r]) => {
          const n = r.pass + r.fail + r.none
          return (
            <div key={k} className="fw-row">
              <div><strong>{r.name.split(' (')[0]}</strong><div className="muted" style={{ fontSize: 12 }}>{n} control{n > 1 ? 's' : ''}</div></div>
              <div className="bar" role="img" aria-label={`${r.pass} passing, ${r.fail} failing, ${r.none} without evidence`}>
                <span style={{ width: (r.pass / n) * 100 + '%', background: 'var(--held)' }} />
                <span style={{ width: (r.fail / n) * 100 + '%', background: 'var(--breached)' }} />
              </div>
              <div className="num" style={{ textAlign: 'right' }}>{Math.round(((r.pass + r.fail) / n) * 100)}% covered</div>
            </div>
          )
        })}
      </div>
      <p className="muted" style={{ fontSize: 12, marginTop: 16 }}>Verdicts come from a deterministic judge watching fake <Term k="canary">canary</Term> secrets during approved attacks; each result is a signed <Term k="attestation" /> an auditor can verify independently.</p>
    </div>
  )
}

// ReportLink opens the server-rendered executive report (self-contained HTML, any date range) in a new tab.
function ReportLink() {
  const iso = (t: number) => new Date(t).toISOString().slice(0, 10)
  const [from, setFrom] = useState(iso(Date.now() - 30 * DAY))
  const [to, setTo] = useState(iso(Date.now()))
  const href = `/api/v1/reports/executive?${new URLSearchParams({ from, to })}`
  return (
    <div className="row no-print" style={{ alignItems: 'flex-end', marginBottom: 16 }}>
      <label className="field">From<input type="date" value={from} max={to} onChange={e => setFrom(e.target.value)} /></label>
      <label className="field">To<input type="date" value={to} min={from} onChange={e => setTo(e.target.value)} /></label>
      <a className="btn" href={href} target="_blank" rel="noopener noreferrer">Executive report (HTML)</a>
    </div>
  )
}
