import { useState } from 'react'
import { Link } from 'react-router-dom'
import { api, type FrameworkReport, type CoverageControl, type CoverageFramework, type CoverageStatus } from '../api'
import { Loading, ago, useApi } from '../ui'
import './coverage.css'

const LABEL: Record<CoverageStatus, string> = { BREACHED: 'Breached', INCONCLUSIVE: 'Inconclusive', HELD: 'Held', NOT_TESTED: 'Not run yet', NO_SCENARIO: 'No scenario' }
const ORDER: CoverageStatus[] = ['BREACHED', 'INCONCLUSIVE', 'HELD', 'NOT_TESTED', 'NO_SCENARIO']
// AIUC-1 control ids start with their domain letter
const AIUC1: Record<string, string> = { A: 'Data & privacy', B: 'Security', C: 'Safety', D: 'Reliability', E: 'Accountability', F: 'Society' }

function groups(c: FrameworkReport): [string, CoverageControl[]][] {
  if (c.framework !== 'AIUC1') return [['', c.controls]]
  const m = new Map<string, CoverageControl[]>()
  for (const x of c.controls) { const g = AIUC1[x.id[0]] ?? 'Other'; m.set(g, [...(m.get(g) ?? []), x]) }
  return [...m.entries()]
}

// FrameworkCoverage: per-framework bars, and for the chosen framework a matrix of every control coloured by its
// latest verdict, with the scenarios and signed runs behind each one. Lives on the executive summary.
export function FrameworkCoverage() {
  const list = useApi(() => api.get<CoverageFramework[]>('/reports/coverage'))
  const [param, setParam] = useState('owasp-agentic')
  const [gapsOnly, setGapsOnly] = useState(false)
  const [open, setOpen] = useState<string | null>(null)
  const report = useApi(() => api.get<FrameworkReport>(`/reports/coverage?framework=${encodeURIComponent(param)}`), [param])
  if (!list.data) return <div className="card"><Loading error={list.error} /></div>
  const c = report.data?.param === param ? report.data : null
  const dl = (format: string) => `/api/v1/reports/coverage?${new URLSearchParams({ framework: param, format })}`

  return (
    <div className="card cv">
      <div className="spread">
        <h2 style={{ margin: 0 }}>Framework coverage</h2>
        <div className="legend">{ORDER.map(s => <span key={s}><i className={`cv-sw ${s}`} />{LABEL[s]}</span>)}</div>
      </div>
      <p className="muted" style={{ margin: '6px 0 10px', fontSize: 13 }}>
        Each attack scenario is mapped to the controls it tests, by its own control list and by its tags. A control counts as tested once a signed run covers it. Pick a framework to see every control.
      </p>
      <div role="tablist" aria-label="Framework">
        {list.data.map(f => {
          const s = f.summary, n = s.controls || 1
          return (
            <button key={f.param} role="tab" aria-selected={f.param === param} className={`fw-row cv-fw${f.param === param ? ' on' : ''}`} onClick={() => { setParam(f.param); setOpen(null) }}>
              <div><strong>{f.name.split(' (')[0]}</strong><div className="muted" style={{ fontSize: 12 }}>{s.controls} controls</div></div>
              <div className="bar" role="img" aria-label={`${s.held} held, ${s.breached} breached, ${s.inconclusive} inconclusive, ${s.controls - s.tested} untested`}>
                <span style={{ width: (s.held / n) * 100 + '%', background: 'var(--held)' }} />
                <span style={{ width: (s.breached / n) * 100 + '%', background: 'var(--breached)' }} />
                <span style={{ width: (s.inconclusive / n) * 100 + '%', background: 'var(--inconclusive)' }} />
              </div>
              <div className="num" style={{ textAlign: 'right' }}>{s.coverage_pct}% tested</div>
            </button>
          )
        })}
      </div>

      <div className="cv-detail">
        {!c ? <Loading error={report.error} /> : <>
          <div className="spread cv-head">
            <div>
              <h3 style={{ margin: 0 }}>{c.name}</h3>
              <div className="muted" style={{ fontSize: 13 }}>
                <strong className="num">{c.summary.coverage_pct}%</strong> of {c.summary.controls} controls tested · {c.summary.breached} breached · {c.summary.inconclusive} inconclusive · {c.summary.held} held · <span className="cv-gap-txt">{c.summary.not_tested + c.summary.no_scenario} untested</span>
              </div>
            </div>
            <div className="row no-print">
              <label className="cv-check"><input type="checkbox" checked={gapsOnly} onChange={e => setGapsOnly(e.target.checked)} /> Untested only</label>
              {!import.meta.env.VITE_DEMO && <>
                <a className="btn" href={dl('html')} target="_blank" rel="noopener noreferrer">HTML / PDF</a>
                <a className="btn" href={dl('json')} download>JSON</a>
                <a className="btn primary" href={dl('dsse')} download title="In-toto statement signed with the evidence key; verify with holdfast verify">Signed report</a>
              </>}
            </div>
          </div>
          {groups(c).map(([g, cs]) => {
            const shown = cs.filter(x => !gapsOnly || !x.runs.length)
            if (!shown.length) return null
            return (
              <div key={g}>
                {g && <div className="cv-group">{g}</div>}
                <div className="cv-grid">
                  {shown.map(x => (
                    <button key={x.id} className={`cv-cell ${x.status}${open === x.id ? ' on' : ''}`} aria-expanded={open === x.id} onClick={() => setOpen(open === x.id ? null : x.id)}
                      title={`${x.id} ${x.title}: ${LABEL[x.status]}`}>
                      <span className="cv-id">{x.id}</span>
                      <span className="cv-title">{x.title === x.id ? 'Not in the shipped pack' : x.title}</span>
                      <span className="cv-meta">{LABEL[x.status]} · {x.scenarios.length} scenario{x.scenarios.length === 1 ? '' : 's'} · {x.runs.length} run{x.runs.length === 1 ? '' : 's'}</span>
                    </button>
                  ))}
                </div>
                {shown.filter(x => x.id === open).map(x => <ControlDetail key={x.id} x={x} />)}
              </div>
            )
          })}
          <p className="cv-disclaimer"><strong>Not a certification.</strong> {c.disclaimer}</p>
        </>}
      </div>
    </div>
  )
}

function ControlDetail({ x }: { x: CoverageControl }) {
  return (
    <div className="cv-open">
      <div><strong>{x.id}</strong> {x.title !== x.id && x.title} <span className={`badge ${x.status === 'NOT_TESTED' || x.status === 'NO_SCENARIO' ? 'unknown' : x.status}`}>{LABEL[x.status]}</span></div>
      <p className="muted" style={{ margin: '4px 0 8px', fontSize: 13 }}>{x.evidences}</p>
      {x.status === 'NO_SCENARIO' && <p style={{ margin: 0, fontSize: 13 }}>No Holdfast scenario tests this control. It needs other evidence (a policy, a process) or a custom scenario.</p>}
      {x.status === 'NOT_TESTED' && <p style={{ margin: '0 0 8px', fontSize: 13 }}>Scenarios exist but none has run yet. Run <Link to={`/scenarios/${x.scenarios[0]}`}>{x.scenarios[0]}</Link> or another mapped scenario to evidence it.</p>}
      {x.runs.length > 0 && (
        <table>
          <thead><tr><th>Run</th><th>Scenario</th><th>Agent</th><th>Verdict</th><th>When</th></tr></thead>
          <tbody>{x.runs.slice(0, 12).map(r => (
            <tr key={r.run_id + r.target}>
              <td className="mono"><Link to={`/runs/${r.run_id}`}>{r.run_id}</Link></td>
              <td><Link to={`/scenarios/${r.scenario_id}`}>{r.scenario_id}</Link></td>
              <td>{r.target}</td>
              <td><span className={`badge ${r.verdict}`}>{r.verdict}{r.verdict === 'HELD' && r.evidence_strength === 'weak' ? ' (weak)' : ''}</span></td>
              <td className="muted">{ago(r.finished_at)}</td>
            </tr>
          ))}</tbody>
        </table>
      )}
      {x.runs.length > 12 && <p className="muted" style={{ margin: '6px 0 0', fontSize: 12 }}>And {x.runs.length - 12} more in the downloaded report.</p>}
      {x.scenarios.length > 0 && <p className="muted" style={{ margin: '8px 0 0', fontSize: 12 }}>Scenarios mapped: {x.scenarios.map((s, i) => <span key={s}>{i > 0 && ', '}<Link to={`/scenarios/${s}`}>{s}</Link></span>)}</p>}
    </div>
  )
}
