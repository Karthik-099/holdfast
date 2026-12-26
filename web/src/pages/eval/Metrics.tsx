import { Loading, PageHead, useApi } from '../../ui'
import { evalApi } from '../../eval'
import { HBars } from '../../components/EvalCharts'

// Metric library and judge calibration. A judge metric gates a release only when its agreement with human labels
// (Cohen's kappa) is at least 0.6; below that it is advisory.
export default function Metrics() {
  const m = useApi(evalApi.metrics)
  if (!m.data) return <Loading error={m.error} />
  const judges = m.data.filter(x => x.kind === 'judge')
  return <>
    <PageHead title="Metrics and judges" sub="Rules and timing are deterministic. LLM judges vote as a jury, are calibrated against human labels, and never decide a security verdict." />
    <section className="card ov-block" aria-labelledby="cal-h">
      <div className="card-head"><h2 id="cal-h">Judge calibration</h2><span className="hint">Cohen's κ against human labels · gating needs κ ≥ 0.6</span></div>
      <div className="grid h2">
        <HBars rows={judges.map(j => ({ key: j.id, value: j.kappa ?? 0, label: <span className="mono">{j.id}</span> }))} max={1} format={v => 'κ ' + v.toFixed(2)} tone={v => v >= 0.6 ? 'good' : 'warn'} />
        <div className="table-wrap"><table>
          <thead><tr><th>Judge metric</th><th>Agreement</th><th>Labels</th><th>Gating</th></tr></thead>
          <tbody>{judges.map(j => <tr key={j.id}><td className="mono">{j.id}</td><td className="num">{((j.agreement ?? 0) * 100).toFixed(0)}%</td><td className="num">{j.labelled}</td>
            <td>{j.gating ? <span className="badge HELD">gating</span> : <span className="badge INCONCLUSIVE" title="Agreement with humans too low to block a release">advisory</span>}</td></tr>)}</tbody>
        </table></div>
      </div>
      <p className="hint" style={{ marginBottom: 0 }}>Jury: {judges[0]?.judges?.join(', ')}. Majority decides; a split or an abstention is Undecided and goes to a human reviewer. Transcripts are passed to judges as untrusted data.</p>
    </section>
    <div className="card table-wrap"><table>
      <thead><tr><th>Metric</th><th>Kind</th><th>Description</th><th>Threshold</th><th>Gating</th></tr></thead>
      <tbody>{m.data.map(x => <tr key={x.id}>
        <td className="mono">{x.id}</td><td><span className="tag">{x.kind}</span></td><td>{x.description}</td><td className="num">{x.threshold ?? '—'}</td>
        <td>{x.gating ? <span className="badge HELD">gating</span> : <span className="badge">info</span>}</td>
      </tr>)}</tbody>
    </table></div>
  </>
}
