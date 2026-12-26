import { Link, useSearchParams } from 'react-router-dom'
import { Loading, PageHead, ago, useApi } from '../../ui'
import { evalApi, pct, type Comparison } from '../../eval'
import { CIBar, fmt, lowerBetter } from '../../components/EvalCharts'

// Compare two runs: per-metric deltas with p-values (Fisher exact for pass rate, Welch for metric means) and the
// scenarios whose pass state flipped. Only significant changes get a coloured badge.
export default function EvalCompare() {
  const [params, setParams] = useSearchParams()
  const runs = useApi(evalApi.runs)
  const head = params.get('head') ?? runs.data?.[0]?.id ?? ''
  const headRun = runs.data?.find(r => r.id === head)
  const base = params.get('base') ?? runs.data?.find(r => r.suite === headRun?.suite && r.id !== head)?.id ?? ''
  const cmp = useApi(() => base && head ? evalApi.compare(base, head) : Promise.resolve(null as Comparison | null), [base, head])
  const set = (k: string, v: string) => setParams(p => { p.set(k, v); return p }, { replace: true })
  if (!runs.data) return <Loading error={runs.error} />
  const opt = runs.data.map(r => <option key={r.id} value={r.id}>{r.suite} · v{r.agent_version} · {ago(r.started_at)}</option>)
  const c = cmp.data
  const flips = c?.scenarios.filter(s => s.base_pass !== s.head_pass) ?? []
  return <>
    <PageHead title="Compare runs" sub="Did the change help? Deltas are tested for significance before they are coloured." />
    <div className="filters">
      <label className="row" style={{ gap: 6 }}><span className="hint">Base</span><select value={base} onChange={e => set('base', e.target.value)} aria-label="Base run">{opt}</select></label>
      <span aria-hidden="true">→</span>
      <label className="row" style={{ gap: 6 }}><span className="hint">Head</span><select value={head} onChange={e => set('head', e.target.value)} aria-label="Head run">{opt}</select></label>
    </div>
    {!c ? <Loading error={cmp.error} /> : <>
      <div className="grid h2 ov-block">
        {[['Base', c.base], ['Head', c.head]].map(([l, r]) => typeof r === 'string' ? null : (
          <section key={l as string} className="card"><div className="card-head"><h2>{l as string}: <Link to={`/eval/runs/${r.id}`} className="mono">{r.id}</Link></h2><span className="hint">v{r.agent_version} · {r.conversations} calls</span></div>
            <div className="stat-value">{pct(r.pass_rate, 1)}</div><CIBar rate={r.pass_rate} lo={r.ci_low} hi={r.ci_high} /></section>))}
      </div>
      <section className="card table-wrap ov-block" aria-label="Metric deltas">
        <table><thead><tr><th>Metric</th><th>Base</th><th>Head</th><th>Delta</th><th>p-value</th><th>Result</th></tr></thead>
          <tbody>{c.metrics.map(m => {
            const better = lowerBetter(m.metric) ? m.delta < 0 : m.delta > 0
            return <tr key={m.metric} className={m.significant ? 'changed' : ''}>
              <td className="mono">{m.metric}</td><td className="num">{fmt(m.metric, m.base)}</td><td className="num">{fmt(m.metric, m.head)}</td>
              <td className={`num ${m.significant ? (better ? 'diff-down' : 'diff-up') : 'muted'}`}>{m.delta > 0 ? '+' : ''}{fmt(m.metric, m.delta)}</td>
              <td className="num">{m.p_value < 0.001 ? '< 0.001' : m.p_value.toFixed(3)}</td>
              <td>{m.significant ? <span className={`badge ${better ? 'HELD' : 'BREACHED'}`}>{better ? 'better' : 'worse'} · significant</span> : <span className="badge">no significant change</span>}</td>
            </tr>
          })}</tbody></table>
      </section>
      <section className="card" aria-labelledby="flip-h">
        <div className="card-head"><h2 id="flip-h">Scenario flips</h2><span className="hint">a scenario passes when ≥ 80% of its calls pass</span></div>
        {flips.length === 0 ? <p className="empty-inline">No scenario changed state.</p> : (
          <ul className="mini-list">{flips.map(s => <li key={s.id}><span className="title mono">{s.id}</span><span className={`badge ${s.head_pass ? 'HELD' : 'BREACHED'}`}>{s.head_pass ? 'fail → pass' : 'pass → fail'}</span></li>)}</ul>
        )}
        <p className="hint" style={{ marginBottom: 0 }}>{c.scenarios.length - flips.length} scenarios unchanged.</p>
      </section>
    </>}
  </>
}
