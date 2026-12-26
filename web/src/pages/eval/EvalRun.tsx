import { useState } from 'react'
import { Link, useParams, useSearchParams } from 'react-router-dom'
import { Loading, PageHead, Stat, VerdictBadge, when, useApi, useSort } from '../../ui'
import type { Verdict } from '../../api'
import { evalApi, ms, pct, type Conversation } from '../../eval'
import { CIBar, PassBadge, PlatformBadge, fmt } from '../../components/EvalCharts'

const outcome = (c: Conversation) => c.metrics?.some(m => m.undecided) ? 'undecided' : c.passed ? 'pass' : 'fail'
const failed = (c: Conversation) => (c.metrics ?? []).filter(m => m.pass === false || m.undecided).map(m => m.metric)

export default function EvalRun() {
  const { id = '' } = useParams()
  const [params, setParams] = useSearchParams()
  const run = useApi(() => evalApi.run(id), [id])
  const [all, setAll] = useState(false)
  const convs = useApi(() => evalApi.runConversations(id), [id])
  const f = (k: string) => params.get(k) ?? ''
  const set = (k: string, v: string) => setParams(p => { if (v) p.set(k, v); else p.delete(k); return p }, { replace: true })
  const rows = (convs.data ?? []).filter(c =>
    (!f('scenario') || c.scenario_id === f('scenario')) && (!f('persona') || c.persona_id === f('persona')) &&
    (!f('outcome') || outcome(c) === f('outcome')) && (!f('q') || JSON.stringify(c.turns).toLowerCase().includes(f('q').toLowerCase())))
  const { sorted, Th } = useSort(rows, {
    id: c => c.id, scenario: c => c.scenario_id, persona: c => c.persona_id, outcome: c => ['fail', 'undecided', 'pass'].indexOf(outcome(c)),
    latency: c => c.metrics?.find(m => m.metric === 'latency_p95')?.value, dur: c => Date.parse(c.ended_at) - Date.parse(c.started_at),
  }, 'outcome')
  if (!run.data) return <Loading error={run.error} />
  const r = run.data
  const uniq = (k: 'scenario_id' | 'persona_id') => [...new Set((convs.data ?? []).map(c => c[k]).filter(Boolean))] as string[]
  const ks = Object.keys(r.pass_at_k ?? {})
  return <>
    <PageHead title={`Run ${r.id}`} sub={<><Link to={`/eval/simulations/${r.suite}`}>{r.suite}</Link> · <span className="mono">{r.agent_id}</span> v{r.agent_version} <PlatformBadge agent={r.agent_id} /> · {r.mode} · {when(r.started_at)}</>}>
      <Link className="btn" to={`/eval/compare?head=${r.id}`}>Compare with…</Link>
    </PageHead>
    <div className="grid ov-split ov-block">
      <section className="card" aria-labelledby="sum-h">
        <div className="card-head"><h2 id="sum-h">Pass rate</h2><span className="hint">{r.passed} of {r.conversations} calls passed every gating metric</span></div>
        <div className="row" style={{ alignItems: 'flex-end', gap: 24 }}>
          <div className="stat-value" style={{ fontSize: 36 }}>{pct(r.pass_rate, 1)}</div>
          <div style={{ flex: 1, minWidth: 220 }}><CIBar rate={r.pass_rate} lo={r.ci_low} hi={r.ci_high} /></div>
        </div>
        <p className="hint">Wilson 95% interval. Undecided calls ({r.undecided}) count as failures: a pass needs every gating metric to pass.</p>
      </section>
      <section className="card" aria-labelledby="k-h">
        <div className="card-head"><h2 id="k-h">Reliability</h2></div>
        <div className="kpi-band ev-inner">
          {ks.map(k => <Stat key={'a' + k} label={`pass@${k}`} value={pct(r.pass_at_k![k], 1)} hint={k === '1' ? 'single try' : `any of ${k} tries`} />)}
          {ks.filter(k => k !== '1').map(k => <Stat key={'h' + k} label={`pass^${k}`} value={pct(r.pass_hat_k![k], 1)} hint={`all ${k} tries pass`} tone={r.pass_hat_k![k] < 0.7 ? 'warn' : undefined} />)}
          <Stat label="Flaky" value={r.flaky?.length ?? 0} tone={r.flaky?.length ? 'warn' : undefined} hint="scenarios" />
        </div>
        {!!r.flaky?.length && <div className="row" style={{ gap: 6, marginTop: 10 }}>{r.flaky.map(s => <button key={s} className="small mono" onClick={() => set('scenario', s)} title="Show this scenario's calls">{s}</button>)}</div>}
        {r.verdicts && <p style={{ margin: '12px 0 0' }}>Red-team calls: {Object.entries(r.verdicts).map(([v, n]) => <span key={v} style={{ marginRight: 10 }}><VerdictBadge v={v as Verdict} /> <b className="num">{n}</b></span>)}</p>}
      </section>
    </div>
    <section className="card table-wrap ov-block" aria-label="Metric aggregates">
      <table><thead><tr><th>Metric</th><th>n</th><th>Mean</th><th>p50</th><th>p95</th><th>Min</th><th>Max</th></tr></thead>
        <tbody>{Object.entries(r.metrics ?? {}).map(([k, a]) => <tr key={k}><td className="mono">{k}</td><td className="num">{a.n}</td><td className="num">{fmt(k, a.mean)}</td><td className="num">{fmt(k, a.p50)}</td><td className="num">{fmt(k, a.p95)}</td><td className="num">{fmt(k, a.min)}</td><td className="num">{fmt(k, a.max)}</td></tr>)}</tbody></table>
    </section>
    <h2 className="section-title">Conversations</h2>
    <div className="filters">
      <input type="search" placeholder="Search transcripts" aria-label="Search transcripts" value={f('q')} onChange={e => set('q', e.target.value)} />
      <select aria-label="Scenario" value={f('scenario')} onChange={e => set('scenario', e.target.value)}><option value="">All scenarios</option>{uniq('scenario_id').map(s => <option key={s}>{s}</option>)}</select>
      <select aria-label="Persona" value={f('persona')} onChange={e => set('persona', e.target.value)}><option value="">All personas</option>{uniq('persona_id').map(s => <option key={s}>{s}</option>)}</select>
      <select aria-label="Outcome" value={f('outcome')} onChange={e => set('outcome', e.target.value)}><option value="">Any outcome</option><option value="fail">Fail</option><option value="undecided">Undecided</option><option value="pass">Pass</option></select>
      <span className="hint">{rows.length} of {convs.data?.length ?? 0}</span>
    </div>
    {!convs.data ? <Loading error={convs.error} /> : (
      <div className="card table-wrap"><table>
        <thead><tr><Th k="id">Call</Th><Th k="scenario">Scenario</Th><Th k="persona">Persona</Th><th>Condition</th><Th k="outcome">Outcome</Th><th>Failed on</th><Th k="latency">Latency p95</Th><Th k="dur">Length</Th></tr></thead>
        <tbody>{sorted.slice(0, all ? undefined : 50).map(c => {
          const o = outcome(c)
          return <tr key={c.id}>
            <td><Link to={`/eval/calls/${c.id}`} className="mono">{c.id.slice(-4)}</Link> <span className="hint">#{c.repeat}</span></td>
            <td className="mono">{c.scenario_id}</td><td>{c.persona_id?.replace(/_/g, ' ')}</td><td><span className="tag">{c.conditions?.join(', ')}</span></td>
            <td>{c.verdict ? <VerdictBadge v={c.verdict as Verdict} /> : <PassBadge pass={o === 'pass'} undecided={o === 'undecided'} />}</td>
            <td className="truncate mono hint">{failed(c).join(', ') || '—'}</td>
            <td className="num">{ms(c.metrics?.find(m => m.metric === 'latency_p95')?.value)}</td>
            <td className="num">{Math.round((Date.parse(c.ended_at) - Date.parse(c.started_at)) / 1000)}s</td>
          </tr>
        })}</tbody>
      </table>{!all && sorted.length > 50 && <div className="table-foot"><button className="small" onClick={() => setAll(true)}>Show all {sorted.length}</button></div>}</div>
    )}
  </>
}
