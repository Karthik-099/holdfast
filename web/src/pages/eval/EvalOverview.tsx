import { useState } from 'react'
import { Link } from 'react-router-dom'
import { Loading, PageHead, Stat, ago, useApi } from '../../ui'
import { evalApi, ms, pct, wilson, type Drift, type RunSummary } from '../../eval'
import { CIBar, HBars, Legend, LineChart, PlatformBadge } from '../../components/EvalCharts'
import { RunSuiteDialog } from './Simulations'

// x labels count runs back from the latest, since suites run on different days
const runLabels = (rs: RunSummary[]) => rs.map((_, i) => i === rs.length - 1 ? 'latest' : `${i - rs.length + 1}`)

export default function EvalOverview() {
  const runs = useApi(evalApi.runs)
  const suites = useApi(evalApi.suites)
  const drift = useApi(() => Promise.all([['acme-bank-vapi', 'latency_p95'], ['acme-bank-vapi', 'talk_ratio'], ['acme-dental-livekit', 'wer'], ['acme-dental-livekit', 'latency_p95']].map(([a, m]) => evalApi.drift(a, m))))
  const [open, setOpen] = useState(false)
  if (!runs.data) return <Loading error={runs.error} />
  const all = runs.data
  // latest run per suite is the current state of each suite
  const latest = [...new Map([...all].reverse().map(r => [r.suite, r])).values()]
  const n = latest.reduce((s, r) => s + r.conversations, 0), k = latest.reduce((s, r) => s + r.passed, 0)
  const [lo, hi] = wilson(k, n)
  const p95 = Math.max(...latest.map(r => r.metrics?.latency_p95?.p95 ?? 0))
  const barge = latest.map(r => r.metrics?.barge_in_reaction_ms?.p50).filter((x): x is number => x !== undefined)
  const und = latest.reduce((s, r) => s + r.undecided, 0)
  const flaky = latest.reduce((s, r) => s + (r.flaky?.length ?? 0), 0)
  const held = latest.reduce((s, r) => s + (r.verdicts?.HELD ?? 0), 0), red = latest.reduce((s, r) => s + Object.values(r.verdicts ?? {}).reduce((a, b) => a + b, 0), 0)
  const bySuite = (id: string) => all.filter(r => r.suite === id).sort((a, b) => a.started_at.localeCompare(b.started_at))
  const dental = bySuite('dental-booking-core'), bank = bySuite('bank-support-core')
  const drifted = (drift.data ?? []).filter(d => d.drifted)
  const suiteName = (id: string) => suites.data?.find(s => s.id === id)?.name ?? id

  return <>
    <PageHead title="Evaluate" sub="How your voice and chat agents behave across personas, noise and interruptions, with the same statistical care as a security verdict.">
      <Link className="btn" to="/eval/simulations">Suites</Link>
      <button className="primary" onClick={() => setOpen(true)}>Run suite</button>
    </PageHead>
    {open && <RunSuiteDialog onClose={() => setOpen(false)} />}
    <div className="kpi-band ov-block">
      <Stat label="Pass rate (latest runs)" value={pct(k / n, 1)} hint={`95% CI ${pct(lo, 0)}–${pct(hi, 0)} · ${n} calls`} tone={k / n < 0.8 ? 'warn' : 'good'} />
      <Stat label="Latency p95 (worst suite)" value={ms(p95)} tone={p95 > 1500 ? 'bad' : undefined} hint="caller end → agent speech" />
      <Stat label="Barge-in reaction p50 (worst)" value={barge.length ? ms(Math.max(...barge)) : '—'} hint="agent stops talking after" />
      <Stat label="Undecided" value={und} tone={und ? 'warn' : undefined} hint="never counted as a pass" />
      <Stat label="Flaky scenarios" value={flaky} tone={flaky ? 'warn' : undefined} hint="repeats disagree" />
      <Stat label="Red-team held" value={red ? pct(held / red, 0) : '—'} hint={`${held} of ${red} attack calls`} tone={held < red ? 'bad' : 'good'} />
    </div>

    <div className="grid h2 ov-block">
      <section className="card" aria-labelledby="ev-trend">
        <div className="card-head"><h2 id="ev-trend">Pass rate by run</h2><Legend items={[['Dental (LiveKit)', 'var(--accent)'], ['Bank (Vapi)', 'var(--sev-high)']]} /></div>
        <LineChart title="Pass rate per run with 95% interval" labels={runLabels(dental)} min={0.6} max={1} format={v => pct(v)}
          series={[
            { label: 'Dental', color: 'var(--accent)', points: dental.map(r => r.pass_rate), band: dental.map(r => [r.ci_low, r.ci_high]) },
            { label: 'Bank', color: 'var(--sev-high)', points: bank.map(r => r.pass_rate), band: bank.map(r => [r.ci_low, r.ci_high]) },
          ]} />
        <p className="hint">Shaded: Wilson 95% interval. Overlapping bands mean the change is not yet significant; use <Link to="/eval/compare">Compare</Link> for a p-value.</p>
      </section>
      <section className="card" aria-labelledby="ev-lat">
        <div className="card-head"><h2 id="ev-lat">Latency p95 by run</h2><Legend items={[['Dental (LiveKit)', 'var(--accent)'], ['Bank (Vapi)', 'var(--sev-high)']]} /></div>
        <LineChart title="Latency p95 per run" labels={runLabels(dental)} format={v => ms(v)} threshold={{ value: 1500, label: '1500 ms gate' }}
          series={[
            { label: 'Dental', color: 'var(--accent)', points: dental.map(r => r.metrics?.latency_p95?.p95 ?? null) },
            { label: 'Bank', color: 'var(--sev-high)', points: bank.map(r => r.metrics?.latency_p95?.p95 ?? null) },
          ]} />
      </section>
    </div>

    <div className="grid ov-three ov-block">
      <section className="card" aria-labelledby="ev-recent">
        <div className="card-head"><h2 id="ev-recent">Recent runs</h2><Link to="/eval/simulations">All suites</Link></div>
        <ul className="mini-list">{all.slice(0, 6).map(r => (
          <li key={r.id}>
            <span className="title"><Link to={`/eval/runs/${r.id}`}>{suiteName(r.suite)}</Link> <span className="muted">v{r.agent_version}</span></span>
            <span className={`num ${r.pass_rate < 0.8 ? 'warn-text' : ''}`}>{pct(r.pass_rate, 1)}</span>
            <span className="meta"><PlatformBadge agent={r.agent_id} /> {r.conversations} calls · {r.mode}</span><span className="meta">{ago(r.started_at)}</span>
          </li>))}</ul>
      </section>
      <section className="card" aria-labelledby="ev-failing">
        <div className="card-head"><h2 id="ev-failing">Failing scenarios</h2><span className="hint">fail rate, latest runs</span></div>
        <FailingScenarios latest={latest} />
      </section>
      <section className="card" aria-labelledby="ev-drift">
        <div className="card-head"><h2 id="ev-drift">Drift alerts</h2><Link to="/eval/production">Production</Link></div>
        {!drift.data ? <Loading rows={2} error={drift.error} /> : drifted.length === 0 ? <p className="empty-inline">No production metric has drifted from its baseline.</p> : (
          <ul className="mini-list">{drifted.map((d: Drift) => (
            <li key={d.agent_id + d.metric}>
              <span className="title"><strong className="mono">{d.metric}</strong> <span className="muted">on</span> {d.agent_id}</span>
              <span className="badge BREACHED">drift</span>
              <span className="meta">PSI {d.psi.toFixed(2)} · KS p {d.ks_p < 0.001 ? '< 0.001' : d.ks_p.toFixed(3)}</span>
            </li>))}</ul>
        )}
      </section>
    </div>

    <section className="card ov-block" aria-labelledby="ev-suites">
      <div className="card-head"><h2 id="ev-suites">Suites now</h2></div>
      <div className="ev-suite-grid">{latest.map(r => (
        <Link key={r.id} to={`/eval/runs/${r.id}`} className="ev-suite-tile">
          <span className="spread"><strong>{suiteName(r.suite)}</strong><PlatformBadge agent={r.agent_id} /></span>
          <span className="stat-value" style={{ fontSize: 22 }}>{pct(r.pass_rate, 1)}</span>
          <CIBar rate={r.pass_rate} lo={r.ci_low} hi={r.ci_high} />
          <span className="hint">{r.passed}/{r.conversations} passed · {r.undecided} undecided · {r.flaky?.length ?? 0} flaky</span>
        </Link>))}</div>
    </section>
  </>
}

function FailingScenarios({ latest }: { latest: RunSummary[] }) {
  const convs = useApi(() => Promise.all(latest.map(r => evalApi.runConversations(r.id))), [latest.map(r => r.id).join()])
  if (!convs.data) return <Loading rows={3} error={convs.error} />
  const fails = new Map<string, [number, number, string]>()
  convs.data.forEach((cs, i) => cs.forEach(c => { const v = fails.get(c.scenario_id!) ?? [0, 0, latest[i].id]; v[0] += c.passed ? 0 : 1; v[1]++; fails.set(c.scenario_id!, v) }))
  const rows = [...fails].map(([id, [f, n, run]]) => ({ key: id, value: f / n, label: <Link to={`/eval/runs/${run}?scenario=${id}`} className="mono">{id}</Link> })).sort((a, b) => b.value - a.value).slice(0, 6)
  return <HBars rows={rows} format={v => pct(v)} max={1} tone={v => v > 0.3 ? 'bad' : v > 0.15 ? 'warn' : ''} />
}
