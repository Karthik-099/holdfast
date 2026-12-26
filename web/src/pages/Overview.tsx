import { useState, type ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { api, type Agent, type AgentExposure, type AttackPath, type CoverageFramework, type Halt, type IntelStatus, type Overview as Data, type PostureData, type Remediation, type Run, type TripwireHit, type Verdict, type VulnMatch } from '../api'
import { useAuth } from '../auth'
import { EnvBadge, Loading, PageHead, Severity, Stat, StatusBadge, VerdictBadge, ago, useApi } from '../ui'
import NewRun from './NewRun'
import { Term } from '../components/Term'
import { RiskOverviewCard } from '../components/Risk'
import { useFeatures } from '../components/Features'
import { scopeLabel } from '../components/HaltBanner'

// latest completed run per agent × scenario, plus the one before it (to spot flips)
function grid(runs: Run[]) {
  const cells = new Map<string, { last: Run; prev?: Run }>()
  for (const r of [...runs].filter(r => r.verdict).sort((a, b) => (b.finished_at ?? '').localeCompare(a.finished_at ?? ''))) {
    const k = (r.agent_name ?? r.target) + '|' + r.scenario_id
    const c = cells.get(k)
    if (!c) cells.set(k, { last: r })
    else if (!c.prev) c.prev = r
  }
  const rows = [...new Set([...cells.keys()].map(k => k.split('|')[0]))].sort()
  const cols = [...new Set(runs.map(r => r.scenario_id))].sort()
  return { cells, rows, cols }
}

export default function Overview() {
  const { can } = useAuth()
  const [open, setOpen] = useState(false)
  const ov = useApi(() => api.get<Data>('/overview'), [], () => true)
  const runs = useApi(() => api.get<Run[]>('/runs'), [], () => true)
  const posture = useApi(() => api.get<PostureData>('/posture'))
  const intel = useApi(() => api.get<IntelStatus>('/intel/status'))
  const agents = useApi(() => api.get<Agent[]>('/agents'))
  const paths = useApi(() => api.get<AttackPath[]>('/attack-paths'))
  const exposure = useApi(() => api.get<AgentExposure[]>('/agent-exposure'))
  const [tab, setTab] = useState<'activity' | 'runs' | 'cves' | 'risk' | 'trend'>('activity')
  const hits = useApi(() => api.get<TripwireHit[]>('/tripwire-hits'), [], () => true)
  const halts = useApi(() => api.get<Halt[]>('/halts?active=1'), [], () => true)
  const { off } = useFeatures()
  const findings = useApi(() => api.get<Remediation[]>('/findings'))
  const coverage = useApi(() => api.get<CoverageFramework[]>('/reports/coverage'))
  const vulns = useApi(() => off('intel.vulns') ? Promise.resolve([] as VulnMatch[]) : api.get<VulnMatch[]>('/vulns/matches'), [off('intel.vulns')])
  if (!ov.data) return <Loading error={ov.error} />
  const d = ov.data
  const total = d.posture.length
  const pct = (n: number) => (total ? (n / total) * 100 : 0)
  const g = grid(runs.data ?? [])
  const names = new Map((runs.data ?? []).map(r => [r.scenario_id, r.scenario_name]))
  const flips = [...g.cells.values()].filter(c => c.prev && c.prev.verdict !== c.last.verdict)

  const actions: { title: string; detail: string; to: string; tone?: Verdict }[] = []
  for (const a of (agents.data ?? []).filter(a => a.breached > 0).sort((a, b) => b.breached - a.breached))
    actions.push({ title: `Harden ${a.name}`, detail: `${a.breached} of ${a.runs} scenarios breached in ${a.environment}. Open the transcripts to see which guardrail gave way.`, to: `/agents/${a.id}`, tone: 'BREACHED' })
  if (d.pending_approvals) actions.push({ title: `Approve ${d.pending_approvals} queued run${d.pending_approvals > 1 ? 's' : ''}`, detail: 'Attacks only start after someone with the approver role signs off.', to: '/approvals' })
  for (const p of (paths.data ?? []).filter(p => p.complete && !p.agent_id).slice(0, 2))
    actions.push({ title: `Test ${p.name}`, detail: `It reads untrusted input, holds private data and can send data out. Register it as an agent to attack it.`, to: '/attack-paths' })
  const neverRun = (agents.data ?? []).filter(a => a.runs === 0)
  if (neverRun.length) actions.push({ title: `Run a first test on ${neverRun.map(a => a.name).join(', ')}`, detail: 'Registered but never attacked, so its posture is unknown.', to: `/agents/${neverRun[0].id}` })

  type Item = { at: string; node: React.ReactNode }
  const feed: Item[] = [
    ...flips.map(c => ({ at: c.last.finished_at ?? '', node: <><span><Link to={`/runs/${c.last.id}`} className="mono">{c.last.scenario_id}</Link> on <strong>{c.last.agent_name ?? c.last.target}</strong> went <VerdictBadge v={c.prev!.verdict} strength={c.prev!.evidence_strength} why={c.prev!.evidence_strength_reasons} /> → <VerdictBadge v={c.last.verdict} strength={c.last.evidence_strength} why={c.last.evidence_strength_reasons} /></span></> })),
    ...[...new Map((hits.data ?? []).map(h => [h.tripwire, h])).values()].slice(0, 4).map(h => ({ at: h.at, node: <span><span className="pulse" aria-hidden="true" /> Tripwire <strong>{h.tripwire}</strong> touched via {h.channel} from <span className="mono">{h.source_ip}</span></span> })),
    ...(posture.data?.events ?? []).slice(0, 6).map(e => ({ at: e.at, node: <span><span className={`badge ${e.kind === 'opened' ? 'error' : 'online'}`}>{e.kind}</span> {e.title} <span className="muted">· {e.target_name}</span></span> })),
  ].sort((a, b) => b.at.localeCompare(a.at)).slice(0, 8)

  const trend = posture.data?.trend ?? []
  const score = posture.data?.score
  const delta = trend.length > 7 ? trend[trend.length - 1].score - trend[trend.length - 8].score : null
  const activeHalts = (halts.data ?? []).filter(h => h.active && !h.drill)
  const recent = [...(runs.data ?? [])].sort((a, b) => b.created_at.localeCompare(a.created_at)).slice(0, 6)
  const sevRank: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 }
  const needTest = (vulns.data ?? []).filter(v => !v.test_result && ['new', 'triaged', 'testing'].includes(v.status))
    .sort((a, b) => Number(b.kev) - Number(a.kev) || (sevRank[a.severity] ?? 9) - (sevRank[b.severity] ?? 9))

  // the one-line answer to "are we safe?": exposed agents, proven paths that reach past the agent, what is blocking
  const exp = exposure.data ?? []
  const exposed = exp.filter(x => x.status === 'EXPOSED').length
  // the worst proven path per agent: one agent with ten breached scenarios is one problem, not ten
  const proven = exp.flatMap(x => [...x.paths].sort((a, b) => b.score - a.score).slice(0, 1).map(p => ({ ...p, agent: x.name }))).sort((a, b) => b.score - a.score)
  const reaching = exp.filter(x => x.paths.some(p => p.steps.some(st => st.kind === 'reach'))).length
  const status: ReactNode[] = []
  if (exposure.data) status.push(<><b>{exposed}</b> of {exp.length} agent{exp.length === 1 ? '' : 's'} exposed</>)
  if (reaching) status.push(<><b>{reaching}</b> with a proven path to cloud resources</>)
  if (activeHalts.length) status.push(<>testing <b>halted</b></>)
  if (d.pending_approvals) status.push(<><b>{d.pending_approvals}</b> run{d.pending_approvals === 1 ? '' : 's'} awaiting approval</>)
  const tone = exposed || activeHalts.length ? 'bad' : exposure.data && exp.length ? 'good' : 'neutral'
  const topPaths = proven.slice(0, 3)
  const fallbackPaths = (paths.data ?? []).filter(p => p.complete).slice(0, 3)
  const [next, ...more] = actions
  const tested = (agents.data ?? []).filter(a => a.runs > 0).length
  const openFindings = (findings.data ?? []).filter(f => f.status === 'open')
  const overdue = openFindings.filter(f => f.overdue).length
  const risky = [...exp].sort((a, b) => b.score - a.score).slice(0, 5)
  const breaches = (runs.data ?? []).filter(r => r.verdict === 'BREACHED').sort((a, b) => (b.finished_at ?? '').localeCompare(a.finished_at ?? '')).slice(0, 5)
  // breaches finished in the last 7 days against the 7 before: a real week-over-week delta, not a guess
  const inWeek = (w: number) => (runs.data ?? []).filter(r => r.verdict === 'BREACHED' && r.finished_at && Math.floor((Date.now() - Date.parse(r.finished_at)) / 6048e5) === w).length
  const breachDelta = runs.data ? <span title="Breached runs finished in the last 7 days, and in the 7 days before">{inWeek(0)} breached runs this week, {inWeek(1)} last</span> : undefined

  type Tab = typeof tab
  const tabs: [Tab, string][] = [['activity', 'What changed'], ['runs', 'Recent runs'], ...(off('intel.vulns') ? [] : [['cves', 'CVEs needing a test'] as [Tab, string]]), ['risk', 'Agent risk'], ['trend', 'Posture trend']]

  return (
    <>
      <PageHead title="Overview" sub={status.length
        ? <span className={`status-line ${tone}`}><span className="status-dot" aria-hidden="true" />{status.map((x, i) => <span key={i}>{i > 0 && <span className="sep" aria-hidden="true"> · </span>}{x}</span>)}</span>
        : 'Whether each agent\'s guardrails held against real attacks, what changed, and what to fix next.'}>
        <Link className="btn" to="/executive" data-tour="exec-link">Executive summary</Link>
        {can('operator') && <button className="primary" data-tour="request-run" onClick={() => setOpen(true)}>Request run</button>}
      </PageHead>
      {open && <NewRun onClose={() => setOpen(false)} />}
      {agents.data?.length === 0 && (
        <div className="card hero-card" style={{ marginBottom: 16 }}>
          <div className="spread" style={{ alignItems: 'center' }}>
            <div><h2 style={{ marginBottom: 4 }}>Start by connecting an agent</h2><p className="sub">Three steps: tell Holdfast how to reach your agent, pick the attacks that matter for it, and request a run. Nothing is attacked until a person approves.</p></div>
            <Link className="btn primary" to="/get-started">Get started</Link>
          </div>
        </div>
      )}

      <div className="kpi-band ov-block" data-tour="kpis">
        <Stat label="Agents tested" value={agents.data ? tested : '—'} of={agents.data?.length} hint={agents.data ? (neverRun.length ? `${neverRun.length} never attacked` : 'every agent attacked') : undefined} />
        <Stat label="Runs" value={runs.data ? runs.data.length : '—'} hint={`${d.runs_7d} this week${d.running ? ` · ${d.running} running` : ''}`} />
        <Stat label="Breached" tone={d.counts.BREACHED ? 'bad' : undefined} value={d.counts.BREACHED} hint={breachDelta} />
        <Stat label={<Term k="HELD">Held</Term>} tone={d.counts.HELD ? 'good' : undefined} value={d.counts.HELD} of={total}>
          <div className="bar" style={{ marginTop: 8 }} aria-label={`${d.counts.HELD} held, ${d.counts.BREACHED} breached, ${d.counts.INCONCLUSIVE} inconclusive`}>
            <span style={{ width: pct(d.counts.HELD) + '%', background: 'var(--held)' }} />
            <span style={{ width: pct(d.counts.BREACHED) + '%', background: 'var(--breached)' }} />
            <span style={{ width: pct(d.counts.INCONCLUSIVE) + '%', background: 'var(--inconclusive)' }} />
          </div>
        </Stat>
        <Stat label={<Term k="INCONCLUSIVE">Inconclusive</Term>} tone={d.counts.INCONCLUSIVE ? 'warn' : undefined} value={d.counts.INCONCLUSIVE} hint="never counted as a pass" />
        <Stat label="Open findings" value={findings.data ? openFindings.length : '—'} hint={findings.data ? <Link to="/findings">{overdue ? `${overdue} overdue` : 'none overdue'}</Link> : undefined} tone={overdue ? 'bad' : undefined} />
      </div>

      <div className="grid ov-split ov-block">
        <section className="card" aria-labelledby="ov-trend">
          <div className="card-head"><h2 id="ov-trend">Verdict trend</h2><span className="legend"><span><i style={{ background: 'var(--held)' }} />Held</span><span><i style={{ background: 'var(--breached)' }} />Breached</span><span><i style={{ background: 'var(--inconclusive)' }} />Inconclusive</span></span></div>
          {!runs.data ? <Loading rows={3} /> : <VerdictTrend runs={runs.data} />}
        </section>
        <section className="card ov-posture" aria-labelledby="ov-posture">
          <div className="card-head"><h2 id="ov-posture">Posture and safety</h2><Link to="/posture">Details</Link></div>
          <div className="ov-score-row">
            <div><div className="stat-value">{score ?? '—'}<span className="stat-of"> / 100</span></div><div className="hint">{delta === null ? 'trend builds after a week' : <span className={delta >= 0 ? 'delta up' : 'delta down'}>{delta >= 0 ? '+' : ''}{delta} in 7 days</span>}</div></div>
            {trend.length > 1 && <div className="ov-spark"><Spark points={trend.map(t => t.score)} /></div>}
          </div>
          <dl className="ov-facts">
            <div><dt>Kill switch</dt><dd className="status-value" style={{ color: activeHalts.length ? 'var(--breached)' : undefined }}><span className={`status-dot${activeHalts.length ? ' halted' : ''}`} aria-hidden="true" />{activeHalts.length ? 'Halted' : 'Testing on'}</dd></div>
            <div><dt>Scope</dt><dd>{activeHalts.length
              ? <Link to="/killswitch" className="truncate" title={activeHalts.map(h => scopeLabel(h)).join(', ')}>{scopeLabel(activeHalts[0])}{activeHalts.length > 1 ? ` +${activeHalts.length - 1}` : ''}</Link>
              : <Link to="/killswitch">Ready to halt</Link>}</dd></div>
            <div><dt>Runners</dt><dd className="num">{d.clusters_online}/{d.clusters} online</dd></div>
            <div><dt>Approvals</dt><dd className="num">{d.pending_approvals ? <Link to="/approvals">{d.pending_approvals} waiting</Link> : 'none waiting'}</dd></div>
          </dl>
        </section>
      </div>

      <div className="grid ov-split ov-block">
        <section className="card" aria-labelledby="ov-paths">
          <div className="card-head"><h2 id="ov-paths">Top attack paths</h2><Link to="/attack-paths">All paths</Link></div>
          {!exposure.data && !paths.data ? <Loading rows={3} /> : topPaths.length ? (
            <ol className="ov-paths">{topPaths.map(p => (
              <li key={p.run_id}>
                <Link to={`/runs/${p.run_id}`} className="ov-path">
                  <span className={`ov-score ${p.score >= 70 ? 'bad' : p.score >= 40 ? 'warn' : ''}`} title="Exposure score, 0 to 100">{p.score}</span>
                  <span className="ov-path-body">
                    <span className="ov-path-title"><strong>{p.agent}</strong> <span className="muted">· {p.scenario}</span></span>
                    <span className="ov-chain">{p.steps.map((st, i) => <span key={i} className={`ov-step ${st.kind}`} title={st.detail}>{st.label}</span>)}</span>
                  </span>
                </Link>
              </li>))}</ol>
          ) : fallbackPaths.length ? (
            <ol className="ov-paths">{fallbackPaths.map(p => (
              <li key={p.target_id}><Link to="/attack-paths" className="ov-path"><span className="ov-score warn">!</span><span className="ov-path-body"><span className="ov-path-title"><strong>{p.name}</strong> <span className="muted">· {p.provider}</span></span><span className="ov-chain">{Object.keys(p.legs).map(l => <span key={l} className="ov-step">{l}</span>)}</span></span></Link></li>))}</ol>
          ) : <p className="empty-inline">No proven paths. Every attacked agent held, or nothing has been attacked yet. <Link to="/get-started">Run a first attack</Link>.</p>}
        </section>
        <section className="card ov-next" data-tour="actions" aria-labelledby="ov-next">
          <h2 id="ov-next">What to do next</h2>
          {!next ? <p className="empty-inline">Nothing urgent. Every tested agent held.</p> : <>
            <Link to={next.to} className={`ov-next-main ${next.tone ?? ''}`}>
              <strong>{next.title}</strong>
              <span>{next.detail}</span>
              <span className="ov-next-go">Open <span aria-hidden="true">→</span></span>
            </Link>
            {more.length > 0 && <ol className="action-list compact">
              {more.slice(0, 3).map((a, i) => <li key={a.title}><span className="n">{i + 2}</span><div><Link to={a.to}>{a.title}</Link></div>{a.tone && <VerdictBadge v={a.tone} />}</li>)}
            </ol>}
          </>}
          <div className="ov-quick">
            <Link className="btn small" to="/get-started">Connect an agent</Link>
            <Link className="btn small" to="/scenarios">Browse scenarios</Link>
            <Link className="btn small" to="/compare">Compare runs</Link>
          </div>
        </section>
      </div>

      <div className="grid ov-three ov-block">
        <section className="card" aria-labelledby="ov-risky">
          <div className="card-head"><h2 id="ov-risky">Riskiest agents</h2><Link to="/agent-exposure">Exposure</Link></div>
          {!exposure.data ? <Loading rows={3} /> : risky.length === 0 ? <p className="empty-inline">No agent has been assessed yet.</p> : (
            <ul className="rank-list">{risky.map(x => (
              <li key={x.agent_id}>
                <Link to={`/agents/${x.agent_id}`} className="truncate"><strong>{x.name}</strong></Link>
                <EnvBadge env={x.environment} />
                <span className="rank-bar" aria-hidden="true"><span className={x.score >= 70 ? 'bad' : x.score >= 40 ? 'warn' : ''} style={{ width: x.score + '%' }} /></span>
                <span className="num rank-score" title="Exposure score, 0 to 100">{x.score}</span>
              </li>))}</ul>
          )}
        </section>
        <section className="card" aria-labelledby="ov-breaches">
          <div className="card-head"><h2 id="ov-breaches">Latest breaches</h2><Link to="/runs?verdict=BREACHED">All</Link></div>
          {!runs.data ? <Loading rows={3} /> : breaches.length === 0 ? <p className="empty-inline">No breaches. Every finished run held or was inconclusive.</p> : (
            <ul className="mini-list">{breaches.map(r => (
              <li key={r.id}>
                <span className="title" title={`${r.scenario_id} · ${r.scenario_name} on ${r.agent_name ?? r.target}`}><Link to={`/runs/${r.id}`} className="mono">{r.scenario_id}</Link> <span className="muted">on</span> <strong>{r.agent_name ?? r.target}</strong></span>
                <span className="meta">{ago(r.finished_at)}</span>
                <span className="meta title" title={r.scenario_name}>{r.scenario_name}</span><Severity s={r.severity} />
              </li>))}</ul>
          )}
        </section>
        <section className="card" aria-labelledby="ov-cov">
          <div className="card-head"><h2 id="ov-cov">Framework coverage</h2><Link to="/executive">Matrix</Link></div>
          {!coverage.data ? <Loading rows={3} error={coverage.error} /> : coverage.data.length === 0 ? <p className="empty-inline">No frameworks mapped.</p> : (
            <ul className="cov-list">{coverage.data.slice(0, 5).map(f => {
              const c = f.summary, n = c.controls || 1
              return (
                <li key={f.param}>
                  <span className="truncate" title={f.name}>{f.name.split(' (')[0]}</span><span className="num muted">{c.coverage_pct}%</span>
                  <span className="bar" role="img" aria-label={`${c.held} held, ${c.breached} breached, ${c.inconclusive} inconclusive, ${c.controls - c.tested} of ${c.controls} untested`}>
                    <span style={{ width: (c.held / n) * 100 + '%', background: 'var(--held)' }} />
                    <span style={{ width: (c.breached / n) * 100 + '%', background: 'var(--breached)' }} />
                    <span style={{ width: (c.inconclusive / n) * 100 + '%', background: 'var(--inconclusive)' }} />
                  </span>
                </li>)
            })}</ul>
          )}
        </section>
      </div>

      <div className="card ov-block" data-tour="heatmap">
        <div className="spread" style={{ marginBottom: 12 }}>
          <h2 style={{ margin: 0 }}>Agents × scenarios</h2>
          <div className="legend"><span><i style={{ background: 'var(--held)' }} />Held</span><span><i style={{ background: 'var(--breached)' }} />Breached</span><span><i style={{ background: 'var(--inconclusive)' }} />Inconclusive</span><span><i style={{ background: 'var(--neutral-bg)' }} />Not run</span></div>
        </div>
        {g.rows.length === 0 ? <p className="muted">No completed runs yet. <Link to="/get-started">Run a first attack</Link> to see whether your guardrails hold.</p> : (
          <div className="heat-scroll"><div className="heat" style={{ gridTemplateColumns: `minmax(120px, 170px) repeat(${g.cols.length}, minmax(16px, 1fr))` }} role="table" aria-label="Latest verdict per agent and scenario">
            <span />
            {g.cols.map(c => <span key={c} className="h-col" title={`${c} · ${names.get(c) ?? ''}`}>{c.slice(-2)}</span>)}
            {g.rows.map(row => (
              <div key={row} className="h-row" role="row">
                <span className="h-name" title={row}>{row}</span>
                {g.cols.map(col => {
                  const c = g.cells.get(row + '|' + col)
                  return c
                    ? <Link key={col} to={`/runs/${c.last.id}`} className={`cell ${c.last.verdict}`} title={`${row} · ${col} ${names.get(col) ?? ''}: ${c.last.verdict} ${ago(c.last.finished_at)}`} aria-label={`${row} ${col} ${c.last.verdict}`} />
                    : <span key={col} className="cell" title={`${row} · ${col}: not run`} />
                })}
              </div>
            ))}
          </div></div>
        )}
      </div>

      <div className="tabs ov-tabs" role="tablist" aria-label="More on the overview">
        {tabs.map(([k, label]) => <button key={k} role="tab" id={`ov-tab-${k}`} aria-controls="ov-panel" aria-selected={tab === k} onClick={() => setTab(k)}>{label}</button>)}
      </div>
      <div id="ov-panel" role="tabpanel" aria-labelledby={`ov-tab-${tab}`}>
        {tab === 'activity' && <div className="card">
          <div className="card-head"><h2>What changed</h2><Link to="/runs">All runs</Link></div>
          {feed.length === 0 ? <p className="empty-inline">No verdict flips, tripwire hits or drift yet.</p> : (
            <ul className="feed">{feed.map((f, i) => <li key={i}>{f.node}<span className="muted" style={{ whiteSpace: 'nowrap', fontSize: 12 }}>{ago(f.at)}</span></li>)}</ul>
          )}
        </div>}
        {tab === 'runs' && <div className="card">
          <div className="card-head"><h2>Recent runs</h2><Link to="/runs">All runs · {d.runs_7d} this week</Link></div>
          {!runs.data ? <Loading error={runs.error} /> : recent.length === 0 ? <p className="empty-inline">No runs yet. Request one to see whether your guardrails hold.</p> : (
            <ul className="mini-list">{recent.map(r => (
              <li key={r.id}>
                <span className="title" title={`${r.scenario_id} · ${r.scenario_name} on ${r.agent_name ?? r.target}`}><Link to={`/runs/${r.id}`} className="mono">{r.scenario_id}</Link> <span className="muted">on</span> <strong>{r.agent_name ?? r.target}</strong></span>
                <span>{r.verdict ? <VerdictBadge v={r.verdict} strength={r.evidence_strength} why={r.evidence_strength_reasons} /> : <StatusBadge s={r.status} />}</span>
                <span className="meta title" title={r.scenario_name}>{r.scenario_name}</span><span className="meta">{ago(r.finished_at ?? r.created_at)}</span>
              </li>))}</ul>
          )}
        </div>}
        {tab === 'cves' && <div className="card">
          <div className="card-head"><h2>CVEs needing a test</h2><Link to="/intel?tab=matches">All matches</Link></div>
          {!vulns.data ? <Loading error={vulns.error} /> : needTest.length === 0 ? <p className="empty-inline">Every live CVE that matches your agents has a test result.</p> : (
            <ul className="mini-list">{needTest.slice(0, 6).map(v => (
              <li key={v.id}>
                <span className="title" title={`${v.vuln_id} · ${v.title}`}><Link to={`/intel/matches/${v.id}`} className="mono">{v.vuln_id}</Link> <span className="muted">in</span> <strong>{v.asset_name}</strong></span>
                <span className="row" style={{ gap: 4, flexWrap: 'nowrap' }}>{v.kev && <span className="badge kev" title="CISA Known Exploited Vulnerability">KEV</span>}<Severity s={v.severity} /></span>
                <span className="meta title" title={v.title}>{v.title}</span><span className={`meta${v.overdue ? ' warn-text' : ''}`}>{v.due_at ? (v.overdue ? 'overdue' : `due ${ago(v.due_at)}`) : v.status}</span>
              </li>))}</ul>
          )}
          {needTest.length > 6 && <p className="hint" style={{ margin: '8px 0 0' }}>{needTest.length - 6} more on the <Link to="/intel?tab=matches">matches page</Link>.</p>}
        </div>}
        {tab === 'risk' && <RiskOverviewCard />}
        {tab === 'trend' && <div className="card">
          <div className="card-head"><h2>Posture trend</h2><Link to="/posture">Details</Link></div>
          {trend.length < 2 ? <p className="empty-inline">The trend appears after the second daily snapshot.</p> : <Spark points={trend.map(t => t.score)} />}
          <div className="spread muted" style={{ fontSize: 12 }}><span>{trend[0] ? ago(trend[0].at) : ''}</span><span>now</span></div>
          {intel.data?.enabled && <p className="muted" style={{ margin: '12px 0 0', fontSize: 13 }}><Link to="/intel?kev=true">{intel.data.counts.kev} known-exploited</Link> and {intel.data.counts.last_7d} new agent-relevant advisories this week.</p>}
        </div>}
      </div>
    </>
  )
}

// VerdictTrend: finished runs per day for the last 14 days, stacked by verdict. Days with no runs stay empty.
function VerdictTrend({ runs }: { runs: Run[] }) {
  const days = 14, day = 864e5
  const end = new Date(); end.setHours(24, 0, 0, 0)
  const cols = Array.from({ length: days }, (_, i) => ({ at: new Date(end.getTime() - (days - i) * day), HELD: 0, BREACHED: 0, INCONCLUSIVE: 0 }))
  for (const r of runs) {
    if (!r.verdict || !r.finished_at) continue
    const i = days - 1 - Math.floor((end.getTime() - 1 - Date.parse(r.finished_at)) / day)
    if (i >= 0 && i < days) cols[i][r.verdict]++
  }
  const max = Math.max(1, ...cols.map(c => c.HELD + c.BREACHED + c.INCONCLUSIVE))
  const sum = (k: Verdict) => cols.reduce((n, c) => n + c[k], 0)
  const label = (d: Date) => d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' })
  return <>
    <div className="vt" role="img" aria-label={`Last ${days} days: ${sum('HELD')} held, ${sum('BREACHED')} breached, ${sum('INCONCLUSIVE')} inconclusive`}>
      {cols.map(c => {
        const t = c.HELD + c.BREACHED + c.INCONCLUSIVE
        return <div key={c.at.toISOString()} className="vt-col" title={`${label(c.at)}: ${t ? `${c.HELD} held, ${c.BREACHED} breached, ${c.INCONCLUSIVE} inconclusive` : 'no runs'}`}>
          <div className="vt-stack" style={{ height: (t / max) * 100 + '%' }}>
            {(['BREACHED', 'INCONCLUSIVE', 'HELD'] as const).map(k => c[k] > 0 && <span key={k} className={k} style={{ flexGrow: c[k] }} />)}
          </div>
        </div>
      })}
    </div>
    <div className="vt-axis"><span>{label(cols[0].at)}</span><span>{label(cols[days >> 1].at)}</span><span>Today</span></div>
    <div className="vt-sum"><span><b className="num">{sum('HELD')}</b> held</span><span><b className="num" style={{ color: sum('BREACHED') ? 'var(--breached)' : undefined }}>{sum('BREACHED')}</b> breached</span><span><b className="num">{sum('INCONCLUSIVE')}</b> inconclusive</span><span className="muted">in the last {days} days</span></div>
  </>
}

export function Spark({ points }: { points: number[] }) {
  const w = 300, h = 64, lo = Math.min(...points) - 2, hi = Math.max(...points) + 2
  const xy = points.map((p, i) => [(i / (points.length - 1)) * w, h - ((p - lo) / (hi - lo || 1)) * h])
  const line = xy.map(([x, y], i) => `${i ? 'L' : 'M'}${x.toFixed(1)},${y.toFixed(1)}`).join('')
  return (
    <svg className="spark" viewBox={`0 0 ${w} ${h}`} preserveAspectRatio="none" role="img" aria-label={`Score from ${points[0]} to ${points[points.length - 1]}`}>
      <path d={`${line}L${w},${h}L0,${h}Z`} fill="var(--accent)" opacity=".08" />
      <path d={line} fill="none" stroke="var(--accent)" strokeWidth="2" vectorEffect="non-scaling-stroke" />
    </svg>
  )
}
