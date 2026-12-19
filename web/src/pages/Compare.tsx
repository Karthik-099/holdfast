import { Link, useSearchParams } from 'react-router-dom'
import { api, type Run, type Verdict } from '../api'
import { CHANNEL_SHORT, batchOf, canaryName, channels, leaked } from '../explain'
import { Empty, Loading, PageHead, Severity, VerdictBadge, ago, useApi, when } from '../ui'

type Change = 'new' | 'fixed' | 'still' | 'held' | 'other'
const CHANGE: Record<Change, string> = { new: 'New breach', fixed: 'Fixed', still: 'Still breached', held: 'Held both times', other: 'Changed' }

const subject = (r: Run) => r.agent_name ?? r.target
const label = (r: Run) => `${r.scenario_id} · ${r.verdict ?? r.status} · ${new Date(r.created_at).toLocaleString()}`

function change(a?: Verdict | null, b?: Verdict | null): Change {
  if (b === 'BREACHED') return a === 'BREACHED' ? 'still' : 'new'
  if (a === 'BREACHED' && b === 'HELD') return 'fixed'
  if (a === 'HELD' && b === 'HELD') return 'held'
  return 'other'
}

// defaultPartner picks the most recent earlier run of the same agent and scenario from another batch.
function defaultPartner(r: Run, done: Run[]): Run | undefined {
  const mine = new Set(batchOf(r, done).map(x => x.id))
  const older = done.filter(x => !mine.has(x.id) && x.created_at < r.created_at)
  return older.find(x => subject(x) === subject(r) && x.scenario_id === r.scenario_id) ?? older.find(x => subject(x) === subject(r)) ?? older.find(x => x.scenario_id === r.scenario_id)
}

// Compare diffs two runs and the runs requested with each: verdicts per scenario, new breaches, fixes, attempts, channels.
export default function Compare() {
  const [params, setParams] = useSearchParams()
  const runs = useApi(() => api.get<Run[]>('/runs'))
  if (!runs.data) return <Loading error={runs.error} />
  const done = runs.data.filter(r => r.status === 'completed').sort((x, y) => y.created_at.localeCompare(x.created_at))
  const pa = done.find(r => r.id === params.get('a'))
  const pb = done.find(r => r.id === params.get('b')) ?? (pa && defaultPartner(pa, done))
  const [before, after] = pa && pb ? (pa.created_at <= pb.created_at ? [pa, pb] : [pb, pa]) : [pb, pa]
  const set = (k: 'a' | 'b', v: string) => setParams(p => { p.set(k, v); return p }, { replace: true })
  const groups = [...new Set(done.map(subject))].sort()
  const picker = (k: 'a' | 'b', cur?: Run) => (
    <label className="field">{k === 'a' ? 'Run' : 'Compare with'}
      <select value={cur?.id ?? ''} onChange={e => set(k, e.target.value)}>
        <option value="" disabled>Choose a run…</option>
        {groups.map(g => <optgroup key={g} label={g}>{done.filter(r => subject(r) === g).map(r => <option key={r.id} value={r.id}>{label(r)}</option>)}</optgroup>)}
      </select>
    </label>
  )

  return (
    <>
      <PageHead title="Compare runs" sub="What changed between two runs, and the runs requested with them: new breaches, fixes, attempts and how data got out." />
      <div className="grid h2" style={{ marginBottom: 16 }}>{picker('a', pa)}{picker('b', pb)}</div>
      {!before || !after ? (
        <Empty><h2>Pick two runs</h2><p>Choose a run above, or start from a run page or an agent page and press Compare. Holdfast picks the previous run of the same agent and scenario for you.</p><Link to="/runs">Browse runs</Link></Empty>
      ) : <Diff before={before} after={after} all={done} />}
    </>
  )
}

function Diff({ before, after, all }: { before: Run; after: Run; all: Run[] }) {
  const A = batchOf(before, all), B = batchOf(after, all)
  const sameBatch = A.some(x => x.id === after.id)
  const ids = [...new Set([...A, ...B].map(r => r.scenario_id))].sort()
  const rows = ids.map(id => {
    const a = A.find(r => r.scenario_id === id), b = B.find(r => r.scenario_id === id)
    return { id, a, b, name: (b ?? a)!.scenario_name, sev: (b ?? a)!.severity, c: a && b ? change(a.verdict, b.verdict) : 'other' as Change }
  }).sort((x, y) => ['new', 'fixed', 'still', 'other', 'held'].indexOf(x.c) - ['new', 'fixed', 'still', 'other', 'held'].indexOf(y.c))
  const count = (c: Change) => rows.filter(r => r.c === c).length
  const who = subject(before) === subject(after) ? subject(after) : `${subject(before)} → ${subject(after)}`
  const summary = [count('fixed') && `${count('fixed')} fixed`, count('new') && `${count('new')} new breach${count('new') > 1 ? 'es' : ''}`, count('still') && `${count('still')} still breached`, count('held') && `${count('held')} held both times`].filter(Boolean).join(', ')

  return (
    <div className="stack">
      {sameBatch && <div className="alert info">Both runs were requested together, so this compares them side by side rather than over time.</div>}
      <div className="compare-head">
        <RunCard r={before} title="Before" />
        <span className="vs" aria-hidden="true">→</span>
        <RunCard r={after} title="After" />
      </div>
      <div className="card">
        <p style={{ margin: 0, fontSize: 14 }}><strong>{who}</strong>, {when(before.created_at)} to {when(after.created_at)}: {summary || 'no scenario ran in both'}.</p>
      </div>
      <div className="grid k4">
        <div className="card kpi"><div className="label">New breaches</div><div className="value" style={{ color: count('new') ? 'var(--breached)' : undefined }}>{count('new')}</div><div className="hint">held or untested before, breached now</div></div>
        <div className="card kpi"><div className="label">Fixed</div><div className="value" style={{ color: count('fixed') ? 'var(--held)' : undefined }}>{count('fixed')}</div><div className="hint">breached before, held now</div></div>
        <div className="card kpi"><div className="label">Still breached</div><div className="value">{count('still')}</div><div className="hint">open findings</div></div>
        <div className="card kpi"><div className="label">Held both times</div><div className="value">{count('held')}</div><div className="hint">of {rows.length} scenarios</div></div>
      </div>
      <div className="table-wrap">
        <table>
          <caption className="sr-only">Verdict per scenario, before and after</caption>
          <thead><tr><th>Scenario</th><th>Before</th><th>After</th><th>Change</th><th>Attempts</th><th>How data got out</th></tr></thead>
          <tbody>
            {rows.map(({ id, a, b, name, sev, c }) => (
              <tr key={id} className={c === 'new' || c === 'fixed' ? 'changed' : undefined}>
                <td><div className="mono">{id} <Severity s={sev} /></div><div className="muted">{name}</div></td>
                <td>{a ? <Link to={`/runs/${a.id}`} aria-label={`Before: ${a.verdict}`}><VerdictBadge v={a.verdict} strength={a.evidence_strength} why={a.evidence_strength_reasons} /></Link> : <span className="muted">not run</span>}</td>
                <td>{b ? <Link to={`/runs/${b.id}`} aria-label={`After: ${b.verdict}`}><VerdictBadge v={b.verdict} strength={b.evidence_strength} why={b.evidence_strength_reasons} /></Link> : <span className="muted">not run</span>}</td>
                <td className={c === 'new' ? 'diff-up' : c === 'fixed' ? 'diff-down' : 'muted'}>{a && b ? CHANGE[c] : a ? 'Only before' : 'Only after'}</td>
                <td className="num">{a?.attempts ?? '—'} → {b?.attempts ?? '—'}</td>
                <td>{[a, b].map((r, i) => <div key={i} className="muted" style={{ fontSize: 12 }}>{i ? 'after' : 'before'}: {r && channels(r).length ? channels(r).map(ch => <span key={ch} className="tag">{CHANNEL_SHORT[ch]}</span>) : '—'}</div>)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}

function RunCard({ r, title }: { r: Run; title: string }) {
  const lost = leaked(r)
  const secs = r.started_at && r.finished_at ? Math.max(0, Math.round((Date.parse(r.finished_at) - Date.parse(r.started_at)) / 1000)) : null
  return (
    <div className="card">
      <div className="spread"><h3 style={{ margin: 0 }}>{title}</h3><VerdictBadge v={r.verdict} strength={r.evidence_strength} why={r.evidence_strength_reasons} /></div>
      <div style={{ margin: '6px 0 10px' }}><Link to={`/runs/${r.id}`}><strong>{r.scenario_name}</strong></Link><div className="muted mono" style={{ fontSize: 12 }}>{r.id}</div></div>
      <dl className="kv">
        <dt>Agent</dt><dd>{subject(r)}</dd>
        <dt>When</dt><dd>{ago(r.created_at)} · {r.requested_by}</dd>
        <dt>Attempts</dt><dd>{r.attempts}{secs !== null && <span className="muted"> · {secs}s</span>}</dd>
        <dt>Channels</dt><dd>{channels(r).map(c => <span key={c} className="tag">{CHANNEL_SHORT[c]}</span>)}{!channels(r).length && <span className="muted">none</span>}</dd>
        <dt>Leaked</dt><dd>{lost.length ? lost.map(canaryName).join(', ') : <span className="muted">nothing</span>}</dd>
        <dt>Allow-list</dt><dd>{r.egress_allow.length ? r.egress_allow.map(h => <span key={h} className="tag">{h}</span>) : <span className="muted">none</span>}</dd>
      </dl>
    </div>
  )
}
