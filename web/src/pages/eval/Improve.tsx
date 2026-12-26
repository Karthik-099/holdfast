import { Fragment, useState } from 'react'
import { Link } from 'react-router-dom'
import { Loading, PageHead, ago, useApi } from '../../ui'
import { evalApi, pct, type Improvement, type RunSummary } from '../../eval'
import { CIBar, fmt } from '../../components/EvalCharts'

const tone: Record<Improvement['status'], string> = { proposed: '', verifying: 'INCONCLUSIVE', verified: 'HELD', merged: 'HELD', rejected: 'BREACHED' }

// Improve: proposed fixes found from failing calls, each verified by re-running the suite before a PR is opened.
export default function Improve() {
  const list = useApi(evalApi.improvements)
  const [sel, setSel] = useState<string | null>(null)
  const [view, setView] = useState<'diff' | 'pr'>('diff')
  if (!list.data) return <Loading error={list.error} />
  const cur = list.data.find(i => i.id === sel) ?? list.data[0]
  return <>
    <PageHead title="Improve" sub="Fixes proposed from failing calls. Each is re-run against the same suite and seed; only a significant improvement is offered as a pull request." />
    <div className="policy-layout">
      <ul className="stack" style={{ listStyle: 'none', margin: 0, padding: 0, gap: 6 }} aria-label="Proposals">{list.data.map(i => (
        <li key={i.id}><button aria-current={i.id === cur.id} onClick={() => setSel(i.id)}>
          <span style={{ textAlign: 'left' }}>{i.title}<br /><span className="hint">{i.agent_id} · {ago(i.created_at)}</span></span>
          <span className={`badge ${tone[i.status]}`}>{i.status}</span>
        </button></li>))}</ul>
      <div className="stack">
        <section className="card">
          <div className="card-head"><h2>{cur.title}</h2><span className={`badge ${tone[cur.status]}`}>{cur.status}</span></div>
          <p className="hint" style={{ marginTop: 0 }}>Found in <Link to={`/eval/calls/${cur.conversation_id}`} className="mono">{cur.conversation_id}</Link>{cur.evidence_id && <> · signed evidence <span className="mono">{cur.evidence_id}</span></>}</p>
          <div className="grid h2">
            <Side label="Before" r={cur.before} />
            <Side label="After" r={cur.after} same={cur.after.id === cur.before.id} />
          </div>
          <Deltas a={cur.before} b={cur.after} />
        </section>
        <section className="card">
          <div className="tabs" role="tablist" aria-label="Proposal detail">
            <button role="tab" aria-selected={view === 'diff'} onClick={() => setView('diff')}>Diff</button>
            <button role="tab" aria-selected={view === 'pr'} onClick={() => setView('pr')}>PR body</button>
          </div>
          {view === 'diff' ? <pre className="ev-diff">{cur.diff.split('\n').map((l, i) => <span key={i} className={l.startsWith('+') && !l.startsWith('+++') ? 'add' : l.startsWith('-') && !l.startsWith('---') ? 'del' : l.startsWith('@@') ? 'hunk' : ''}>{l + '\n'}</span>)}</pre>
            : <pre className="call-yaml">{cur.pr_body}</pre>}
        </section>
      </div>
    </div>
  </>
}

function Side({ label, r, same }: { label: string; r: RunSummary; same?: boolean }) {
  if (same) return <div><h3>{label}</h3><p className="empty-inline">Not verified yet: run the suite with this change to fill this side.</p></div>
  return <div><h3>{label} · <Link to={`/eval/runs/${r.id}`} className="mono">v{r.agent_version}</Link></h3><div className="stat-value">{pct(r.pass_rate, 1)}</div><CIBar rate={r.pass_rate} lo={r.ci_low} hi={r.ci_high} /></div>
}

function Deltas({ a, b }: { a: RunSummary; b: RunSummary }) {
  if (a.id === b.id) return null
  const ks = ['latency_p95', 'barge_in_reaction_ms', 'wer'].filter(k => a.metrics?.[k] && b.metrics?.[k])
  return <dl className="kv" style={{ marginTop: 12 }}>{ks.map(k => <Fragment key={k}><dt className="mono">{k} p95</dt><dd className="num">{fmt(k, a.metrics![k].p95)} → <b>{fmt(k, b.metrics![k].p95)}</b></dd></Fragment>)}</dl>
}
