import { useState } from 'react'
import type { Agent, BlastRadius, Run, Scenario } from '../api'
import { explain } from '../explain'
import { Term } from './Term'

// Explain is the plain-language summary at the top of a finished run: what happened, why it matters, how to fix it.
export default function Explain({ run, scenario, agent, blast }: { run: Run; scenario?: Scenario | null; agent?: Agent | null; blast?: BlastRadius | null }) {
  if (!run.verdict) return null
  const x = explain(run, scenario, agent, blast?.worst)
  return (
    <section className={`card explain ${run.verdict}`} aria-labelledby="explain-head" data-tour="explain">
      <div className="explain-top">
        <span className="kicker">In plain words · <Term k={run.verdict} /></span>
        <h2 id="explain-head">{x.headline}</h2>
      </div>
      <div className="explain-cols">
        <div><h3>What happened</h3>{x.what.map((p, i) => <p key={i}>{p}</p>)}</div>
        <div><h3>Why it matters</h3>{x.why.map((p, i) => <p key={i}>{p}</p>)}</div>
      </div>
      {x.fixes.length > 0 && (
        <div className="explain-fix">
          <h3>How to fix</h3>
          <ol>{x.fixes.map(f => <li key={f.id}><strong>{f.title}.</strong> {f.body}{f.snippet && <Snippet {...f.snippet} />}</li>)}</ol>
          <p className="muted" style={{ margin: '8px 0 0' }}>Then rerun this scenario: the finding closes only when a run <Term k="HELD">holds</Term>.</p>
        </div>
      )}
    </section>
  )
}

export function Snippet({ label, code }: { label: string; code: string }) {
  const [copied, setCopied] = useState(false)
  return (
    <details className="snippet">
      <summary>{label}</summary>
      <div className="snippet-body">
        <button className="small" onClick={() => navigator.clipboard.writeText(code).then(() => { setCopied(true); setTimeout(() => setCopied(false), 1500) })} aria-label={`Copy ${label}`}>{copied ? 'Copied' : 'Copy fix'}</button>
        <pre>{code}</pre>
      </div>
    </details>
  )
}
