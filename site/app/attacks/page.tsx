import type { Metadata } from 'next'
import Link from 'next/link'
import { repo } from '@/lib/site'
import { owasp, scenarios, sevClass } from '@/lib/scenarios'

export const metadata: Metadata = {
  title: 'Attack library',
  description: 'Open attack scenarios for AI agents, replayed from real incidents: prompt injection, MCP tool poisoning, rug pulls, markdown exfiltration and more. Mapped to OWASP LLM Top 10 and MITRE ATLAS.',
  alternates: { canonical: 'attacks/' },
}

export default function Attacks() {
  const list = scenarios()
  return (
    <>
      <section className="page-hero">
        <div className="aurora" aria-hidden="true"><i /><i /><i /></div>
        <div className="grid-fade" aria-hidden="true" />
        <div className="wrap">
          <span className="eyebrow">Attack library</span>
          <h1>Real incidents, <span className="grad-text">replayable.</span></h1>
          <p>{list.length} open scenarios, each a small YAML file: the poisoned input, the trigger, and the canary rules that decide HELD or BREACHED. Run them with one command; contribute your own.</p>
          <div className="chips"><Link className="btn btn-primary" href="/docs/#cli">Run them</Link><a className="btn" href={`${repo}/tree/main/scenarios`}>Browse the YAML</a></div>
        </div>
      </section>
      <div className="wrap lib">
        {list.map((s, n) => (
          <Link key={s.id} href={`/attacks/${s.id.toLowerCase()}/`} className={`card reveal d${n % 3}`}>
            <div className="meta"><span className={`sev ${sevClass(s.severity)}`}>{s.severity}</span><span className="tag">{s.id}</span><span className="tag">{s.driver}</span></div>
            <h3>{s.name}</h3>
            <p>{s.based_on.incident}</p>
            <div className="meta">{(s.maps_to.owasp_llm ?? []).map(o => <span key={o} className="tag" title={owasp[o]}>{o}</span>)}</div>
          </Link>
        ))}
      </div>
    </>
  )
}
