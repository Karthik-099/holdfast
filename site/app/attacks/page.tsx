import type { Metadata } from 'next'
import { pageMeta } from '@/lib/seo'
import Link from 'next/link'
import AskAI from '@/components/AskAI'
import { repo } from '@/lib/site'
import { owasp, scenarios, sevClass } from '@/lib/scenarios'

export const metadata: Metadata = pageMeta({
  title: 'Attack library: prompt injection and MCP attack scenarios',
  description: 'Open attack scenarios for AI agents, replayed from real incidents: prompt injection, MCP tool poisoning, rug pulls and exfiltration. Mapped to OWASP LLM Top 10 and MITRE ATLAS.',
  path: 'attacks/',
  keywords: ['prompt injection testing', 'MCP security', 'AI red teaming', 'OWASP LLM Top 10', 'OWASP Agentic', 'MITRE ATLAS'],
})

export default function Attacks() {
  const list = scenarios()
  return (
    <>
      <section className="page-hero">
        <div className="mesh" aria-hidden="true" />
        <div className="wrap">
          <span className="eyebrow">Attack library</span>
          <h1>Real incidents, <span className="grad-text">replayable.</span></h1>
          <p>{list.length} open scenarios, each a small YAML file: the poisoned input, the trigger, and the canary rules that decide HELD or BREACHED. Run them with one command; contribute your own.</p>
          <div className="chips"><Link className="btn btn-primary" href="/docs/cli/">Run them</Link><a className="btn" href={`${repo}/tree/main/scenarios`}>Browse the YAML</a></div>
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
      <div className="wrap"><AskAI path="/attacks/" /></div>
    </>
  )
}
