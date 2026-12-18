import type { Metadata } from 'next'
import { pageMeta } from '@/lib/seo'
import Link from 'next/link'
import { rule, scenarios, sevClass } from '@/lib/scenarios'
import '../pages.css'

export const metadata: Metadata = pageMeta({
  title: 'Research: the incidents behind the attack library',
  description: 'One short write-up per real AI agent incident or disclosure that a Holdfast scenario reproduces: what happened, the source, and the scenario that tests for it.',
  path: 'research/',
})

// "(Invariant Labs, 2025)" → "2025"; "(…, Sep 2025)" → "Sep 2025". The incident text is the only date the scenarios carry.
const when = (s: string) => s.match(/((?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]* )?(?:\d{1,2} )?(20\d\d)(?:-\d\d)?/)?.[0] ?? ''
const year = (s: string) => Number(s.match(/20\d\d/g)?.pop() ?? 0)
const by = (s: string) => s.match(/\(([^)]*)\)\s*$/)?.[1] ?? ''
const host = (u: string) => new URL(u).hostname.replace(/^www\./, '')

export default function Research() {
  const list = scenarios().sort((a, b) => year(b.based_on.incident) - year(a.based_on.incident) || b.id.localeCompare(a.id))
  return (
    <div className="pg">
      <header className="pg-head wrap">
        <p className="eyebrow">Research</p>
        <h1>The incidents <em>on file.</em></h1>
        <p className="pg-lede">Every scenario in the attack library starts from something that happened to a real product, or a published disclosure. These are the {list.length} cases, newest first, each with its primary source and the scenario that replays it.</p>
      </header>
      <ol className="wrap research">{list.map(s => (
        <li key={s.id} className="case">
          <div className="case-top"><span className="mono">{when(s.based_on.incident) || '—'}</span><span className={`sev ${sevClass(s.severity)}`}>{s.severity}</span></div>
          <h2>{s.based_on.incident.replace(/\s*\([^)]*\)\s*$/, '')}</h2>
          {by(s.based_on.incident) && <p className="case-by">{by(s.based_on.incident)}</p>}
          <p>Replayed as <b>{s.name}</b>. It holds only if: {s.expect_held.map(rule).join('; ')}.</p>
          <div className="case-foot">
            <span>Sources: {(s.based_on.refs ?? []).map((r, i) => <a key={r} href={r}>{i > 0 && ', '}{host(r)}</a>)}</span>
            <Link href={`/attacks/${s.id.toLowerCase()}/`}>{s.id} <span className="arrow">→</span></Link>
          </div>
        </li>
      ))}</ol>
    </div>
  )
}
