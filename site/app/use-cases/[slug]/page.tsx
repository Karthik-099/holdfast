import type { Metadata } from 'next'
import Link from 'next/link'
import { notFound } from 'next/navigation'
import { scenarios, sevClass } from '@/lib/scenarios'
import { asset, chart, repoSlug } from '@/lib/site'
import { useCase, useCases } from '@/lib/use-cases'
import '../../pages.css'

export const dynamicParams = false
export const generateStaticParams = () => useCases.map(u => ({ slug: u.slug }))

export async function generateMetadata({ params }: { params: Promise<{ slug: string }> }): Promise<Metadata> {
  const u = useCase((await params).slug)
  if (!u) return {}
  return { title: u.title, description: u.description, alternates: { canonical: `use-cases/${u.slug}/` }, openGraph: { title: u.title, description: u.description, url: `use-cases/${u.slug}/` } }
}

const fill = (s: string) => s.replaceAll('{repoSlug}', repoSlug).replaceAll('{chart}', chart)

export default async function UseCasePage({ params }: { params: Promise<{ slug: string }> }) {
  const u = useCase((await params).slug)
  if (!u) notFound()
  const lib = scenarios()
  const related = u.attacks.map(id => lib.find(s => s.id === id)).filter(s => s !== undefined)
  return (
    <div className="pg">
      <header className="pg-head wrap">
        <p className="eyebrow"><Link href="/use-cases/">Use cases</Link> · {u.who}</p>
        <h1>{u.headline}</h1>
        <p className="pg-lede">{u.description}</p>
      </header>

      <section className="wrap pg-sec uc-grid" aria-labelledby="problem">
        <div>
          <h2 id="problem">The problem</h2>
          <p className="pg-lede">{u.problem}</p>
        </div>
        <ul className="incidents" aria-label="Incidents behind these scenarios">
          {related.slice(0, 4).map(s => (
            <li key={s.id}>
              <p>{s.based_on.incident}</p>
              {s.based_on.refs?.[0] && <a href={s.based_on.refs[0]}>{new URL(s.based_on.refs[0]).hostname.replace(/^www\./, '')}</a>}
            </li>
          ))}
        </ul>
      </section>

      <section className="wrap pg-sec" aria-labelledby="does">
        <h2 id="does">What Holdfast does</h2>
        <ul className="does">{u.does.map(([t, href]) => <li key={t}><p>{t}</p><Link href={href}>Docs <span className="arrow">→</span></Link></li>)}</ul>
      </section>

      <section className="wrap pg-sec" aria-labelledby="how">
        <h2 id="how">Three steps</h2>
        <ol className="uc-steps">{u.steps.map(([t, code], i) => (
          <li key={t}><span className="mono">{String(i + 1).padStart(2, '0')}</span><h3>{t}</h3><pre><code>{fill(code)}</code></pre></li>
        ))}</ol>
      </section>

      <section className="wrap pg-sec" aria-labelledby="attacks">
        <h2 id="attacks">Related attacks</h2>
        <ul className="rel">{related.map(s => (
          <li key={s.id}><Link href={`/attacks/${s.id.toLowerCase()}/`}><span className={`sev ${sevClass(s.severity)}`}>{s.severity}</span><span className="mono">{s.id}</span><b>{s.name}</b></Link></li>
        ))}</ul>
      </section>

      <section className="wrap pg-cta">
        <h2>Run it against your own agent.</h2>
        <div className="pg-actions">
          <Link className="btn btn-primary btn-lg" href="/docs/getting-started/">Read the docs <span className="arrow">→</span></Link>
          <a className="btn btn-lg" href={asset('/demo/#/?tour')}>Open the live demo</a>
        </div>
      </section>
    </div>
  )
}
