import type { Metadata } from 'next'
import Link from 'next/link'
import { notFound } from 'next/navigation'
import { CodeTabs } from '@/components/Tabs'
import { Brand } from '@/components/icons'
import { bySlug, integrations } from '@/lib/integrations'

type Props = { params: Promise<{ slug: string }> }

export const dynamicParams = false
export const generateStaticParams = () => integrations.map(i => ({ slug: i.slug }))

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const i = bySlug((await params).slug)
  return i ? { title: `${i.name} integration`, description: i.summary, alternates: { canonical: `integrations/${i.slug}/` } } : {}
}

export default async function IntegrationPage({ params }: Props) {
  const i = bySlug((await params).slug)
  if (!i) notFound()
  return (
    <section className="page-hero" style={{ textAlign: 'left' }}>
      <div className="aurora" aria-hidden="true"><i /><i /><i /></div>
      <div className="wrap">
        <Link className="back" href="/integrations/">← All integrations</Link>
        <div className="card prov" style={{ marginTop: 10 }}>
          <div>
            <div className="prov-head">
              <span className={`int-logo ${i.logo.cls}`}>{i.logo.sym ? <Brand sym={i.logo.sym} /> : i.logo.text}</span>
              <div><span className="k">{i.category} · {i.status === 'live' ? 'Available now' : 'On the roadmap'}</span><h1 style={{ fontSize: 34, margin: 0 }}>{i.name}</h1></div>
            </div>
            <p>{i.summary}</p>
            <dl>
              {i.finds && <><dt>Discovers</dt><dd>{i.finds}</dd></>}
              {i.access && <><dt>Access it needs</dt><dd>{i.access}</dd></>}
              <dt>Set up</dt><dd>Add it under <b>Integrations</b> in the Holdfast UI, pick the runner that can reach it, then <b>Test</b> and <b>Discover</b>.</dd>
            </dl>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
            {i.flags && (
              <div className="flags"><h3>What it flags</h3><ul>
                {i.flags.map(([s, t]) => <li key={t}><span className={`sev ${s}`}>{s}</span>{t}</li>)}
              </ul></div>
            )}
            {i.setup && <CodeTabs tabs={[{ key: 'setup', label: 'Example', code: i.setup }]} />}
          </div>
        </div>
      </div>
    </section>
  )
}
