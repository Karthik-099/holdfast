import type { Metadata } from 'next'
import Link from 'next/link'
import { notFound } from 'next/navigation'
import AskAI from '@/components/AskAI'
import { doc, docs } from '@/lib/docs'
import { docPages } from '@/lib/docs-nav'
import { JsonLd, abs, breadcrumbs, pageMeta } from '@/lib/seo'
import { repo } from '@/lib/site'

export const dynamicParams = false
export const generateStaticParams = () => docs.map(d => ({ slug: d.slug }))

export async function generateMetadata({ params }: { params: Promise<{ slug: string }> }): Promise<Metadata> {
  const d = doc((await params).slug)
  if (!d) return {}
  return pageMeta({ title: `${d.title} · Docs`, description: d.description, path: `docs/${d.slug}/`, type: 'article' })
}

export default async function DocPage({ params }: { params: Promise<{ slug: string }> }) {
  const d = doc((await params).slug)
  if (!d) notFound()
  const i = docPages.findIndex(p => p.slug === d.slug)
  const prev = docPages[i - 1], next = docPages[i + 1]
  const path = `/docs/${d.slug}/`
  return (
    <article className="prose docs-article">
      <p className="eyebrow">Docs</p>
      <h1>{d.title}</h1>
      <p className="docs-lede">{d.lede}</p>
      <AskAI path={path} md />
      {d.sections.length > 1 && (
        <nav className="docs-onpage" aria-label="On this page">
          <span>On this page</span>
          {d.sections.map(s => <a key={s.id} href={`#${s.id}`}>{s.title}</a>)}
        </nav>
      )}
      {d.sections.map(s => (
        <section key={s.id} aria-labelledby={s.id}>
          <h2 id={s.id}>{s.title}</h2>
          {s.body}
        </section>
      ))}
      <footer className="docs-pager">
        {prev ? <Link href={`/docs/${prev.slug}/`}><span>Previous</span>{prev.title}</Link> : <span />}
        {next ? <Link href={`/docs/${next.slug}/`} className="next"><span>Next</span>{next.title}</Link> : <span />}
      </footer>
      <JsonLd data={breadcrumbs([['Home', '/'], ['Docs', '/docs/'], [d.title, path]])} />
      <JsonLd data={{ '@context': 'https://schema.org', '@type': 'TechArticle', headline: d.title, description: d.description, url: abs(path),
        inLanguage: 'en', isPartOf: { '@type': 'WebSite', name: 'Holdfast', url: abs('/') }, publisher: { '@type': 'Organization', name: 'Holdfast', url: abs('/') },
        about: { '@type': 'SoftwareApplication', name: 'Holdfast' } }} />
      <p className="docs-edit"><a href={`${repo}/blob/main/site/lib/docs.tsx`}>Suggest an edit to this page</a></p>
    </article>
  )
}
