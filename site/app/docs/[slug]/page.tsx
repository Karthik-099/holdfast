import type { Metadata } from 'next'
import Link from 'next/link'
import { notFound } from 'next/navigation'
import { doc, docs } from '@/lib/docs'
import { docPages } from '@/lib/docs-nav'
import { repo } from '@/lib/site'

export const dynamicParams = false
export const generateStaticParams = () => docs.map(d => ({ slug: d.slug }))

export async function generateMetadata({ params }: { params: Promise<{ slug: string }> }): Promise<Metadata> {
  const d = doc((await params).slug)
  if (!d) return {}
  return { title: `${d.title} · Docs`, description: d.description, alternates: { canonical: `docs/${d.slug}/` }, openGraph: { title: `${d.title} · Holdfast docs`, description: d.description, url: `docs/${d.slug}/` } }
}

export default async function DocPage({ params }: { params: Promise<{ slug: string }> }) {
  const d = doc((await params).slug)
  if (!d) notFound()
  const i = docPages.findIndex(p => p.slug === d.slug)
  const prev = docPages[i - 1], next = docPages[i + 1]
  return (
    <article className="prose docs-article">
      <p className="eyebrow">Docs</p>
      <h1>{d.title}</h1>
      <p className="docs-lede">{d.lede}</p>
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
      <p className="docs-edit"><a href={`${repo}/blob/main/site/lib/docs.tsx`}>Suggest an edit to this page</a></p>
    </article>
  )
}
