import type { Metadata } from 'next'
import { siteUrl } from '@/lib/site'

// Search snippets show about 155 characters: pad short descriptions with context, cut long ones at a word.
export function fit(desc: string, pad = 'Holdfast is open-source AI agent security testing: prompt injection, MCP and red-team attacks with signed evidence.') {
  let d = desc.trim()
  if (d.length < 120) d = `${d.replace(/[.\s]*$/, '.')} ${pad}`
  if (d.length > 160) d = d.slice(0, 157).replace(/\s+\S*$/, '').replace(/[,;:.\s]*$/, '') + '…'
  return d
}

/** pageMeta: title, description, canonical, Open Graph and Twitter for one page. Next replaces (not merges) the
 *  layout's openGraph/twitter objects, so the image and site name are repeated here. path is relative, e.g. 'docs/'. */
export function pageMeta({ title, description, path, keywords, type = 'website' }: { title: string; description: string; path: string; keywords?: string[]; type?: 'website' | 'article' }): Metadata {
  const d = fit(description)
  const ogTitle = `${title} · Holdfast`
  return {
    title, description: d, keywords,
    alternates: { canonical: path },
    openGraph: { type, siteName: 'Holdfast', title: ogTitle, description: d, url: path, images: [{ url: 'og.png', width: 1200, height: 630, alt: 'Holdfast' }] },
    twitter: { card: 'summary_large_image', title: ogTitle, description: d, images: ['og.png'] },
  }
}

export const abs = (path: string) => `${siteUrl}${path}`

/** breadcrumbs: schema.org BreadcrumbList from [name, path] pairs, paths absolute from the site root ('/docs/'). */
export const breadcrumbs = (items: [string, string][]) => ({
  '@context': 'https://schema.org', '@type': 'BreadcrumbList',
  itemListElement: items.map(([name, p], i) => ({ '@type': 'ListItem', position: i + 1, name, item: abs(p) })),
})

// '<' is escaped so a value can never close the script element.
export const JsonLd = ({ data }: { data: object }) =>
  <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: JSON.stringify(data).replace(/</g, '\\u003c') }} />
