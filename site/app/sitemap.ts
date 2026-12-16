import type { MetadataRoute } from 'next'
import { integrations } from '@/lib/integrations'
import { scenarios } from '@/lib/scenarios'
import { siteUrl } from '@/lib/site'

export const dynamic = 'force-static'

export default function sitemap(): MetadataRoute.Sitemap {
  const now = new Date()
  const page = (p: string, priority = 0.6) => ({ url: `${siteUrl}${p}`, lastModified: now, priority })
  return [
    page('/', 1), page('/integrations/', 0.9), page('/attacks/', 0.9), page('/docs/', 0.9), page('/contribute/', 0.5), page('/changelog/', 0.4),
    ...integrations.map(i => page(`/integrations/${i.slug}/`, 0.7)),
    ...scenarios().map(s => page(`/attacks/${s.id.toLowerCase()}/`, 0.7)),
  ]
}
