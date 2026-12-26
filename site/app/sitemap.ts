import type { MetadataRoute } from 'next'
import { docs } from '@/lib/docs'
import { integrations } from '@/lib/integrations'
import { useCases } from '@/lib/use-cases'
import { scenarios } from '@/lib/scenarios'
import { siteUrl } from '@/lib/site'

export const dynamic = 'force-static'

export default function sitemap(): MetadataRoute.Sitemap {
  const now = new Date()
  const page = (p: string, priority = 0.6) => ({ url: `${siteUrl}${p}`, lastModified: now, priority })
  return [
    page('/', 1), page('/integrations/', 0.9), page('/attacks/', 0.9), page('/docs/', 0.9), page('/threats/', 0.8), page('/compare/', 0.8), page('/use-cases/', 0.8), page('/research/', 0.7), page('/docs/api/', 0.6), page('/contribute/', 0.5), page('/changelog/', 0.4), page('/verify/', 0.6), page('/challenge/', 0.6),
    ...docs.map(d => page(`/docs/${d.slug}/`, 0.7)),
    ...useCases.map(u => page(`/use-cases/${u.slug}/`, 0.7)),
    ...integrations.map(i => page(`/integrations/${i.slug}/`, 0.7)),
    ...scenarios().map(s => page(`/attacks/${s.id.toLowerCase()}/`, 0.7)),
  ]
}
