import { isValidElement, type ReactNode } from 'react'
import { docs } from '@/lib/docs'
import { operations } from '@/lib/openapi'

export const dynamic = 'force-static'

// Plain text of a JSX tree, including code inside <CodeTabs tabs=[...]> and its note.
function text(n: ReactNode): string {
  if (n == null || typeof n === 'boolean') return ''
  if (typeof n === 'string' || typeof n === 'number') return String(n)
  if (Array.isArray(n)) return n.map(text).join(' ')
  if (isValidElement(n)) {
    const p = n.props as { children?: ReactNode; tabs?: { code: string }[]; note?: ReactNode }
    return [text(p.children), ...(p.tabs ?? []).map(t => t.code), text(p.note)].join(' ')
  }
  return ''
}

export function GET() {
  const index = [
    ...docs.flatMap(d => [
      { url: `/docs/${d.slug}/`, page: 'Docs', title: d.title, text: `${d.lede} ${d.description}` },
      ...d.sections.map(s => ({ url: `/docs/${d.slug}/#${s.id}`, page: d.title, title: s.title, text: text(s.body).replace(/\s+/g, ' ').trim() })),
    ]),
    ...operations.map(o => ({ url: `/docs/api/#${o.id}`, page: 'API reference', title: `${o.method} ${o.path}`, text: `${o.summary} ${o.description} ${o.tag} role ${o.role}` })),
  ]
  return Response.json(index)
}
