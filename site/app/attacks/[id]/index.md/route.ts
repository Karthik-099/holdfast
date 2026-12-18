import { attackMarkdown } from '@/lib/markdown'
import { scenarios } from '@/lib/scenarios'

export const dynamic = 'force-static'
export const dynamicParams = false
export const generateStaticParams = () => scenarios().map(s => ({ id: s.id.toLowerCase() }))

export async function GET(_: Request, { params }: { params: Promise<{ id: string }> }) {
  const id = (await params).id
  const s = scenarios().find(x => x.id.toLowerCase() === id)
  if (!s) return new Response('Not found', { status: 404 })
  return new Response(attackMarkdown(s), { headers: { 'Content-Type': 'text/markdown; charset=utf-8' } })
}
