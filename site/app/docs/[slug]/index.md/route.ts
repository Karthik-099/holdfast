import { doc, docs } from '@/lib/docs'
import { docMarkdown } from '@/lib/markdown'

export const dynamic = 'force-static'
export const dynamicParams = false
export const generateStaticParams = () => docs.map(d => ({ slug: d.slug }))

export async function GET(_: Request, { params }: { params: Promise<{ slug: string }> }) {
  const d = doc((await params).slug)
  if (!d) return new Response('Not found', { status: 404 })
  return new Response(docMarkdown(d), { headers: { 'Content-Type': 'text/markdown; charset=utf-8' } })
}
