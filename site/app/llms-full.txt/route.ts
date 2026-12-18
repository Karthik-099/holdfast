import { docs } from '@/lib/docs'
import { apiMarkdown, docMarkdown } from '@/lib/markdown'
import { description } from '@/lib/site'

export const dynamic = 'force-static'

export const GET = () => new Response(
  [`# Holdfast documentation\n\n> ${description}\n`, ...docs.map(docMarkdown), apiMarkdown()].join('\n---\n\n'),
  { headers: { 'Content-Type': 'text/plain; charset=utf-8' } })
