import { apiMarkdown } from '@/lib/markdown'

export const dynamic = 'force-static'

export const GET = () => new Response(apiMarkdown(), { headers: { 'Content-Type': 'text/markdown; charset=utf-8' } })
