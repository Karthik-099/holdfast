import { siteUrl } from '@/lib/site'

export const dynamic = 'force-static'

// Every crawler is welcome, AI assistants and answer engines included; the docs exist to be read and quoted.
const ai = ['GPTBot', 'OAI-SearchBot', 'ChatGPT-User', 'ClaudeBot', 'Claude-User', 'Claude-SearchBot', 'anthropic-ai', 'PerplexityBot', 'Perplexity-User', 'Google-Extended', 'Applebot-Extended', 'CCBot', 'Bingbot', 'DuckAssistBot', 'Meta-ExternalAgent', 'MistralAI-User']

export const GET = () => new Response([
  'User-agent: *', 'Allow: /', '',
  ...ai.flatMap(a => [`User-agent: ${a}`, 'Allow: /', '']),
  `Sitemap: ${siteUrl}/sitemap.xml`, `# Index for language models: ${siteUrl}/llms.txt`, `# Full docs as text: ${siteUrl}/llms-full.txt`, '',
].join('\n'), { headers: { 'Content-Type': 'text/plain; charset=utf-8' } })
