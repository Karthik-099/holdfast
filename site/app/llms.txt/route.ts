import { docs } from '@/lib/docs'
import { docGroups } from '@/lib/docs-nav'
import { scenarios } from '@/lib/scenarios'
import { description, siteUrl } from '@/lib/site'

export const dynamic = 'force-static'

// https://llmstxt.org: an index of the site for language models, linking the Markdown copy of each page.
export function GET() {
  const blurb = new Map(docGroups.flatMap(g => g.pages).map(p => [p.slug, p.blurb]))
  const body = [
    '# Holdfast', `> ${description}`,
    'Holdfast is open-source (Apache-2.0) AI agent security testing: prompt injection, MCP tool poisoning, voice, multi-agent and RAG attacks run against your own agents in an isolated twin, with canary secrets and signed in-toto evidence. Full text of every docs page: ' + `${siteUrl}/llms-full.txt`,
    '## Docs', [...docs.map(d => `- [${d.title}](${siteUrl}/docs/${d.slug}/index.md): ${blurb.get(d.slug) ?? d.description}`),
      `- [API reference](${siteUrl}/docs/api/index.md): Every control-plane endpoint, its role and schema.`].join('\n'),
    '## Attack library', scenarios().map(s => `- [${s.id}: ${s.name}](${siteUrl}/attacks/${s.id.toLowerCase()}/index.md): ${s.based_on.incident}`).join('\n'),
    '## Optional', [`- [Threat model](${siteUrl}/threats/): Where guarded agents still fail.`, `- [Compare](${siteUrl}/compare/): Holdfast compared with other AI security testing tools.`,
      `- [Integrations](${siteUrl}/integrations/): Agents, sandboxes, clouds and alerting.`, `- [Live demo](${siteUrl}/demo/): The console with sample data for a fictional company.`].join('\n'),
  ]
  return new Response(body.join('\n\n') + '\n', { headers: { 'Content-Type': 'text/plain; charset=utf-8' } })
}
