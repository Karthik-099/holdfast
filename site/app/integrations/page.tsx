import type { Metadata } from 'next'
import IntegrationGrid from '@/components/IntegrationGrid'
import { categories, integrations } from '@/lib/integrations'

export const metadata: Metadata = {
  title: 'Integrations',
  description: 'Attack live agents over HTTP, OpenAI-compatible and Anthropic APIs; sandbox them in a Kubernetes twin or your own sandbox; discover agents across Kubernetes, AWS, Azure, Google Cloud, Linux and MCP; alert in Slack and Teams.',
  alternates: { canonical: 'integrations/' },
}

export default function Integrations() {
  const order = (c: string) => categories.indexOf(c as (typeof categories)[number])
  const items = [...integrations].sort((a, b) => order(a.category) - order(b.category))
  return (
    <>
      <section className="page-hero">
        <div className="mesh" aria-hidden="true" />
        <div className="wrap">
          <span className="eyebrow">Integrations</span>
          <h1>Every place your agents live, <span className="grad-text">covered.</span></h1>
          <p>Agent adapters, sandboxes, discovery and alerting. Each integration documents exactly what it reads, what it needs and how to configure it.</p>
        </div>
      </section>
      <div className="wrap page-body">
        <IntegrationGrid items={items} categories={categories} />
      </div>
    </>
  )
}
