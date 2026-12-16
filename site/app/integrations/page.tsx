import type { Metadata } from 'next'
import Link from 'next/link'
import { Brand } from '@/components/icons'
import { integrations } from '@/lib/integrations'

export const metadata: Metadata = {
  title: 'Integrations',
  description: 'Discover AI agents, MCP servers and model endpoints across Kubernetes, AWS, Azure, Google Cloud, Linux VMs and your public domains. Alert in Slack and Teams, test in CI.',
  alternates: { canonical: 'integrations/' },
}

const order = ['Platform', 'Cloud', 'Agents', 'Network', 'Runtime', 'Workflow', 'Identity', 'Data'] as const

export default function Integrations() {
  return (
    <>
      <section className="page-hero">
        <div className="aurora" aria-hidden="true"><i /><i /><i /></div>
        <div className="grid-fade" aria-hidden="true" />
        <div className="wrap">
          <span className="eyebrow">Integrations</span>
          <h1>Every place your agents live, <span className="grad-text">covered.</span></h1>
          <p>Read-only, least-privilege discovery that runs inside your network. Each integration documents exactly what it reads and what it flags.</p>
        </div>
      </section>
      <div className="wrap">
        {order.map(cat => {
          const list = integrations.filter(i => i.category === cat)
          if (!list.length) return null
          return (
            <section key={cat} style={{ marginBottom: 56 }}>
              <h2 className="eyebrow" style={{ fontSize: 13 }}>{cat}</h2>
              <div className="int-grid">
                {list.map(i => (
                  <Link key={i.slug} href={`/integrations/${i.slug}/`} className="int">
                    <div className="int-top"><span className={`int-logo ${i.logo.cls}`}>{i.logo.sym ? <Brand sym={i.logo.sym} /> : i.logo.text}</span><span className={`badge ${i.status}`}>{i.status === 'live' ? 'Live' : 'Soon'}</span></div>
                    <h3>{i.name}</h3><p>{i.summary}</p>
                  </Link>
                ))}
              </div>
            </section>
          )
        })}
      </div>
    </>
  )
}
