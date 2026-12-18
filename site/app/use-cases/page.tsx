import type { Metadata } from 'next'
import { pageMeta } from '@/lib/seo'
import Link from 'next/link'
import { useCases } from '@/lib/use-cases'
import '../pages.css'

export const metadata: Metadata = pageMeta({
  title: 'Use cases',
  description: 'How teams use Holdfast for AI agent security: coding and CI agents, voice agents, MCP servers, Kubernetes and cloud platform teams, security and compliance leaders.',
  path: 'use-cases/',
})

export default function UseCases() {
  return (
    <div className="pg">
      <header className="pg-head wrap">
        <p className="eyebrow">Use cases</p>
        <h1>Who files <em>a Holdfast case.</em></h1>
        <p className="pg-lede">Five teams, five kinds of agent risk. Each page starts from incidents that already happened and ends with three commands.</p>
      </header>
      <ol className="wrap uc-index">{useCases.map((u, i) => (
        <li key={u.slug}>
          <Link href={`/use-cases/${u.slug}/`}>
            <span className="mono">{String(i + 1).padStart(2, '0')}</span>
            <div><h2>{u.who}</h2><p>{u.headline}</p></div>
            <span className="arrow" aria-hidden="true">→</span>
          </Link>
        </li>
      ))}</ol>
    </div>
  )
}
