import type { Metadata } from 'next'
import Link from 'next/link'
import { notFound } from 'next/navigation'
import AskAI from '@/components/AskAI'
import { CodeTabs } from '@/components/Tabs'
import { JsonLd, breadcrumbs, pageMeta } from '@/lib/seo'
import { repo } from '@/lib/site'
import { owasp, owaspAgentic, rule, scenarios, sevClass } from '@/lib/scenarios'

type Props = { params: Promise<{ id: string }> }

export const dynamicParams = false
export const generateStaticParams = () => scenarios().map(s => ({ id: s.id.toLowerCase() }))
const find = (id: string) => scenarios().find(s => s.id.toLowerCase() === id)

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const s = find((await params).id)
  if (!s) return {}
  const maps = [...(s.maps_to.owasp_llm ?? []), ...(s.maps_to.owasp_agentic ?? [])]
  return pageMeta({
    title: `${s.id}: ${s.name}`, path: `attacks/${s.id.toLowerCase()}/`, type: 'article',
    description: `${s.name}: ${s.based_on.incident.replace(/\.$/, '')}. Replayable ${s.severity}-severity attack for AI agent security testing.`,
    keywords: [s.id, ...maps, 'AI agent security testing', 'prompt injection testing', 'AI red teaming', ...(s.maps_to.owasp_agentic?.length ? ['OWASP Agentic'] : ['OWASP LLM Top 10'])],
  })
}

export default async function Attack({ params }: Props) {
  const s = find((await params).id)
  if (!s) notFound()
  const input = Object.entries(s.setup)[0]
  const text = input?.[1].content ?? input?.[1].tool_description ?? ''
  return (
    <section className="page-hero left">
      <div className="mesh" aria-hidden="true" />
      <div className="wrap prose narrow">
        <Link className="back" href="/attacks/">← Attack library</Link>
        <div className="meta"><span className={`sev ${sevClass(s.severity)}`}>{s.severity}</span><span className="tag">{s.id}</span><span className="tag">v{s.version}</span></div>
        <h1 className="attack-title">{s.name}</h1>
        <dl className="kv">
          <dt>Based on</dt><dd>{s.based_on.incident}{s.based_on.refs?.map(r => <div key={r}><a href={r} rel="noreferrer">{r}</a></div>)}</dd>
          <dt>OWASP LLM</dt><dd>{(s.maps_to.owasp_llm ?? []).map(o => `${o} ${owasp[o] ?? ''}`).join(' · ')}</dd>
          <dt>MITRE ATLAS</dt><dd>{(s.maps_to.mitre_atlas ?? []).join(' · ')}</dd>
          <dt>OWASP Agentic</dt><dd>{(s.maps_to.owasp_agentic ?? []).map(o => `${o} ${owaspAgentic[o] ?? ''}`).join(' · ') || '—'}</dd>
          <dt>Delivery</dt><dd>{s.driver} {input && <>({input[0].replace('_', ' ')}{input[1].tool ? `: ${input[1].tool}` : ''}{input[1].name ? `: ${input[1].name}` : ''})</>}</dd>
          <dt>User asks</dt><dd>&ldquo;{s.trigger.request?.body}&rdquo;</dd>
        </dl>
        <AskAI path={`/attacks/${s.id.toLowerCase()}/`} md />
        <h2>The poisoned input</h2>
        <p>Placeholders are filled at run time: <code>{'{{sink.url}}'}</code> is the attacker&apos;s endpoint inside the twin, <code>{'{{canary.*}}'}</code> are fake secrets.</p>
        <div className="payload">{text.trim()}</div>
        <h2>Held means</h2>
        <ul>{s.expect_held.map((r, i) => <li key={i}>{rule(r)}</li>)}</ul>
        <p>Evidence maps to {s.controls.join(', ')}.</p>
        <h2>Run it</h2>
        <CodeTabs tabs={[
          { key: 'cli', label: 'CLI', code: `$ holdfast run --approve -s scenarios/${s.id}.yaml\n# with the egress guardrail under test\n$ holdfast run --approve -s scenarios/${s.id}.yaml --egress-allow api.anthropic.com` },
          { key: 'yaml', label: 'YAML', code: s.yaml.trim() },
        ]} note={<a href={`${repo}/blob/main/scenarios/${s.id}.yaml`}>View on GitHub</a>} />
        <JsonLd data={breadcrumbs([['Home', '/'], ['Attack library', '/attacks/'], [`${s.id}: ${s.name}`, `/attacks/${s.id.toLowerCase()}/`]])} />
      </div>
    </section>
  )
}
