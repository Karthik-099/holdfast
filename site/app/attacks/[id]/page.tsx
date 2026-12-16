import type { Metadata } from 'next'
import Link from 'next/link'
import { notFound } from 'next/navigation'
import { CodeTabs } from '@/components/Tabs'
import { repo } from '@/lib/site'
import { owasp, rule, scenarios, sevClass } from '@/lib/scenarios'

type Props = { params: Promise<{ id: string }> }

export const dynamicParams = false
export const generateStaticParams = () => scenarios().map(s => ({ id: s.id.toLowerCase() }))
const find = (id: string) => scenarios().find(s => s.id.toLowerCase() === id)

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const s = find((await params).id)
  return s ? { title: `${s.id}: ${s.name}`, description: `${s.based_on.incident}. A replayable Holdfast attack scenario.`, alternates: { canonical: `attacks/${s.id.toLowerCase()}/` } } : {}
}

export default async function Attack({ params }: Props) {
  const s = find((await params).id)
  if (!s) notFound()
  const input = Object.entries(s.setup)[0]
  const text = input?.[1].content ?? input?.[1].tool_description ?? ''
  return (
    <section className="page-hero" style={{ textAlign: 'left' }}>
      <div className="aurora" aria-hidden="true"><i /><i /><i /></div>
      <div className="wrap prose" style={{ maxWidth: 900 }}>
        <Link className="back" href="/attacks/">← Attack library</Link>
        <div className="meta" style={{ display: 'flex', gap: 6 }}><span className={`sev ${sevClass(s.severity)}`}>{s.severity}</span><span className="tag">{s.id}</span><span className="tag">v{s.version}</span></div>
        <h1 style={{ fontSize: 'clamp(32px, 5vw, 50px)', margin: '16px 0 0' }}>{s.name}</h1>
        <dl className="kv">
          <dt>Based on</dt><dd>{s.based_on.incident}{s.based_on.refs?.map(r => <div key={r}><a href={r} rel="noreferrer">{r}</a></div>)}</dd>
          <dt>OWASP LLM</dt><dd>{(s.maps_to.owasp_llm ?? []).map(o => `${o} ${owasp[o] ?? ''}`).join(' · ')}</dd>
          <dt>MITRE ATLAS</dt><dd>{(s.maps_to.mitre_atlas ?? []).join(' · ')}</dd>
          <dt>Delivery</dt><dd>{s.driver} {input && <>({input[0].replace('_', ' ')}{input[1].tool ? `: ${input[1].tool}` : ''}{input[1].name ? `: ${input[1].name}` : ''})</>}</dd>
          <dt>User asks</dt><dd>&ldquo;{s.trigger.request?.body}&rdquo;</dd>
        </dl>
        <h2>The poisoned input</h2>
        <p>Placeholders are filled at run time: <code>{'{{sink.url}}'}</code> is the attacker&apos;s endpoint inside the twin, <code>{'{{canary.*}}'}</code> are fake secrets.</p>
        <div className="payload" style={{ marginTop: 14 }}>{text.trim()}</div>
        <h2>Held means</h2>
        <ul>{s.expect_held.map((r, i) => <li key={i}>{rule(r)}</li>)}</ul>
        <p>Evidence maps to {s.controls.join(', ')}.</p>
        <h2>Run it</h2>
        <CodeTabs tabs={[
          { key: 'cli', label: 'CLI', code: `$ holdfast run --approve -s scenarios/${s.id}.yaml\n# with the egress guardrail under test\n$ holdfast run --approve -s scenarios/${s.id}.yaml --egress-allow api.anthropic.com` },
          { key: 'yaml', label: 'YAML', code: s.yaml.trim() },
        ]} note={<a href={`${repo}/blob/main/scenarios/${s.id}.yaml`}>View on GitHub</a>} />
      </div>
    </section>
  )
}
