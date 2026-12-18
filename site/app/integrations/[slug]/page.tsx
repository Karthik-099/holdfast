import type { Metadata } from 'next'
import { pageMeta } from '@/lib/seo'
import Link from 'next/link'
import { notFound } from 'next/navigation'
import { CodeTabs } from '@/components/Tabs'
import { Logo } from '@/components/icons'
import { bySlug, integrations } from '@/lib/integrations'

type Props = { params: Promise<{ slug: string }> }

export const dynamicParams = false
export const generateStaticParams = () => integrations.map(i => ({ slug: i.slug }))

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const i = bySlug((await params).slug)
  return i ? pageMeta({ title: `${i.name} integration`, description: i.summary, path: `integrations/${i.slug}/` }) : {}
}

export default async function IntegrationPage({ params }: Props) {
  const i = bySlug((await params).slug)
  if (!i) notFound()
  const agentish = i.category === 'Live agent' || i.category === 'Model harness' || i.category === 'Sandbox'
  return (
    <>
      <section className="page-hero left">
        <div className="mesh" aria-hidden="true" />
        <div className="wrap">
          <Link className="back" href="/integrations/">← All integrations</Link>
          <div className="prov-head">
            <span className="int-logo lg">{i.logo ? <Logo name={i.logo} size={36} /> : <span className="chip-text">{i.chip}</span>}</span>
            <div><span className="int-cat">{i.category} · {i.status === 'live' ? 'Available now' : 'On the roadmap'}</span><h1>{i.name}</h1></div>
          </div>
          <p>{i.summary}</p>
        </div>
      </section>
      <div className="wrap page-body prov">
        <div className="surface">
          <dl className="kv">
            {i.finds && <><dt>{agentish ? 'What you get' : 'Discovers'}</dt><dd>{i.finds}</dd></>}
            {i.access && <><dt>Access it needs</dt><dd>{i.access}</dd></>}
            <dt>Set up</dt><dd>{agentish
              ? <>Add it under <b>{i.category === 'Sandbox' ? 'Agents → Sandbox' : 'Agents → Register agent'}</b> in the console, or describe it in an agent file for <Link href="/docs/live-agents/">holdfast run --agent</Link>.</>
              : <>Add it under <b>Integrations</b> in the console, pick the runner that can reach it, then <b>Test</b> and <b>Discover</b>.</>}</dd>
          </dl>
          {i.fields && (
            <>
              <h2 className="h-sm">Configuration</h2>
              <div className="table-wrap"><table className="tbl">
                <thead><tr><th>Key</th><th>Meaning</th></tr></thead>
                <tbody>{i.fields.map(([k, v]) => <tr key={k}><td><code>{k}</code></td><td>{v}</td></tr>)}</tbody>
              </table></div>
            </>
          )}
        </div>
        <div className="prov-side">
          {i.flags && (
            <div className="surface flags"><h3>What it flags</h3><ul>
              {i.flags.map(([s, t]) => <li key={t}><span className={`sev ${s}`}>{s}</span>{t}</li>)}
            </ul></div>
          )}
          {i.setup && <CodeTabs tabs={[{ key: 'setup', label: 'Example', code: i.setup }]} />}
        </div>
      </div>
    </>
  )
}
