import type { Metadata } from 'next'
import { pageMeta } from '@/lib/seo'
import Link from 'next/link'
import AskAI from '@/components/AskAI'
import { docGroups, legacyAnchors } from '@/lib/docs-nav'
import { asset } from '@/lib/site'

export const metadata: Metadata = pageMeta({
  title: 'Docs',
  description: 'Holdfast docs: install the CLI, attack live AI agents in sandboxes, deploy the control plane, wire up CI, the MCP guard, tripwires and the deployment gate.',
  path: 'docs/',
})

// The docs used to be one page: send old links such as /docs/#ci to the page that now holds that section.
const redirect = `(function(){var m=${JSON.stringify(legacyAnchors)};var h=location.hash.slice(1);if(m[h])location.replace(${JSON.stringify(asset('/docs/'))}+m[h]);})()`

const gid = (t: string) => 'g-' + t.toLowerCase().replace(/[^a-z]+/g, '-')

export default function DocsHome() {
  return (
    <article className="docs-article">
      <script dangerouslySetInnerHTML={{ __html: redirect }} />
      <p className="eyebrow">Docs</p>
      <h1>Up and running <em>in minutes.</em></h1>
      <p className="docs-lede">Start on a laptop with the CLI, then run the control plane in your cloud and a runner wherever your agents live.</p>
      <ol className="docs-quick">
        <li><span>01</span><div><b>Install</b><code>curl -fsSL …/install.sh | sh</code></div></li>
        <li><span>02</span><div><b>Attack</b><code>holdfast run --approve --agent agent.yaml</code></div></li>
        <li><span>03</span><div><b>Prove</b><code>holdfast verify .holdfast/runs/&lt;id&gt;.intoto.json</code></div></li>
      </ol>
      <p><Link className="btn btn-primary" href="/docs/getting-started/">Getting started <span className="arrow">→</span></Link></p>
      {docGroups.map(g => (
        <section key={g.title} className="docs-group" aria-labelledby={gid(g.title)}>
          <h2 id={gid(g.title)}>{g.title}</h2>
          <ul>{g.pages.map(p => (
            <li key={p.slug}><Link href={`/docs/${p.slug}/`}><b>{p.title}</b><span>{p.blurb}</span></Link></li>
          ))}</ul>
        </section>
      ))}
      <AskAI path="/docs/" />
      <noscript><p>Looking for a section of the old single-page docs? Every section kept its anchor on its new page, for example <a href={asset('/docs/ci/#ci')}>/docs/ci/#ci</a>.</p></noscript>
    </article>
  )
}
