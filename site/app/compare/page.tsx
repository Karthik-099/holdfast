import type { Metadata } from 'next'
import { pageMeta } from '@/lib/seo'
import Link from 'next/link'
import { alternatives, holdfast, lastChecked, limits, products, rows, type Cell } from '@/lib/compare'
import { repo } from '@/lib/site'
import '../pages.css'

export const metadata: Metadata = pageMeta({
  title: 'Holdfast compared with Promptfoo, garak, PyRIT, Lakera, Cisco AI Defense and Mindgard',
  description: `A sourced comparison of AI agent security testing tools: deployment, licence, how verdicts are decided, signed evidence, MCP, voice and CI. Checked ${lastChecked}.`,
  path: 'compare/',
  keywords: ['Promptfoo alternative', 'garak', 'PyRIT', 'Lakera', 'AI red teaming tools', 'LLM security testing'],
})

const label = { yes: 'Yes', part: 'Partly', no: 'No', nd: 'Not documented' } as const
const all = [holdfast, ...products]

function Src({ src, n }: { src: string[]; n: Map<string, number> }) {
  return <>{src.map(s => s.startsWith('/')
    ? <Link key={s} className="src" href={s} aria-label="Holdfast docs">docs</Link>
    : <a key={s} className="src" href={`#src-${n.get(s)}`} aria-label={`Source ${n.get(s)}`}>{n.get(s)}</a>)}</>
}

export default function Compare() {
  // number every external source in order of first appearance
  const n = new Map<string, number>()
  for (const [k] of rows) for (const p of products) for (const s of p.cells[k]?.src ?? []) if (!s.startsWith('/') && !n.has(s)) n.set(s, n.size + 1)
  for (const p of products) if (p.note && !n.has(p.note.src)) n.set(p.note.src, n.size + 1)
  const cell = (c: Cell) => (
    <><span className={`mk ${c.m}`}>{label[c.m]}</span><span className="ct">{c.t}</span>{c.src && <Src src={c.src} n={n} />}</>
  )
  return (
    <div className="pg">
      <header className="pg-head wrap">
        <p className="eyebrow">Compare</p>
        <h1>How Holdfast compares, <em>with sources.</em></h1>
        <p className="pg-lede">Every statement about another product links to that vendor&apos;s own public material. Where we could not find something, the cell says <b>not documented</b>, which is not the same as <i>missing</i>. Last checked: {lastChecked}. Spotted something out of date? <a href={`${repo}/issues/new/choose`}>Open an issue</a> and we will fix it.</p>
      </header>

      <div className="wrap">
        <div className="cmp-scroll" role="region" aria-label="Comparison table, scrolls sideways" tabIndex={0}>
          <table className="cmp-t">
            <caption className="sr">Holdfast compared with six other tools and with building it yourself</caption>
            <thead><tr><th scope="col">Capability</th>{all.map(p => <th scope="col" key={p.key} className={p.key === 'holdfast' ? 'us' : undefined}>{p.name}<small>{p.by}</small></th>)}</tr></thead>
            <tbody>{rows.map(([k, t]) => (
              <tr key={k}><th scope="row">{t}</th>{all.map(p => <td key={p.key} className={p.key === 'holdfast' ? 'us' : undefined}>{cell(p.cells[k])}</td>)}</tr>
            ))}</tbody>
          </table>
        </div>
        <p className="pg-note">Ownership: {products.filter(p => p.note).map((p, i) => <span key={p.key}>{i > 0 && ' '}{p.note!.t} <a className="src" href={`#src-${n.get(p.note!.src)}`}>{n.get(p.note!.src)}</a></span>)}</p>
      </div>

      <section className="wrap pg-sec" aria-labelledby="else">
        <h2 id="else">When to choose something else</h2>
        <p className="pg-lede">Holdfast proves what an agent does with secrets, tools and egress. That is one slice of AI security. These tools are a better fit for other slices, and several combine well with Holdfast.</p>
        <ul className="alt-list">{alternatives.map(([why, who, src]) => (
          <li key={who}><p>{why}</p><a href={src}>{who} <span className="arrow">→</span></a></li>
        ))}</ul>
        <h3>What Holdfast does not do</h3>
        <ul className="limits">{limits.map(l => <li key={l}>{l}</li>)}</ul>
      </section>

      <section className="wrap pg-sec" aria-labelledby="sources">
        <h2 id="sources">Sources</h2>
        <p className="pg-note">All pages read in {lastChecked}. Holdfast cells link to its own documentation.</p>
        <ol className="sources">{[...n.entries()].map(([s, i]) => <li key={s} id={`src-${i}`}><a href={s}>{s.replace(/^https?:\/\//, '')}</a></li>)}</ol>
      </section>

      <section className="wrap pg-cta">
        <h2>See it on your own agent.</h2>
        <div className="pg-actions"><Link className="btn btn-primary btn-lg" href="/docs/getting-started/">Get started <span className="arrow">→</span></Link><Link className="btn btn-lg" href="/use-cases/">Use cases</Link></div>
      </section>
    </div>
  )
}
