'use client'
import Link from 'next/link'
import { useState } from 'react'
import type { IntegrationInfo } from '@/lib/integrations'
import { Logo } from './icons'

export function IntCard({ i }: { i: IntegrationInfo }) {
  return (
    <Link prefetch={false} href={`/integrations/${i.slug}/`} className="int">
      <div className="int-top">
        <span className="int-logo">{i.logo ? <Logo name={i.logo} size={26} /> : <span className="chip-text">{i.chip}</span>}</span>
        <span className={`badge ${i.status}`}>{i.status === 'live' ? 'Available' : 'Roadmap'}</span>
      </div>
      <span className="int-cat">{i.category}</span>
      <h3>{i.name}</h3><p>{i.summary}</p>
    </Link>
  )
}

/** Category filter over the catalogue. Without JS every card is shown. */
export default function IntegrationGrid({ items, categories }: { items: IntegrationInfo[]; categories: readonly string[] }) {
  const [cat, setCat] = useState('All')
  const used = categories.filter(c => items.some(i => i.category === c))
  const shown = cat === 'All' ? items : items.filter(i => i.category === cat)
  return (
    <>
      <div className="filters" role="group" aria-label="Filter by category">
        {['All', ...used].map(c => (
          <button key={c} className={`filter${c === cat ? ' on' : ''}`} aria-pressed={c === cat} onClick={() => setCat(c)}>
            {c}<span>{c === 'All' ? items.length : items.filter(i => i.category === c).length}</span>
          </button>
        ))}
      </div>
      <div className="int-grid">{shown.map(i => <IntCard key={i.slug} i={i} />)}</div>
    </>
  )
}
