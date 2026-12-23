'use client'
import Link from 'next/link'
import { usePathname } from 'next/navigation'
import { useEffect, useRef, useState } from 'react'
import { docGroups } from '@/lib/docs-nav'
import { asset } from '@/lib/site'
import { isNew, newDocs } from '@/lib/announce'
import { NewPill } from './Announce'

interface Entry { url: string; page: string; title: string; text: string }

// shortcut: substring scoring over ~200 entries; swap for a real index (e.g. FlexSearch) if the docs grow tenfold.
function search(index: Entry[], q: string) {
  const words = q.toLowerCase().split(/\s+/).filter(Boolean)
  if (!words.length) return []
  return index.map(e => {
    const t = e.title.toLowerCase(), x = e.text.toLowerCase()
    let score = 0
    for (const w of words) {
      if (t.includes(w)) score += 5
      else if (x.includes(w)) score += 1
      else return null
    }
    return { e, score }
  }).filter(Boolean).sort((a, b) => b!.score - a!.score).slice(0, 8).map(r => r!.e)
}

function snippet(text: string, q: string) {
  const w = q.toLowerCase().split(/\s+/).find(Boolean) ?? ''
  const i = Math.max(0, text.toLowerCase().indexOf(w) - 40)
  return (i > 0 ? '…' : '') + text.slice(i, i + 120) + (text.length > i + 120 ? '…' : '')
}

export default function DocsSidebar() {
  const path = usePathname().replace(/\/?$/, '/') // with or without the trailing slash
  const [q, setQ] = useState('')
  const [index, setIndex] = useState<Entry[] | null>(null)
  const [open, setOpen] = useState(false)
  const input = useRef<HTMLInputElement>(null)
  const load = () => { if (!index) fetch(asset('/docs/search-index.json')).then(r => r.json()).then(setIndex).catch(() => setIndex([])) }
  const results = index ? search(index, q) : []

  useEffect(() => {
    const key = (e: KeyboardEvent) => {
      if (e.key === '/' && !(e.target instanceof HTMLInputElement || e.target instanceof HTMLTextAreaElement)) { e.preventDefault(); input.current?.focus() }
      if (e.key === 'Escape') setQ('')
    }
    window.addEventListener('keydown', key)
    return () => window.removeEventListener('keydown', key)
  }, [])
  useEffect(() => { setOpen(false); setQ('') }, [path])

  return (
    <aside className={`docs-side${open ? ' open' : ''}`} aria-label="Documentation">
      <div className="docs-search" role="search">
        <label htmlFor="docs-q" className="sr">Search the docs</label>
        <input id="docs-q" ref={input} type="search" placeholder="Search docs  /" value={q} autoComplete="off"
          onFocus={load} onChange={e => { load(); setQ(e.target.value) }} aria-controls="docs-results" />
        {q && (
          <div id="docs-results" className="docs-results" aria-live="polite">
            {index === null ? <p>Loading…</p> : results.length === 0 ? <p>No results for “{q}”.</p> : (
              <ul>{results.map(r => (
                <li key={r.url}><a href={asset(r.url)}><b>{r.title}</b><span className="docs-r-page">{r.page}</span><span>{snippet(r.text, q)}</span></a></li>
              ))}</ul>
            )}
          </div>
        )}
      </div>
      <button className="docs-toggle" aria-expanded={open} aria-controls="docs-nav" onClick={() => setOpen(!open)}>{open ? 'Hide' : 'Show'} all docs pages</button>
      <nav id="docs-nav" className="docs-nav">
        <Link prefetch={false} href="/docs/" aria-current={path === '/docs/' ? 'page' : undefined}>Overview</Link>
        {docGroups.map(g => (
          <div key={g.title}>
            <h2>{g.title}</h2>
            <ul>{g.pages.map(p => {
              const href = `/docs/${p.slug}/`
              return <li key={p.slug}><Link prefetch={false} href={href} aria-current={path === href ? 'page' : undefined}>{p.title}{isNew(p.since ?? newDocs[p.slug]) && <NewPill />}</Link></li>
            })}</ul>
          </div>
        ))}
      </nav>
    </aside>
  )
}
