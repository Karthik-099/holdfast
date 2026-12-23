'use client'
import Link from 'next/link'
import { usePathname } from 'next/navigation'
import { useEffect, useRef, useState } from 'react'
import { ANN_KEY, announcement, release } from '@/lib/announce'

const POP_KEY = 'hf-whats-new'
const store = {
  get: (k: string) => { try { return localStorage.getItem(k) } catch { return null } },
  set: (k: string, v: string) => { try { localStorage.setItem(k, v) } catch { /* private mode: dismiss for this view only */ } },
}

export function NewPill() {
  return <span className="new-pill">New</span>
}

// Server-rendered at a fixed height; a pre-paint script in the layout hides it once dismissed, so nothing shifts.
export function AnnounceBar() {
  const dismiss = () => { store.set(ANN_KEY, announcement.id); document.documentElement.classList.add('ann-off') }
  return (
    <div className="ann" role="region" aria-label="Announcement">
      <Link prefetch={false} href={announcement.href} className="ann-link">
        <span className="ann-long">{announcement.text}</span><span className="ann-short">{announcement.short}</span> <span aria-hidden="true">→</span>
      </Link>
      <button className="ann-x" onClick={dismiss} aria-label="Dismiss announcement">×</button>
    </div>
  )
}

// What's new card: bottom-right, once per release, after the page has settled; never takes focus or blocks content.
export function WhatsNew() {
  const path = usePathname()
  const [open, setOpen] = useState(false)
  const card = useRef<HTMLDivElement>(null)
  const skip = /^\/(demo|verify)(\/|$)/.test(path)
  useEffect(() => {
    if (skip || store.get(POP_KEY) === release.id) return
    const t = setTimeout(() => setOpen(true), 4000)
    return () => clearTimeout(t)
  }, [skip])
  useEffect(() => {
    if (!open) return
    const esc = (e: KeyboardEvent) => { if (e.key === 'Escape' && card.current?.contains(document.activeElement)) close() }
    window.addEventListener('keydown', esc)
    return () => window.removeEventListener('keydown', esc)
  }, [open])
  const close = () => { store.set(POP_KEY, release.id); setOpen(false) }
  if (!open || skip) return null
  return (
    <div className="wn" role="dialog" aria-modal="false" aria-labelledby="wn-h" ref={card}>
      <div className="wn-head">
        <span className="wn-eyebrow">What&apos;s new</span>
        <button className="wn-x" onClick={close} aria-label="Close what's new">×</button>
      </div>
      <p id="wn-h" className="wn-title">This release</p>
      <ul>
        {release.items.map(i => (
          <li key={i.title}><Link prefetch={false} href={i.href} onClick={close}><b>{i.title}</b><span>{i.text}</span></Link></li>
        ))}
      </ul>
      <Link prefetch={false} className="wn-all" href="/changelog/" onClick={close}>Full changelog <span aria-hidden="true">→</span></Link>
    </div>
  )
}
