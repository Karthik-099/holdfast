'use client'
import Link from 'next/link'
import { usePathname } from 'next/navigation'
import { useEffect, useState } from 'react'
import { asset, repo } from '@/lib/site'
import { Mark } from './icons'
import { NewPill } from './Announce'
import { isNew, release } from '@/lib/announce'

// header links do not prefetch: on every page view that cost ~230 KB of payloads for pages most visitors never open
// a third element is the release date that earns a New pill (30 days, see lib/announce.ts)
const links: readonly (readonly [string, string, string?])[] = [
  ['/use-cases/', 'Use cases'], ['/compare/', 'Compare'], ['/attacks/', 'Attack library'], ['/threats/', 'Threat model'], ['/docs/', 'Docs', release.since],
]

export default function Nav() {
  const path = usePathname().replace(/\/?$/, '/')
  const [open, setOpen] = useState(false)
  const [scrolled, setScrolled] = useState(false)
  useEffect(() => {
    const on = () => setScrolled(window.scrollY > 8)
    on()
    window.addEventListener('scroll', on, { passive: true })
    return () => window.removeEventListener('scroll', on)
  }, [])
  useEffect(() => setOpen(false), [path])
  useEffect(() => {
    const close = (e: KeyboardEvent) => { if (e.key === 'Escape') setOpen(false) }
    // a tap anywhere outside the open menu closes it
    const outside = (e: PointerEvent) => { if (!(e.target as Element).closest?.('.nav')) setOpen(false) }
    window.addEventListener('keydown', close)
    window.addEventListener('pointerdown', outside)
    return () => { window.removeEventListener('keydown', close); window.removeEventListener('pointerdown', outside) }
  }, [])
  return (
    <header className={`nav${scrolled || open ? ' scrolled' : ''}${open ? ' open' : ''}`}>
      <div className="wrap">
        <Link prefetch={false} href="/" className="brand" aria-label="Holdfast home"><Mark /> Holdfast</Link>
        <nav className="nav-links" id="nav-links" aria-label="Main">
          {links.map(([href, label, since]) => (
            <Link key={href} prefetch={false} href={href} aria-current={path.startsWith(href) ? 'page' : undefined}>{label}{isNew(since) && <NewPill />}</Link>
          ))}
          <a className="nav-demo-m" href={asset('/demo/')}>Open live demo</a>
        </nav>
        <div className="nav-cta">
          <a className="gh" href={repo} target="_blank" rel="noreferrer" aria-label="Holdfast on GitHub"><GitHub /> <span>GitHub</span></a>
          <Link prefetch={false} className="btn btn-ghost btn-sm" href="/docs/getting-started/">Get started</Link>
          <a className="btn btn-primary btn-sm" href={asset('/demo/')}>Open live demo <span className="arrow">→</span></a>
        </div>
        <button className="menu-btn" aria-label="Menu" aria-expanded={open} aria-controls="nav-links" onClick={() => setOpen(!open)}>
          <span /><span /><span />
        </button>
      </div>
    </header>
  )
}

export function GitHub({ size = 18 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
      <path d="M12 .5a11.5 11.5 0 0 0-3.64 22.41c.58.1.79-.25.79-.56v-2c-3.2.7-3.88-1.37-3.88-1.37-.53-1.33-1.29-1.69-1.29-1.69-1.05-.72.08-.7.08-.7 1.16.08 1.77 1.19 1.77 1.19 1.03 1.77 2.7 1.26 3.36.96.1-.75.4-1.26.73-1.55-2.56-.29-5.25-1.28-5.25-5.69 0-1.26.45-2.29 1.18-3.1-.12-.29-.51-1.46.11-3.05 0 0 .97-.31 3.17 1.18a11 11 0 0 1 5.77 0c2.2-1.49 3.16-1.18 3.16-1.18.63 1.59.24 2.76.12 3.05.74.81 1.18 1.84 1.18 3.1 0 4.42-2.69 5.39-5.26 5.68.41.36.78 1.06.78 2.14v3.17c0 .31.21.67.8.56A11.5 11.5 0 0 0 12 .5Z" />
    </svg>
  )
}
