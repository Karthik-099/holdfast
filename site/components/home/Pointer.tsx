'use client'
import { useEffect } from 'react'
import './pointer.css'

const SPOT = '.rb-card, a.ledger-row, .works-row'

// Home page pointer touches: section asides get an arrow when they come into view (and lose it when scrolled back
// below the fold), and on a fine pointer the big buttons lean toward the cursor and cards carry a soft spotlight.
export default function Pointer() {
  useEffect(() => {
    const asides = document.querySelectorAll('.cf .cf-aside')
    const io = new IntersectionObserver(es => es.forEach(e => {
      e.target.classList.toggle('pt-in', e.isIntersecting || e.boundingClientRect.top < 0)
    }), { rootMargin: '0px 0px -10% 0px' })
    asides.forEach(el => { el.classList.add('pt'); io.observe(el) })
    if (!matchMedia('(pointer: fine) and (prefers-reduced-motion: no-preference)').matches) return () => io.disconnect()

    const mags = [...document.querySelectorAll<HTMLElement>('.cf .btn-lg')]
    const pull = (e: PointerEvent) => {
      const b = e.currentTarget as HTMLElement, r = b.getBoundingClientRect()
      b.style.setProperty('--mag-x', `${(e.clientX - r.left - r.width / 2) * .2}px`)
      b.style.setProperty('--mag-y', `${(e.clientY - r.top - r.height / 2) * .3}px`)
    }
    const drop = (e: PointerEvent) => { (e.currentTarget as HTMLElement).style.removeProperty('--mag-x'); (e.currentTarget as HTMLElement).style.removeProperty('--mag-y') }
    mags.forEach(b => { b.addEventListener('pointermove', pull); b.addEventListener('pointerleave', drop) })

    let lit: HTMLElement | null = null
    const move = (e: PointerEvent) => {
      const el = (e.target as Element).closest?.<HTMLElement>(SPOT) ?? null
      if (lit && lit !== el) lit.classList.remove('spot-on')
      lit = el
      if (!el) return
      const r = el.getBoundingClientRect()
      el.style.setProperty('--sx', `${e.clientX - r.left}px`)
      el.style.setProperty('--sy', `${e.clientY - r.top}px`)
      el.classList.add('spot-on')
    }
    document.addEventListener('pointermove', move, { passive: true })
    return () => {
      io.disconnect()
      mags.forEach(b => { b.removeEventListener('pointermove', pull); b.removeEventListener('pointerleave', drop) })
      document.removeEventListener('pointermove', move)
      lit?.classList.remove('spot-on')
    }
  }, [])
  return null
}
