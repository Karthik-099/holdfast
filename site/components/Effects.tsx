'use client'
import Lenis from 'lenis'
import { usePathname } from 'next/navigation'
import { useEffect } from 'react'

// Page-wide motion: smooth scroll, reveal-on-scroll, card spotlight and the hero window tilt.
// Everything degrades to a static page with prefers-reduced-motion or without JS.
export default function Effects() {
  const path = usePathname()
  useEffect(() => {
    const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches
    if (reduce) return
    const lenis = new Lenis({ lerp: 0.11, anchors: { offset: -80 } })
    let raf = requestAnimationFrame(function loop(t) { lenis.raf(t); raf = requestAnimationFrame(loop) })
    return () => { cancelAnimationFrame(raf); lenis.destroy() }
  }, [])

  useEffect(() => {
    document.documentElement.classList.add('js')
    const io = new IntersectionObserver(es => es.forEach(e => {
      if (e.isIntersecting) { e.target.classList.add('in'); io.unobserve(e.target) }
    }), { rootMargin: '0px 0px -8% 0px' })
    document.querySelectorAll('.reveal:not(.in)').forEach(el => io.observe(el))

    const cards = [...document.querySelectorAll<HTMLElement>('.card')]
    const move = (e: PointerEvent) => {
      const c = e.currentTarget as HTMLElement, r = c.getBoundingClientRect()
      c.style.setProperty('--mx', `${e.clientX - r.left}px`)
      c.style.setProperty('--my', `${e.clientY - r.top}px`)
    }
    cards.forEach(c => c.addEventListener('pointermove', move))

    const win = document.querySelector<HTMLElement>('.stage .window')
    const tilt = () => {
      if (!win) return
      const p = Math.min(1, Math.max(0, window.scrollY / (window.innerHeight * 0.7)))
      win.style.setProperty('--tilt', `${14 * (1 - p)}deg`)
      win.style.setProperty('--scale', `${0.96 + 0.04 * p}`)
    }
    tilt()
    window.addEventListener('scroll', tilt, { passive: true })
    return () => {
      io.disconnect()
      cards.forEach(c => c.removeEventListener('pointermove', move))
      window.removeEventListener('scroll', tilt)
    }
  }, [path])
  return null
}
