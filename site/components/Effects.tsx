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
    let raf = 0
    const update = () => {
      raf = 0
      const max = document.documentElement.scrollHeight - window.innerHeight
      document.documentElement.style.setProperty('--scroll-progress', `${max > 0 ? (window.scrollY / max) * 100 : 0}%`)
    }
    const schedule = () => { if (!raf) raf = requestAnimationFrame(update) }
    schedule()
    window.addEventListener('scroll', schedule, { passive: true })
    window.addEventListener('resize', schedule, { passive: true })
    return () => { cancelAnimationFrame(raf); window.removeEventListener('scroll', schedule); window.removeEventListener('resize', schedule) }
  }, [path])

  useEffect(() => {
    document.documentElement.classList.add('js')
    const io = new IntersectionObserver(es => es.forEach(e => {
      if (e.isIntersecting) { e.target.classList.add('in'); io.unobserve(e.target) }
    }), { rootMargin: '0px 0px -8% 0px' })
    // sections below the fold fade up as they arrive; anything already on screen is left alone so nothing flashes
    document.querySelectorAll('main section, main .pg-sec').forEach(el => {
      if (!el.closest('.reveal') && el.getBoundingClientRect().top > window.innerHeight) el.classList.add('reveal')
    })
    document.querySelectorAll('.reveal:not(.in)').forEach(el => io.observe(el))
    // the footer wordmark sits at the very bottom, inside the margin above: it rises as soon as any of it shows
    const rise = new IntersectionObserver(es => es.forEach(e => e.target.classList.toggle('in', e.isIntersecting)))
    document.querySelectorAll('.foot-mark').forEach(el => rise.observe(el))

    const cards = [...document.querySelectorAll<HTMLElement>('.card')]
    const move = (e: PointerEvent) => {
      const c = e.currentTarget as HTMLElement, r = c.getBoundingClientRect()
      c.style.setProperty('--mx', `${e.clientX - r.left}px`)
      c.style.setProperty('--my', `${e.clientY - r.top}px`)
    }
    cards.forEach(c => c.addEventListener('pointermove', move))

    const win = document.querySelector<HTMLElement>('.stage .m-win')
    const tilt = (e?: PointerEvent) => {
      if (!win) return
      const p = Math.min(1, Math.max(0, window.scrollY / (window.innerHeight * 0.7)))
      const r = win.getBoundingClientRect()
      const x = e ? Math.max(-2, Math.min(2, (r.left + r.width / 2 - e.clientX) / 180)) : 0
      const y = e ? Math.max(-1.5, Math.min(1.5, (e.clientY - r.top - r.height / 2) / 180)) : 0
      win.style.setProperty('--tilt', `${7 * (1 - p) + y}deg`)
      win.style.setProperty('--rotate-y', `${x}deg`)
      win.style.setProperty('--scale', `${0.97 + 0.03 * p}`)
    }
    const scrollTilt = () => tilt()
    const pointerTilt = (e: PointerEvent) => tilt(e)
    const resetTilt = () => tilt()
    scrollTilt()
    window.addEventListener('scroll', scrollTilt, { passive: true })
    win?.addEventListener('pointermove', pointerTilt)
    win?.addEventListener('pointerleave', resetTilt)
    return () => {
      io.disconnect()
      rise.disconnect()
      cards.forEach(c => c.removeEventListener('pointermove', move))
      window.removeEventListener('scroll', scrollTilt)
      win?.removeEventListener('pointermove', pointerTilt)
      win?.removeEventListener('pointerleave', resetTilt)
    }
  }, [path])
  return <div className="scroll-progress" aria-hidden="true" />
}
