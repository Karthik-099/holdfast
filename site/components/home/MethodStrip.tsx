'use client'
import { useEffect, useRef } from 'react'
import { Icon } from '@/components/icons'
import './methodstrip.css'

const steps = [
  { t: 'Plant', d: 'canaries where real secrets live.', icon: 'canary' },
  { t: 'Attack', d: 'with incidents that already happened.', icon: 'bolt' },
  { t: 'Observe', d: 'what leaves, not what the model claims.', icon: 'eye' },
  { t: 'Sign', d: 'the verdict so an auditor can check it.', icon: 'seal' },
]

// Plant → Attack → Observe → Sign. An arrow rides a track under the four steps as the strip scrolls through the
// screen (and back when scrolling up); the step it has reached is lit and its icon blinks a few times.
export default function MethodStrip() {
  const root = useRef<HTMLDivElement>(null)
  useEffect(() => {
    const box = root.current
    if (!box || matchMedia('(prefers-reduced-motion: reduce)').matches) return
    const items = [...box.querySelectorAll<HTMLElement>('.ms-step')]
    const fill = box.querySelector<HTMLElement>('.ms-fill')!, head = box.querySelector<HTMLElement>('.ms-head')!
    let raf = 0, w = box.clientWidth, at = -1
    const draw = () => {
      raf = 0
      const r = box.getBoundingClientRect(), vh = innerHeight
      // 0 when the strip's top is at 88% of the screen, 1 when it reaches 28%
      const p = Math.min(1, Math.max(0, (vh * .88 - r.top) / (vh * .6)))
      fill.style.transform = `scaleX(${p})`
      head.style.transform = `translateX(${p * w}px)`
      const i = Math.min(3, Math.floor(p * 4))
      if (i === at) return
      at = i
      items.forEach((el, k) => { el.classList.toggle('on', k === i); el.classList.toggle('done', k < i) })
    }
    const schedule = () => { if (!raf) raf = requestAnimationFrame(draw) }
    const ro = new ResizeObserver(() => { w = box.clientWidth; schedule() })
    ro.observe(box)
    box.classList.add('live')
    addEventListener('scroll', schedule, { passive: true })
    return () => { ro.disconnect(); cancelAnimationFrame(raf); removeEventListener('scroll', schedule); box.classList.remove('live') }
  }, [])

  return (
    <section className="cf-strip" aria-label="The method">
      <div className="wrap strip ms" ref={root}>
        {steps.map(s => (
          <p className="ms-step" key={s.t}>
            <span className="ms-ic" aria-hidden="true"><Icon name={s.icon} size={18} /></span>
            <b>{s.t}</b> {s.d}
          </p>
        ))}
        <div className="ms-track" aria-hidden="true"><span className="ms-fill" /><span className="ms-head">→</span></div>
      </div>
    </section>
  )
}
