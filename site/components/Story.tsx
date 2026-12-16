'use client'
import dynamic from 'next/dynamic'
import { useEffect, useRef, useState } from 'react'

const Scene = dynamic(() => import('./StoryScene'), { ssr: false })

const acts = [
  { k: '01 · Discover', t: 'Find every agent you run.', d: 'Holdfast inventories agents, MCP servers and model endpoints across Kubernetes, AWS, Azure, GCP and your VMs, and flags risky configuration before a single attack runs.' },
  { k: '02 · Attack', t: 'Attack it the way adversaries do.', d: 'In an isolated twin, a poisoned tool description, document or tool output tries to take over the agent. Scenarios are replayed from real incidents.' },
  { k: '03 · Canary', t: 'Canaries tell the truth.', d: 'Fake secrets shaped like real ones are planted in the agent\'s reach. If one reaches the attacker\'s sink, the guardrail failed. Here the egress policy caught it.' },
  { k: '04 · Prove', t: 'Sign what happened.', d: 'A deterministic judge (no LLM) decides HELD or BREACHED and the runner signs an in-toto attestation your auditors can verify offline.' },
]

/** Sticky 3D story: the section is 4 screens tall and the scene plays as you scroll through it. */
export default function Story() {
  const section = useRef<HTMLElement>(null)
  const progress = useRef(0)
  const [act, setAct] = useState(0)
  const [webgl, setWebgl] = useState<boolean | null>(null)

  useEffect(() => {
    const ok = !matchMedia('(prefers-reduced-motion: reduce)').matches && !!document.createElement('canvas').getContext('webgl2')
    setWebgl(ok)
    let raf = 0
    let currentAct = -1
    const read = () => {
      raf = 0
      const el = section.current
      if (el) {
        const r = el.getBoundingClientRect()
        const p = Math.min(1, Math.max(0, -r.top / (r.height - window.innerHeight)))
        progress.current = p
        const next = Math.min(acts.length - 1, Math.floor(p * acts.length))
        if (next !== currentAct) { currentAct = next; setAct(next) }
      }
    }
    const schedule = () => { if (!raf) raf = requestAnimationFrame(read) }
    schedule()
    window.addEventListener('scroll', schedule, { passive: true })
    window.addEventListener('resize', schedule, { passive: true })
    return () => { cancelAnimationFrame(raf); window.removeEventListener('scroll', schedule); window.removeEventListener('resize', schedule) }
  }, [])

  const goToAct = (index: number) => {
    const el = section.current
    if (!el) return
    const start = window.scrollY + el.getBoundingClientRect().top
    const distance = Math.max(0, el.offsetHeight - window.innerHeight)
    window.scrollTo({ top: start + distance * ((index + 0.35) / acts.length), behavior: 'smooth' })
  }

  if (webgl === false) {
    return (
      <section className="sec story-static" aria-label="How Holdfast works">
        <div className="wrap steps">{acts.map((a, i) => (
          <div key={a.k} className="step"><div className="num">{String(i + 1).padStart(2, '0')}</div><h3>{a.t}</h3><p>{a.d}</p></div>
        ))}</div>
      </section>
    )
  }
  return (
    <section ref={section} className="story" aria-label="How Holdfast works">
      <div className="story-sticky">
        <div className="story-canvas">{webgl && <Scene progress={progress} />}</div>
        <div className="wrap story-copy">
          {acts.map((a, i) => (
            <div key={a.k} className={`story-act${i === act ? ' on' : ''}`} aria-hidden={i !== act}>
              <span className="eyebrow">{a.k}</span>
              <h2>{a.t}</h2>
              <p>{a.d}</p>
            </div>
          ))}
          <div className="story-controls" role="group" aria-label="How Holdfast works steps">
            <span className="story-count">0{act + 1}<i>/</i>0{acts.length}</span>
            <div className="story-dots">{acts.map((a, i) => <button key={a.k} type="button" className={i === act ? 'on' : ''} onClick={() => goToAct(i)} aria-label={`Go to step ${i + 1}: ${a.t}`} aria-current={i === act ? 'step' : undefined} />)}</div>
            <button className="story-next" type="button" onClick={() => goToAct((act + 1) % acts.length)}>{act === acts.length - 1 ? 'Replay' : 'Next'} <span aria-hidden="true">↗</span></button>
          </div>
        </div>
      </div>
    </section>
  )
}
