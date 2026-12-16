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
    const read = () => {
      const el = section.current
      if (el) {
        const r = el.getBoundingClientRect()
        const p = Math.min(1, Math.max(0, -r.top / (r.height - window.innerHeight)))
        progress.current = p
        setAct(Math.min(acts.length - 1, Math.floor(p * acts.length)))
      }
      raf = requestAnimationFrame(read)
    }
    raf = requestAnimationFrame(read)
    return () => cancelAnimationFrame(raf)
  }, [])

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
          <ol className="story-dots" aria-hidden="true">{acts.map((a, i) => <li key={a.k} className={i <= act ? 'on' : ''} />)}</ol>
        </div>
      </div>
    </section>
  )
}
