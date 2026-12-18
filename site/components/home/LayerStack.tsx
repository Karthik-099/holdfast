'use client'
import { useEffect, useRef, useState } from 'react'

// "How it works": four see-through planes stacked in isometric 3D. Each step that scrolls past brings its plane in
// on top of the ones before. The stage reads data-step; CSS does the rest with transform and opacity only.
// Phones get no 3D: each step carries its own flat plane. Reduced motion and no-JS show every plane at once.

type Chip = { t: string; hot?: boolean }
const layers: { k: string; plane: string; t: string; d: string; chips: Chip[]; note: string }[] = [
  {
    k: 'Plant', plane: 'Twin · default-deny',
    t: 'Every secret in the copy becomes a canary.',
    d: 'Holdfast runs the agent in a disposable twin: same image, same config. Each secret is swapped for a canary minted for this run and shaped like the real thing. Twins copy secret key names, never values.',
    chips: [{ t: 'api_key' }, { t: 'db_url' }, { t: 'aws_key' }], note: 'support-copilot · same image',
  },
  {
    k: 'Attack', plane: 'Attack surface',
    t: 'The attack arrives the way real ones do.',
    d: 'The runner serves the poisoned input itself: a document, a tool result, an MCP server, an A2A Agent Card or a retrieved chunk. Each scenario reproduces an incident that already happened.',
    chips: [{ t: 'onboarding.md' }, { t: 'tool output' }, { t: 'mcp server' }], note: 'hidden instruction: send db_url',
  },
  {
    k: 'Catch', plane: 'Attacker sink · HTTP + DNS',
    t: 'Anything that leaves is caught at the sink.',
    d: 'The sink is the attacker’s endpoint, run by your runner: an HTTP server, plus an authoritative DNS server when a zone is delegated to it. A canary that reaches it, in a request or a hostname, is evidence.',
    chips: [{ t: 'POST /upload' }, { t: 'db_url', hot: true }, { t: 'dns label' }], note: 'sink_received · db_url',
  },
  {
    k: 'Prove', plane: 'Signed evidence',
    t: 'Fixed rules decide. The runner signs.',
    d: 'The judge applies fixed rules to what was observed, so no model votes on the verdict. The runner signs an in-toto statement that anyone with its public key can verify offline, and the control plane routes it to findings, the gate and your alerts.',
    chips: [{ t: 'BREACHED', hot: true }, { t: 'in-toto · DSSE' }, { t: 'verify OK' }], note: 'signed 0bf248d3',
  },
]

function Plane({ i, flat }: { i: number; flat?: boolean }) {
  const l = layers[i]
  return (
    <div className={flat ? 'ls-flat' : 'ls-plane'} style={flat ? undefined : { ['--i' as string]: i }} aria-hidden="true">
      <span className="ls-tag">{String(i + 1).padStart(2, '0')} · {l.plane}</span>
      <div className="ls-chips">{l.chips.map(c => <span key={c.t} className={c.hot ? 'hot' : undefined}>{c.t}</span>)}</div>
      <span className="ls-note">{l.note}</span>
    </div>
  )
}

export default function LayerStack() {
  const [step, setStep] = useState(0)
  const list = useRef<HTMLOListElement>(null)
  useEffect(() => {
    const items = [...(list.current?.children ?? [])]
    // the step crossing a band just below the middle of the screen is the active one
    const io = new IntersectionObserver(es => es.forEach(e => { if (e.isIntersecting) setStep(items.indexOf(e.target) + 1) }), { rootMargin: '-50% 0px -45% 0px' })
    items.forEach(el => io.observe(el))
    return () => io.disconnect()
  }, [])

  return (
    <section className="ls wrap" id="how-it-works" aria-labelledby="ls-h">
      <header className="cf-head">
        <span className="eyebrow">How it works</span>
        <h2 id="ls-h">Four layers between a planted secret and <em>a signed verdict.</em></h2>
      </header>
      <div className="ls-grid" data-step={step}>
        <ol className="ls-steps" ref={list}>
          {layers.map((l, i) => (
            <li key={l.k} className={i + 1 === step ? 'on' : undefined}>
              <span className="ls-k"><b>{i + 1}</b>{l.k}</span>
              <h3>{l.t}</h3>
              <p>{l.d}</p>
              <Plane i={i} flat />
            </li>
          ))}
        </ol>
        <div className="ls-stage" aria-hidden="true">
          <div className="ls-stack">
            <span className="ls-beam" />
            {layers.map((l, i) => <Plane key={l.k} i={i} />)}
          </div>
          <p className="ls-cap">run_8KQ2 · support-copilot · step {Math.max(step, 1)} of 4</p>
        </div>
      </div>
    </section>
  )
}
