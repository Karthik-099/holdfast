'use client'
import { useRef, useState } from 'react'

export interface Feature { t: string; hook: string; d: string; href: string; where: string }

// One card: a button turns it over. The hidden face is inert, so keyboard focus never lands on what is not shown.
function Card({ f, n }: { f: Feature; n: number }) {
  const [back, setBack] = useState(false)
  const front = useRef<HTMLButtonElement>(null), rear = useRef<HTMLButtonElement>(null)
  const turn = (to: boolean) => { setBack(to); requestAnimationFrame(() => (to ? rear : front).current?.focus()) }
  const num = String(n).padStart(2, '0')
  return (
    <li className="fc">
      <div className={back ? 'fc-in on' : 'fc-in'}>
        <div className="fc-face fc-front" inert={back} onClick={() => turn(true)}>
          <span className="fc-n">{num}</span>
          <h3>{f.t}</h3>
          <p>{f.hook}</p>
          <button ref={front} className="fc-btn" aria-label={`How it works: ${f.t}`} onClick={e => { e.stopPropagation(); turn(true) }}>How it works <span aria-hidden="true">↻</span></button>
        </div>
        <div className="fc-face fc-back" inert={!back}>
          <span className="fc-n">{num} · {f.t}</span>
          <p>{f.d}</p>
          <div className="fc-foot">
            <a href={f.href} className="fc-go">{f.where} <span aria-hidden="true">→</span></a>
            <button ref={rear} className="fc-btn" aria-label={`Turn back: ${f.t}`} onClick={() => turn(false)}>Back <span aria-hidden="true">↺</span></button>
          </div>
        </div>
      </div>
    </li>
  )
}

export default function FlipCards({ items }: { items: Feature[] }) {
  return <ul className="fc-grid">{items.map((f, i) => <Card key={f.t} f={f} n={i + 1} />)}</ul>
}
