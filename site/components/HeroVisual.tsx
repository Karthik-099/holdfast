'use client'
import dynamic from 'next/dynamic'
import { useEffect, useState } from 'react'

const Scene = dynamic(() => import('./HeroScene'), { ssr: false })
const modes = [
  { id: 'surface', label: 'Surface', note: 'Inventory mapped', color: 'green' },
  { id: 'attack', label: 'Attack', note: 'Attack path', color: 'coral' },
  { id: 'proof', label: 'Proof', note: 'Signed evidence', color: 'lime' },
] as const

export default function HeroVisual() {
  const [mode, setMode] = useState<(typeof modes)[number]['id']>('surface')
  const [reducedMotion, setReducedMotion] = useState(false)
  const [webgl, setWebgl] = useState<boolean | null>(null)
  useEffect(() => {
    const preference = matchMedia('(prefers-reduced-motion: reduce)')
    const update = () => setReducedMotion(preference.matches)
    update()
    preference.addEventListener('change', update)
    setWebgl(!!document.createElement('canvas').getContext('webgl2'))
    return () => preference.removeEventListener('change', update)
  }, [])
  const selected = modes.find(m => m.id === mode)!
  return (
    <div className="hero-visual" role="group" aria-label="Interactive visualization of Holdfast agent security">
      <div className="hero-visual-meta"><span>HOLDFAST / SYSTEM MODEL</span><span>01—03</span></div>
      <div className="hero-scene">
        {webgl ? <Scene mode={mode} reducedMotion={reducedMotion} /> : <HeroFallback mode={mode} />}
      </div>
      <div className="hero-visual-caption"><span className={`model-state ${selected.color}`}><i />{selected.note}</span><span>INTERACTIVE MODEL</span></div>
      <div className="hero-modes" role="group" aria-label="Choose visualization state">
        {modes.map((item, i) => <button key={item.id} type="button" className={item.id === mode ? 'on' : ''} aria-pressed={item.id === mode} onClick={() => setMode(item.id)}><span>0{i + 1}</span>{item.label}</button>)}
      </div>
    </div>
  )
}

function HeroFallback({ mode }: { mode: (typeof modes)[number]['id'] }) {
  return <div className={`hero-fallback mode-${mode}`} aria-hidden="true">
    <div className="fallback-orbit orbit-a" /><div className="fallback-orbit orbit-b" /><div className="fallback-orbit orbit-c" />
    <svg className="fallback-links" viewBox="0 0 100 100" preserveAspectRatio="none"><path d="M50 50 50 14M50 50 75 22M50 50 87 48M50 50 70 80M50 50 35 86M50 50 13 63M50 50 19 29" /></svg>
    <div className="fallback-core"><svg viewBox="0 0 48 54"><path d="M24 2 44 10v15c0 15-9 23-20 27C13 48 4 40 4 25V10z" /><path d="m14 26 7 7 14-15" /></svg></div>
    {([['n1', 50, 14], ['n2', 75, 22], ['n3', 87, 48], ['n4', 70, 80], ['n5', 35, 86], ['n6', 13, 63], ['n7', 19, 29]] as const).map(([name, x, y]) => <i key={name} className={`fallback-node ${name}`} style={{ left: `${x}%`, top: `${y}%` }} />)}
  </div>
}
