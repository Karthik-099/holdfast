'use client'
import { useId, useRef, useState, type KeyboardEvent, type ReactNode } from 'react'

export interface Tab { label: ReactNode; body: ReactNode; key: string }

/** Accessible tabs (WAI-ARIA tablist with arrow-key navigation). */
export function useTabs(count: number) {
  const [active, setActive] = useState(0)
  const refs = useRef<(HTMLButtonElement | null)[]>([])
  const onKey = (e: KeyboardEvent) => {
    const d = e.key === 'ArrowRight' || e.key === 'ArrowDown' ? 1 : e.key === 'ArrowLeft' || e.key === 'ArrowUp' ? -1 : 0
    if (!d) return
    e.preventDefault()
    const n = (active + d + count) % count
    setActive(n)
    refs.current[n]?.focus()
  }
  return { active, setActive, refs, onKey }
}

export function CodeTabs({ tabs, note }: { tabs: { key: string; label: string; code: string }[]; note?: ReactNode }) {
  const id = useId()
  const { active, setActive, refs, onKey } = useTabs(tabs.length)
  const [copied, setCopied] = useState(false)
  const copy = () => {
    // copy commands only: drop prompts and comment lines
    const text = tabs[active].code.split('\n').filter(l => !l.trim().startsWith('#')).map(l => l.replace(/^\$ /, '')).join('\n').trim()
    navigator.clipboard.writeText(text).then(() => { setCopied(true); setTimeout(() => setCopied(false), 1500) })
  }
  return (
    <div className="code">
      <div className="code-tabs" role="tablist" aria-label="Install options">
        {tabs.map((t, i) => (
          <button key={t.key} ref={el => { refs.current[i] = el }} role="tab" id={`${id}-t${i}`} aria-controls={`${id}-p${i}`}
            aria-selected={active === i} tabIndex={active === i ? 0 : -1} onClick={() => setActive(i)} onKeyDown={onKey}>{t.label}</button>
        ))}
      </div>
      {tabs.map((t, i) => (
        <div key={t.key} className="code-body" role="tabpanel" id={`${id}-p${i}`} aria-labelledby={`${id}-t${i}`} hidden={active !== i}>
          <pre><code>{t.code.split('\n').map((l, j) => <span key={j} className={l.trim().startsWith('#') ? 'c' : undefined}>{l}{'\n'}</span>)}</code></pre>
          <button className="copy" onClick={copy}>{copied ? 'Copied' : 'Copy'}</button>
        </div>
      ))}
      {note && <p className="code-note">{note}</p>}
    </div>
  )
}
