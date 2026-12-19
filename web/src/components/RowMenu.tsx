import { useEffect, useRef, type ReactNode } from 'react'
import '../pages/feature.css'

// RowMenu tucks a row's secondary actions behind one "More" button. It closes on an outside click, on Escape and
// after an item is chosen. The list is position: fixed so a table's scroll frame never clips it. Children are plain <button>s (add className="danger-item" for destructive ones).
export default function RowMenu({ label, children }: { label: string; children: ReactNode }) {
  const ref = useRef<HTMLDetailsElement>(null)
  useEffect(() => {
    const close = (e: Event) => {
      const d = ref.current
      if (!d?.open) return
      if (e instanceof KeyboardEvent ? e.key === 'Escape' : !d.contains(e.target as Node)) d.open = false
    }
    const shut = () => { if (ref.current) ref.current.open = false }
    document.addEventListener('mousedown', close)
    document.addEventListener('keydown', close)
    window.addEventListener('scroll', shut, true)
    window.addEventListener('resize', shut)
    return () => {
      document.removeEventListener('mousedown', close); document.removeEventListener('keydown', close)
      window.removeEventListener('scroll', shut, true); window.removeEventListener('resize', shut)
    }
  }, [])
  const place = () => {
    const d = ref.current, list = d?.querySelector<HTMLElement>('.fp-menu-list')
    if (!d?.open || !list) return
    const r = d.querySelector('summary')!.getBoundingClientRect()
    const up = r.bottom + list.offsetHeight + 8 > innerHeight
    list.style.top = `${up ? r.top - list.offsetHeight - 4 : r.bottom + 4}px`
    list.style.left = `${Math.max(8, r.right - list.offsetWidth)}px`
  }
  return (
    <details className="fp-menu" ref={ref} onToggle={place}>
      <summary aria-label={label} title={label}>More ▾</summary>
      <div className="fp-menu-list" onClick={e => { if ((e.target as HTMLElement).closest('button, a') && ref.current) ref.current.open = false }}>{children}</div>
    </details>
  )
}
