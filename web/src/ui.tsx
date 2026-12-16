import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react'
import type { RunStatus, Verdict } from './api'

// useApi loads data, exposes reload, and optionally polls while `poll` returns true.
export function useApi<T>(load: () => Promise<T>, deps: unknown[] = [], poll?: (d: T) => boolean) {
  const [data, setData] = useState<T | null>(null)
  const [error, setError] = useState<string | null>(null)
  const loadRef = useRef(load)
  loadRef.current = load
  const reload = useCallback(async () => {
    try {
      setData(await loadRef.current())
      setError(null)
    } catch (e) {
      setError((e as Error).message)
    }
  }, [])
  useEffect(() => { setData(null); reload() }, deps) // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => {
    if (!poll || data === null || !poll(data)) return
    const t = setInterval(reload, 3000)
    return () => clearInterval(t)
  }, [data, poll, reload])
  return { data, error, reload }
}

export function VerdictBadge({ v }: { v: Verdict | null | undefined }) {
  if (!v) return <span className="badge">—</span>
  return <span className={`badge dot ${v}`}>{v}</span>
}

const statusLabel: Record<RunStatus, string> = {
  awaiting_approval: 'Awaiting approval', approved: 'Approved', running: 'Running',
  completed: 'Completed', failed: 'Failed', rejected: 'Rejected', aborted: 'Aborted',
}
export function StatusBadge({ s }: { s: RunStatus }) {
  return <span className="badge">{statusLabel[s] ?? s}</span>
}

export function Severity({ s }: { s: string }) {
  return <span className={`badge ${s}`}>{s}</span>
}

export const terminal = (s: RunStatus) => ['completed', 'failed', 'rejected', 'aborted'].includes(s)

export function ago(iso: string | null | undefined): string {
  if (!iso) return '—'
  const s = (Date.now() - new Date(iso).getTime()) / 1000
  if (s < 0) return 'in ' + dur(-s)
  if (s < 45) return 'just now'
  return dur(s) + ' ago'
}

function dur(s: number) {
  if (s < 3600) return Math.round(s / 60) + 'm'
  if (s < 86400) return Math.round(s / 3600) + 'h'
  return Math.round(s / 86400) + 'd'
}

export const when = (iso: string | null | undefined) => (iso ? new Date(iso).toLocaleString() : '—')

export function seconds(n: number) {
  if (n % 86400 === 0) return `${n / 86400}d`
  if (n % 3600 === 0) return `${n / 3600}h`
  return `${Math.round(n / 60)}m`
}

export function PageHead({ title, sub, children }: { title: string; sub?: ReactNode; children?: ReactNode }) {
  return (
    <div className="page-head">
      <div>
        <h1>{title}</h1>
        {sub && <p className="sub">{sub}</p>}
      </div>
      {children && <div className="row no-print">{children}</div>}
    </div>
  )
}

export function ErrorBox({ error }: { error: string | null }) {
  return error ? <div className="alert error" role="alert">{error}</div> : null
}

export function Loading({ error }: { error?: string | null }) {
  return error ? <ErrorBox error={error} /> : <p className="muted">Loading…</p>
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="card empty">{children}</div>
}

export function Modal({ title, onClose, children }: { title: string; onClose: () => void; children: ReactNode }) {
  useEffect(() => {
    const k = (e: KeyboardEvent) => e.key === 'Escape' && onClose()
    window.addEventListener('keydown', k)
    return () => window.removeEventListener('keydown', k)
  }, [onClose])
  return (
    <div className="backdrop" onMouseDown={e => e.target === e.currentTarget && onClose()}>
      <div className="modal" role="dialog" aria-modal="true" aria-label={title}>
        <div className="spread" style={{ marginBottom: 14 }}>
          <h2 style={{ margin: 0 }}>{title}</h2>
          <button className="small" onClick={onClose} aria-label="Close">✕</button>
        </div>
        {children}
      </div>
    </div>
  )
}

// useAction wraps a mutation with busy + error state.
export function useAction() {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const run = useCallback(async <T,>(fn: () => Promise<T>): Promise<T | undefined> => {
    setBusy(true)
    setError(null)
    try {
      return await fn()
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setBusy(false)
    }
  }, [])
  return { busy, error, run, setError }
}

export function Secret({ label, value }: { label: string; value: string }) {
  const [copied, setCopied] = useState(false)
  return (
    <div className="stack" style={{ gap: 8 }}>
      <div className="alert warn">{label} It is shown once and cannot be retrieved later.</div>
      <div className="secret">{value}</div>
      <div><button className="small" onClick={() => navigator.clipboard.writeText(value).then(() => setCopied(true))}>{copied ? 'Copied' : 'Copy'}</button></div>
    </div>
  )
}

export function Shield({ size = 22 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" aria-hidden="true">
      <path d="M16 5 7 9v6c0 6 3.8 10.4 9 12 5.2-1.6 9-6 9-12V9z" fill="none" stroke="#38bdf8" strokeWidth="2.4" strokeLinejoin="round" />
      <path d="m12 16 3 3 5-6" fill="none" stroke="#38bdf8" strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  )
}

// useDebounced returns value once it has stopped changing for ms, so typing does not fire a request per keystroke.
export function useDebounced<T>(value: T, ms = 300): T {
  const [v, setV] = useState(value)
  useEffect(() => {
    const t = setTimeout(() => setV(value), ms)
    return () => clearTimeout(t)
  }, [value, ms])
  return v
}
