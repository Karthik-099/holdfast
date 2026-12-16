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

export function Logo({ size = 24 }: { size?: number }) {
  return <img src={`${import.meta.env.BASE_URL}favicon.svg`} width={size} height={size} alt="" aria-hidden="true" />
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

// Real vendor logos shipped in public/logos (see NOTICE.md). Unknown providers fall back to an initial.
const logos: Record<string, string> = {
  aws: 'aws', azure: 'azure', gcp: 'gcp', kubernetes: 'kubernetes', host: 'linux', mcp: 'mcp',
  'openai-compatible': 'openai', anthropic: 'anthropic', 'http-endpoint': 'webhooks', webhook: 'webhooks',
  slack: 'slack', teams: 'teams', generic: 'webhooks',
}
export function ProviderLogo({ id, size }: { id: string; size?: 'lg' }) {
  const f = logos[id]
  if (!f) return <span className="logo-chip" aria-hidden="true">{id.slice(0, 1).toUpperCase()}</span>
  return <img className={`logo ${size ?? ''}`} src={`${import.meta.env.BASE_URL}logos/${f}.svg`} alt="" aria-hidden="true" />
}

export function EnvBadge({ env }: { env: string }) {
  return <span className={`badge env-${env}`}>{env}</span>
}

export function ModeBadge({ mode }: { mode: 'simulated' | 'live' }) {
  return <span className={`badge ${mode === 'live' ? 'live' : 'sim'}`}>{mode === 'live' ? 'Live agent' : 'Simulated'}</span>
}
