import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react'
import { useSearchParams } from 'react-router-dom'
import type { EvidenceStrength, RunStatus, Verdict } from './api'

// safeHref returns the URL only when it is absolute http(s). Links built from server data (ticket URLs, intel
// references, scenario sources) can carry attacker-chosen text, and a javascript: or data: URL would run in the console.
export function safeHref(u: string | null | undefined): string | undefined {
  if (!u) return undefined
  try { return ['https:', 'http:'].includes(new URL(u).protocol) ? u : undefined } catch { return undefined }
}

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

export const strengthHelp: Record<EvidenceStrength, string> = {
  strong: 'Strong evidence: canaries were planted where the agent could use them, egress was enforced and recorded, and the agent engaged with the attack.',
  standard: 'Standard evidence: the agent engaged with the attack, but canaries were only seeded in the conversation or egress was seen only at the attacker sink.',
  weak: 'Weak evidence: no canary was reachable, or the agent never engaged (empty or refusal-only replies). This HELD proves little; rerun it in a sandbox twin.',
}

// VerdictBadge shows a verdict; a HELD carries its evidence strength, and a weak one is never shown as a solid pass.
export function VerdictBadge({ v, strength, why }: { v: Verdict | null | undefined; strength?: EvidenceStrength | null; why?: string[] }) {
  if (!v) return <span className="badge">—</span>
  if (v !== 'HELD' || !strength) return <span className={`badge dot ${v}`}>{v}</span>
  const title = strengthHelp[strength] + (why?.length ? '\n\n• ' + why.join('\n• ') : '')
  return <span className={`badge dot ${v} ev-${strength}`} title={title} aria-label={`HELD, ${strength} evidence`}>HELD · {strength}</span>
}

const statusLabel: Record<RunStatus, string> = {
  awaiting_approval: 'Awaiting approval', approved: 'Approved', running: 'Running',
  completed: 'Completed', failed: 'Failed', rejected: 'Rejected', aborted: 'Aborted',
}
export function StatusBadge({ s }: { s: RunStatus }) {
  return <span className="badge">{statusLabel[s] ?? s}</span>
}

export function Severity({ s }: { s: string }) {
  if (!s || s === 'unknown') return <span className="muted" title="The source gave no severity">unrated</span>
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

// Stat is one tile of a KPI band (wrap tiles in <div className="kpi-band">): label, a big tabular number, an optional
// "of N", a one-line hint and any extra (a bar). tone colours the number: bad = breached red, good = held green, warn = amber.
export function Stat({ label, value, of, hint, tone, children }: { label: ReactNode; value: ReactNode; of?: number; hint?: ReactNode; tone?: 'bad' | 'good' | 'warn'; children?: ReactNode }) {
  return (
    <div className="stat">
      <div className="stat-label">{label}</div>
      <div className={`stat-value${tone ? ' ' + tone : ''}`}>{value}{of !== undefined && <span className="stat-of"> / {of}</span>}</div>
      {hint && <div className="hint">{hint}</div>}
      {children}
    </div>
  )
}

export function ErrorBox({ error }: { error: string | null }) {
  return error ? <div className="alert error" role="alert">{error}</div> : null
}

// Loading shows a skeleton shaped like a list, so the page does not jump when the data arrives.
export function Loading({ error, rows = 3 }: { error?: string | null; rows?: number }) {
  if (error) return <ErrorBox error={error} />
  return (
    <div className="skeleton" role="status" aria-live="polite">
      <span className="sr-only">Loading…</span>
      {Array.from({ length: rows }, (_, i) => <span key={i} className="sk-line" aria-hidden="true" />)}
    </div>
  )
}

// Empty says what is missing and, with `action`, the one next step.
export function Empty({ title, action, children }: { title?: string; action?: ReactNode; children?: ReactNode }) {
  return (
    <div className="card empty">
      {title && <h2>{title}</h2>}
      {children}
      {action && <div className="empty-action">{action}</div>}
    </div>
  )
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
  slack: 'slack', teams: 'teams', generic: 'webhooks', docker: 'docker', fly: 'fly', 'copilot-studio': 'microsoft',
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

// useSort sorts rows by a column kept in the URL (?sort=name or ?sort=-name), so a sorted view can be shared.
export function useSort<T>(rows: T[] | null | undefined, keys: Record<string, (r: T) => string | number | null | undefined>, initial: string) {
  const [params, setParams] = useSearchParams()
  const raw = params.get('sort') ?? initial
  const desc = raw.startsWith('-')
  const key = desc ? raw.slice(1) : raw
  const get = keys[key] ?? Object.values(keys)[0]
  const sorted = [...(rows ?? [])].sort((a, b) => {
    const x = get(a) ?? '', y = get(b) ?? ''
    const c = typeof x === 'number' && typeof y === 'number' ? x - y : String(x).localeCompare(String(y), undefined, { numeric: true })
    return desc ? -c : c
  })
  const toggle = (k: string) => setParams(p => { p.set('sort', key === k && !desc ? '-' + k : k); return p }, { replace: true })
  const Th = ({ k, children }: { k: string; children: ReactNode }) => (
    <th aria-sort={key === k ? (desc ? 'descending' : 'ascending') : 'none'}>
      <button className="sort" onClick={() => toggle(k)}>{children}<span aria-hidden="true">{key === k ? (desc ? '↓' : '↑') : ''}</span></button>
    </th>
  )
  return { sorted, Th }
}
// useTheme starts light; the top-bar button switches to dark and the choice is remembered on this device.
export function useTheme() {
  const [theme, setTheme] = useState<'light' | 'dark'>(() =>
    (localStorage.getItem('hf-theme') as 'light' | 'dark' | null) ?? 'light')
  useEffect(() => { document.documentElement.dataset.theme = theme }, [theme])
  const toggle = () => setTheme(t => { const n = t === 'dark' ? 'light' : 'dark'; localStorage.setItem('hf-theme', n); return n })
  return { theme, toggle }
}
