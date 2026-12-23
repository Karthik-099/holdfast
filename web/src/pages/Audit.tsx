import { useState } from 'react'
import { api, downloadText, type AuditCheckpoints, type AuditEntry } from '../api'
import { useAuth } from '../auth'
import { useNavigate } from 'react-router-dom'
import { Empty, ErrorBox, Loading, PageHead, useAction, useApi, when } from '../ui'

const FRAMEWORKS: [string, string][] = [
  ['soc2', 'SOC 2'], ['iso27001', 'ISO/IEC 27001'], ['iso42001', 'ISO/IEC 42001'], ['nist-ai-rmf', 'NIST AI RMF'], ['eu-ai-act', 'EU AI Act'],
  ['owasp-llm', 'OWASP LLM Top 10'], ['owasp-agentic', 'OWASP Agentic Top 10'], ['pci', 'PCI DSS'], ['gdpr', 'GDPR'],
  ['ai-governance', 'AI governance (OWASP LLM, NIST AI RMF, ISO 42001, EU AI Act)'],
]
const DAY = 864e5
const iso = (t: number) => new Date(t).toISOString().slice(0, 10)

export default function Audit() {
  const { can } = useAuth()
  const log = useApi(() => api.get<AuditEntry[]>('/audit'))
  const navigate = useNavigate()
  const [q, setQ] = useState('')
  const [shown, setShown] = useState(50)
  const rows = (log.data ?? []).filter(e => !q || `${e.actor} ${e.action} ${e.object}`.toLowerCase().includes(q.toLowerCase()))
  return (
    <>
      <PageHead title="Audit log" sub="Append-only and hash-chained: every entry includes the hash of the one before it, so edits are detectable.">
        {can('approver') && <button onClick={() => navigate('/killswitch')}>Kill switch</button>}
      </PageHead>
      <EvidencePack />
      <Checkpoints />
      <h2 style={{ margin: '4px 0 10px' }}>Entries</h2>
      <div className="filters"><input type="search" aria-label="Filter audit entries" placeholder="Filter by actor, action or object" value={q} onChange={e => { setQ(e.target.value); setShown(50) }} /></div>
      {!log.data ? <Loading error={log.error} /> : rows.length === 0 ? <Empty>{q ? 'No entries match this filter.' : 'No audit entries yet.'}</Empty> : (<>
        <div className="table-wrap">
          <table>
            <thead><tr><th>When</th><th>Actor</th><th>Action</th><th>Object</th><th>Detail</th></tr></thead>
            <tbody>
              {rows.slice(0, shown).map(e => {
                const detail = e.detail && Object.keys(e.detail as object).length ? JSON.stringify(e.detail) : ''
                return (
                  <tr key={e.id}>
                    <td style={{ whiteSpace: 'nowrap' }}>{when(e.at)}</td>
                    <td><span className="truncate" title={e.actor}>{e.actor}</span></td>
                    <td><span className="tag">{e.action}</span></td>
                    <td className="mono"><span className="truncate" style={{ maxWidth: 220 }} title={e.object}>{e.object}</span></td>
                    <td className="mono muted" style={{ fontSize: 11.5 }}><span className="truncate" style={{ maxWidth: 280 }} title={detail}>{detail}</span></td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
        <div className="table-foot"><span>Showing {Math.min(shown, rows.length)} of {rows.length}</span>{shown < rows.length && <button className="small" onClick={() => setShown(shown + 100)}>Show more</button>}</div>
      </>)}
    </>
  )
}

// EvidencePack downloads a signed zip for an auditor: verify it offline with `holdfast verify-pack`.
function EvidencePack() {
  const [framework, setFramework] = useState('soc2')
  const [from, setFrom] = useState(iso(Date.now() - 90 * DAY))
  const [to, setTo] = useState(iso(Date.now()))
  const href = `/api/v1/evidence-pack?${new URLSearchParams({ framework, from, to })}`
  const exp = useAction()
  return (
    <div className="card" style={{ marginBottom: 16 }}>
      <h2>Evidence pack</h2>
      <p className="muted" style={{ marginTop: 0 }}>
        Control matrix, every signed attestation in the period, an audit extract with chain proof, risk exceptions, SLA statistics, halts and
        network policy versions, with a manifest signed by the evidence key. Verify offline: <span className="mono">holdfast verify-pack pack.zip --key evidence.pem</span>.
      </p>
      <div className="row" style={{ alignItems: 'flex-end' }}>
        <label className="field">Framework
          <select value={framework} onChange={e => setFramework(e.target.value)}>
            {FRAMEWORKS.map(([k, l]) => <option key={k} value={k}>{l}</option>)}
          </select>
        </label>
        <label className="field">From<input type="date" value={from} max={to} onChange={e => setFrom(e.target.value)} /></label>
        <label className="field">To<input type="date" value={to} min={from} onChange={e => setTo(e.target.value)} /></label>
        {import.meta.env.VITE_DEMO
          ? <span className="muted">Downloads need a running control plane.</span>
          : <>
              <a className="btn primary" href={href} download>Download pack (zip)</a>
              <a className="btn" href="/api/v1/evidence/key" download="holdfast-evidence.pem">Evidence public key</a>
            </>}
      </div>
      <h3 style={{ marginTop: 18 }}>Exports for other security tools</h3>
      <p className="muted" style={{ marginTop: 0 }}>
        Runs in this period as OCSF 1.3.0 Detection Findings for a SIEM or security data lake, and Sigma rules for every scenario that breached:
        starting points built from the attack's indicators, to tune before alerting.
      </p>
      <ErrorBox error={exp.error} />
      <div className="row" style={{ gap: 8 }}>
        <button disabled={exp.busy} onClick={() => exp.run(() => downloadText(`/export/ocsf?${new URLSearchParams({ from, to })}`, `holdfast-ocsf-${from}-${to}.ndjson`, 'application/x-ndjson'))}>OCSF findings (NDJSON)</button>
        <button disabled={exp.busy} onClick={() => exp.run(() => downloadText(`/export/sigma?${new URLSearchParams({ from, to })}`, `holdfast-sigma-${from}-${to}.yml`, 'application/yaml'))}>Sigma rules (YAML)</button>
      </div>
    </div>
  )
}

// Checkpoints lists the signed audit chain heads and where their write-once copies went.
function Checkpoints() {
  const cps = useApi(() => api.get<AuditCheckpoints>('/audit/checkpoints'))
  if (!cps.data) return <Loading error={cps.error} />
  const d = cps.data
  return (
    <div className="card" style={{ marginBottom: 16 }}>
      <h2>Signed audit checkpoints</h2>
      <p className="muted" style={{ marginTop: 0 }}>
        Every {d.interval} the chain head is signed with the evidence key{d.export ? ` and copied to write-once storage (${d.export})` : ' (no write-once export configured: set evidence.checkpoints.export)'}.
        A database superuser who rewrites the log cannot re-sign these: <span className="mono">holdfast audit verify --log audit.jsonl --checkpoints DIR --key evidence.pem</span>.
      </p>
      {d.checkpoints.length === 0 ? <p className="muted">No checkpoints yet.</p> : (
        <div className="table-wrap">
          <table>
            <thead><tr><th>Signed</th><th>Head entry</th><th>Entries</th><th>Head hash</th><th>Exported to</th></tr></thead>
            <tbody>
              {d.checkpoints.slice(0, 20).map(c => (
                <tr key={c.id}>
                  <td style={{ whiteSpace: 'nowrap' }}>{when(c.at)}</td>
                  <td className="mono">{c.seq}</td>
                  <td>{c.entries}</td>
                  <td className="mono muted" title={c.head_hash}>{c.head_hash.slice(0, 16)}…</td>
                  <td className="mono" style={{ fontSize: 11.5 }}>{c.export_error ? <span style={{ color: 'var(--breached)' }}>failed: {c.export_error}</span> : c.exported_to || '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}
