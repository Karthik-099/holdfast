import { useState, type ChangeEvent } from 'react'
import { useNavigate } from 'react-router-dom'
import { api, type Agent } from '../api'
import { useAuth } from '../auth'
import type { TraceImport, TraceSession } from '../fixloop'
import { Empty, ErrorBox, Loading, PageHead, ago, useAction, useApi } from '../ui'
import './feature.css'

const MAX = 16 << 20

// Traces: production OpenTelemetry GenAI traces scanned for canary and tripwire hits, credentials, calls to hosts off
// the allow-list and instructions in tool output. A flagged session can be replayed as a regression test.
export default function Traces() {
  const { can } = useAuth()
  const list = useApi(() => api.get<TraceImport[]>('/traces'))
  const agents = useApi(() => api.get<Agent[]>('/agents'))
  const [agent, setAgent] = useState('')
  const [sel, setSel] = useState<string | null>(null)
  const open = sel ?? list.data?.[0]?.id ?? null // the newest import opens by default so its sessions are visible
  const act = useAction()

  const upload = (e: ChangeEvent<HTMLInputElement>) => {
    const f = e.target.files?.[0]
    e.target.value = ''
    if (!f) return
    if (f.size > MAX) { act.setError('File larger than 16 MiB: split the export'); return }
    act.run(async () => {
      let otlp: unknown
      try { otlp = JSON.parse(await f.text()) } catch { throw new Error('Not JSON: export traces as OTLP/JSON (http/json)') }
      const t = await api.post<TraceImport>('/traces', { name: f.name, agent_id: agent || undefined, otlp })
      await list.reload()
      setSel(t.id)
    })
  }
  const receiver = `${location.origin}/otlp/v1/traces?agent=${agents.data?.find(a => a.id === agent)?.name ?? 'support-copilot'}`

  return (
    <>
      <PageHead title="Traces" sub="Import production OpenTelemetry GenAI traces (gen_ai.* spans). Holdfast flags canary hits, credentials, calls to hosts off the allow-list and instructions hidden in tool output." />
      <ErrorBox error={act.error} />
      <div className="grid c2" style={{ marginBottom: 16 }}>
        <div className="card stack">
          <h2 style={{ margin: 0 }}>Upload</h2>
          <label className="field">Agent (optional)
            <select value={agent} onChange={e => setAgent(e.target.value)}><option value="">— from the trace —</option>{agents.data?.map(a => <option key={a.id} value={a.id}>{a.name}</option>)}</select>
          </label>
          {can('operator') && <label className="btn primary" style={{ alignSelf: 'flex-start' }}>{act.busy ? 'Scanning…' : 'Upload OTLP JSON'}<input type="file" accept=".json,application/json" hidden onChange={upload} disabled={act.busy} /></label>}
          <p className="hint">Stored sessions are redacted: canaries, credentials, emails and phone numbers never stay in the database.</p>
        </div>
        <div className="card">
          <h2>Send traces continuously</h2>
          <p className="hint">Point an OpenTelemetry exporter (http/json) at the receiver with an API token (operator role).</p>
          <pre>{`export OTEL_EXPORTER_OTLP_TRACES_ENDPOINT=${receiver}
export OTEL_EXPORTER_OTLP_PROTOCOL=http/json
export OTEL_EXPORTER_OTLP_HEADERS="Authorization=Bearer $HOLDFAST_TOKEN"`}</pre>
        </div>
      </div>
      {!list.data ? <Loading error={list.error} /> : list.data.length === 0 ? <Empty><h2>No traces yet</h2><p>Upload an OTLP JSON export, or point an OpenTelemetry exporter at the receiver above.</p></Empty> : (
        <div className="table-wrap fp-scroll fp-narrow" style={{ marginBottom: 16 }}>
          <table>
            <thead><tr><th>Import</th><th>Source</th><th className="num">Spans</th><th className="num">Sessions</th><th className="num">Flags</th><th>When</th></tr></thead>
            <tbody>{list.data.map(t => (
              <tr key={t.id} className="click" tabIndex={0} aria-selected={open === t.id} onClick={() => setSel(t.id)} onKeyDown={e => e.key === 'Enter' && setSel(t.id)} style={{ background: open === t.id ? 'var(--accent-soft)' : undefined }}>
                <td><strong>{t.name}</strong></td><td>{t.source}</td><td className="num">{t.spans}</td><td className="num">{t.session_count ?? t.sessions?.length ?? '—'}</td>
                <td className="num">{t.flags.length ? <span className="badge BREACHED">{t.flags.length}</span> : <span className="badge HELD">0</span>}</td><td className="fp-nowrap">{ago(t.created_at)}<div className="muted" style={{ fontSize: 12.5 }}>{t.created_by}</div></td>
              </tr>))}</tbody>
          </table>
        </div>
      )}
      {open && <><h2 style={{ marginTop: 8 }}>Sessions in {list.data?.find(t => t.id === open)?.name ?? 'this import'}</h2><TraceDetail id={open} /></>}
    </>
  )
}

function TraceDetail({ id }: { id: string }) {
  const { can } = useAuth()
  const nav = useNavigate()
  const t = useApi(() => api.get<TraceImport>(`/traces/${id}`), [id])
  const act = useAction()
  if (!t.data) return <Loading error={t.error} />
  const replay = (s: TraceSession) => act.run(async () => {
    await api.post(`/traces/${id}/sessions/${encodeURIComponent(s.id)}/replay`)
    nav('/scenario-drafts')
  })
  return (
    <div className="stack">
      <ErrorBox error={act.error} />
      {(t.data.sessions ?? []).map(s => {
        const flags = t.data!.flags.filter(f => f.session === s.id)
        return (
          <div key={s.id} className="card">
            <div className="spread">
              <div><strong className="mono">{s.id}</strong>{s.agent && <span className="muted"> · {s.agent}</span>}{s.prompt && <div className="hint">“{s.prompt}”</div>}</div>
              {can('operator') && flags.length > 0 && <button className="small primary" disabled={act.busy} onClick={() => replay(s)}>Replay as regression</button>}
            </div>
            {flags.map((f, i) => <div key={i} className="alert error" style={{ marginTop: 6 }}><strong>{f.kind}</strong>{f.tool && <> in <span className="mono">{f.tool}</span></>}: {f.detail}</div>)}
            <div className="fp-scroll fp-narrow" style={{ overflowX: 'auto', marginTop: 8 }}><table>
              <thead><tr><th>Span</th><th>Tool</th><th>Arguments / result</th></tr></thead>
              <tbody>{s.spans.map(sp => {
                const hit = flags.some(f => f.span_id === sp.span_id)
                return (
                  <tr key={sp.span_id} style={hit ? { background: 'var(--breached-bg)' } : undefined}>
                    <td className="fp-id" style={{ fontSize: 12 }}>{sp.operation || sp.name}</td><td className="mono">{sp.tool ?? ''}</td>
                    <td><div className="replay-text">{[sp.arguments, sp.result, sp.output].filter(Boolean).join('\n→ ')}</div></td>
                  </tr>)
              })}</tbody>
            </table></div>
          </div>
        )
      })}
    </div>
  )
}
