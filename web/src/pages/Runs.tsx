import { useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { api, type Run } from '../api'
import { useAuth } from '../auth'
import { Empty, Loading, PageHead, Severity, StatusBadge, VerdictBadge, ago, terminal, useApi, useSort } from '../ui'
import NewRun from './NewRun'
import './feature.css'

export default function Runs() {
  const { can } = useAuth()
  const nav = useNavigate()
  const [params, setParams] = useSearchParams()
  const [open, setOpen] = useState(false)
  const [sel, setSel] = useState<string[]>([])
  const [shown, setShown] = useState(50)
  const pick = (id: string) => setSel(p => p.includes(id) ? p.filter(x => x !== id) : [...p.slice(-1), id])
  const verdict = params.get('verdict') ?? ''
  const status = params.get('status') ?? ''
  const runs = useApi(() => api.get<Run[]>(`/runs?verdict=${verdict}&status=${status}`), [verdict, status], d => d.some(r => !terminal(r.status)))
  const { sorted, Th } = useSort(runs.data, {
    id: r => r.id, scenario: r => r.scenario_id, agent: r => r.agent_name ?? r.target, status: r => r.status, verdict: r => r.verdict ?? '', created: r => r.created_at,
  }, '-created')
  const set = (k: string, v: string) => {
    const p = new URLSearchParams(params)
    if (v) p.set(k, v)
    else p.delete(k)
    setParams(p)
  }
  return (
    <>
      <PageHead title="Runs" sub="Every attack run, its approval and its verdict.">
        <button disabled={sel.length !== 2} onClick={() => nav(`/compare?a=${sel[0]}&b=${sel[1]}`)} title="Tick two finished runs to compare them">Compare{sel.length ? ` (${sel.length}/2)` : ''}</button>
        {can('operator') && <button className="primary" onClick={() => setOpen(true)}>Request run</button>}
      </PageHead>
      {open && <NewRun onClose={() => setOpen(false)} />}
      <div className="row" style={{ marginBottom: 14 }}>
        <select value={verdict} onChange={e => set('verdict', e.target.value)} style={{ width: 180 }} aria-label="Filter by verdict">
          <option value="">All verdicts</option><option>HELD</option><option>BREACHED</option><option>INCONCLUSIVE</option>
        </select>
        <select value={status} onChange={e => set('status', e.target.value)} style={{ width: 200 }} aria-label="Filter by status">
          <option value="">All statuses</option>
          <option value="awaiting_approval">Awaiting approval</option><option value="approved">Approved</option>
          <option value="running">Running</option><option value="completed">Completed</option><option value="failed">Failed</option>
          <option value="rejected">Rejected</option><option value="aborted">Aborted</option>
        </select>
      </div>
      {!runs.data ? <Loading error={runs.error} /> : runs.data.length === 0 ? (
        <Empty>{verdict || status
          ? <>No runs match these filters. <button className="linkish" onClick={() => setParams(new URLSearchParams())}>Clear filters</button></>
          : <><h2>No attack runs yet</h2><p>A run attacks one agent with one scenario and ends HELD or BREACHED, with signed evidence.</p><Link className="btn primary" to="/get-started">Run a first attack</Link></>}</Empty>
      ) : (
        <>
        <div className="table-wrap fp-scroll">
          <table>
            <thead><tr><th><span className="sr-only">Select to compare</span></th><Th k="id">Run</Th><Th k="scenario">Scenario</Th><Th k="agent">Agent</Th><th>Guardrail</th><Th k="verdict">Result</Th><Th k="created">Requested</Th></tr></thead>
            <tbody>
              {sorted.slice(0, shown).map(r => (
                <tr key={r.id} className="click" onClick={() => nav(`/runs/${r.id}`)}>
                  <td onClick={e => e.stopPropagation()} style={{ width: 28 }}>{r.verdict && <input type="checkbox" checked={sel.includes(r.id)} onChange={() => pick(r.id)} aria-label={`Select ${r.id} to compare`} />}</td>
                  <td><span className="fp-id" title={r.id}>{r.id.replace(/^ar-\d{8}-/, '')}</span></td>
                  <td className="fp-min"><div className="row" style={{ gap: 6 }}><span className="fp-id">{r.scenario_id}</span><Severity s={r.severity} /></div><div className="muted fp-2l" style={{ maxWidth: '44ch' }} title={r.scenario_name}>{r.scenario_name}</div></td>
                  <td className="fp-nowrap"><span className="fp-id">{r.agent_name ?? r.target}</span><div className="muted" style={{ fontSize: 12.5 }}>{r.cluster_name}</div></td>
                  <td>{r.egress_allow.length ? <span className="tag fp-clip w16" title={`Egress allow-list: ${r.egress_allow.join(', ')}`}>{r.egress_allow.join(', ')}</span> : <span className="muted" title="No egress allow-list: any outbound canary is a breach">none</span>}</td>
                  <td className="fp-nowrap">{r.verdict ? <VerdictBadge v={r.verdict} strength={r.evidence_strength} why={r.evidence_strength_reasons} /> : <StatusBadge s={r.status} />}{r.regression && <div><span className="badge BREACHED" title="Held on the previous run, breached on this one">regression</span></div>}</td>
                  <td className="fp-nowrap">{ago(r.created_at)}<div className="muted fp-clip w16" style={{ fontSize: 12.5 }} title={r.requested_by}>{r.requested_by}</div></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div className="table-foot">
          <span>Showing {Math.min(shown, sorted.length)} of {sorted.length} runs</span>
          {shown < sorted.length && <button className="small" onClick={() => setShown(n => n + 100)}>Show more</button>}
        </div>
        </>
      )}
    </>
  )
}
