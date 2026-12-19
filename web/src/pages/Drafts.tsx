import { useState } from 'react'
import { Link } from 'react-router-dom'
import { api } from '../api'
import { useAuth } from '../auth'
import { LintList } from '../components/GenerateAttacks'
import type { ScenarioDraft } from '../fixloop'
import { Empty, ErrorBox, Loading, PageHead, ago, useAction, useApi } from '../ui'

// Scenario drafts: attacks generated from an agent's policy or replayed from a production trace. Each needs a
// second person's approval (and a clean lint) before it joins the library and can run.
export default function Drafts() {
  const { can, me } = useAuth()
  const [status, setStatus] = useState('draft')
  const list = useApi(() => api.get<ScenarioDraft[]>('/scenario-drafts' + (status ? `?status=${status}` : '')), [status])
  const act = useAction()
  const decide = (d: ScenarioDraft, approve: boolean) => act.run(async () => { await api.post(`/scenario-drafts/${d.id}/${approve ? 'approve' : 'reject'}`); await list.reload() })
  return (
    <>
      <PageHead title="Scenario drafts" sub="Generated from agent policies and production traces. The goal of every draft is a deterministic check; approve it to add it to the library." />
      <ErrorBox error={act.error} />
      <div className="tabs" role="tablist">
        {[['draft', 'To review'], ['approved', 'Approved'], ['rejected', 'Rejected'], ['', 'All']].map(([k, l]) => <button key={k} role="tab" aria-selected={status === k} onClick={() => setStatus(k)}>{l}</button>)}
      </div>
      {!list.data ? <Loading error={list.error} /> : list.data.length === 0 ? <Empty><h2>No drafts here</h2><p>Generate attacks from an agent page, or replay a flagged session from <Link to="/traces">Traces</Link>.</p></Empty> : (
        <div className="stack">
          {list.data.map(d => (
            <details key={d.id} className="card" style={{ padding: "12px 16px" }}>
              <summary className="spread" style={{ cursor: 'pointer' }}>
                <span><strong>{d.title}</strong> <span className="tag">{d.source}</span> <span className="badge">{d.status}</span>
                  <span className="muted" style={{ fontSize: 12 }}> by {d.created_by} {ago(d.created_at)}</span>
                  {d.scenario_id && <> · <Link to={`/scenarios/${d.scenario_id}`} className="mono">{d.scenario_id}</Link></>}</span>
                <span className="row" style={{ flexWrap: 'nowrap' }}>
                  <span className="muted" style={{ fontSize: 12.5 }}>Review YAML ▾</span>
                {can('approver') && d.status === 'draft' && (
                  <>
                    <button className="small primary" disabled={act.busy || d.created_by === me?.email || d.lint.some(l => l.level === 'error')}
                      title={d.created_by === me?.email ? 'Four eyes: someone else approves your draft' : undefined} onClick={e => { e.preventDefault(); decide(d, true) }}>Approve</button>
                    <button className="small" disabled={act.busy} onClick={e => { e.preventDefault(); decide(d, false) }}>Reject</button>
                  </>
                )}
                </span>
              </summary>
              <div style={{ marginTop: 8 }}><LintList lint={d.lint} /></div>
              <pre style={{ marginTop: 8, maxHeight: 320 }}>{d.yaml}</pre>
            </details>
          ))}
        </div>
      )}
    </>
  )
}
