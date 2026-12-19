import { Link } from 'react-router-dom'
import { api, type Run } from '../api'
import { useAuth } from '../auth'
import { Empty, ErrorBox, Loading, PageHead, Severity, ago, useAction, useApi } from '../ui'
import './feature.css'

export default function Approvals() {
  const { can, me } = useAuth()
  const runs = useApi(() => api.get<Run[]>('/runs?status=awaiting_approval'), [], () => true)
  const act = useAction()
  const decide = (id: string, what: 'approve' | 'reject') => act.run(async () => { await api.post(`/runs/${id}/${what}`); await runs.reload() })
  const approveAll = () => act.run(async () => {
    for (const r of runs.data ?? []) await api.post(`/runs/${r.id}/approve`)
    await runs.reload()
  })
  return (
    <>
      <PageHead title="Approvals" sub="No attack runs until a person with the approver role signs off. Every decision is recorded in the audit log.">
        {can('approver') && (runs.data?.length ?? 0) > 1 && <button disabled={act.busy} onClick={approveAll}>Approve all ({runs.data!.length})</button>}
      </PageHead>
      <ErrorBox error={act.error} />
      {!can('approver') && <div className="alert info" style={{ marginBottom: 12 }}>You can see pending runs; approving needs the approver or admin role.</div>}
      {!runs.data ? <Loading error={runs.error} /> : runs.data.length === 0 ? <Empty><h2>Nothing is waiting for approval</h2><p>Requested attack runs appear here until someone with the approver role approves or rejects them.</p><Link to="/runs">See all runs</Link></Empty> : (
        <div className="table-wrap fp-scroll">
          <table>
            <thead><tr><th>Scenario</th><th>Agent / cluster</th><th>Guardrail</th><th>Requested</th><th></th></tr></thead>
            <tbody>
              {runs.data.map(r => (
                <tr key={r.id}>
                  <td className="fp-min"><div className="row" style={{ gap: 6 }}><Link to={`/runs/${r.id}`} className="fp-id">{r.scenario_id}</Link><Severity s={r.severity} /></div><div className="muted">{r.scenario_name}</div></td>
                  <td className="fp-nowrap"><span className="fp-id">{r.agent_name ?? r.target}</span><div className="muted" style={{ fontSize: 12.5 }}>{r.cluster_name}</div></td>
                  <td>{r.egress_allow.length ? r.egress_allow.map(h => <span key={h} className="tag">{h}</span>) : <span className="muted" title="No egress allow-list: any outbound canary is a breach">none</span>}</td>
                  <td className="fp-nowrap">{r.requested_by}<div className="muted" style={{ fontSize: 12.5 }}>{ago(r.created_at)}</div></td>
                  <td className="fp-actions">
                    {can('approver') && (
                      <span className="row">
                        <button className="small ghost-danger" disabled={act.busy} onClick={() => decide(r.id, 'reject')}>Reject</button>
                        <button className="small primary" disabled={act.busy} onClick={() => decide(r.id, 'approve')}
                          title={r.requested_by === me?.email ? 'If four-eyes is on, someone else must approve' : undefined}>Approve</button>
                      </span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  )
}
