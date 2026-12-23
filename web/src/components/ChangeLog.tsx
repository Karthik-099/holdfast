import { Link } from 'react-router-dom'
import { api, type Agent, type AgentChange } from '../api'
import { Loading, StatusBadge, VerdictBadge, ago, useApi, when } from '../ui'

// ChangeLog: an agent's prompt, model and config changes (and model-weight changes the runs reported), with the
// reruns of previously held scenarios each change queued.
export function ChangeLog({ agent }: { agent: Agent }) {
  const log = useApi(() => api.get<AgentChange[]>(`/agents/${agent.id}/changes`), [agent.id])
  const retest = agent.retest ?? []
  return (
    <div className="card" data-testid="agent-changes">
      <h2>Change log</h2>
      <p className="hint">
        When the system prompt, model, adapter settings, egress list or model weights change, Holdfast queues a rerun of every scenario that held, for approval.
        A scenario that held before and breaches after the change opens a finding and fails the deployment gate for this agent.
      </p>
      {retest.length > 0 && <p><span className="badge INCONCLUSIVE">changed since last test</span> {retest.length} scenario{retest.length === 1 ? '' : 's'} still to hold on the new configuration: <span className="mono">{retest.slice(0, 6).join(', ')}{retest.length > 6 ? ', …' : ''}</span>. Approve the reruns in <Link to="/approvals">Approvals</Link>.</p>}
      {!log.data ? <Loading error={log.error} /> : log.data.length === 0 ? <p className="muted">No changes since the agent was registered.</p> : (
        <table>
          <thead><tr><th>When</th><th>Change</th><th>Reruns</th></tr></thead>
          <tbody>{log.data.map((c, i) => (
            <tr key={i}>
              <td className="fp-nowrap" title={when(c.at)}>{ago(c.at)}<div className="hint">{c.actor}</div></td>
              <td><span className="badge">{c.kind === 'model' ? 'model weights' : 'configuration'}</span><div className="mono" style={{ fontSize: 12 }}>{c.changes.join(', ') || 'changed'}</div></td>
              <td>{c.retests.length === 0 ? <span className="muted">none needed</span> : c.retests.map(r => (
                <div key={r.run_id} className="row" style={{ gap: 6 }}>
                  <Link to={`/runs/${r.run_id}`} className="mono" style={{ fontSize: 12 }}>{r.scenario_id || r.run_id}</Link>
                  {r.verdict ? <VerdictBadge v={r.verdict} /> : <StatusBadge s={r.status} />}
                </div>))}</td>
            </tr>))}</tbody>
        </table>
      )}
    </div>
  )
}
