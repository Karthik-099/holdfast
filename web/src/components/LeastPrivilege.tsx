import { api, type Agent, type LeastPrivilege as LP } from '../api'
import { Loading, Severity, useApi } from '../ui'

const USE: Record<string, [string, string]> = {
  service_contacted: ['service reached', 'HELD'],
  unused: ['unused in observed runs', 'BREACHED'],
  no_evidence: ['no evidence yet', 'INCONCLUSIVE'],
}

// LeastPrivilege: the agent's discovered grants against what its completed runs were seen to use. Usage is known
// per service (endpoints reached), not per action, so "unused" never means "unneeded". Suggestions are never applied.
export function LeastPrivilege({ agent }: { agent: Agent }) {
  const r = useApi(() => api.get<LP>(`/agents/${agent.id}/least-privilege`), [agent.id])
  if (!r.data) return <div className="card"><Loading error={r.error} /></div>
  const d = r.data
  return (
    <div className="stack" data-testid="least-privilege">
      <div className="card">
        <h2>Least privilege</h2>
        <p className="hint">
          Permissions discovery found for {d.target ? <strong>{d.target}</strong> : 'this agent’s workload'}, compared with {d.observed_runs} completed run{d.observed_runs === 1 ? '' : 's'}.
          Runs record network connections, file opens and tool calls, not individual cloud API actions, so a grant is either on a service that was reached or <em>unused in the observed runs</em>.
        </p>
        {d.permissions_error && <p className="muted">Discovery could not read permissions: {d.permissions_error}</p>}
        <div className="grid k4" style={{ margin: '12px 0' }}>
          <div className="card kpi"><div className="label">Grants</div><div className="value">{d.grants.length}</div></div>
          <div className="card kpi"><div className="label">Unused</div><div className="value" style={{ color: d.unused ? 'var(--breached)' : undefined }}>{d.unused}</div><div className="hint">in {d.observed_runs} observed runs</div></div>
          <div className="card kpi"><div className="label">High risk</div><div className="value">{d.high_risk}</div><div className="hint">critical or high grants</div></div>
          <div className="card kpi"><div className="label">Services reached</div><div className="value">{d.services_contacted.length}</div><div className="hint">{d.services_contacted.join(', ') || 'none'}</div></div>
        </div>
        {d.grants.length > 0 && (
          <div className="fp-scroll fp-narrow" style={{ overflowX: 'auto' }}><table>
            <thead><tr><th>Risk</th><th>Grant</th><th>Resource</th><th>Observed use</th></tr></thead>
            <tbody>{d.grants.map((g, i) => (
              <tr key={i}>
                <td><Severity s={g.risk} /></td>
                <td><div className="mono" style={{ fontSize: 12 }}>{g.actions.join(', ')}</div><div className="hint">{g.identity}{g.why ? ` · ${g.why}` : ''}</div></td>
                <td className="mono" style={{ fontSize: 12 }}>{g.resource}</td>
                <td><span className={`badge ${USE[g.use]?.[1] ?? ''}`}>{USE[g.use]?.[0] ?? g.use}</span><div className="hint">{g.evidence}</div></td>
              </tr>))}</tbody>
          </table></div>
        )}
        {d.notes.map(n => <p key={n} className="hint">{n}</p>)}
      </div>
      {(d.suggested_iam_policy || d.suggested_rbac_role) && (
        <div className="grid h2" style={{ alignItems: 'start' }}>
          {d.suggested_iam_policy && <div className="card"><h3>Suggested IAM policy (review, never applied)</h3><pre>{d.suggested_iam_policy}</pre>
            <button className="small" onClick={() => navigator.clipboard.writeText(d.suggested_iam_policy!)}>Copy</button></div>}
          {d.suggested_rbac_role && <div className="card"><h3>Suggested Kubernetes Role (review, never applied)</h3><pre>{d.suggested_rbac_role}</pre>
            <button className="small" onClick={() => navigator.clipboard.writeText(d.suggested_rbac_role!)}>Copy</button></div>}
        </div>
      )}
    </div>
  )
}
