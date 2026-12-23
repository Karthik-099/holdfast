import { api } from '../api'
import { useAuth } from '../auth'
import type { GuardRule } from '../fixloop'
import { STATUS, statusClass } from './Fixes'
import { ErrorBox, Loading, ago, useAction, useApi } from '../ui'

const KIND: Record<string, string> = { deny_tool: 'deny tool', block_pattern: 'block argument pattern', approval_deny_host: 'approval: deny host', approval_block_pattern: 'approval: block pattern' }

// GuardRules: control-plane rules served to holdfast guard (stdio and the remote MCP gateway) and to approval
// checks, most of them applied as fixes for breached findings.
export function GuardRules() {
  const { can, me } = useAuth()
  const rules = useApi(() => api.get<GuardRule[]>('/guard/rules'))
  const act = useAction()
  const run = (fn: () => Promise<unknown>) => act.run(async () => { await fn(); await rules.reload() })
  return (
    <div className="card" data-testid="guard-rules">
      <h2>Guard rules</h2>
      <p className="hint">Guards running with <code>--policy-agent</code> pick these up within one poll interval. Rules for a production agent wait for a second approver. A rule applied as a fix is a mitigation: its finding's attack is re-run, and a rule that does not stop it is marked ineffective and kept for you to retire.</p>
      <ErrorBox error={act.error} />
      {!rules.data ? <Loading error={rules.error} /> : rules.data.length === 0 ? <p className="muted">No rules. Apply a guard fix from a breached finding.</p> : (
        <table>
          <thead><tr><th>Agent</th><th>Rule</th><th>Status</th><th>Mitigation</th><th>Source</th><th /></tr></thead>
          <tbody>{rules.data.map(r => (
            <tr key={r.id}>
              <td className="mono">{r.agent || 'every agent'}</td>
              <td>{KIND[r.kind] ?? r.kind}<div className="mono" style={{ fontSize: 12 }}>{r.value}</div></td>
              <td><span className={`badge ${r.status === 'active' ? 'HELD' : r.status === 'pending' ? 'INCONCLUSIVE' : ''}`}>{r.status}</span></td>
              <td>{r.mitigation ? <span className={`badge ${statusClass(r.mitigation)}`}>{STATUS[r.mitigation] ?? r.mitigation}</span> : <span className="muted">—</span>}</td>
              <td className="hint">{r.source || '—'} · {r.created_by} {ago(r.created_at)}</td>
              <td style={{ whiteSpace: 'nowrap', textAlign: 'right' }}>
                {can('approver') && r.status === 'pending' && r.created_by !== me?.email && <button className="small primary" disabled={act.busy} onClick={() => run(() => api.post(`/guard/rules/${r.id}/approve`))}>Approve</button>}
                {can('approver') && <button className={`small${r.mitigation === 'failed' ? ' primary' : ''}`} disabled={act.busy} title={r.mitigation === 'failed' ? 'Its verification rerun still breached' : undefined} onClick={() => confirm('Retire this rule? Guards stop enforcing it at their next poll.') && run(() => api.del(`/guard/rules/${r.id}`))}>{r.mitigation === 'failed' ? 'Retire ineffective rule' : 'Retire'}</button>}
              </td>
            </tr>))}</tbody>
        </table>
      )}
    </div>
  )
}

// GatewayCard: how to put the guard in front of a remote MCP server.
export function GatewayCard() {
  return (
    <div className="card" data-testid="mcp-gateway">
      <h2>Remote MCP gateway</h2>
      <p className="hint">The guard as a reverse proxy for remote MCP servers (Streamable HTTP, and HTTP+SSE with <code>--legacy-sse</code>): tool pins, poisoned descriptions, canaries and credentials in both directions, the approval firewall, these rules and the kill switch. Client tokens are never forwarded upstream.</p>
      <pre>{`holdfast guard --remote https://mcp.acme.example/mcp \\
  --listen 127.0.0.1:8787 \\
  --upstream-auth-env UPSTREAM_TOKEN --token-env GATEWAY_TOKEN \\
  --pin .holdfast/pins/acme.json --block-dangerous \\
  --block-output-injection --block-secrets --allow-host acme.example \\
  --policy-agent support-copilot --fail-closed`}</pre>
      <p className="hint">Kubernetes sidecar example: <code>deploy/mcp-gateway/sidecar.yaml</code>.</p>
    </div>
  )
}
