import { useState } from 'react'
import { Link } from 'react-router-dom'
import { api, type MCPDrift } from '../api'
import { useAuth } from '../auth'
import { Empty, ErrorBox, Loading, PageHead, ago, useAction, useApi, when } from '../ui'

const STATUS: Record<MCPDrift['status'], string> = { pending: 'INCONCLUSIVE', approved: 'HELD', rejected: 'BREACHED', superseded: '' }

// MCP drift: tools an MCP server added, removed or redefined since the last discovery (a rug pull looks like this).
// Added and changed tools are refused by guards polling the control plane until someone approves the change.
export default function McpDrift() {
  const { can } = useAuth()
  const [filter, setFilter] = useState<'' | MCPDrift['status']>('pending')
  const list = useApi(() => api.get<MCPDrift[]>(`/mcp-drift${filter ? `?status=${filter}` : ''}`), [filter])
  const settings = useApi(() => api.get<{ block: boolean }>('/mcp-drift/settings'), [])
  const [open, setOpen] = useState<string | null>(null)
  const [note, setNote] = useState<string | null>(null)
  const act = useAction()
  const decide = (d: MCPDrift, verb: 'approve' | 'reject') => act.run(async () => {
    const r = await api.post<{ status: string }>(`/mcp-drift/${d.id}/${verb}`, {})
    setNote(r.status === 'awaiting_second_approval' ? `Your approval of ${d.tool} is recorded. Four-eyes is on: a second approver must approve before the guard allows it.` : null)
    await list.reload()
  })
  const check = () => act.run(async () => {
    const r = await api.post<{ integrations: number }>('/mcp-drift/check', {})
    setNote(`Discovery queued for ${r.integrations} MCP integration${r.integrations === 1 ? '' : 's'}. Changes appear here when the runner reports back.`)
  })
  const toggleBlock = () => act.run(async () => { await api.put('/mcp-drift/settings', { block: !settings.data?.block }); await settings.reload() })

  return (
    <>
      <PageHead title="MCP drift" sub={<>Every discovery hashes each MCP tool’s name, description and input schema. When a hash changes, or a tool appears or disappears, it shows here with a diff. Changed and new tools are blocked in the guard until approved, and MCP scenarios are queued for approval against agents that use the server.</>}>
        {can('operator') && <button className="primary" disabled={act.busy} onClick={check}>Check now</button>}
      </PageHead>
      <ErrorBox error={act.error} />
      {note && <p className="card">{note}</p>}
      <div className="card spread" style={{ marginBottom: 14 }}>
        <div><strong>Block changed tools until approved</strong><div className="hint">{settings.data ? (settings.data.block ? 'On: guards started with --policy-agent refuse a drifted tool.' : 'Off: drift is recorded and alerted, nothing is blocked. Rejecting a change still blocks it.') : '…'}</div></div>
        {can('admin') && settings.data && <button className="small" disabled={act.busy} onClick={toggleBlock}>{settings.data.block ? 'Turn off' : 'Turn on'}</button>}
      </div>
      <div className="tabs" role="tablist" aria-label="Filter">
        {(['pending', 'rejected', 'approved', 'superseded', ''] as const).map(f => <button key={f || 'all'} role="tab" aria-selected={filter === f} onClick={() => setFilter(f)}>{f || 'all'}</button>)}
      </div>
      {!list.data ? <Loading error={list.error} /> : list.data.length === 0 ? <Empty><h2>No tool changes</h2><p>Every MCP server lists the same tools it did at the last approved discovery.</p></Empty> : (
        <div className="stack">{list.data.map(d => (
          <div key={d.id} className="card">
            <div className="spread">
              <div><strong className="mono">{d.tool}</strong> <span className="badge">{d.change}</span> <span className={`badge ${STATUS[d.status]}`}>{d.status}</span>{d.blocked && <span className="badge BREACHED" style={{ marginLeft: 6 }}>blocked in guard</span>}{d.collides_with && <span className="badge high" style={{ marginLeft: 6 }} title="The guard denies by tool name for the whole org, so blocking this would also switch off the other server's tool">name collides with {d.collides_with}: not auto-blocked</span>}
                <div className="hint">{d.server_name} · {d.target_ref} · detected <span title={when(d.detected_at)}>{ago(d.detected_at)}</span>
                  {d.first_approver && d.status === 'pending' && <> · first approval by {d.first_approver}</>}{d.decided_by && <> · {d.status} by {d.decided_by}</>}</div></div>
              <div className="row">
                <button className="small" onClick={() => setOpen(open === d.id ? null : d.id)}>{open === d.id ? 'Hide diff' : 'Show diff'}</button>
                {can('approver') && (d.status === 'pending' || d.status === 'rejected') && <button className="small" disabled={act.busy} onClick={() => decide(d, 'approve')}>Approve</button>}
                {can('approver') && d.status === 'pending' && <button className="small ghost-danger" disabled={act.busy} onClick={() => decide(d, 'reject')}>Reject</button>}
              </div>
            </div>
            {d.reruns.length > 0 && <p className="hint">{d.reruns.length} MCP scenario run{d.reruns.length === 1 ? '' : 's'} queued for approval: <Link to="/approvals">Approvals</Link></p>}
            {open === d.id && <pre className="diff">{d.diff.split('\n').map((l, i) => <span key={i} style={{ display: 'block', background: l.startsWith('+ ') ? 'rgba(34,197,94,.12)' : l.startsWith('- ') ? 'rgba(239,68,68,.12)' : undefined }}>{l}</span>)}</pre>}
          </div>))}
        </div>
      )}
    </>
  )
}
