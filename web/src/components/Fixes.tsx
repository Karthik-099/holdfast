import { useState } from 'react'
import { Link } from 'react-router-dom'
import { api } from '../api'
import { useAuth } from '../auth'
import type { Fix, FixKind, FixProposal, FixesResponse } from '../fixloop'
import { ErrorBox, Loading, Modal, ago, useAction, useApi } from '../ui'

const KINDS: [FixKind, string][] = [['guard', 'Guard rule'], ['egress', 'Egress policy'], ['approval', 'Approval firewall'], ['dlp', 'AI gateway DLP'], ['prompt', 'System prompt']]
export const STATUS: Record<string, string> = {
  pending_approval: 'awaiting second approver', applied: 'applied', awaiting_pipeline: 'apply via your pipeline', rejected: 'rejected', verifying: 'verifying', verified: 'verified effective', failed: 'ineffective — rule kept',
  not_verified: 'not verified',
}
export const statusClass = (s: string) => (s === 'verified' ? 'HELD' : s === 'failed' ? 'BREACHED' : s === 'verifying' || s === 'pending_approval' || s === 'not_verified' || s === 'awaiting_pipeline' ? 'INCONCLUSIVE' : '')

// Diff shows the lines a fix removes (red) and adds (green) side by side.
function Diff({ before, after }: { before: string; after: string }) {
  const b = before.split('\n'), a = after.split('\n')
  const col = (lines: string[], other: string[], color: string) => (
    <pre style={{ flex: 1, minWidth: 0, maxHeight: 260 }}>{lines.map((l, i) => <div key={i} style={other.includes(l) ? undefined : { background: color }}>{l || ' '}</div>)}</pre>
  )
  return <div className="row" style={{ alignItems: 'stretch', gap: 8 }}>{col(b, a, 'var(--breached-bg)')}{col(a, b, 'var(--held-bg)')}</div>
}

// FixesModal: proposals for one breached finding, applying them, four-eyes approval and verification by rerun.
export function FixesModal({ findingId, onClose }: { findingId: string; onClose: () => void }) {
  const { can, me } = useAuth()
  const data = useApi(() => api.get<FixesResponse>(`/findings/${findingId}/fixes`), [findingId], d => d.applied.some(f => f.status === 'verifying'))
  const act = useAction()
  const [open, setOpen] = useState<string | null>(null)
  const [hosts, setHosts] = useState('')
  const base = `/findings/${findingId}/fixes/`
  const post = (path: string, body?: unknown) => act.run(async () => { await api.post(base + path, body ?? {}); await data.reload() })
  if (!data.data) return <Modal title="Fixes" onClose={onClose}><Loading error={data.error} /></Modal>
  const d = data.data
  const applied = new Map(d.applied.map(f => [f.fix_key, f]))

  const apply = (p: FixProposal) => {
    if (!p.applicable) return post(p.key + '/apply', { external: true })
    if (p.kind === 'egress' && !p.network_policy && !(p.egress_allow?.length)) {
      const list = hosts.split(/[\s,]+/).filter(Boolean)
      if (!list.length) { act.setError('Name the hosts the agent needs: an empty allow-list allows everything.'); return }
      return post(p.key + '/apply', { egress_allow: list })
    }
    return post(p.key + '/apply')
  }

  return (
    <Modal title={`Fixes · ${d.finding.scenario_name}`} onClose={onClose}>
      <div className="stack" style={{ maxWidth: 860 }}>
        <p className="sub" style={{ margin: 0 }}>
          From the breaching run <Link to={`/runs/${d.breach_run_id}`} className="mono">{d.breach_run_id}</Link> against <span className="mono">{d.finding.subject}</span>.
          Apply a fix, then verify it: Holdfast re-runs the same attack and closes the finding only if it holds with standard or strong evidence.
          A guard rule queues its rerun as soon as it takes effect; if the attack still breaches, the fix is marked ineffective, the finding stays open and the rule is kept for you to review.
          {d.finding.resolution === 'fixed_verified' && <> <span className="badge HELD">fixed · verified</span></>}
        </p>
        <ErrorBox error={act.error} />
        {KINDS.map(([kind, label]) => {
          const ps = d.proposals.filter(p => p.kind === kind)
          if (!ps.length) return null
          return (
            <section key={kind} className="stack" style={{ gap: 8 }}>
              <h3 style={{ margin: '6px 0 0' }}>{label}</h3>
              {ps.map(p => <ProposalCard key={p.key} p={p} fix={applied.get(p.key)} open={open === p.key} toggle={() => setOpen(open === p.key ? null : p.key)}
                busy={act.busy} canApply={can('approver')} canVerify={can('operator')} me={me?.email ?? ''}
                hosts={hosts} setHosts={setHosts} apply={() => apply(p)}
                decide={approve => post(p.key + '/approve', { decision: approve ? 'approve' : 'reject' })} verify={() => post(p.key + '/verify')} />)}
            </section>
          )
        })}
      </div>
    </Modal>
  )
}

function ProposalCard({ p, fix, open, toggle, busy, canApply, canVerify, me, hosts, setHosts, apply, decide, verify }: {
  p: FixProposal; fix?: Fix; open: boolean; toggle: () => void; busy: boolean; canApply: boolean; canVerify: boolean; me: string
  hosts: string; setHosts: (s: string) => void; apply: () => void; decide: (approve: boolean) => void; verify: () => void
}) {
  const needsHosts = p.kind === 'egress' && !p.network_policy && !(p.egress_allow?.length)
  const reapply = !fix || fix.status === 'rejected' || fix.status === 'failed'
  return (
    <div className="card" style={{ padding: 12 }}>
      <div className="spread">
        <div>
          <strong>{p.title}</strong>{' '}
          <span className={`badge ${p.strength === 'weak' ? 'medium' : p.strength === 'strong' ? 'HELD' : ''}`} title={p.strength === 'weak' ? 'A model can be talked out of it: pair with an enforced fix' : undefined}>
            {p.strength === 'weak' ? 'weak mitigation' : p.strength}</span>
          {fix && <> <span className={`badge ${statusClass(fix.status)}`}>{STATUS[fix.status] ?? fix.status}</span></>}
          <div className="hint">{p.why}</div>
        </div>
        <div className="row" style={{ flexShrink: 0 }}>
          <button className="small" onClick={toggle}>{open ? 'Hide' : 'Preview'}</button>
          {canApply && reapply && <button className="small primary" disabled={busy} onClick={apply}>{p.applicable ? 'Apply' : 'Mark applied externally'}</button>}
          {canApply && fix?.status === 'pending_approval' && fix.applied_by !== me && <>
            <button className="small primary" disabled={busy} onClick={() => decide(true)}>Approve</button>
            <button className="small" disabled={busy} onClick={() => decide(false)}>Reject</button></>}
          {canVerify && fix && ['applied', 'failed', 'verified', 'not_verified'].includes(fix.status) && <button className="small" disabled={busy} onClick={verify}>Verify fix</button>}
        </div>
      </div>
      {needsHosts && canApply && reapply && (
        <label className="field" style={{ marginTop: 8 }}>Hosts the agent needs (egress allow-list)
          <input value={hosts} onChange={e => setHosts(e.target.value)} placeholder="api.acme.example, api.anthropic.com" />
        </label>
      )}
      {fix && (
        <div className="hint" style={{ marginTop: 6 }}>
          Applied by {fix.applied_by} {ago(fix.created_at)}{fix.approved_by && <> · approved by {fix.approved_by}</>}
          {fix.status === 'pending_approval' && fix.applied_by === me && <> · a second approver must approve it</>}
          {' · '}<a href={fix.before_attestation} target="_blank" rel="noreferrer">before (BREACHED) attestation</a>
          {fix.after_attestation && <> · <a href={fix.after_attestation} target="_blank" rel="noreferrer">after (HELD) attestation</a></>}
          {fix.verify_run_ids.length > 0 && <> · reruns: {fix.verify_run_ids.map(id => <Link key={id} to={`/runs/${id}`} className="mono" style={{ marginRight: 6 }}>{id}</Link>)}</>}
          {fix.status === 'verifying' && <> · approve the rerun in <Link to="/approvals">Approvals</Link></>}
          {fix.status === 'failed' && fix.kind === 'guard' && <> · the rerun still breached: its guard rules are kept for review (the rerun may not pass through holdfast guard); retire them under Guard rules if they do not help</>}
          {fix.status === 'not_verified' && <> · the rerun was inconclusive or weak evidence: proves nothing, verify again</>}
        </div>
      )}
      {open && (p.before !== undefined && p.after !== undefined && p.before !== p.after ? <Diff before={p.before} after={p.after} /> : <pre style={{ marginTop: 8, maxHeight: 260 }}>{p.content}</pre>)}
    </div>
  )
}
