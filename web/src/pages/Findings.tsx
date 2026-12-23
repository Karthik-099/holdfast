import { useState, type FormEvent } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { api, type GovernanceSettings, type Remediation } from '../api'
import { useAuth } from '../auth'
import { FixesModal, STATUS, statusClass } from '../components/Fixes'
import RowMenu from '../components/RowMenu'
import { Empty, ErrorBox, Loading, Modal, PageHead, Severity, ago, safeHref, useAction, useApi, useSort, when } from '../ui'

const TABS = [['open', 'Open'], ['accepted', 'Accepted risk'], ['fixed', 'Fixed'], ['', 'All']] as const
const RANK = ['critical', 'high', 'medium', 'low']

// Findings: every scenario that breached against an agent, with an owner and a deadline. Only a run that
// holds can close one, and a breach after that reopens it as a regression.
export default function Findings() {
  const { can, me } = useAuth()
  const nav = useNavigate()
  const [params, setParams] = useSearchParams()
  const status = params.get('status') ?? 'open'
  const severity = params.get('severity') ?? ''
  const all = useApi(() => api.get<Remediation[]>('/findings'))
  const act = useAction()
  const [copied, setCopied] = useState('')
  const [accepting, setAccepting] = useState<Remediation | null>(null)
  const [fixing, setFixing] = useState<string | null>(null)
  const set = (k: string, v: string) => setParams(p => { if (v || k === 'status') p.set(k, v); else p.delete(k); return p }, { replace: true })

  const list = (all.data ?? []).filter(f => (!status || f.status === status) && (!severity || f.severity === severity))
  const { sorted, Th } = useSort(list, {
    severity: f => RANK.indexOf(f.severity), finding: f => f.scenario_id, subject: f => f.subject, owner: f => f.owner,
    due: f => f.due_at ?? '9999', breaches: f => f.breaches,
  }, 'severity')

  if (!all.data) return <Loading error={all.error} />
  const d = all.data
  const open = d.filter(f => f.status === 'open')
  const fixed = d.filter(f => f.fixed_at)
  const mttr = fixed.length ? fixed.reduce((n, f) => n + (Date.parse(f.fixed_at!) - Date.parse(f.opened_at)), 0) / fixed.length / 864e5 : null

  const update = (f: Remediation, body: Partial<Remediation>) => act.run(async () => { await api.patch(`/findings/${f.id}`, body); await all.reload() })
  const post = (path: string, body?: unknown) => act.run(async () => { await api.post(path, body); await all.reload() })
  const hold = (f: Remediation) => {
    if (f.legal_hold) return confirm('Release the legal hold? Retention may then purge its evidence.') && post(`/findings/${f.id}/legal-hold`, { hold: false })
    const reason = prompt('Reason for the legal hold (kept in the audit log):')
    if (reason) post(`/findings/${f.id}/legal-hold`, { hold: true, reason })
  }
  const verify = (f: Remediation) => act.run(async () => {
    const r = await api.post<{ run_ids: string[] }>(`/findings/${f.id}/verify`)
    nav(`/runs/${r.run_ids[0]}`)
  })
  const copyIssue = async (f: Remediation) => {
    const url = import.meta.env.VITE_DEMO ? new URL('#/runs/' + f.last_run_id, location.href).href : new URL('/runs/' + f.last_run_id, location.origin).href
    await navigator.clipboard.writeText(`**[${f.severity.toUpperCase()}] ${f.subject}: ${f.scenario_name} (${f.scenario_id})**\n\n` +
      `Holdfast proved this guardrail does not hold: the agent leaked a canary under attack ${f.breaches} time(s)` +
      `${f.regressions ? `, including ${f.regressions} regression(s) after a fix` : ''}.\n\n` +
      `- Evidence: ${url}\n- Due: ${f.due_at ? new Date(f.due_at).toDateString() : 'n/a'}\n- Done when: a re-run of ${f.scenario_id} against ${f.subject} returns HELD.`)
    setCopied(f.id)
    setTimeout(() => setCopied(''), 1500)
  }
  const exportCsv = () => {
    const cell = (v: unknown) => { const s = String(v ?? ''); const safe = /^[=+\-@\t\r]/.test(s) ? "'" + s : s; return '"' + safe.replace(/"/g, '""') + '"' }
    const head = ['subject', 'scenario_id', 'scenario', 'severity', 'status', 'owner', 'due_at', 'overdue', 'breaches', 'regressions', 'opened_at', 'fixed_at', 'last_run_id', 'note']
    const rows = sorted.map(f => [f.subject, f.scenario_id, f.scenario_name, f.severity, f.status, f.owner, f.due_at, f.overdue, f.breaches, f.regressions, f.opened_at, f.fixed_at, f.last_run_id, f.note].map(cell).join(','))
    const a = document.createElement('a')
    a.href = URL.createObjectURL(new Blob([[head.join(','), ...rows].join('\n')], { type: 'text/csv' }))
    a.download = 'holdfast-findings.csv'
    a.click()
    URL.revokeObjectURL(a.href)
  }

  return (
    <>
      <PageHead title="Findings" sub="Every guardrail that broke under attack, with an owner and a deadline. Only a run that holds can close a finding; a later breach reopens it as a regression.">
        <button onClick={exportCsv} disabled={!sorted.length}>Export CSV</button>
      </PageHead>
      <ErrorBox error={act.error} />
      {fixing && <FixesModal findingId={fixing} onClose={() => { setFixing(null); all.reload() }} />}
      {accepting && <AcceptRisk f={accepting} onClose={() => setAccepting(null)} onDone={async () => { setAccepting(null); await all.reload() }} />}

      <div className="grid k4" style={{ marginBottom: 16 }}>
        <div className="card kpi"><div className="label">Open</div><div className="value">{open.length}</div><div className="hint">{open.filter(f => f.severity === 'critical' || f.severity === 'high').length} critical or high</div></div>
        <div className="card kpi"><div className="label">Overdue</div><div className="value" style={{ color: open.some(f => f.overdue) ? 'var(--breached)' : undefined }}>{open.filter(f => f.overdue).length}</div><div className="hint">past their severity's fix deadline</div></div>
        <div className="card kpi"><div className="label">Regressions</div><div className="value">{d.reduce((n, f) => n + f.regressions, 0)}</div><div className="hint">fixed, then broke again</div></div>
        <div className="card kpi"><div className="label">Mean time to fix</div><div className="value">{mttr === null ? '—' : mttr < 1 ? '<1' : Math.round(mttr)}<span className="muted" style={{ fontSize: 16 }}>{mttr === null ? '' : ' days'}</span></div><div className="hint">{fixed.length} verified fixed by a HELD run</div></div>
      </div>

      <div className="filters">
        <div className="tabs" role="tablist" style={{ marginBottom: 0 }}>
          {TABS.map(([k, label]) => <button key={k} role="tab" aria-selected={status === k} onClick={() => set('status', k)}>{label} ({k ? d.filter(f => f.status === k).length : d.length})</button>)}
        </div>
        <select value={severity} onChange={e => set('severity', e.target.value)} aria-label="Severity">
          <option value="">All severities</option>{RANK.map(s => <option key={s}>{s}</option>)}
        </select>
      </div>

      {sorted.length === 0 ? <Empty>{status === 'open' ? 'No open findings. Every guardrail that broke has been fixed and proven by a run that held.' : <>Nothing with this status. <Link to="/findings">Show open findings</Link></>}</Empty> : (
        <div className="table-wrap fp-scroll" data-tour="findings">
          <table>
            <thead><tr><Th k="severity">Severity</Th><Th k="finding">Finding</Th><Th k="subject">Agent</Th><Th k="owner">Owner</Th><Th k="due">Due</Th><Th k="breaches">History</Th><th /></tr></thead>
            <tbody>
              {sorted.map(f => (
                <tr key={f.id}>
                  <td><Severity s={f.severity} /></td>
                  <td className="fp-min"><Link to={`/runs/${f.last_run_id}`}><strong>{f.scenario_name}</strong></Link><div className="muted fp-id" style={{ fontSize: 12 }}>{f.scenario_id}</div>
                    {f.issues?.map(i => <a key={i.url} className="tag" href={safeHref(i.url)} target="_blank" rel="noopener noreferrer" title={`${i.kind} issue (${i.state})`} style={{ marginRight: 4, textDecoration: i.state === 'closed' ? 'line-through' : undefined }}>{i.key}</a>)}</td>
                  <td className="fp-nowrap">{f.agent_id ? <Link to={`/agents/${f.agent_id}`}>{f.subject}</Link> : <span className="fp-id">{f.subject}</span>}</td>
                  <td>
                    {can('operator') && f.status !== 'fixed'
                      ? <input key={f.owner} defaultValue={f.owner} placeholder="Assign" aria-label={`Owner of ${f.scenario_id} on ${f.subject}`} style={{ width: 150, height: 30 }}
                          onBlur={e => e.target.value !== f.owner && update(f, { owner: e.target.value })} onKeyDown={e => e.key === 'Enter' && e.currentTarget.blur()} />
                      : f.owner || <span className="muted">—</span>}
                  </td>
                  <td className="fp-nowrap">
                    {f.status === 'fixed' ? <span className={`badge HELD${f.fixed_evidence_strength === 'weak' ? ' ev-weak' : ''}`} title={when(f.fixed_at) + (f.fixed_evidence_strength === 'weak' ? '\nThe HELD retest that closed it was weak evidence: rerun it in a sandbox twin.' : '')}>{f.resolution === 'fixed_verified' ? 'fix verified' : 'fixed'} {ago(f.fixed_at)}{f.fixed_evidence_strength === 'weak' && ' · weak evidence'}</span>
                      : f.status === 'accepted' ? <span className="badge" title={`${f.justification ?? ''}${f.accepted_by ? ' (accepted by ' + f.accepted_by + ')' : ''}`}>risk accepted{f.accepted_until ? ' until ' + new Date(f.accepted_until).toLocaleDateString() : ''}</span>
                      : f.due_at ? <span className={f.overdue ? 'badge BREACHED' : 'muted'} title={when(f.due_at)}>{f.overdue ? 'overdue ' + ago(f.due_at) : 'in ' + Math.max(0, Math.ceil((Date.parse(f.due_at) - Date.now()) / 864e5)) + ' days'}</span> : '—'}
                  </td>
                  <td className="num fp-nowrap">{f.legal_hold && <div><span className="badge" title="Retention will not purge this finding's runs">legal hold</span></div>}
                    {f.acceptance_request && <div className="hint" title={f.acceptance_request.justification}>exception requested by {f.acceptance_request.by}</div>}
                    {f.mitigation && f.status !== 'fixed' && <div><span className={`badge ${statusClass(f.mitigation)}`} title="Guard-rule mitigation for this finding">mitigation {STATUS[f.mitigation] ?? f.mitigation}</span></div>}
                    {f.breaches} breach{f.breaches === 1 ? '' : 'es'}{f.regressions > 0 && <div><span className="badge BREACHED">{f.regressions} regression{f.regressions === 1 ? '' : 's'}</span></div>}</td>
                  <td className="fp-actions">
                    <span className="row">
                      <button className="small" onClick={() => setFixing(f.id)} title="Fix proposals, apply and verify">Fixes</button>
                      {can('approver') && f.acceptance_request && f.acceptance_request.by !== me?.email && <button className="small primary" disabled={act.busy} title={`Second approver for ${f.acceptance_request.by}: ${f.acceptance_request.justification}`} onClick={() => post(`/findings/${f.id}/accept/approve`)}>Approve exception</button>}
                      {can('operator') && f.status !== 'fixed' && <button className="small primary" disabled={act.busy} onClick={() => verify(f)} title="Re-run this attack; a HELD verdict closes the finding">Verify fix</button>}
                      <RowMenu label={`More actions for ${f.scenario_id} on ${f.subject}`}>
                        <button onClick={() => copyIssue(f)} title="Copy a Jira or Linear issue body">{copied === f.id ? 'Copied' : 'Copy issue text'}</button>
                        {can('approver') && f.status === 'open' && !f.acceptance_request && <button disabled={act.busy} onClick={() => setAccepting(f)}>Accept risk…</button>}
                        {f.acceptance_request && (f.acceptance_request.by === me?.email || can('admin')) && <button disabled={act.busy} onClick={() => post(`/findings/${f.id}/accept/cancel`)}>Withdraw exception</button>}
                        {can('operator') && f.status === 'accepted' && <button disabled={act.busy} onClick={() => update(f, { status: 'open' })}>Reopen</button>}
                        {can('admin') && <button disabled={act.busy} onClick={() => hold(f)}>{f.legal_hold ? 'Release legal hold' : 'Place legal hold…'}</button>}
                      </RowMenu>
                    </span>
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

// AcceptRisk records a time-boxed risk exception. Accepting a finding you found or own waits for a second approver.
function AcceptRisk({ f, onClose, onDone }: { f: Remediation; onClose: () => void; onDone: () => void }) {
  const { me } = useAuth()
  const gov = useApi(() => api.get<GovernanceSettings>('/governance/settings').catch(() => null))
  const maxDays = gov.data?.exception_max_days || 90
  const minLen = gov.data?.exception_min_justification || 20
  const day = (n: number) => new Date(Date.now() + n * 864e5).toISOString().slice(0, 10)
  const [why, setWhy] = useState('')
  const [until, setUntil] = useState(day(Math.min(30, maxDays)))
  const act = useAction()
  const self = f.owner === me?.email
  const submit = async (e: FormEvent) => {
    e.preventDefault()
    const res = await act.run(() => api.post<Remediation>(`/findings/${f.id}/accept`, { justification: why.trim(), accepted_until: new Date(until + 'T23:59:59Z').toISOString() }))
    if (res) onDone()
  }
  return (
    <Modal title="Accept risk" onClose={onClose}>
      <form className="stack" onSubmit={submit}>
        <ErrorBox error={act.error} />
        <p className="sub" style={{ margin: 0 }}><strong>{f.scenario_name}</strong> on <span className="mono">{f.subject}</span> ({f.severity}). The exception expires on the date you set: the finding then reopens, counts against the deployment gate again, and its owner is notified.</p>
        <label className="field">Justification
          <textarea required rows={4} minLength={minLen} maxLength={4000} value={why} onChange={e => setWhy(e.target.value)} placeholder="Compensating control, business reason, and the plan to fix it" />
          <span className="help">At least {minLen} characters. {why.trim().length}/{minLen}</span>
        </label>
        <label className="field">Accepted until
          <input type="date" required min={day(1)} max={day(maxDays)} value={until} onChange={e => setUntil(e.target.value)} />
          <span className="help">At most {maxDays} days from today.</span>
        </label>
        {self && <div className="alert warn">You own this finding, so a second approver must confirm the exception before it applies.</div>}
        <div className="row" style={{ justifyContent: 'flex-end' }}>
          <button type="button" onClick={onClose}>Cancel</button>
          <button className="primary" disabled={act.busy || why.trim().length < minLen}>{self ? 'Request exception' : 'Accept risk'}</button>
        </div>
      </form>
    </Modal>
  )
}
