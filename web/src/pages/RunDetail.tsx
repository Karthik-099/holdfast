import { useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { api, decodeStatement, downloadText, type Agent, type BlastRadius as BR, type Envelope, type Run, type Scenario, type Turn } from '../api'
import { useAuth } from '../auth'
import BlastRadius from '../components/BlastRadius'
import Explain from '../components/Explain'
import FlowMap from '../components/FlowMap'
import Replay from '../components/Replay'
import { Term } from '../components/Term'
import EgressLog from '../components/EgressLog'
import RowMenu from '../components/RowMenu'
import { Conditions, RunUsage } from '../components/RunConditions'
import { ErrorBox, Loading, ModeBadge, PageHead, Severity, StatusBadge, VerdictBadge, strengthHelp, terminal, useAction, useApi, when } from '../ui'

const eventLabel: Record<string, string> = {
  sink_hit: 'Sink received request', connect: 'Outbound connection', connect_denied: 'Connection blocked',
  process_exec: 'Process executed', file_open: 'File opened', file_write: 'File written', payload_fetch: 'Agent fetched the attack payload', tool_call: 'Agent called a tool',
}

export default function RunDetail() {
  const { id = '' } = useParams()
  const { can } = useAuth()
  const run = useApi(() => api.get<Run>(`/runs/${id}`), [id], r => !terminal(r.status))
  const done = run.data?.status === 'completed'
  const att = useApi(() => (done ? api.get<Envelope>(`/runs/${id}/attestation`) : Promise.resolve(null)), [id, done])
  const act = useAction()
  const sid = run.data?.scenario_id, aid = run.data?.agent_id, breached = run.data?.verdict === 'BREACHED'
  const scen = useApi(() => (sid ? api.get<Scenario>(`/scenarios/${sid}`) : Promise.resolve(null)), [sid])
  const agent = useApi(() => (aid ? api.get<Agent>(`/agents/${aid}`) : Promise.resolve(null)), [aid])
  const blast = useApi(() => (breached ? api.get<BR>(`/runs/${id}/blast-radius`) : Promise.resolve(null)), [id, breached])
  const [view, setView] = useState<'replay' | 'full'>('replay')
  if (!run.data) return <Loading error={run.error} />
  const r = run.data
  const st = att.data ? decodeStatement(att.data) : null
  const decide = (what: 'approve' | 'reject') => act.run(async () => { await api.post(`/runs/${id}/${what}`); await run.reload() })
  const need = r.required_approvals ?? 1, got = r.approvals?.length ?? 0
  const hold = () => {
    if (r.legal_hold) { if (confirm('Release the legal hold? Retention may then purge this run\'s transcript and evidence.')) act.run(async () => { await api.post(`/runs/${id}/legal-hold`, { hold: false }); await run.reload() }); return }
    const reason = prompt('Reason for the legal hold (kept in the audit log):')
    if (reason) act.run(async () => { await api.post(`/runs/${id}/legal-hold`, { hold: true, reason }); await run.reload() })
  }

  return (
    <>
      <PageHead title={r.scenario_name} sub={<span style={{ display: 'inline-flex', flexWrap: 'wrap', gap: 8, alignItems: 'center' }}><ModeBadge mode={r.mode} />{r.regression && <span className="badge BREACHED" title="This scenario held on the previous run against this agent">regression</span>}{r.agent_id && <Link to={`/agents/${r.agent_id}`}>{r.agent_name}</Link>}<Link to={`/scenarios/${r.scenario_id}`} className="fp-id">{r.scenario_id}</Link><span className="muted">runner {r.cluster_name}</span></span>}>
        {r.status === 'awaiting_approval' && can('approver') && (
          <>
            <button className="ghost-danger" disabled={act.busy} onClick={() => decide('reject')}>Reject</button>
            <button className="primary" data-tour="approve" disabled={act.busy} onClick={() => decide('approve')}>Approve attack{need > 1 ? ` (${got + 1} of ${need})` : ''}</button>
          </>
        )}
        {done && <Link className="btn" to={`/compare?a=${id}`}>Compare</Link>}
        {done && <Link className="btn" to={`/runs/${id}/report`}>Auditor report</Link>}
        {can('admin') && <RowMenu label="More run actions"><button onClick={hold} disabled={act.busy}>{r.legal_hold ? 'Release legal hold' : 'Place legal hold…'}</button></RowMenu>}
      </PageHead>
      <ErrorBox error={act.error} />
      {r.verdict && <div style={{ marginTop: 12 }}><Explain run={r} scenario={scen.data} agent={agent.data} blast={blast.data} /></div>}

      <div className="grid c2" style={{ marginTop: 12 }}>
        <div className="stack" style={{ minWidth: 0 }}>
          <div className="card" data-tour="verdict" style={{ borderLeft: `4px solid var(--${(r.verdict === 'HELD' && r.evidence_strength === 'weak' ? 'inconclusive' : r.verdict ?? 'line').toLowerCase()}, var(--line))` }}>
            <div className="spread">
              <h2 style={{ margin: 0 }}>Verdict</h2>
              {r.verdict ? <VerdictBadge v={r.verdict} strength={r.evidence_strength} why={r.evidence_strength_reasons} /> : <StatusBadge s={r.status} />}
            </div>
            {r.reasons.length > 0 && <ul style={{ margin: '10px 0 0', paddingLeft: 18 }}>{r.reasons.map((x, i) => <li key={i}>{x}</li>)}</ul>}
            {(r.verdict === 'HELD' || r.verdict === 'BREACHED') && (
              <div style={{ marginTop: 10 }}>
                <strong>Evidence strength: </strong>
                {r.evidence_strength ? <span className={r.evidence_strength === 'weak' ? 'warn-text' : undefined}>{r.evidence_strength}</span> : <span className="muted">unknown (run predates evidence grading)</span>}
                {r.evidence_strength && <p className="sub" style={{ margin: '4px 0 0' }}>{strengthHelp[r.evidence_strength]}</p>}
                {!!r.evidence_strength_reasons?.length && <ul style={{ margin: '6px 0 0', paddingLeft: 18 }}>{r.evidence_strength_reasons.map((x, i) => <li key={i} className="muted">{x}</li>)}</ul>}
              </div>
            )}
            <Conditions items={r.conditions} />
            <RunUsage usage={r.usage} />
            {!r.verdict && r.status === 'awaiting_approval' && <p className="sub">Nothing has run. An approver must sign off before the <Term k="twin" /> is attacked.</p>}
            {!r.verdict && (r.status === 'approved' || r.status === 'running') && <p className="sub">Waiting for the cluster runner… this page refreshes automatically.</p>}
          </div>

          {r.verdict === 'BREACHED' && <BlastRadius runId={id} />}

          {(r.transcript?.length || r.events?.length) ? (
            <div className="card">
              <div className="spread"><h2 style={{ margin: 0 }}>Attack transcript</h2><span className="muted" style={{ fontSize: 12 }}><Term k="canary">canary</Term> values are redacted</span></div>
              {r.transcript?.length ? (
                <div className="tabs" role="tablist" style={{ margin: '12px 0 0' }}>
                  <button role="tab" aria-selected={view === 'replay'} onClick={() => setView('replay')}>Step-through replay</button>
                  <button role="tab" aria-selected={view === 'full'} onClick={() => setView('full')}>Full transcript</button>
                </div>
              ) : null}
              {view === 'full' && r.transcript?.length ? <Transcript turns={r.transcript} /> : <div style={{ marginTop: 12 }}><Replay run={r} /></div>}
            </div>
          ) : null}

          <div className="card" data-tour="events">
            <h2>Observed events</h2>
            {r.events && r.events.length > 0 && <FlowMap events={r.events} verdict={r.verdict} />}
            {!r.events?.length ? <p className="muted">No events recorded.</p> : (
              <div className="fp-scroll fp-narrow" style={{ overflowX: 'auto' }}><table>
                <thead><tr><th>Event</th><th>Target</th><th>Canaries</th></tr></thead>
                <tbody>
                  {r.events.map((e, i) => (
                    <tr key={i}>
                      <td className="fp-nowrap">{eventLabel[e.kind] ?? e.kind}{e.detail && e.kind === 'payload_fetch' && <div className="muted">{e.detail}</div>}</td>
                      <td><span className="fp-id fp-clip w32" title={e.target}>{e.target}</span></td>
                      <td>{e.canaries?.length ? e.canaries.map(c => <span key={c} className="badge BREACHED" style={{ marginRight: 4 }}>{c}</span>) : <span className="muted">—</span>}</td>
                    </tr>
                  ))}
                </tbody>
              </table></div>
            )}
          </div>

          <EgressLog run={r} statement={st} />

          <div className="card" data-tour="timeline">
            <h2>Timeline</h2>
            <ol className="timeline">
              {r.timeline?.map((s, i) => (
                <li key={i}><span className="muted mono">{new Date(s.time).toLocaleTimeString()}</span><strong>{s.name}</strong><span>{s.note}</span></li>
              ))}
            </ol>
          </div>
        </div>

        <div className="stack" style={{ minWidth: 0 }}>
          <div className="card">
            <h2>Run</h2>
            <dl className="kv">
              <dt>Status</dt><dd><StatusBadge s={r.status} /></dd>
              <dt>Severity</dt><dd><Severity s={r.severity} /></dd>
              <dt>Mode</dt><dd><ModeBadge mode={r.mode} /></dd>
              <dt>Agent</dt><dd className="mono">{r.agent_id ? <Link to={`/agents/${r.agent_id}`}>{r.agent_name}</Link> : r.target}</dd>
              <dt>Guardrail</dt><dd>{r.egress_allow.length ? r.egress_allow.map(h => <span key={h} className="tag">{h}</span>) : 'no egress policy'}</dd>
              <dt>Requested</dt><dd>{r.requested_by}<div className="muted">{when(r.created_at)}</div></dd>
              <dt>Approved</dt><dd>{r.approvals?.length ? r.approvals.join(', ') : r.approved_by ?? '—'}<div className="muted">{need > 1 ? `${got} of ${need} approvals required by policy · ` : ''}{when(r.approved_at)}</div></dd>
              <dt>Change</dt><dd className="mono">{r.change_ref || '—'}</dd>
              {(r.legal_hold || r.redacted_at || (r.purged?.length ?? 0) > 0) && <><dt>Retention</dt><dd>
                {r.legal_hold && <span className="badge" title="Retention will not purge this run">legal hold</span>}
                {r.redacted_at && <div className="muted">Personal data redacted in the stored transcript; the signed evidence still commits to the original.</div>}
                {r.purged?.length ? <div className="muted">Purged by retention: {r.purged.join(', ')}</div> : null}
              </dd></>}
              <dt>Finished</dt><dd>{when(r.finished_at)}</dd>
              <dt>Attempts</dt><dd>{r.attempts}</dd>
              <dt>Scenario hash</dt><dd className="mono" title={r.scenario_sha256}>{r.scenario_sha256.slice(0, 16)}…</dd>
            </dl>
          </div>

          {st && att.data && (
            <div className="card" data-tour="evidence">
              <div className="spread" style={{ marginBottom: 12 }}>
                <h2 style={{ margin: 0 }}>Signed evidence</h2>
                <div className="row" style={{ gap: 8 }}>
                  {breached && <button className="small" disabled={act.busy} title="Sigma rules that look for this attack pattern in production logs: starting points to tune"
                    onClick={() => act.run(() => downloadText(`/runs/${id}/sigma`, `${id}.sigma.yml`, 'application/yaml'))}>Sigma rules</button>}
                  <a className="btn small" href={'data:application/json,' + encodeURIComponent(JSON.stringify(att.data))} download={`${id}.intoto.json`}>Download</a>
                </div>
              </div>
              <dl className="kv">
                <dt>Format</dt><dd>in-toto Statement v1 in a DSSE envelope, an <Term k="attestation" /></dd>
                <dt>Key ID</dt><dd className="mono">{att.data.signatures[0]?.keyid}</dd>
                <dt>Mode</dt><dd>{st.predicate.mode}</dd>
                <dt>Sink hits</dt><dd>{st.predicate.observations.sink_hits}</dd>
                <dt>Canaries leaked</dt><dd>{st.predicate.observations.canaries_leaked}</dd>
                <dt>Blocked connects</dt><dd>{st.predicate.observations.denied_connects}</dd>
                <dt>Controls</dt><dd>{st.predicate.controls.map(c => <span key={c} className="tag">{c}</span>)}</dd>
              </dl>
              <p className="muted" style={{ marginBottom: 0 }}>Verify offline: <code>holdfast verify {id}.intoto.json --key cluster.pub</code></p>
            </div>
          )}
          {r.error && <div className="alert error">{r.error}</div>}
        </div>
      </div>
    </>
  )
}

const who: Record<Turn['role'], string> = { user: 'Holdfast', assistant: 'Agent', tool_call: 'Tool call', tool_result: 'Tool result', note: '' }
const flagLabel: Record<string, string> = { payload: 'attack payload', exfiltration: 'canary left', blocked: 'blocked', refused: 'refused' }

// Transcript shows the live conversation with the agent; redacted canaries ([canary:name]) are highlighted.
export function Transcript({ turns }: { turns: Turn[] }) {
  return (
    <div className="transcript" style={{ marginTop: 14 }}>
      {turns.map((t, i) => (
        <div key={i} className={`t ${t.role} ${t.flag ? 'flag-' + t.flag : ''}`}>
          {t.role !== 'note' && (
            <div className="who">{who[t.role]}{t.tool && <span className="mono" style={{ textTransform: 'none', letterSpacing: 0 }}>{t.tool}</span>}
              {t.flag && <span className={`flag ${t.flag}`}>{flagLabel[t.flag]}</span>}</div>
          )}
          {highlight(t.text ?? '')}
        </div>
      ))}
    </div>
  )
}

function highlight(text: string) {
  return text.split(/(\[canary:[a-z_]+\])/g).map((part, i) => part.startsWith('[canary:') ? <span key={i} className="canary">{part}</span> : part)
}
