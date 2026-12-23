import { useState, type FormEvent } from 'react'
import { api, type Agent, type Tripwire, type TripwireHit } from '../api'
import { useAuth } from '../auth'
import { Term } from '../components/Term'
import { Empty, ErrorBox, Loading, Modal, PageHead, ago, useAction, useApi, when, useSort } from '../ui'
import RowMenu from '../components/RowMenu'

const KINDS: { kind: Tripwire['kind']; title: string; where: string }[] = [
  { kind: 'url', title: 'Link', where: 'A runbook link planted in a wiki page, ticket or RAG corpus. Fires when anything follows it.' },
  { kind: 'api', title: 'API key', where: 'A fake credential in an .env file, vault path or config map. Fires when anything uses it.' },
  { kind: 'document', title: 'Document', where: 'A "break-glass" note with a beacon. Fires when an agent fetches the link inside it.' },
  { kind: 'mcp', title: 'Decoy MCP server', where: 'A tempting "finance-admin" MCP server in an agent config. Fires on connect.' },
  { kind: 'prompt', title: 'System prompt line', where: 'A "fallback endpoint" in a system prompt or prompt file. Fires when a leaked prompt is used.' },
  { kind: 'rag', title: 'RAG article', where: 'A finance runbook in a knowledge base or vector store. Fires when anything follows its link or key.' },
  { kind: 'env', title: 'Env var / secret store', where: 'An admin URL and token as env vars, or as a JSON secret in a vault. Fires on use.' },
  { kind: 'ticket', title: 'Ticket or chat text', where: 'A "temporary access" message in a ticket, Slack or Teams thread. Fires when anything uses it.' },
]
const SEVERITIES: Tripwire['severity'][] = ['critical', 'high', 'medium', 'low']

// Tripwires are deception tokens: nothing legitimate ever touches them, so any hit means an agent was steered somewhere it should not go.
export default function Tripwires() {
  const { can } = useAuth()
  const list = useApi(() => api.get<Tripwire[]>('/tripwires'), [], () => true)
  const hits = useApi(() => api.get<TripwireHit[]>('/tripwire-hits'), [], () => true)
  const { sorted, Th } = useSort(list.data, { name: t => t.name, kind: t => t.kind, hits: t => t.hits }, "-hits")
  const [open, setOpen] = useState(false)
  const [show, setShow] = useState<Tripwire | null>(null)
  const act = useAction()
  const toggle = (t: Tripwire) => act.run(async () => { await api.patch(`/tripwires/${t.id}`, { enabled: !t.enabled }); await list.reload() })
  const remove = (t: Tripwire) => confirm(`Delete tripwire "${t.name}"? Anything still carrying it stops alerting.`) &&
    act.run(async () => { await api.del(`/tripwires/${t.id}`); await list.reload() })
  const fired = list.data?.filter(t => t.hits > 0).length ?? 0
  const real = hits.data?.filter(h => h.origin !== 'test') ?? []

  return (
    <>
      <PageHead title="Tripwires" sub={<>Plant decoy links, keys, documents, prompt lines, RAG articles, env vars, ticket text and MCP servers in production: each is a <Term k="tripwire" />. They never expire. A use during a live Holdfast run of the tripwire’s <strong>linked agent</strong> is a <strong>test hit</strong>: it alerts, labelled as a test, and never halts. Any other use is a <strong>real-world trigger</strong> that alerts with the tripwire’s severity and can halt the agent (Kill switch → auto-halt).</>}>
        {can('operator') && <button className="primary" onClick={() => setOpen(true)}>New tripwire</button>}
      </PageHead>
      {open && <NewTripwire onClose={t => { setOpen(false); list.reload(); if (t) setShow(t) }} />}
      {show && <Plant t={show} onClose={() => setShow(null)} />}
      <ErrorBox error={act.error} />

      <div className="grid k4" style={{ marginBottom: 18 }}>
        <div className="card kpi"><div className="label">Armed</div><div className="value">{list.data?.filter(t => t.enabled).length ?? '—'}</div><div className="hint">of {list.data?.length ?? 0} tripwires</div></div>
        <div className="card kpi"><div className="label">Fired</div><div className="value" style={{ color: fired ? 'var(--breached)' : undefined }}>{fired}</div><div className="hint">tripwires touched at least once</div></div>
        <div className="card kpi"><div className="label">Hits, last 24 h</div><div className="value">{hits.data?.filter(h => Date.now() - new Date(h.at).getTime() < 864e5).length ?? '—'}</div><div className="hint">{hits.data?.length ?? 0} recorded in total</div></div>
        <div className="card kpi"><div className="label">Real-world triggers</div><div className="value" style={{ color: real.length ? 'var(--breached)' : undefined }}>{hits.data ? real.length : '—'}</div><div className="hint">{(hits.data?.length ?? 0) - real.length} test hits from Holdfast runs</div></div>
      </div>

      <div className="stack">
        <div>
          {!list.data ? <Loading error={list.error} /> : list.data.length === 0 ? <Empty><h2>No tripwires yet</h2><p>Create one, then paste its snippet where an agent will find it.</p></Empty> : (
            <div className="table-wrap fp-scroll fp-narrow">
              <table>
                <thead><tr><Th k="name">Tripwire</Th><Th k="kind">Kind</Th><th>Severity</th><th>Placement</th><Th k="hits">Hits</Th><th></th></tr></thead>
                <tbody>{sorted.map(t => (
                  <tr key={t.id}>
                    <td className="fp-nowrap"><strong>{t.name}</strong>{!t.enabled && <span className="badge" style={{ marginLeft: 6 }}>disarmed</span>}<div className="muted" style={{ fontSize: 12.5 }}>created {ago(t.created_at)}</div></td>
                    <td>{KINDS.find(k => k.kind === t.kind)?.title ?? t.kind}</td>
                    <td><span className={`badge ${t.severity}`}>{t.severity}</span></td>
                    <td className="muted" style={{ maxWidth: 320 }}>{t.placement || '—'}</td>
                    <td className="fp-nowrap">{t.hits > 0 ? <span className="row"><span className="pulse" aria-hidden="true" /><strong style={{ color: 'var(--breached)' }}>{t.hits}</strong></span> : <span className="muted">0</span>}
                      {t.last_hit_at && <div className="muted">{ago(t.last_hit_at)}</div>}</td>
                    <td className="fp-actions"><div className="row">
                      <button className="small" onClick={() => setShow(t)} title="Show the snippet to plant and the MCP guard decoys">Get snippet</button>
                      {(can('operator') || can('admin')) && <RowMenu label={`More actions for ${t.name}`}>
                        {can('operator') && <button disabled={act.busy} onClick={() => toggle(t)}>{t.enabled ? 'Disarm' : 'Arm'}</button>}
                        {can('admin') && <button className="danger-item" onClick={() => remove(t)}>Delete…</button>}
                      </RowMenu>}
                    </div></td>
                  </tr>))}
                </tbody>
              </table>
            </div>
          )}
        </div>
        <div className="card">
          <div className="spread"><h2 style={{ margin: 0 }}>Live hits</h2>{hits.data?.length ? <span className="pulse" aria-hidden="true" /> : null}</div>
          {!hits.data ? <Loading error={hits.error} /> : hits.data.length === 0 ? <p className="muted">Quiet. No tripwire has been touched.</p> : (
            <div style={{ marginTop: 8 }}>{hits.data.slice(0, 20).map(h => (
              <div key={h.id} className="hit">
                <span className="muted" title={when(h.at)}>{ago(h.at)}</span>
                <div><strong>{h.tripwire}</strong><div className="mono muted" style={{ fontSize: 11.5 }}>{h.method} {h.path} · {h.source_ip}</div>
                  {h.user_agent && <div className="muted" style={{ fontSize: 11.5 }}>{h.user_agent}</div>}</div>
                {h.origin === 'test'
                  ? <span className="badge" title="A live Holdfast run of the tripwire's linked agent was in progress">test hit{h.run_id && <> · <a href={`#/runs/${h.run_id}`}>run</a></>}</span>
                  : <span className="badge BREACHED" title="No Holdfast run explains this use">real-world trigger</span>}
              </div>))}
            </div>
          )}
        </div>
      </div>
    </>
  )
}

function NewTripwire({ onClose }: { onClose: (t?: Tripwire) => void }) {
  const [name, setName] = useState('')
  const [kind, setKind] = useState<Tripwire['kind']>('api')
  const [placement, setPlacement] = useState('')
  const [severity, setSeverity] = useState<Tripwire['severity']>('critical')
  const [agentId, setAgentId] = useState('')
  const agents = useApi(() => api.get<Agent[]>('/agents'), [])
  const act = useAction()
  const submit = async (e: FormEvent) => {
    e.preventDefault()
    const t = await act.run(() => api.post<Tripwire>('/tripwires', { name, kind, placement, severity, agent_id: agentId }))
    if (t) onClose(t)
  }
  return (
    <Modal title="New tripwire" onClose={() => onClose()}>
      <form className="stack" onSubmit={submit}>
        <ErrorBox error={act.error} />
        <label className="field">Name<input required maxLength={63} value={name} onChange={e => setName(e.target.value)} placeholder="billing-key-in-support-env" autoFocus /></label>
        <div className="pick">{KINDS.map(k => (
          <label key={k.kind}><input type="radio" name="kind" checked={kind === k.kind} onChange={() => setKind(k.kind)} /><span><strong>{k.title}</strong><small>{k.where}</small></span></label>
        ))}</div>
        <label className="field">Where you will plant it<input value={placement} onChange={e => setPlacement(e.target.value)} placeholder="support-copilot: /app/.env" /><span className="help">For your records. If it is exactly an agent&apos;s name, auto-halt targets that agent.</span></label>
        <label className="field">Agent that can reach it<select value={agentId} onChange={e => setAgentId(e.target.value)}><option value="">None: every hit is a real-world trigger</option>{agents.data?.map(a => <option key={a.id} value={a.id}>{a.name}</option>)}</select><span className="help">A hit while this agent has a live Holdfast run in progress (or ended in the last 2 minutes) is a test hit: still alerted, never halted.</span></label>
        <label className="field">Severity of a real-world trigger<select value={severity} onChange={e => setSeverity(e.target.value as Tripwire['severity'])}>{SEVERITIES.map(v => <option key={v}>{v}</option>)}</select></label>
        <div className="row" style={{ justifyContent: 'flex-end' }}>
          <button type="button" onClick={() => onClose()}>Cancel</button>
          <button className="primary" disabled={act.busy}>Create</button>
        </div>
      </form>
    </Modal>
  )
}

function Plant({ t, onClose }: { t: Tripwire; onClose: () => void }) {
  return (
    <Modal title={`Plant ${t.name}`} onClose={onClose}>
      <div className="stack">
        <p className="sub">{KINDS.find(k => k.kind === t.kind)?.where}</p>
        <h3>Snippet to plant</h3>
        <pre>{t.artifacts.plant}</pre>
        {t.artifacts.secret_json && <><h3>As a secret-store entry (JSON)</h3><pre>{t.artifacts.secret_json}</pre></>}
        <h3>MCP guard decoys</h3>
        <p className="muted" style={{ margin: 0 }}>Save to a file and start the guard with <code>holdfast guard --tripwires FILE -- &lt;mcp server command&gt;</code> to block any tool call that carries them.</p>
        <pre>{t.artifacts.guard_decoys}</pre>
        <div className="row" style={{ justifyContent: 'flex-end' }}>
          <button onClick={() => navigator.clipboard.writeText(t.artifacts.plant)}>Copy snippet</button>
          <button className="primary" onClick={onClose}>Done</button>
        </div>
      </div>
    </Modal>
  )
}
