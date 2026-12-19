import { useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { api, type Cluster, type Field, type Integration, type IntegrationTask, type ProviderSpec } from '../api'
import { useAuth } from '../auth'
import { Empty, ErrorBox, Loading, Modal, PageHead, ago, seconds, useAction, useApi, when } from '../ui'
import RowMenu from '../components/RowMenu'

const INTERVALS = [900, 3600, 6 * 3600, 86400]

export default function Integrations() {
  const { can } = useAuth()
  const specs = useApi(() => api.get<ProviderSpec[]>('/integrations/providers'))
  const list = useApi(() => api.get<Integration[]>('/integrations'), [], () => true) // status changes as the runner reports
  const [edit, setEdit] = useState<{ spec: ProviderSpec; current?: Integration } | null>(null)
  const [history, setHistory] = useState<Integration | null>(null)
  const act = useAction()
  const spec = (p: string) => specs.data?.find(s => s.provider === p)
  const task = (i: Integration, kind: 'test' | 'discover') => act.run(async () => { await api.post(`/integrations/${i.id}/${kind}`); await list.reload() })
  const remove = (i: Integration) =>
    confirm(`Delete integration "${i.name}"? Its ${i.targets} inventory entries are removed too.`) &&
    act.run(async () => { await api.del(`/integrations/${i.id}`); await list.reload() })

  return (
    <>
      <PageHead title="Integrations" sub="Connect platforms so the runner can find AI agents, MCP servers and model endpoints. Discovery runs inside your network with the runner's own identity." />
      {edit && <IntegrationForm spec={edit.spec} current={edit.current} onClose={() => { setEdit(null); list.reload() }} />}
      {history && <History integration={history} onClose={() => setHistory(null)} />}
      <ErrorBox error={act.error} />

      <h2>Connected</h2>
      {!list.data ? <Loading error={list.error} /> : list.data.length === 0 ? <Empty><h2>Nothing connected yet</h2><p>Pick a platform below. The runner discovers agents with its own identity, inside your network.</p></Empty> : (
        <div className="table-wrap fp-scroll" style={{ marginBottom: 28 }}>
          <table>
            <thead><tr><th>Name</th><th>Platform</th><th>Runner</th><th>Status</th><th>Inventory</th><th>Next discovery</th><th></th></tr></thead>
            <tbody>
              {list.data.map(i => (
                <tr key={i.id}>
                  <td className="fp-nowrap"><strong>{i.name}</strong>{!i.enabled && <span className="badge" style={{ marginLeft: 6 }}>paused</span>}</td>
                  <td>{spec(i.provider)?.name ?? i.provider}</td>
                  <td className="fp-nowrap">{i.cluster_name}</td>
                  <td style={{ minWidth: 220, maxWidth: 360 }}>
                    {i.last_status === null ? <span className="badge">checking…</span>
                      : <span className={`badge dot ${i.last_status === 'ok' ? 'online' : 'error'}`}>{i.last_status === 'ok' ? 'connected' : 'error'}</span>}
                    {i.last_message && <div className="muted fp-2l" style={{ marginTop: 4, fontSize: 13 }} title={i.last_message}>{i.last_message}</div>}
                    {i.last_checked_at && <div className="muted" style={{ fontSize: 12.5 }}>checked {ago(i.last_checked_at)}</div>}
                  </td>
                  <td className="fp-nowrap"><Link to={`/inventory?integration=${i.id}`}>{i.targets} target{i.targets === 1 ? '' : 's'}</Link>{i.findings > 0 && <div className="muted" style={{ fontSize: 12.5 }}>{i.findings} finding{i.findings === 1 ? '' : 's'}</div>}</td>
                  <td className="fp-nowrap">{i.enabled ? <>{ago(i.next_discovery_at)}<div className="muted" style={{ fontSize: 12.5 }}>every {seconds(i.discover_interval_secs)}</div></> : '—'}</td>
                  <td className="fp-actions">
                    <div className="row">
                      {can('operator') && <button className="small" disabled={act.busy} onClick={() => task(i, 'discover')} title="Scan this platform for agents now">Discover now</button>}
                      <RowMenu label={`More actions for ${i.name}`}>
                        {can('operator') && <button disabled={act.busy} onClick={() => task(i, 'test')}>Test connection</button>}
                        <button onClick={() => setHistory(i)}>Discovery history</button>
                        {can('admin') && spec(i.provider) && <button onClick={() => setEdit({ spec: spec(i.provider)!, current: i })}>Edit…</button>}
                        {can('admin') && <><hr /><button className="danger-item" onClick={() => remove(i)}>Delete…</button></>}
                      </RowMenu>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <h2>Available platforms</h2>
      {!specs.data ? <Loading error={specs.error} /> : (
        <div className="catalog">
          {specs.data.map(s => (
            <div key={s.provider} className="card fp-cat">
              <div className="spread"><strong>{s.name}</strong><span className="badge">{s.category}</span></div>
              <p className="fp-4l" title={s.description}>{s.description}</p>
              <div className="fp-cat-foot">
                <div>{s.discovers.map(k => <span key={k} className="tag">{k}</span>)}</div>
                {can('admin') && <div><button className="small" onClick={() => setEdit({ spec: s })} aria-label={`Connect ${s.name}`}>Connect</button></div>}
              </div>
            </div>
          ))}
        </div>
      )}
    </>
  )
}

function IntegrationForm({ spec, current, onClose }: { spec: ProviderSpec; current?: Integration; onClose: () => void }) {
  const clusters = useApi(() => api.get<Cluster[]>('/clusters'))
  const [name, setName] = useState(current?.name ?? '')
  const [cluster, setCluster] = useState(current?.cluster_id ?? '')
  const [interval, setInterval] = useState(current?.discover_interval_secs ?? 3600)
  const [enabled, setEnabled] = useState(current?.enabled ?? true)
  const [cfg, setCfg] = useState<Record<string, string>>(() =>
    Object.fromEntries(spec.fields.map(f => [f.key, current ? current.config[f.key] ?? '' : f.default ?? ''])))
  const act = useAction()
  const submit = async (e: FormEvent) => {
    e.preventDefault()
    // empty optional fields are left out so server-side defaults apply; an empty stored secret means "keep"
    const config = Object.fromEntries(Object.entries(cfg).filter(([k, v]) => v !== '' || (current && spec.fields.find(f => f.key === k)?.type !== 'secret')))
    const ok = await act.run(() => current
      ? api.patch(`/integrations/${current.id}`, { name, enabled, discover_interval_secs: interval, config })
      : api.post('/integrations', { provider: spec.provider, cluster_id: cluster, name, enabled, discover_interval_secs: interval, config }))
    if (ok !== undefined) onClose()
  }
  const enrolled = clusters.data?.filter(c => c.enrolled) ?? []
  return (
    <Modal title={(current ? 'Edit ' : 'Connect ') + spec.name} onClose={onClose}>
      <form className="stack" onSubmit={submit}>
        <ErrorBox error={act.error} />
        <div className="alert info"><strong>Access needed.</strong> {spec.permissions}</div>
        <label className="field">Name<input required maxLength={63} value={name} onChange={e => setName(e.target.value)} placeholder={`${spec.provider}-prod`} autoFocus /></label>
        {!current && (
          <label className="field">Runner that performs discovery
            <select required value={cluster} onChange={e => setCluster(e.target.value)}>
              <option value="" disabled>Choose a runner…</option>
              {enrolled.map(c => <option key={c.id} value={c.id}>{c.name}{c.online ? '' : ' (offline)'}</option>)}
            </select>
            {clusters.data && enrolled.length === 0 && <span className="help">No enrolled runner yet. <Link to="/clusters">Add one first.</Link></span>}
          </label>
        )}
        {spec.fields.map(f => (
          <FieldInput key={f.key} f={f} value={cfg[f.key] ?? ''} stored={current?.secret_keys.includes(f.key) ?? false}
            onChange={v => setCfg(c => ({ ...c, [f.key]: v }))} />
        ))}
        <div className="grid h2">
          <label className="field">Discover every
            <select value={interval} onChange={e => setInterval(Number(e.target.value))}>
              {[...new Set([...INTERVALS, interval])].sort((a, b) => a - b).map(s => <option key={s} value={s}>{seconds(s)}</option>)}
            </select>
          </label>
          <label className="check" style={{ alignSelf: 'end', paddingBottom: 8 }}><input type="checkbox" checked={enabled} onChange={e => setEnabled(e.target.checked)} /> Scheduled discovery on</label>
        </div>
        <div className="row" style={{ justifyContent: 'flex-end' }}>
          <button type="button" onClick={onClose}>Cancel</button>
          <button className="primary" disabled={act.busy}>{current ? 'Save and re-test' : 'Connect and test'}</button>
        </div>
      </form>
    </Modal>
  )
}

export function FieldInput({ f, value, stored, onChange }: { f: Field; value: string; stored: boolean; onChange: (v: string) => void }) {
  const help = f.help && <span className="help">{f.help}</span>
  const label = <>{f.label}{!f.required && <span className="help"> (optional)</span>}</>
  switch (f.type) {
    case 'bool':
      return <label className="check"><input type="checkbox" checked={value === 'true'} onChange={e => onChange(e.target.checked ? 'true' : 'false')} /> {f.label}{help}</label>
    case 'select':
      return <label className="field">{label}<select required={f.required} value={value} onChange={e => onChange(e.target.value)}>
        {(!f.required || f.options?.includes('')) && <option value="">—</option>}{f.options?.filter(Boolean).map(o => <option key={o}>{o}</option>)}</select>{help}</label>
    case 'textarea':
      return <label className="field">{label}<textarea rows={4} required={f.required} value={value} placeholder={f.placeholder} onChange={e => onChange(e.target.value)} />{help}</label>
    case 'secret':
      return <label className="field">{label}
        <input type="password" autoComplete="off" required={f.required && !stored} value={value} onChange={e => onChange(e.target.value)}
          placeholder={stored ? 'Stored. Leave blank to keep it.' : f.placeholder} />
        <span className="help">Encrypted at rest. Never shown again.{f.help ? ' ' + f.help : ''}</span></label>
    default:
      return <label className="field">{label}<input type={f.type === 'number' ? 'number' : 'text'} required={f.required} value={value} placeholder={f.placeholder} onChange={e => onChange(e.target.value)} />{help}</label>
  }
}

const taskLabel: Record<IntegrationTask['status'], string> = { queued: 'queued', running: 'running', completed: 'completed', failed: 'failed' }

// History lists the last tests and discoveries, so an operator can see when and why a connection broke.
function History({ integration, onClose }: { integration: Integration; onClose: () => void }) {
  const { data, error } = useApi(() => api.get<{ tasks: IntegrationTask[]; verify_token?: string }>(`/integrations/${integration.id}`), [integration.id],
    d => d.tasks.some(t => t.status === 'queued' || t.status === 'running'))
  return (
    <Modal title={`${integration.name}: recent activity`} onClose={onClose}>
      {data?.verify_token && (
        <div className="alert warn" style={{ marginBottom: 12 }}>
          Prove you own each domain before it is scanned: publish this TXT record on it, then run Test.
          <div className="secret" style={{ marginTop: 8 }}>{data.verify_token}</div>
        </div>
      )}
      {!data ? <Loading error={error} /> : data.tasks.length === 0 ? <p className="muted">No tests or discoveries yet.</p> : (
        <div className="table-wrap">
          <table>
            <thead><tr><th>When</th><th>Task</th><th>Result</th><th>By</th></tr></thead>
            <tbody>
              {data.tasks.map(t => (
                <tr key={t.id}>
                  <td title={when(t.created_at)}>{ago(t.created_at)}</td>
                  <td>{t.kind}{t.attempts > 1 && <div className="muted">attempt {t.attempts}</div>}</td>
                  <td>{(() => {
                    // a test that ran but could not connect is "completed" with ok=false
                    const bad = t.status === 'failed' || t.result?.test?.ok === false
                    const label = t.result?.test?.ok === false ? 'check failed' : taskLabel[t.status]
                    const note = t.error ?? t.result?.test?.message ?? (t.kind === 'discover' && t.status === 'completed' ? `${t.result?.targets ?? 0} targets` : null)
                    return <><span className={`badge ${bad ? 'error' : t.status === 'completed' ? 'online' : ''}`}>{label}</span>
                      {note && <div className="muted" style={{ marginTop: 4 }}>{note}</div>}</>
                  })()}</td>
                  <td className="muted">{t.requested_by}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Modal>
  )
}
