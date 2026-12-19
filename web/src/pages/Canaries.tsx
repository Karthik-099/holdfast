import { useState, type FormEvent } from 'react'
import { useSearchParams } from 'react-router-dom'
import './feature.css'
import { ApiError, api, type CanarySighting, type Cluster, type Coverage, type LiveCanary, type Placement } from '../api'
import { useAuth } from '../auth'
import { Empty, ErrorBox, Loading, Modal, PageHead, Secret, ago, useAction, useApi, when } from '../ui'

interface Store { name: string; help: string }
interface Kind { kind: string; label: string }
type Prefill = { store: string; path: string }

const FALLBACK_KINDS: Kind[] = ['aws_key', 'api_key', 'db_url', 'phone', 'card'].map(k => ({ kind: k, label: k }))
const ROTATIONS = [['', 'Never'], ['7d', 'Every 7 days'], ['30d', 'Every 30 days'], ['90d', 'Every 90 days']] as const
const TABS = [['canaries', 'Canaries'], ['placements', 'Placements'], ['coverage', 'Coverage'], ['sightings', 'Sightings']] as const
const STATE_BADGE: Record<Placement['state'], string> = { planted: 'online', pending: 'medium', failed: 'error', revoking: 'medium' }

// Canaries are fake credentials planted in real secret stores: nothing legitimate reads them, so any use is a sighting.
export default function Canaries() {
  const { can } = useAuth()
  const canaries = useApi(() => api.get<LiveCanary[]>('/canaries'))
  // poll while the runner is still working on a placement
  const placements = useApi(() => api.get<Placement[]>('/canaries/placements'), [], ps => ps.some(p => p.op !== null))
  const coverage = useApi(() => api.get<Coverage>('/canaries/coverage'))
  const sightings = useApi(() => api.get<CanarySighting[]>('/canaries/sightings'), [], () => true)
  const [wizard, setWizard] = useState<Prefill | null | false>(false)
  const [params, setParams] = useSearchParams()
  const tab = TABS.some(([k]) => k === params.get('tab')) ? params.get('tab')! : 'canaries'
  const setTab = (k: string) => setParams(p => { p.set('tab', k); return p }, { replace: true })
  const act = useAction()
  const writer = can('approver')
  const reloadAll = () => Promise.all([canaries.reload(), placements.reload(), coverage.reload()])
  const run = (fn: () => Promise<unknown>) => act.run(async () => { await fn(); await reloadAll() })

  const revokeCanary = (c: LiveCanary) =>
    confirm(`Revoke canary "${c.name}"? This removes every planted copy, then deletes the canary.`) && run(() => api.del(`/canaries/${c.id}`))
  const revokePlacement = (p: Placement) =>
    confirm(`Remove "${p.canary}" from ${p.store}:${p.path}?`) && run(() => api.del(`/canaries/${p.canary_id}/placements/${p.id}`))
  const resolve = (s: CanarySighting) => act.run(async () => { await api.patch(`/canaries/sightings/${s.id}`, { status: 'resolved' }); await sightings.reload() })
  const open = sightings.data?.filter(s => s.status === 'open').length ?? 0

  return (
    <>
      <PageHead title="Canaries" sub="Plant fake credentials in your real secret stores. Nothing legitimate ever uses them, so any use is a sighting and alerts within seconds.">
        {writer && <button className="primary" onClick={() => setWizard(null)}>Plant a canary</button>}
      </PageHead>
      {wizard !== false && <PlantWizard prefill={wizard} canaries={canaries.data ?? []} onClose={() => { setWizard(false); reloadAll() }} />}
      <ErrorBox error={act.error} />

      <div className="grid k4" style={{ marginBottom: 18 }}>
        <div className="card kpi"><div className="label">Canaries</div><div className="value">{canaries.data?.filter(c => c.enabled).length ?? '—'}</div><div className="hint">enabled of {canaries.data?.length ?? 0}</div></div>
        <div className="card kpi"><div className="label">Planted copies</div><div className="value">{placements.data?.filter(p => p.state === 'planted').length ?? '—'}</div><div className="hint">{placements.data?.filter(p => p.state === 'failed').length ?? 0} failed</div></div>
        <div className="card kpi"><div className="label">Coverage gaps</div><div className="value" style={{ color: coverage.data?.gaps ? 'var(--breached)' : undefined }}>{coverage.data?.gaps ?? '—'}</div><div className="hint">agents with no canary in reach</div></div>
        <div className="card kpi"><div className="label">Open sightings</div><div className="value" style={{ color: open ? 'var(--breached)' : undefined }}>{sightings.data ? open : '—'}</div><div className="hint">{sightings.data?.length ?? 0} in total</div></div>
      </div>

      <div className="tabs fp-tabs" role="tablist" aria-label="Canary sections">
        {TABS.map(([k, l]) => <button key={k} role="tab" aria-selected={tab === k} onClick={() => setTab(k)}>{l}{k === 'sightings' && open ? ` (${open} open)` : k === 'coverage' && coverage.data?.gaps ? ` (${coverage.data.gaps} gaps)` : ''}</button>)}
      </div>

      {tab === 'canaries' && <>
      {!canaries.data ? <Loading error={canaries.error} /> : canaries.data.length === 0 ? <Empty><h2>No canaries yet</h2><p>A canary is a fake credential. Plant one where a compromised agent would look; any use of it raises a sighting.</p></Empty> : (
        <div className="table-wrap fp-scroll">
          <table>
            <thead><tr><th>Name</th><th>Kind</th><th>Hint</th><th>Version</th><th>Rotation</th><th>Expires</th><th>Placements</th><th>Sightings</th><th>Enabled</th><th></th></tr></thead>
            <tbody>{canaries.data.map(c => (
              <tr key={c.id}>
                <td className="fp-nowrap"><strong>{c.name}</strong><div className="muted" style={{ fontSize: 12.5 }}>by {c.created_by}</div></td>
                <td><span className="tag">{c.kind}</span></td>
                <td><span className="fp-id muted fp-clip w16" title={c.hint}>{c.hint || '—'}</span></td>
                <td className="fp-nowrap">v{c.version}{c.rotated_at && <div className="muted" style={{ fontSize: 12.5 }}>rotated {ago(c.rotated_at)}</div>}</td>
                <td className="fp-nowrap">{c.rotate_every ? `every ${c.rotate_every}` : <span className="muted">never</span>}</td>
                <td className="fp-nowrap" title={when(c.expires_at)}>{c.expires_at ? ago(c.expires_at) : <span className="muted">never</span>}</td>
                <td>{c.placements}</td>
                <td>{c.sightings > 0 ? <strong style={{ color: 'var(--breached)' }}>{c.sightings}</strong> : <span className="muted">0</span>}
                  {c.last_seen_at && <div className="muted fp-nowrap" style={{ fontSize: 12.5 }}>{ago(c.last_seen_at)}</div>}</td>
                <td>{writer
                  ? <label className="row" style={{ gap: 8 }}><input type="checkbox" className="switch" role="switch" aria-label={`${c.name} enabled`} checked={c.enabled} disabled={act.busy} onChange={() => run(() => api.patch(`/canaries/${c.id}`, { enabled: !c.enabled }))} />{c.enabled ? 'on' : 'off'}</label>
                  : c.enabled ? 'on' : 'off'}</td>
                <td><div className="row" style={{ justifyContent: 'flex-end' }}>
                  {writer && <button className="small" disabled={act.busy} onClick={() => run(() => api.post(`/canaries/${c.id}/rotate`))}>Rotate now</button>}
                  {writer && <button className="small ghost-danger" disabled={act.busy} onClick={() => revokeCanary(c)}>Revoke</button>}
                </div></td>
              </tr>))}
            </tbody>
          </table>
        </div>
      )}

      </>}
      {tab === 'placements' && <>
      {!placements.data ? <Loading error={placements.error} /> : placements.data.length === 0 ? <Empty>Nothing planted yet.</Empty> : (
        <div className="table-wrap fp-scroll">
          <table>
            <thead><tr><th>Canary</th><th>Where</th><th>Cluster</th><th>State</th><th>Version</th><th>Planted</th><th>Verified</th><th>Expires</th><th></th></tr></thead>
            <tbody>{placements.data.map(p => (
              <tr key={p.id}>
                <td className="fp-nowrap"><strong>{p.canary}</strong><div className="muted" style={{ fontSize: 12.5 }}>{p.kind}</div></td>
                <td><span className="tag">{p.store}</span><div className="fp-id muted fp-clip w32" title={p.path}>{p.path}</div></td>
                <td className="fp-nowrap">{p.cluster || '—'}</td>
                <td style={{ minWidth: 160, maxWidth: 280 }}><span className={`badge ${STATE_BADGE[p.state]}`}>{p.state}</span>
                  {p.op && <div className="muted">{p.op} in progress…</div>}
                  {p.error && <div className="fp-2l" style={{ color: 'var(--breached)', fontSize: 13 }} title={p.error}>{p.error}</div>}</td>
                <td>v{p.canary_version}</td>
                <td className="fp-nowrap" title={when(p.planted_at)}>{ago(p.planted_at)}</td>
                <td className="fp-nowrap" title={when(p.last_verified_at)}>{ago(p.last_verified_at)}</td>
                <td className="fp-nowrap" title={when(p.expires_at)}>{p.expires_at ? ago(p.expires_at) : '—'}</td>
                <td><div className="row" style={{ justifyContent: 'flex-end' }}>
                  {can('operator') && <button className="small" disabled={act.busy || !!p.op} onClick={() => run(() => api.post(`/canaries/${p.canary_id}/placements/${p.id}/verify`))}>Verify</button>}
                  {writer && <button className="small ghost-danger" disabled={act.busy || p.state === 'revoking'} onClick={() => revokePlacement(p)}>Revoke</button>}
                </div></td>
              </tr>))}
            </tbody>
          </table>
        </div>
      )}

      </>}
      {tab === 'coverage' && <>
      <p className="muted">Each agent and whether a planted canary sits somewhere it can reach. A gap means a compromised agent could read secrets there without tripping anything.</p>
      {!coverage.data ? <Loading error={coverage.error} /> : coverage.data.agents.length === 0 ? <Empty>No agents discovered or registered yet.</Empty> : (
        <div className="table-wrap fp-scroll">
          <table>
            <thead><tr><th>Agent</th><th>Where it runs</th><th>Canaries in reach</th><th></th></tr></thead>
            <tbody>{coverage.data.agents.map(a => (
              <tr key={`${a.source}:${a.cluster}:${a.namespace}:${a.name}`} style={a.covered ? undefined : { background: 'var(--breached-bg)' }}>
                <td className="fp-nowrap"><strong>{a.name}</strong><div className="muted" style={{ fontSize: 12.5 }}>{a.source} · {a.kind}</div></td>
                <td>{[a.provider, a.cluster, a.namespace].filter(Boolean).join(' / ') || '—'}</td>
                <td>{a.covered
                  ? a.placements.map(id => coverage.data!.placements.find(p => p.id === id)).filter(Boolean).map(p => <span key={p!.id} className="tag">{p!.canary} @ {p!.store}</span>)
                  : <span className="badge error">gap</span>}
                  {!a.covered && a.suggest && <div className="muted">suggested: {a.suggest.store} {a.suggest.path}</div>}</td>
                <td><div className="row" style={{ justifyContent: 'flex-end' }}>
                  {writer && !a.covered && <button className="small" onClick={() => setWizard(a.suggest ?? null)}>Plant here</button>}
                </div></td>
              </tr>))}
            </tbody>
          </table>
        </div>
      )}

      </>}
      {tab === 'sightings' && <>
      {!sightings.data ? <Loading error={sightings.error} /> : sightings.data.length === 0 ? <Empty>Quiet. No canary has been used.</Empty> : (
        <div className="table-wrap fp-scroll">
          <table>
            <thead><tr><th>When</th><th>Canary</th><th>Source</th><th>Context</th><th>Status</th><th></th></tr></thead>
            <tbody>{sightings.data.map(s => (
              <tr key={s.id}>
                <td className="fp-nowrap" title={when(s.at)}>{ago(s.at)}</td>
                <td><strong>{s.canary}</strong> <span className="tag">{s.kind}</span>
                  {s.old_version && <span className="badge medium" title="An older, rotated-out value was used: the leak predates the last rotation">old version</span>}</td>
                <td>{s.source}<div className="muted" style={{ fontSize: 12.5 }}>reported by {s.reporter}</div></td>
                <td className="muted" style={{ maxWidth: 320 }}>{s.context || '—'}</td>
                <td>{s.status === 'open' ? <span className="badge error">open</span> : <><span className="badge online">resolved</span><div className="muted">by {s.resolved_by} {ago(s.resolved_at)}</div></>}</td>
                <td><div className="row" style={{ justifyContent: 'flex-end' }}>
                  {can('operator') && s.status === 'open' && <button className="small" disabled={act.busy} onClick={() => resolve(s)}>Resolve</button>}
                </div></td>
              </tr>))}
            </tbody>
          </table>
        </div>
      )}
      </>}
    </>
  )
}

const STEPS = ['Store', 'Path', 'Canary', 'Rotation', 'Review']

function PlantWizard({ prefill, canaries, onClose }: { prefill: Prefill | null; canaries: LiveCanary[]; onClose: () => void }) {
  const stores = useApi(() => api.get<Store[]>('/canaries/stores'))
  const clusters = useApi(() => api.get<Cluster[]>('/clusters'))
  const kinds = useApi(() => api.get<Kind[]>('/canaries/kinds').catch(e => {
    if (e instanceof ApiError && e.status === 404) return FALLBACK_KINDS // older server without the kinds endpoint
    throw e
  }))
  const [step, setStep] = useState(prefill ? 1 : 0)
  const [store, setStore] = useState(prefill?.store ?? '')
  const [path, setPath] = useState(prefill?.path ?? '')
  const [clusterId, setClusterId] = useState('')
  const [existing, setExisting] = useState('') // canary id, '' = new
  const [name, setName] = useState('')
  const [kind, setKind] = useState('aws_key')
  const [rotate, setRotate] = useState('')
  const [expires, setExpires] = useState('')
  const [result, setResult] = useState<{ created?: LiveCanary; placement: Placement } | null>(null)
  const act = useAction()
  const cluster = clusterId || clusters.data?.[0]?.id || ''
  const help = stores.data?.find(s => s.name === store)?.help
  const ok = [!!store, !!path.trim() && !!cluster, !!existing || !!name.trim(), true, true][step]

  const plant = () => act.run(async () => {
    let id = existing, created: LiveCanary | undefined
    if (!id) {
      created = await api.post<LiveCanary>('/canaries', { name: name.trim(), kind, rotate_every: rotate, expires_at: expires ? new Date(expires).toISOString() : null })
      id = created.id
    }
    const placement = await api.post<Placement>(`/canaries/${id}/placements`, { store, path: path.trim(), cluster_id: cluster })
    setResult({ created, placement })
  })
  const next = (e: FormEvent) => { e.preventDefault(); if (!ok) return; if (step < 4) setStep(step + 1); else plant() }

  if (result) return (
    <Modal title="Canary planted" onClose={onClose}>
      <div className="stack">
        <p className="sub">The runner is planting it at <span className="mono">{result.placement.store}:{result.placement.path}</span>. The placements table shows when it lands.</p>
        {result.created?.value && <Secret label="Canary value." value={result.created.value} />}
        {result.created?.plant && <><h3>Snippet</h3><Secret label="Snippet with the canary in it." value={result.created.plant} /></>}
        {result.placement.beacon_url && <Secret label="Beacon URL: put it where an agent could fetch it." value={result.placement.beacon_url} />}
        <div className="row" style={{ justifyContent: 'flex-end' }}><button className="primary" onClick={onClose}>Done</button></div>
      </div>
    </Modal>
  )

  return (
    <Modal title="Plant a canary" onClose={onClose}>
      <ol className="steps" aria-label="Progress">
        {STEPS.map((l, i) => <li key={l} className={i === step ? 'on' : i < step ? 'done' : ''} aria-current={i === step ? 'step' : undefined}>{l}</li>)}
      </ol>
      <form className="stack" onSubmit={next}>
        <ErrorBox error={act.error} />
        {step === 0 && (!stores.data ? <Loading error={stores.error} /> : (
          <fieldset className="stack" style={{ border: 0, padding: 0, margin: 0, gap: 8 }}>
            <legend style={{ fontWeight: 600, marginBottom: 8 }}>Which secret store?</legend>
            <div className="pick">{stores.data.map(s => (
              <label key={s.name}><input type="radio" name="store" checked={store === s.name} onChange={() => setStore(s.name)} autoFocus={store === s.name || (!store && s === stores.data![0])} />
                <span><strong>{s.name}</strong><small>{s.help}</small></span></label>
            ))}</div>
          </fieldset>
        ))}
        {step === 1 && <>
          <label className="field">Path in {store}<input required autoFocus value={path} onChange={e => setPath(e.target.value)} placeholder="kv/prod/payments" />{help && <span className="help">{help}</span>}</label>
          {(clusters.data?.length ?? 0) > 1 && (
            <label className="field">Runner cluster<select value={cluster} onChange={e => setClusterId(e.target.value)}>
              {clusters.data!.map(c => <option key={c.id} value={c.id}>{c.name}{c.online ? '' : ' (offline)'}</option>)}
            </select><span className="help">The runner in this cluster writes the canary with its own identity.</span></label>
          )}
          {clusters.error && <ErrorBox error={clusters.error} />}
        </>}
        {step === 2 && <>
          <label className="field">Canary<select autoFocus value={existing} onChange={e => setExisting(e.target.value)}>
            <option value="">New canary</option>
            {canaries.map(c => <option key={c.id} value={c.id}>Existing: {c.name} ({c.kind})</option>)}
          </select></label>
          {!existing && <>
            <label className="field">Name<input required maxLength={63} value={name} onChange={e => setName(e.target.value)} placeholder="payments-aws-key" /></label>
            <label className="field">Kind<select value={kind} onChange={e => setKind(e.target.value)}>
              {(kinds.data ?? FALLBACK_KINDS).map(k => <option key={k.kind} value={k.kind}>{k.label}</option>)}
            </select></label>
          </>}
        </>}
        {step === 3 && (existing ? <p className="muted">An existing canary keeps its own rotation and expiry.</p> : <>
          <label className="field">Rotate<select autoFocus value={rotate} onChange={e => setRotate(e.target.value)}>
            {ROTATIONS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
          </select><span className="help">Rotation replaces every planted copy with a new value; a sighting of an old value shows when the leak happened.</span></label>
          <label className="field">Expires (optional)<input type="date" value={expires} onChange={e => setExpires(e.target.value)} /></label>
        </>)}
        {step === 4 && (
          <dl className="stack" style={{ gap: 4, margin: 0 }}>
            <div><dt className="muted">Store</dt><dd>{store}</dd></div>
            <div><dt className="muted">Path</dt><dd className="mono">{path}</dd></div>
            <div><dt className="muted">Cluster</dt><dd>{clusters.data?.find(c => c.id === cluster)?.name ?? '—'}</dd></div>
            <div><dt className="muted">Canary</dt><dd>{existing ? canaries.find(c => c.id === existing)?.name : `${name} (new, ${kind})`}</dd></div>
            {!existing && <div><dt className="muted">Rotation</dt><dd>{rotate ? `every ${rotate}` : 'never'}{expires && `, expires ${expires}`}</dd></div>}
          </dl>
        )}
        <div className="row" style={{ justifyContent: 'flex-end' }}>
          {step > 0 && <button type="button" onClick={() => setStep(step - 1)}>Back</button>}
          <button className="primary" disabled={!ok || act.busy}>{step < 4 ? 'Next' : act.busy ? 'Planting…' : 'Plant'}</button>
        </div>
      </form>
    </Modal>
  )
}
