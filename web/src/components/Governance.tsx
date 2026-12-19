import { useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { api, getMeta, type Connector, type EgressInfo, type Environment, type GovernanceSettings, type Meta, type RetentionSettings } from '../api'
import { useAuth } from '../auth'
import { ErrorBox, useAction, useApi } from '../ui'

const ENVS: Environment[] = ['development', 'staging', 'production']

// GovernanceSection: change management, risk exception limits and policy four-eyes (Settings page).
export function GovernanceSection() {
  const { can } = useAuth()
  const g = useApi(() => api.get<GovernanceSettings>('/governance/settings'))
  const conns = useApi(() => (can('admin') ? api.get<Connector[]>('/connectors') : Promise.resolve([])))
  const [edit, setEdit] = useState<GovernanceSettings | null>(null)
  const act = useAction()
  if (!g.data) return g.error ? <div className="card"><h2>Governance</h2><ErrorBox error={g.error} /></div> : null
  const f = edit ?? g.data
  const set = (p: Partial<GovernanceSettings>) => setEdit({ ...f, ...p })
  const save = async (e: FormEvent) => { e.preventDefault(); if (await act.run(() => api.put('/governance/settings', f))) { setEdit(null); await g.reload() } }
  const validators = conns.data?.filter(c => c.category === 'change') ?? []
  return (
    <form className="card stack" id="governance" onSubmit={save}>
      <h2 style={{ margin: 0 }}>Governance</h2>
      <p className="sub" style={{ margin: 0 }}>Change management for attacks on important environments, limits on risk exceptions, and review of policy changes. Policies themselves live under <Link to="/policies">Policies</Link>.</p>
      <ErrorBox error={act.error ?? conns.error} />
      <fieldset className="card" style={{ padding: 12 }} disabled={!can('admin')}>
        <legend style={{ fontWeight: 500, fontSize: 13 }}>Require a change reference for runs against</legend>
        <div className="row">{ENVS.map(env => (
          <label key={env} className="check"><input type="checkbox" checked={f.require_change_ref_envs.includes(env)}
            onChange={e => set({ require_change_ref_envs: e.target.checked ? [...f.require_change_ref_envs, env] : f.require_change_ref_envs.filter(x => x !== env) })} />{env}</label>
        ))}</div>
        <label className="field" style={{ marginTop: 8 }}>Validate change references with
          <select value={f.change_validator_connector_id} onChange={e => set({ change_validator_connector_id: e.target.value })}>
            <option value="">No validation (any non-empty reference)</option>
            {validators.map(c => <option key={c.id} value={c.id}>{c.name} ({c.kind === 'servicenow' ? 'ServiceNow' : 'webhook'})</option>)}
          </select>
          <span className="help">Add a ServiceNow or change-webhook connector under Connectors → Change management. ServiceNow changes must be in Scheduled or Implement, with now inside the planned window.</span>
        </label>
      </fieldset>
      <div className="row" style={{ alignItems: 'flex-end' }}>
        <label className="field">Longest risk exception (days)<input type="number" min={1} max={365} disabled={!can('admin')} value={f.exception_max_days} onChange={e => set({ exception_max_days: Number(e.target.value) })} /></label>
        <label className="field">Minimum justification (characters)<input type="number" min={10} max={2000} disabled={!can('admin')} value={f.exception_min_justification} onChange={e => set({ exception_min_justification: Number(e.target.value) })} /></label>
      </div>
      <label className="check"><input type="checkbox" disabled={!can('admin')} checked={f.policy_four_eyes} onChange={e => set({ policy_four_eyes: e.target.checked })} />
        Policy four-eyes: a new policy version applies only after a second admin approves it</label>
      {can('admin') && <div className="row"><button className="primary" disabled={act.busy || !edit}>Save governance settings</button>{edit && <button type="button" onClick={() => setEdit(null)}>Discard</button>}</div>}
    </form>
  )
}

// RetentionSection: how long transcripts, evidence and timelines are kept, and PII redaction of stored transcripts.
export function RetentionSection() {
  const { can } = useAuth()
  const r = useApi(() => api.get<RetentionSettings>('/retention/settings'))
  const [edit, setEdit] = useState<RetentionSettings | null>(null)
  const act = useAction()
  if (!r.data) return r.error ? <div className="card"><h2>Retention</h2><ErrorBox error={r.error} /></div> : null
  const f = edit ?? r.data
  const set = (p: Partial<RetentionSettings>) => setEdit({ ...f, ...p })
  const save = async (e: FormEvent) => {
    e.preventDefault()
    const { note: _note, ...body } = f // eslint-disable-line @typescript-eslint/no-unused-vars
    if (await act.run(() => api.put('/retention/settings', body))) { setEdit(null); await r.reload() }
  }
  const days = (k: 'transcripts_days' | 'evidence_days' | 'timeline_days', label: string) => (
    <label className="field">{label}<input type="number" min={0} max={36500} disabled={!can('admin')} value={f[k]} onChange={e => set({ [k]: Number(e.target.value) })} /></label>
  )
  return (
    <form className="card stack" id="retention" onSubmit={save}>
      <h2 style={{ margin: 0 }}>Retention and privacy</h2>
      <p className="sub" style={{ margin: 0 }}>Finished runs older than a window lose that part of their record; 0 keeps it forever. Runs and findings under legal hold are never purged, and the audit log is never purged.</p>
      <ErrorBox error={act.error} />
      <div className="row" style={{ alignItems: 'flex-end' }}>
        {days('transcripts_days', 'Transcripts (days)')}{days('timeline_days', 'Timelines (days)')}{days('evidence_days', 'Evidence and attestations (days)')}
      </div>
      <label className="check"><input type="checkbox" disabled={!can('admin')} checked={f.redact_pii} onChange={e => set({ redact_pii: e.target.checked })} />
        Redact personal data (emails, phone numbers, card numbers, SSN, Aadhaar, PAN) in stored transcripts</label>
      {r.data.note && <p className="muted" style={{ margin: 0 }}>{r.data.note}</p>}
      {can('admin') && <div className="row"><button className="primary" disabled={act.busy || !edit}>Save retention</button>{edit && <button type="button" onClick={() => setEdit(null)}>Discard</button>}</div>}
    </form>
  )
}

// EgressSection shows how the control plane reaches the outside (proxy, SSRF guard) and whether it runs in FIPS mode.
export function EgressSection() {
  const e = useApi(() => api.get<EgressInfo>('/system/egress'))
  const meta = useApi<Meta>(getMeta)
  return (
    <div className="card" id="egress">
      <div className="spread"><h2 style={{ margin: 0 }}>Control-plane egress</h2>
        {meta.data && <span className={`badge ${meta.data.fips ? 'HELD' : ''}`} title="FIPS 140-3 mode: the Go Cryptographic Module, approved algorithms only">{meta.data.fips ? 'FIPS 140-3 mode' : 'FIPS mode off'}</span>}</div>
      <p className="sub">How webhooks, connectors and threat-intel feeds leave the control plane. Set in the server configuration (workers.egress_proxy, no_proxy, ca_bundle); read only here.</p>
      <ErrorBox error={e.error} />
      {e.data && (
        <dl className="kv">
          <dt>Proxy</dt><dd className="mono">{e.data.proxy || <span className="muted">none, direct connections</span>}{e.data.proxy_auth && <span className="badge" style={{ marginLeft: 6 }}>authenticated</span>}</dd>
          <dt>No proxy</dt><dd>{e.data.no_proxy.length ? e.data.no_proxy.map(h => <span key={h} className="tag">{h}</span>) : <span className="muted">—</span>}</dd>
          <dt>Custom CA bundle</dt><dd>{e.data.ca_bundle ? 'loaded' : 'no (system roots)'}</dd>
          <dt>Private destinations</dt><dd>{e.data.allow_private_webhooks ? 'allowed' : e.data.allowed_private_cidrs.length ? e.data.allowed_private_cidrs.map(c => <span key={c} className="tag">{c}</span>) : 'refused'}
            <div className="muted">Cloud metadata and link-local addresses are always refused; through a proxy the destination is resolved and checked before the request is sent.</div></dd>
        </dl>
      )}
    </div>
  )
}
