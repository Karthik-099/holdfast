// Settings sections for identity and access: SSO group mapping, SCIM, CI federation, service accounts, scoped tokens and MFA.
import { useEffect, useState, type FormEvent } from 'react'
import { api, type IdentityConfig, type IdentityPreview, type MFAStatus, type NewToken, type Role, type ScopedToken, type ServiceAccount, type Team, type TotpEnrolment } from '../api'
import { RecoveryCodes, TotpSecret } from '../components/MFA'
import { ErrorBox, Secret, ago, useAction, useApi, useDebounced } from '../ui'

// shortcut: mirrors config.TokenScopes; GET /identity has the server's list but is admin-only.
export const TOKEN_SCOPES = ['read', 'gate:read', 'runs:create', 'runs:read', 'findings:read', 'sightings:write', 'canaries:generate', 'halts:create', 'vulns:read', 'eval:run', 'eval:import', 'scim']
const scopeHelp: Record<string, string> = {
  read: 'read everything the role can see', 'gate:read': 'ask may this agent ship (CI gate)', 'runs:create': 'request attack runs', 'runs:read': 'read runs and evidence',
  'findings:read': 'read findings', 'sightings:write': 'report canary sightings', 'canaries:generate': 'generate canaries', 'halts:create': 'pull the kill switch',
  'vulns:read': 'read CVE matches', 'eval:run': 'queue eval runs', 'eval:import': 'upload eval runs from CI', scim: 'SCIM provisioning only',
}

export interface TokenOpts { scopes: string[]; team_id: string; ip_allow: string }
export const blankOpts: TokenOpts = { scopes: [], team_id: '', ip_allow: '' }
// tokenBody turns the form into the API's optional fields; empty fields are left out so the token stays unrestricted there.
export const tokenBody = (o: TokenOpts) => ({
  ...(o.scopes.length ? { scopes: o.scopes } : {}), ...(o.team_id ? { team_id: o.team_id } : {}),
  ...(o.ip_allow.trim() ? { ip_allow: o.ip_allow.split(/[\s,]+/).filter(Boolean) } : {}),
})

// TokenOptions: scopes, team binding and an IP allow-list, shared by personal and service-account tokens.
export function TokenOptions({ value, onChange, scopes = TOKEN_SCOPES, requireScope }: { value: TokenOpts; onChange: (o: TokenOpts) => void; scopes?: string[]; requireScope?: boolean }) {
  const teams = useApi(() => api.get<Team[]>('/teams'))
  const toggle = (s: string) => onChange({ ...value, scopes: value.scopes.includes(s) ? value.scopes.filter(x => x !== s) : [...value.scopes, s] })
  return (
    <div className="stack" style={{ gap: 10, flexBasis: '100%' }}>
      <fieldset style={{ border: 0, padding: 0, margin: 0 }}>
        <legend className="muted" style={{ fontSize: 13 }}>Scopes {requireScope ? '(at least one)' : '(none ticked: everything your role allows)'}</legend>
        <div className="row" style={{ flexWrap: 'wrap', gap: '6px 16px' }}>
          {scopes.map(s => <label key={s} className="check" title={scopeHelp[s]}><input type="checkbox" checked={value.scopes.includes(s)} onChange={() => toggle(s)} /><span className="mono">{s}</span></label>)}
        </div>
      </fieldset>
      <div className="row" style={{ alignItems: 'flex-end' }}>
        <label className="field" style={{ flex: 1 }}>Team
          <select value={value.team_id} onChange={e => onChange({ ...value, team_id: e.target.value })}>
            <option value="">Not bound to a team</option>
            {teams.data?.map(t => <option key={t.id} value={t.id}>{t.name}</option>)}
          </select>
        </label>
        <label className="field" style={{ flex: 2 }}>Allowed source IPs (CIDR, comma separated)
          <input value={value.ip_allow} onChange={e => onChange({ ...value, ip_allow: e.target.value })} placeholder="203.0.113.0/24, 2001:db8::/32 (empty: any)" /></label>
      </div>
    </div>
  )
}

const roleOptions: Role[] = ['admin', 'approver', 'operator', 'viewer', 'auditor']

export function IdentitySection() {
  const id = useApi(() => api.get<IdentityConfig>('/identity'))
  const act = useAction()
  const [groups, setGroups] = useState('')
  const [preview, setPreview] = useState<IdentityPreview | null>(null)
  const [scim, setScim] = useState<string | null>(null)
  const typed = useDebounced(groups, 350)
  useEffect(() => {
    const list = typed.split(/[\n,]+/).map(s => s.trim()).filter(Boolean)
    if (!list.length) { setPreview(null); return }
    api.post<IdentityPreview>('/identity/preview', { groups: list }).then(setPreview).catch(() => setPreview(null))
  }, [typed])
  if (id.error) return <div className="card"><h2>Identity</h2><ErrorBox error={id.error} /></div>
  const c = id.data
  if (!c) return null
  const setMFA = (v: boolean) => act.run(async () => { await api.put('/identity/settings', { require_mfa_local: v }); await id.reload() })
  const scimToken = () => act.run(async () => {
    const sas = await api.get<ServiceAccount[]>('/service-accounts')
    const sa = sas.find(s => s.name === 'scim') ?? { id: (await api.post<{ id: string }>('/service-accounts', { name: 'scim', role: 'viewer', description: 'SCIM provisioning from the identity provider' })).id }
    const t = await api.post<NewToken>(`/service-accounts/${sa.id}/tokens`, { name: 'scim-' + new Date().toISOString().slice(0, 10), days: 365, scopes: ['scim'] })
    setScim(t.token)
  })
  const mapRows = [...new Set([...Object.keys(c.role_map), ...Object.keys(c.team_map)])].sort()
  return (
    <div className="card" id="identity">
      <h2>Identity</h2>
      <p className="sub" style={{ marginTop: -6, marginBottom: 12 }}>Single sign-on group mapping, user provisioning (SCIM) and CI federation. Mappings come from the <span className="mono">identity</span> section of the server config; changes there apply on each user's next sign-in.</p>
      <ErrorBox error={act.error} />
      <dl className="kv">
        <dt>Single sign-on</dt><dd>{c.oidc_enabled ? <>On · groups claim <span className="mono">{c.groups_claim || 'groups'}</span> · default role <b>{c.default_role}</b></> : 'Off (password sign-in only)'}</dd>
        <dt>Required groups</dt><dd>{c.required_groups.length ? c.required_groups.map(g => <span key={g} className="badge mono" style={{ marginRight: 4 }}>{g}</span>) : <span className="muted">none: any IdP user may sign in</span>}</dd>
      </dl>

      <h3 style={{ marginTop: 18 }}>Group mapping</h3>
      {mapRows.length ? (
        <div className="table-wrap"><table>
          <thead><tr><th>IdP group</th><th>Org role</th><th>Team : role</th></tr></thead>
          <tbody>{mapRows.map(g => <tr key={g}><td className="mono">{g}</td><td>{c.role_map[g] ?? <span className="muted">—</span>}</td><td className="mono">{c.team_map[g] ?? <span className="muted">—</span>}</td></tr>)}</tbody>
        </table></div>
      ) : <p className="muted">No group mapping configured: SSO users get the default role and manual team memberships.</p>}
      <div className="row" style={{ alignItems: 'flex-start', marginTop: 12 }}>
        <label className="field" style={{ flex: 1 }}>Preview: a user's groups (one per line or comma separated)
          <textarea rows={3} value={groups} onChange={e => setGroups(e.target.value)} placeholder={'sec-engineering\nai-platform'} /></label>
        <div className="card" style={{ flex: 1, margin: 0 }} aria-live="polite">
          {!preview ? <p className="muted" style={{ margin: 0 }}>Type groups to see the role and teams that user would get.</p> : !preview.allowed
            ? <p style={{ margin: 0, color: 'var(--breached)' }}>Sign-in refused: none of the required groups.</p>
            : <dl className="kv" style={{ margin: 0 }}>
              <dt>Org role</dt><dd><b>{preview.role}</b> <span className="muted">{preview.role_managed ? '(from group mapping)' : '(default role)'}</span></dd>
              <dt>Teams</dt><dd>{Object.keys(preview.teams).length ? Object.entries(preview.teams).map(([t, r]) => <div key={t}>{t}: <b>{r}</b></div>) : <span className="muted">none</span>}</dd>
            </dl>}
        </div>
      </div>

      <h3 style={{ marginTop: 18 }}>Two-step verification</h3>
      <label className="check">
        <input type="checkbox" className="switch" role="switch" checked={c.require_mfa_local} disabled={act.busy || (!c.mfa_available && !c.require_mfa_local)} onChange={() => setMFA(!c.require_mfa_local)} />
        Require an authenticator app or security key for password sign-in (SSO users rely on the identity provider's MFA)
      </label>
      {!c.mfa_available && <p className="hint">Needs <span className="mono">secrets.encryption_key</span> in the server config: TOTP secrets are stored encrypted.</p>}

      <h3 style={{ marginTop: 18 }}>SCIM provisioning</h3>
      <p className="muted" style={{ marginTop: 0 }}>Point your identity provider (Okta, Entra ID, OneLogin…) at this base URL with a bearer token. Deprovisioned users are disabled and their sessions and tokens end.</p>
      <dl className="kv"><dt>Base URL</dt><dd className="mono">{c.scim_base_url}</dd></dl>
      {scim ? <div style={{ marginTop: 10 }}><Secret label="SCIM bearer token (service account scim, scope scim)." value={scim} /></div>
        : <button style={{ marginTop: 10 }} disabled={act.busy} onClick={scimToken}>Create SCIM token</button>}

      <h3 style={{ marginTop: 18 }}>CI federation</h3>
      <p className="muted" style={{ marginTop: 0 }}>CI jobs swap their OIDC ID token for a short-lived Holdfast token: no stored secret. Run <span className="mono">holdfast login --ci</span> in the job, or POST to <span className="mono">{c.token_exchange_url}</span>.</p>
      {c.ci_trust.length ? (
        <div className="table-wrap"><table>
          <thead><tr><th>Rule</th><th>Issuer</th><th>Claims</th><th>Service account</th><th>Scopes</th><th>Team</th></tr></thead>
          <tbody>{c.ci_trust.map(t => (
            <tr key={t.name}><td>{t.name}</td><td className="mono" style={{ wordBreak: 'break-all' }}>{t.issuer}<div className="hint">aud {t.audience}</div></td>
              <td className="mono" style={{ fontSize: 12 }}>{Object.entries(t.claims ?? {}).map(([k, v]) => <div key={k}>{k}={v}</div>)}</td>
              <td>{t.service_account}</td><td className="mono" style={{ fontSize: 12 }}>{(t.scopes ?? []).join(' ')}</td><td>{t.team || '—'}</td></tr>
          ))}</tbody>
        </table></div>
      ) : <p className="muted">No CI trust rules. Add them under <span className="mono">identity.ci_trust</span> in the server config.</p>}
    </div>
  )
}

export function ServiceAccountsSection() {
  const list = useApi(() => api.get<ServiceAccount[]>('/service-accounts'))
  const [f, setF] = useState({ name: '', role: 'operator' as Role, description: '' })
  const [open, setOpen] = useState<string | null>(null)
  const act = useAction()
  const add = async (e: FormEvent) => {
    e.preventDefault()
    const res = await act.run(() => api.post<{ id: string }>('/service-accounts', f))
    if (res) { setF({ name: '', role: 'operator', description: '' }); setOpen(res.id); list.reload() }
  }
  const remove = (s: ServiceAccount) => confirm(`Delete service account ${s.name}? Its tokens stop working at once.`) &&
    act.run(async () => { await api.del(`/service-accounts/${s.id}`); if (open === s.id) setOpen(null); await list.reload() })
  return (
    <div className="card" id="service-accounts">
      <h2>Service accounts</h2>
      <p className="sub" style={{ marginTop: -6, marginBottom: 12 }}>Non-human identities for pipelines and integrations. Give each the narrowest role, scopes and team its job needs; tokens can also be limited to source IPs. Service accounts cannot be admins.</p>
      <ErrorBox error={act.error ?? list.error} />
      {list.data?.length ? (
        <div className="table-wrap"><table>
          <thead><tr><th>Name</th><th>Role</th><th>Active tokens</th><th>Last used</th><th></th></tr></thead>
          <tbody>{list.data.map(s => (
            <tr key={s.id}><td><span className="mono">{s.name}</span>{s.description && s.description !== s.name && <div className="hint">{s.description}</div>}{s.disabled && <span className="muted"> (disabled)</span>}</td>
              <td>{s.role}</td><td>{s.tokens}</td><td>{ago(s.last_used_at)}</td>
              <td style={{ whiteSpace: 'nowrap' }}><button className="small" onClick={() => setOpen(open === s.id ? null : s.id)} aria-expanded={open === s.id}>{open === s.id ? 'Close' : 'Tokens'}</button>{' '}
                <button className="small ghost-danger" disabled={act.busy} onClick={() => remove(s)}>Delete</button></td></tr>
          ))}</tbody>
        </table></div>
      ) : <p className="muted">No service accounts.</p>}
      {open && list.data?.find(s => s.id === open) && <SATokens sa={list.data.find(s => s.id === open)!} onChange={list.reload} />}
      <form className="row" style={{ marginTop: 14, alignItems: 'flex-end' }} onSubmit={add}>
        <label className="field" style={{ flex: 1 }}>Name<input required pattern="[a-z0-9][a-z0-9\-]{0,62}" title="lowercase letters, digits and -" value={f.name} onChange={e => setF({ ...f, name: e.target.value })} placeholder="ci-gate" /></label>
        <label className="field">Role<select value={f.role} onChange={e => setF({ ...f, role: e.target.value as Role })}>{roleOptions.filter(r => r !== 'admin').map(r => <option key={r}>{r}</option>)}</select></label>
        <label className="field" style={{ flex: 2 }}>Description<input maxLength={200} value={f.description} onChange={e => setF({ ...f, description: e.target.value })} placeholder="GitHub Actions release gate" /></label>
        <button className="primary" disabled={act.busy}>Create service account</button>
      </form>
    </div>
  )
}

function SATokens({ sa, onChange }: { sa: ServiceAccount; onChange: () => void }) {
  const tokens = useApi(() => api.get<ScopedToken[]>(`/service-accounts/${sa.id}/tokens`), [sa.id])
  const teams = useApi(() => api.get<Team[]>('/teams'))
  const [name, setName] = useState('')
  const [life, setLife] = useState({ n: 30, unit: 'days' as 'days' | 'hours' })
  const [opts, setOpts] = useState<TokenOpts>({ ...blankOpts, scopes: ['gate:read'] })
  const [fresh, setFresh] = useState<NewToken | null>(null)
  const act = useAction()
  const add = async (e: FormEvent) => {
    e.preventDefault()
    const res = await act.run(() => api.post<NewToken>(`/service-accounts/${sa.id}/tokens`, { name, [life.unit]: life.n, ...tokenBody(opts) }))
    if (res) { setFresh(res); setName(''); await tokens.reload(); onChange() }
  }
  const revoke = (t: ScopedToken) => act.run(async () => { await api.del(`/service-accounts/${sa.id}/tokens/${t.id}`); await tokens.reload(); onChange() })
  const teamName = (id: string | null) => id ? teams.data?.find(t => t.id === id)?.name ?? id.slice(0, 8) : '—'
  return (
    <section className="card" style={{ marginTop: 12 }}>
      <h3 style={{ marginTop: 0 }}>Tokens of <span className="mono">{sa.name}</span></h3>
      <ErrorBox error={act.error ?? tokens.error} />
      {fresh && <div style={{ marginBottom: 12 }}><Secret label={`New token for ${sa.name} (scopes: ${fresh.scopes?.join(', ')}; expires ${ago(fresh.expires_at)}).`} value={fresh.token} /></div>}
      {tokens.data?.length ? (
        <table>
          <thead><tr><th>Name</th><th>Scopes</th><th>Team</th><th>IPs</th><th>Expires</th><th>Last used</th><th></th></tr></thead>
          <tbody>{tokens.data.map(t => (
            <tr key={t.id}><td>{t.name}</td><td className="mono" style={{ fontSize: 12 }}>{t.scopes.join(' ')}</td><td>{teamName(t.team_id)}</td>
              <td className="mono" style={{ fontSize: 12 }}>{t.ip_allow?.length ? t.ip_allow.join(' ') : 'any'}</td><td>{ago(t.expires_at)}</td><td>{ago(t.last_used_at)}</td>
              <td><button className="small ghost-danger" disabled={act.busy} onClick={() => revoke(t)}>Revoke</button></td></tr>
          ))}</tbody>
        </table>
      ) : <p className="muted">No active tokens.</p>}
      <form className="row" style={{ marginTop: 12, alignItems: 'flex-end', flexWrap: 'wrap' }} onSubmit={add}>
        <label className="field" style={{ flex: 2 }}>Token name<input required maxLength={100} value={name} onChange={e => setName(e.target.value)} placeholder="release-pipeline" /></label>
        <label className="field" style={{ width: 90 }}>Valid for<input type="number" min={1} max={life.unit === 'days' ? 365 : 8760} value={life.n} onChange={e => setLife({ ...life, n: Number(e.target.value) })} /></label>
        <label className="field"><span className="sr-only">Unit</span><select value={life.unit} onChange={e => setLife({ ...life, unit: e.target.value as 'days' | 'hours' })} aria-label="Lifetime unit"><option>days</option><option>hours</option></select></label>
        <TokenOptions value={opts} onChange={setOpts} requireScope />
        <button className="primary" disabled={act.busy || !opts.scopes.length}>Create token</button>
      </form>
    </section>
  )
}

// MFASection: the signed-in user's own authenticator app (enrol, recovery codes, turn off).
export function MFASection() {
  const st = useApi(() => api.get<MFAStatus>('/mfa'))
  const [setup, setSetup] = useState<TotpEnrolment | null>(null)
  const [codes, setCodes] = useState<string[] | null>(null)
  const [code, setCode] = useState('')
  const [disabling, setDisabling] = useState(false)
  const act = useAction()
  const s = st.data
  const start = async () => { const e = await act.run(() => api.post<TotpEnrolment>('/mfa/totp')); if (e) { setSetup(e); setCode('') } }
  const activate = async (e: FormEvent) => {
    e.preventDefault()
    const res = await act.run(() => api.post<{ recovery_codes: string[] }>('/mfa/totp/activate', { code: code.replace(/\s/g, '') }))
    if (res) { setSetup(null); setCodes(res.recovery_codes); setCode(''); st.reload() }
  }
  const disable = async (e: FormEvent) => {
    e.preventDefault()
    const v = code.trim()
    const body = /^[0-9 ]{6,7}$/.test(v) ? { code: v.replace(/\s/g, '') } : { password: v }
    if (await act.run(() => api.post('/mfa/totp/disable', body))) { setDisabling(false); setCode(''); st.reload() }
  }
  return (
    <div className="card" id="mfa">
      <h2>Two-step verification</h2>
      <p className="sub" style={{ marginTop: -6, marginBottom: 12 }}>Protects your password sign-in with a code from an authenticator app. Security keys registered for the kill switch also count as a second factor.</p>
      <ErrorBox error={act.error ?? st.error} />
      {codes ? <RecoveryCodes codes={codes} onDone={() => setCodes(null)} /> : !s ? null : !s.available ? (
        <p className="muted">Not available on this server (needs <span className="mono">secrets.encryption_key</span>).</p>
      ) : setup ? (
        <form className="stack" onSubmit={activate}>
          <TotpSecret e={setup} />
          <div className="row" style={{ alignItems: 'flex-end' }}>
            <label className="field">Code from the app<input autoFocus inputMode="numeric" autoComplete="one-time-code" pattern="[0-9 ]{6,7}" maxLength={7} required value={code} onChange={e => setCode(e.target.value)} placeholder="123 456" /></label>
            <button className="primary" disabled={act.busy}>Turn on</button>
            <button type="button" onClick={() => setSetup(null)}>Cancel</button>
          </div>
        </form>
      ) : s.totp_enabled ? (
        <div className="stack" style={{ gap: 10 }}>
          <p style={{ margin: 0 }}><span className="badge HELD">On</span> Authenticator app · {s.recovery_codes_left} recovery code{s.recovery_codes_left === 1 ? '' : 's'} left{s.security_keys > 0 && <> · {s.security_keys} security key{s.security_keys === 1 ? '' : 's'}</>}</p>
          {s.recovery_codes_left < 3 && <div className="alert warn">Few recovery codes left. Turn two-step verification off and on again to get a fresh set.</div>}
          {disabling ? (
            <form className="row" style={{ alignItems: 'flex-end' }} onSubmit={disable}>
              <label className="field" style={{ flex: 1 }}>A current code, or your password<input autoFocus type="password" autoComplete="one-time-code" required value={code} onChange={e => setCode(e.target.value)} /></label>
              <button className="danger" disabled={act.busy}>Turn off</button>
              <button type="button" onClick={() => { setDisabling(false); setCode('') }}>Cancel</button>
            </form>
          ) : <div>{s.required ? <span className="muted">Your organisation requires two-step verification.</span> : <button className="small ghost-danger" onClick={() => setDisabling(true)}>Turn off</button>}</div>}
        </div>
      ) : (
        <div className="row"><span className="badge">Off</span>{s.required && <span className="warn-text">Your organisation requires it.</span>}<button className="primary" disabled={act.busy} onClick={start}>Set up authenticator app</button></div>
      )}
    </div>
  )
}
