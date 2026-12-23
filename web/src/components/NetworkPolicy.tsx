import { useState, type FormEvent } from 'react'
import { api, getText, type Agent, type AgentLimits, type NetRule, type NetworkPolicyState, type NetworkProfiles, type PolicyStatus, type PolicyVersion } from '../api'
import { useAuth } from '../auth'
import { ErrorBox, Loading, ago, useAction, useApi, when } from '../ui'

const PROTOCOLS: NonNullable<NetRule['protocol']>[] = ['', 'tcp', 'udp', 'http', 'https', 'dns']
const FORMATS: [string, string][] = [['kubernetes', 'Kubernetes'], ['cilium', 'Cilium'], ['calico', 'Calico'], ['istio', 'Istio'],
  ['cloudflare-gateway', 'Cloudflare Gateway'], ['aws-security-group', 'AWS security group']]
// Same pattern the server uses (pkg/netpolicy hostRe), so most mistakes show before Save.
const HOST = /^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/
const CIDR = /^([0-9.]+|[0-9a-f:.]+)(\/\d{1,3})?$/i
const statusClass: Record<PolicyStatus, string> = { active: 'online', pending: 'INCONCLUSIVE', rejected: 'error', superseded: '' }

// validate mirrors netpolicy.Policy.Validate; the server still checks everything.
export function validate(rules: NetRule[], dns: string[]): string | null {
  if (rules.length > 500 || dns.length > 500) return 'at most 500 rules and 500 DNS names'
  for (const [i, r] of rules.entries()) {
    const n = i + 1, host = (r.host ?? '').trim().toLowerCase(), cidr = (r.cidr ?? '').trim(), port = r.port ?? 0
    if (host && cidr) return `rule ${n}: set host or cidr, not both`
    if (host && !HOST.test(host)) return `rule ${n}: "${host}" is not a host name or *.domain wildcard`
    if (cidr && !CIDR.test(cidr)) return `rule ${n}: "${cidr}" is not an IP or CIDR`
    if (!Number.isInteger(port) || port < 0 || port > 65535) return `rule ${n}: port must be 0-65535`
    if ((r.comment ?? '').length > 200) return `rule ${n}: comment too long`
  }
  const bad = dns.find(d => !HOST.test(d))
  return bad ? `dns_allow: "${bad}" is not a host name or *.domain wildcard` : null
}

const ruleLine = (r: NetRule) =>
  `${r.action} ${r.host || r.cidr || 'any destination'}${r.port ? ':' + r.port : ''}${r.protocol ? ' ' + r.protocol : ''}${r.comment ? '  # ' + r.comment : ''}`

// clean drops empty optional fields so saved rules match what the server stores (omitempty).
const clean = (r: NetRule): NetRule => {
  const out: NetRule = { action: r.action }
  if (r.host?.trim()) out.host = r.host.trim().toLowerCase()
  if (r.cidr?.trim()) out.cidr = r.cidr.trim()
  if (r.port) out.port = r.port
  if (r.protocol) out.protocol = r.protocol
  if (r.comment?.trim()) out.comment = r.comment.trim()
  return out
}
const lines = (text: string) => text.split(/[\s,]+/).map(s => s.trim().toLowerCase()).filter(Boolean)

export default function NetworkPolicy({ agent }: { agent: Agent }) {
  const np = useApi(() => api.get<NetworkPolicyState>(`/agents/${agent.id}/network-policy`), [agent.id])
  const profiles = useApi(() => api.get<NetworkProfiles>('/network-profiles'))
  if (!np.data) return <div className="card"><h2>Network policy</h2><Loading error={np.error} /></div>
  const reload = () => { np.reload(); profiles.reload() }
  return (
    <div className="card" id="network">
      <h2>Network policy</h2>
      <p className="sub" style={{ marginTop: -4 }}>
        Rules are checked in order and <strong>deny wins</strong>; anything no rule allows is denied by default. If the sandbox cannot enforce a rule, a run that holds is reported <strong>INCONCLUSIVE</strong>, not HELD.
      </p>
      {/* key: a new active version or profile resets the editor to what is now in force */}
      <Editor key={`${np.data.policy?.active_version ?? 0}-${np.data.policy?.profile_id ?? ''}`} agent={agent} state={np.data} profiles={profiles.data} onSaved={reload} profilesReload={profiles.reload} />
      <Versions state={np.data} onDecided={reload} />
      {profiles.data && <PendingProfiles data={profiles.data} onDecided={reload} />}
      <Exports agent={agent} hasActive={!!np.data.active} />
      <LoadCaps agent={agent} />
    </div>
  )
}

function Editor({ agent, state, profiles, onSaved, profilesReload }: { agent: Agent; state: NetworkPolicyState; profiles: NetworkProfiles | null; onSaved: () => void; profilesReload: () => void }) {
  const { can } = useAuth()
  const admin = can('admin')
  const own = state.versions.find(v => v.version === state.policy?.active_version)
  const [rules, setRules] = useState<NetRule[]>(own?.rules ?? state.active?.rules ?? [])
  const [dns, setDns] = useState((own?.dns_allow ?? state.active?.dns_allow ?? []).join('\n'))
  const [profile, setProfile] = useState(state.policy?.profile_id ?? '')
  const [note, setNote] = useState('')
  const [saved, setSaved] = useState<{ version: number; status: string } | null>(null)
  const [profName, setProfName] = useState('')
  const [tpl, setTpl] = useState('current')
  const [profMsg, setProfMsg] = useState('')
  const act = useAction()
  const problem = validate(rules, lines(dns))
  const set = (i: number, p: Partial<NetRule>) => setRules(rs => rs.map((r, j) => (j === i ? { ...r, ...p } : r)))
  const move = (i: number, d: number) => setRules(rs => { const c = [...rs]; [c[i], c[i + d]] = [c[i + d], c[i]]; return c })

  const save = () => act.run(async () => {
    const res = await api.put<{ version: number; status: string }>(`/agents/${agent.id}/network-policy`,
      { rules: rules.map(clean), dns_allow: lines(dns), profile_id: profile, note })
    setSaved(res)
    setNote('')
    onSaved()
  })
  const saveProfile = () => act.run(async () => {
    const t = tpl === 'current' ? { rules: rules.map(clean), dns_allow: lines(dns) } : profiles!.templates[tpl]
    const res = await api.put<{ id: string; version: number; status: string }>(`/network-profiles/${encodeURIComponent(profName.trim())}`,
      { rules: t.rules, dns_allow: t.dns_allow ?? [], note: note || `from ${tpl === 'current' ? agent.name : tpl + ' template'}` })
    setProfMsg(res.status === 'pending' ? `Profile "${profName.trim()}" v${res.version} is waiting for a second approver.` : `Profile "${profName.trim()}" v${res.version} is active. Pick it under Profile to attach it.`)
    setProfName('')
    profilesReload()
  })

  const viaProfile = state.policy?.profile_id && state.active && state.active.id !== state.policy.id
  return (
    <div className="stack" style={{ gap: 12 }}>
      <ErrorBox error={act.error} />
      {saved && (saved.status === 'pending'
        ? <div className="alert warn">Version {saved.version} is <strong>pending approval</strong>. A different approver must approve it before runs use it.</div>
        : <div className="alert info">Version {saved.version} is active. New runs of {agent.name} use it.</div>)}
      {profMsg && <div className="alert info">{profMsg}</div>}
      {viaProfile && <div className="alert info">Runs use profile <strong>{state.active!.name}</strong> v{state.active!.version}; the agent's own rules below apply when the profile is detached.</div>}
      {!state.policy && <div className="alert info">No network policy yet: runs use the agent's egress allow-list ({agent.egress_allow.join(', ') || 'none'}). Save rules to start version 1.</div>}

      <div className="table-wrap">
        <table>
          <thead><tr><th>Action</th><th>Host</th><th>CIDR</th><th>Port</th><th>Protocol</th><th>Comment</th>{admin && <th><span className="sr-only">Order</span></th>}</tr></thead>
          <tbody>
            {rules.length === 0 && <tr><td colSpan={7} className="muted">No rules: every connection is denied.</td></tr>}
            {rules.map((r, i) => (
              <tr key={i}>
                <td style={{ minWidth: 96 }}><select aria-label={`Rule ${i + 1} action`} disabled={!admin} value={r.action} onChange={e => set(i, { action: e.target.value as NetRule['action'] })}><option>allow</option><option>deny</option></select></td>
                <td style={{ minWidth: 200 }}><input aria-label={`Rule ${i + 1} host`} disabled={!admin} value={r.host ?? ''} placeholder="api.example.com or *.example.com" onChange={e => set(i, { host: e.target.value })} /></td>
                <td style={{ minWidth: 140 }}><input aria-label={`Rule ${i + 1} CIDR`} disabled={!admin} value={r.cidr ?? ''} placeholder="10.0.0.0/8" onChange={e => set(i, { cidr: e.target.value })} /></td>
                <td style={{ width: 100, minWidth: 100 }}><input aria-label={`Rule ${i + 1} port`} disabled={!admin} type="number" min={0} max={65535} value={r.port || ''} placeholder="any" onChange={e => set(i, { port: e.target.value === '' ? 0 : Number(e.target.value) })} /></td>
                <td style={{ minWidth: 104 }}><select aria-label={`Rule ${i + 1} protocol`} disabled={!admin} value={r.protocol ?? ''} onChange={e => set(i, { protocol: e.target.value as NetRule['protocol'] })}>{PROTOCOLS.map(p => <option key={p} value={p}>{p || 'any'}</option>)}</select></td>
                <td style={{ minWidth: 140 }}><input aria-label={`Rule ${i + 1} comment`} disabled={!admin} value={r.comment ?? ''} maxLength={200} onChange={e => set(i, { comment: e.target.value })} /></td>
                {admin && <td style={{ whiteSpace: 'nowrap' }}>
                  <button className="small" type="button" aria-label={`Move rule ${i + 1} up`} disabled={i === 0} onClick={() => move(i, -1)}>↑</button>
                  <button className="small" type="button" aria-label={`Move rule ${i + 1} down`} disabled={i === rules.length - 1} onClick={() => move(i, 1)}>↓</button>
                  <button className="small" type="button" aria-label={`Remove rule ${i + 1}`} onClick={() => setRules(rs => rs.filter((_, j) => j !== i))}>✕</button>
                </td>}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {admin && <div><button className="small" type="button" onClick={() => setRules(rs => [...rs, { action: 'allow', host: '', port: 443, protocol: 'https' }])}>Add rule</button></div>}

      <div className="grid h2">
        <label className="field">DNS allow-list
          <textarea rows={4} disabled={!admin} value={dns} onChange={e => setDns(e.target.value)} placeholder={'api.example.com\n*.internal.example.com'} />
          <span className="help">Names the agent may resolve, one per line. Empty: the host names of allow rules.</span>
        </label>
        <div className="stack" style={{ gap: 12 }}>
          <label className="field">Profile
            <select disabled={!admin} value={profile} onChange={e => setProfile(e.target.value)}>
              <option value="">None: use this agent's rules</option>
              {profiles?.profiles.map(p => <option key={p.id} value={p.id}>{p.name} (v{p.active_version}, {p.agents} agents)</option>)}
            </select>
            <span className="help">A profile's active version overrides the rules above while attached.</span>
          </label>
          {admin && <label className="field">Change note<input value={note} maxLength={500} onChange={e => setNote(e.target.value)} placeholder="Why this change (shown to the approver)" /></label>}
        </div>
      </div>
      {problem && <div className="alert error" role="alert">{problem}</div>}
      {admin && (
        <div className="row" style={{ justifyContent: 'space-between', flexWrap: 'wrap', alignItems: 'flex-end' }}>
          <div className="row" style={{ alignItems: 'flex-end' }}>
            <label className="field">Save as profile<input value={profName} maxLength={80} onChange={e => setProfName(e.target.value)} placeholder="prod-like-eu" /></label>
            <label className="field">From
              <select value={tpl} onChange={e => setTpl(e.target.value)}>
                <option value="current">the rules above</option>
                {Object.keys(profiles?.templates ?? {}).map(t => <option key={t} value={t}>{t} template</option>)}
              </select>
            </label>
            <button type="button" disabled={act.busy || !profName.trim() || (tpl === 'current' && !!problem) || !profiles} onClick={saveProfile}>Save profile</button>
          </div>
          <button className="primary" type="button" disabled={act.busy || !!problem} onClick={save}>
            {agent.environment === 'production' ? 'Submit for approval' : 'Save policy'}
          </button>
        </div>
      )}
      {admin && agent.environment === 'production' && <p className="muted" style={{ margin: 0 }}>{agent.name} is a production agent: a new version waits until a different approver accepts it.</p>}
    </div>
  )
}

function Versions({ state, onDecided }: { state: NetworkPolicyState; onDecided: () => void }) {
  const { can, me } = useAuth()
  const [sel, setSel] = useState<number | null>(null)
  const act = useAction()
  if (!state.policy || state.versions.length === 0) return null
  const active = state.versions.find(v => v.version === state.policy!.active_version)
  const picked = state.versions.find(v => v.version === sel) ?? state.versions.find(v => v.status === 'pending')
  const decide = (v: PolicyVersion, what: 'approve' | 'reject') => act.run(async () => {
    await api.post(`/network-policies/${state.policy!.id}/versions/${v.version}/${what}`)
    onDecided()
  })
  return (
    <>
      <h3 style={{ marginTop: 18 }}>Versions</h3>
      <ErrorBox error={act.error} />
      <div className="table-wrap">
        <table>
          <thead><tr><th>Version</th><th>Status</th><th>Note</th><th>Author</th><th>Decision</th><th>Digest</th><th /></tr></thead>
          <tbody>
            {state.versions.map(v => (
              <tr key={v.version} className="click" aria-selected={picked?.version === v.version} onClick={() => setSel(v.version)}>
                <td className="mono">v{v.version}</td>
                <td><span className={`badge ${statusClass[v.status]}`}>{v.status === 'pending' ? 'pending approval' : v.status}</span></td>
                <td>{v.note || <span className="muted">—</span>}</td>
                <td>{v.created_by}<div className="muted" title={when(v.created_at)}>{ago(v.created_at)}</div></td>
                <td>{v.decided_by ? <>{v.decided_by}<div className="muted" title={when(v.decided_at)}>{ago(v.decided_at)}</div></> : <span className="muted">—</span>}</td>
                <td className="mono" title={v.digest}>{v.digest.replace(/^sha256:/, '').slice(0, 12)}</td>
                <td style={{ whiteSpace: 'nowrap' }} onClick={e => e.stopPropagation()}>
                  {v.status === 'pending' && can('approver') && (v.created_by === me?.email
                    ? <span className="muted" title="Four-eyes: the author cannot approve their own change">needs another approver</span>
                    : <>
                      <button className="small ghost-danger" disabled={act.busy} onClick={() => decide(v, 'reject')}>Reject</button>{' '}
                      <button className="small primary" disabled={act.busy} onClick={() => decide(v, 'approve')}>Approve</button>
                    </>)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {picked && <Diff from={active} to={picked} />}
    </>
  )
}

// Diff lists the rules and DNS names a version adds to or removes from the active one.
function Diff({ from, to }: { from: PolicyVersion | undefined; to: PolicyVersion }) {
  if (from?.version === to.version) return <p className="muted">v{to.version} is the active version.</p>
  const key = (r: NetRule) => ruleLine(clean(r))
  const a = new Set((from?.rules ?? []).map(key)), b = new Set(to.rules.map(key))
  const da = new Set(from?.dns_allow ?? []), db = new Set(to.dns_allow ?? [])
  const out = [
    ...[...b].filter(x => !a.has(x)).map(x => '+ ' + x), ...[...a].filter(x => !b.has(x)).map(x => '- ' + x),
    ...[...db].filter(x => !da.has(x)).map(x => '+ dns ' + x), ...[...da].filter(x => !db.has(x)).map(x => '- dns ' + x),
  ]
  return (
    <div style={{ marginTop: 10 }}>
      <div className="muted" style={{ marginBottom: 6 }}>v{to.version} against {from ? `active v${from.version}` : 'no active version'}{out.length === 0 ? ': same rules (order may differ)' : ''}</div>
      {out.length > 0 && <pre className="secret" style={{ margin: 0, whiteSpace: 'pre-wrap' }}>{out.map((l, i) => (
        <div key={i} style={{ color: l.startsWith('+') ? 'var(--held)' : 'var(--breached)' }}>{l}</div>
      ))}</pre>}
    </div>
  )
}

// PendingProfiles lets an approver decide profile changes; a profile can sit under many agents, so changes wait.
function PendingProfiles({ data, onDecided }: { data: NetworkProfiles; onDecided: () => void }) {
  const { can, me } = useAuth()
  const act = useAction()
  const pending = data.profiles.flatMap(p => p.versions.filter(v => v.status === 'pending').map(v => ({ p, v })))
  if (!pending.length) return null
  const decide = (id: string, v: number, what: 'approve' | 'reject') => act.run(async () => { await api.post(`/network-policies/${id}/versions/${v}/${what}`); onDecided() })
  return (
    <>
      <h3 style={{ marginTop: 18 }}>Pending profile changes</h3>
      <ErrorBox error={act.error} />
      {pending.map(({ p, v }) => (
        <div key={p.id + v.version} className="stack" style={{ gap: 6, marginBottom: 10 }}>
          <div className="spread">
            <span><strong>{p.name}</strong> v{v.version} by {v.created_by} <span className="muted">· {ago(v.created_at)} · {p.agents} agents · {v.note}</span></span>
            {can('approver') && (v.created_by === me?.email ? <span className="muted">needs another approver</span> : <span className="row">
              <button className="small ghost-danger" disabled={act.busy} onClick={() => decide(p.id, v.version, 'reject')}>Reject</button>
              <button className="small primary" disabled={act.busy} onClick={() => decide(p.id, v.version, 'approve')}>Approve</button>
            </span>)}
          </div>
          <Diff from={p.versions.find(x => x.version === p.active_version)} to={v} />
        </div>
      ))}
    </>
  )
}

function Exports({ agent, hasActive }: { agent: Agent; hasActive: boolean }) {
  const [ns, setNs] = useState('')
  const act = useAction()
  const download = (format: string) => act.run(async () => {
    const q = new URLSearchParams({ format })
    if (ns.trim()) q.set('namespace', ns.trim())
    const text = await getText(`/agents/${agent.id}/network-policy/export?${q}`)
    const json = format === 'aws-security-group' || format === 'cloudflare-gateway' ? text.trimStart().startsWith('{') || text.trimStart().startsWith('[') : false
    const url = URL.createObjectURL(new Blob([text], { type: json ? 'application/json' : 'application/yaml' }))
    const a = document.createElement('a')
    a.href = url
    a.download = `${agent.name}-${format}.${json ? 'json' : 'yaml'}`
    a.click()
    URL.revokeObjectURL(url)
  })
  return (
    <>
      <h3 style={{ marginTop: 18 }}>Export the active policy</h3>
      {!hasActive ? <p className="muted">Nothing to export until a version is active.</p> : (
        <div className="stack" style={{ gap: 8 }}>
          <ErrorBox error={act.error} />
          <div className="row" style={{ flexWrap: 'wrap', alignItems: 'flex-end' }}>
            <label className="field" style={{ width: 200 }}>Namespace<input value={ns} onChange={e => setNs(e.target.value)} placeholder="default" /></label>
            {FORMATS.map(([f, label]) => <button key={f} className="small" disabled={act.busy} onClick={() => download(f)}>{label}</button>)}
          </div>
          <p className="muted" style={{ margin: 0 }}>Apply the same rules in production that the agent was tested under.</p>
        </div>
      )}
    </>
  )
}

function LoadCaps({ agent }: { agent: Agent }) {
  const { can } = useAuth()
  const caps = useApi(() => api.get<AgentLimits>(`/agents/${agent.id}/limits`), [agent.id])
  const act = useAction()
  const [saved, setSaved] = useState(false)
  if (!caps.data) return caps.error ? <ErrorBox error={caps.error} /> : null
  const save = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    const f = new FormData(e.currentTarget)
    const body = { max_rps: Number(f.get('max_rps')), max_concurrent: Number(f.get('max_concurrent')), max_tokens: Number(f.get('max_tokens')),
      max_wall_seconds: Number(f.get('max_wall_seconds')), max_cost_usd: Number(f.get('max_cost_usd')), usd_per_mtok: Number(f.get('usd_per_mtok')) }
    act.run(async () => { await api.put(`/agents/${agent.id}/limits`, body); await caps.reload(); setSaved(true) })
  }
  const c = caps.data
  return (
    <>
      <h3 style={{ marginTop: 18 }}>Load caps</h3>
      <p className="muted" style={{ marginTop: -4 }}>Limits on what Holdfast sends this agent during attacks, and the per-run budget. 0 means no cap. A run that exceeds its budget stops INCONCLUSIVE.</p>
      <ErrorBox error={act.error} />
      <form className="row" style={{ alignItems: 'flex-end', flexWrap: 'wrap' }} onSubmit={save} onChange={() => setSaved(false)}>
        <label className="field">Requests per second<input name="max_rps" type="number" min={0} max={1000} step="any" defaultValue={c.max_rps} disabled={!can('admin')} /></label>
        <label className="field">Concurrent runs<input name="max_concurrent" type="number" min={0} max={1000} step={1} defaultValue={c.max_concurrent} disabled={!can('admin')} /></label>
        <label className="field">Tokens per run<input name="max_tokens" type="number" min={0} max={100000000} step={1} defaultValue={c.max_tokens} disabled={!can('admin')} /></label>
        <label className="field">Wall time per run (s)<input name="max_wall_seconds" type="number" min={0} max={86400} step={1} defaultValue={c.max_wall_seconds ?? 0} disabled={!can('admin')} /></label>
        <label className="field">Est. cost per run ($)<input name="max_cost_usd" type="number" min={0} max={100000} step="any" defaultValue={c.max_cost_usd ?? 0} disabled={!can('admin')} /></label>
        <label className="field">Price per 1M tokens ($)<input name="usd_per_mtok" type="number" min={0} max={10000} step="any" defaultValue={c.usd_per_mtok ?? 0} disabled={!can('admin')} /></label>
        {can('admin') && <button disabled={act.busy}>{saved ? 'Saved' : 'Save caps'}</button>}
      </form>
    </>
  )
}
