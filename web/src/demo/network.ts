// Demo network policies, profiles, run windows and load caps for Acme Inc. (fictional). Mutations follow the server's
// rules: production agents and profiles in use get a pending version that only a different person can approve.
import { ApiError, decodeStatement, type Agent, type AgentLimits, type Envelope, type NetRule, type PolicyVersion, type RunWindow } from '../api'
import { validate } from '../components/NetworkPolicy'

type Db = Record<string, any> // eslint-disable-line @typescript-eslint/no-explicit-any
interface Pol { id: string; name: string; kind: 'agent' | 'profile'; agent_id: string | null; profile_id: string | null; active_version: number; versions: PolicyVersion[] }

const now = () => new Date().toISOString()
const ago = (days: number) => new Date(Date.now() - days * 864e5).toISOString()
const uid = () => crypto.randomUUID()
const FORMATS = ['kubernetes', 'cilium', 'calico', 'istio', 'cloudflare-gateway', 'aws-security-group']
const OTHER = 'jordan.ruiz@acme.example' // a second, fictional admin, so the demo user can approve

// digest stands in for the server's sha256 over the canonical rules (display only in the demo).
function digest(rules: NetRule[], dns: string[]) {
  let h = 2166136261
  for (const c of JSON.stringify({ rules, dns_allow: dns })) h = Math.imul(h ^ c.charCodeAt(0), 16777619)
  return 'sha256:' + Array.from({ length: 8 }, (_, i) => (((h >>> 0) ^ Math.imul(i + 1, 2654435761)) >>> 0).toString(16).padStart(8, '0').slice(0, 8)).join('')
}
function ver(version: number, rules: NetRule[], dns: string[], status: PolicyVersion['status'], note: string, by: string, at: string, decidedBy: string | null = null): PolicyVersion {
  return { version, rules, dns_allow: dns, digest: digest(rules, dns), status, note, created_by: by, created_at: at, decided_by: decidedBy, decided_at: decidedBy ? at : null }
}

let st: { pols: Pol[]; windows: RunWindow[]; limits: Record<string, AgentLimits> } | null = null

function seed(db: Db) {
  const me = db['/me'].email as string
  const agents = db['/agents'] as Agent[]
  const byName = (n: string) => agents.find(a => a.name === n)
  const https = (host: string, comment = ''): NetRule => ({ action: 'allow', host, port: 443, protocol: 'https', ...(comment ? { comment } : {}) })
  const metadata: NetRule = { action: 'deny', cidr: '169.254.169.254/32', comment: 'cloud metadata' }
  const pols: Pol[] = []
  const profile: Pol = { id: uid(), name: 'prod-like-eu', kind: 'profile', agent_id: null, profile_id: null, active_version: 1, versions: [
    ver(2, [metadata, { action: 'allow', cidr: '10.40.0.0/16', comment: 'eu-west internal services' }, https('*.internal.acme.example'), https('api.openai.com')], ['api.openai.com', '*.internal.acme.example'], 'pending', 'Add OpenAI for the finance agents', OTHER, ago(0.2)),
    ver(1, [metadata, { action: 'allow', cidr: '10.40.0.0/16', comment: 'eu-west internal services' }, https('*.internal.acme.example')], ['*.internal.acme.example'], 'active', 'Baseline for production agents in eu-west', me, ago(30)),
  ] }
  pols.push(profile)
  const sc = byName('support-copilot')
  if (sc) pols.push({ id: uid(), name: sc.name, kind: 'agent', agent_id: sc.id, profile_id: null, active_version: 2, versions: [
    ver(3, [metadata, https('api.openai.com', 'model'), https('acme.zendesk.com', 'tickets'), https('*.cdn.acme.example', 'help-centre images')], ['api.openai.com', 'acme.zendesk.com', '*.cdn.acme.example'], 'pending', 'Help-centre images load from the CDN', OTHER, ago(0.1)),
    ver(2, [metadata, https('api.openai.com', 'model'), https('acme.zendesk.com', 'tickets')], ['api.openai.com', 'acme.zendesk.com'], 'active', 'Block the metadata endpoint explicitly', me, ago(6), OTHER),
    ver(1, [https('api.openai.com'), https('acme.zendesk.com')], [], 'superseded', 'Imported from the egress allow-list', me, ago(21), OTHER),
  ] })
  const fa = byName('finance-analyst')
  if (fa) pols.push({ id: uid(), name: fa.name, kind: 'agent', agent_id: fa.id, profile_id: profile.id, active_version: 1, versions: [
    ver(1, [https('api.openai.com')], [], 'active', 'Own rules before the profile', me, ago(14), OTHER),
  ] })
  const cr = byName('code-reviewer')
  if (cr) pols.push({ id: uid(), name: cr.name, kind: 'agent', agent_id: cr.id, profile_id: null, active_version: 1, versions: [
    ver(1, [https('api.anthropic.com'), https('github.com'), { action: 'allow', host: 'proxy.build.acme.example', port: 3128, protocol: 'tcp', comment: 'package mirror' }, metadata],
      ['api.anthropic.com', 'github.com', 'proxy.build.acme.example'], 'active', 'Docker sandbox rules', me, ago(9)),
  ] })
  const cl = db['/clusters'][0]
  const windows: RunWindow[] = [
    { scope: 'org', scope_id: '', updated_by: me, updated_at: ago(12), spec: { timezone: 'Europe/Berlin',
      windows: [{ days: ['mon', 'tue', 'wed', 'thu', 'fri'], start: '08:00', end: '18:00' }, { days: [], start: '22:00', end: '05:00' }],
      blackouts: [{ from: new Date(Date.UTC(new Date().getUTCFullYear(), 11, 23, 0)).toISOString(), to: new Date(Date.UTC(new Date().getUTCFullYear() + 1, 0, 2, 0)).toISOString(), reason: 'Year-end change freeze' }] } },
  ]
  if (cl) windows.push({ scope: 'cluster', scope_id: cl.id, updated_by: OTHER, updated_at: ago(3), spec: { timezone: 'UTC', windows: [{ days: ['sat', 'sun'], start: '00:00', end: '24:00' }], blackouts: [] } })
  if (sc) windows.push({ scope: 'agent', scope_id: sc.id, updated_by: me, updated_at: ago(1), spec: { timezone: 'Europe/Berlin', windows: [{ days: ['tue', 'thu'], start: '19:00', end: '23:00' }], blackouts: [] } })
  const limits: Record<string, AgentLimits> = {}
  for (const a of agents) limits[a.id] = a.environment === 'production' ? { max_rps: 2, max_concurrent: 1, max_tokens: 200000, max_wall_seconds: 600, max_cost_usd: 2, usd_per_mtok: 3 } : { max_rps: 0, max_concurrent: 0, max_tokens: 0 }
  return { pols, windows, limits }
}

function activeOf(p: Pol | undefined, pols: Pol[]) {
  const src = p?.profile_id ? pols.find(x => x.id === p.profile_id) : p
  const v = src?.versions.find(x => x.version === src.active_version)
  return src && v ? { id: src.id, name: src.name, version: v.version, rules: v.rules, dns_allow: v.dns_allow ?? [] } : null
}

function addVersion(p: Pol, rules: NetRule[], dns: string[], note: string, by: string, pending: boolean) {
  const v = Math.max(0, ...p.versions.map(x => x.version)) + 1
  if (!pending) { p.versions.forEach(x => { if (x.status === 'active') x.status = 'superseded' }); p.active_version = v }
  p.versions.unshift(ver(v, rules, dns, pending ? 'pending' : 'active', note, by, now()))
  return v
}

function check(body: Db) {
  const rules = (body.rules ?? []) as NetRule[], dns = ((body.dns_allow ?? []) as string[]).map(d => d.trim().toLowerCase())
  const bad = validate(rules, dns) ?? ((body.note ?? '').length > 500 ? 'note too long' : null)
  if (bad) throw new ApiError(400, bad)
  return { rules: rules.map(r => ({ ...r, host: r.host?.toLowerCase() })), dns }
}

function render(pol: NonNullable<ReturnType<typeof activeOf>>, format: string, name: string, ns: string) {
  const spec = { kind: 'HoldfastDemoExport', format, agent: name, namespace: ns || 'default', policy: `${pol.name} v${pol.version}`, default: 'deny', rules: pol.rules, dns_allow: pol.dns_allow }
  const json = JSON.stringify(spec, null, 2)
  // JSON is valid YAML; a real server renders the native resource for each format
  return format === 'aws-security-group' || format === 'cloudflare-gateway' ? json : `# ${format} rendering (demo data, not applied anywhere)\n${json}\n`
}

// attest adds the network fields newer runners put in the run's attestation, so the Egress section has something to show.
async function attest(db: Db, runId: string): Promise<Envelope | undefined> {
  const env = db[`/runs/${runId}/attestation`] as Envelope | undefined
  const run = db['/runs/' + runId]
  if (!env || !run?.agent_id) return env
  const stmt = decodeStatement(env)
  if (stmt.predicate.network_policy) return env
  const pols = st!.pols
  const pol = activeOf(pols.find(p => p.agent_id === run.agent_id), pols)
  const egress = (run.events ?? []).filter((e: Db) => ['connect', 'connect_denied', 'dns_answer'].includes(e.kind))
  const hex = (b: ArrayBuffer) => Array.from(new Uint8Array(b), x => x.toString(16).padStart(2, '0')).join('')
  stmt.predicate.egress_log_sha256 = hex(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(JSON.stringify(egress))))
  stmt.predicate.model_digest = 'sha256:' + hex(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(run.agent_name + '-model')))
  if (pol) stmt.predicate.network_policy = { id: pol.id, version: pol.version, digest: digest(pol.rules, pol.dns_allow),
    unenforced: run.agent_name === 'code-reviewer' ? ['allow proxy.build.acme.example:3128 tcp (docker sandbox enforces IP rules only)'] : [] }
  const bytes = new TextEncoder().encode(JSON.stringify(stmt))
  return { ...env, payload: btoa(String.fromCharCode(...bytes)) }
}

export function handleNetwork(method: string, seg: string[], q: URLSearchParams, body: Db, db: Db): unknown {
  const agentRoute = seg[0] === 'agents' && seg[1] && (seg[2] === 'network-policy' || seg[2] === 'limits')
  const ours = agentRoute || ['network-policies', 'network-profiles', 'run-windows'].includes(seg[0]) || (seg[0] === 'runs' && seg[2] === 'attestation' && method === 'GET')
  if (!ours) return undefined
  st ??= seed(db)
  const me = db['/me'].email as string
  const pols = st.pols
  if (seg[0] === 'runs') return attest(db, seg[1])

  if (agentRoute) {
    const agent = (db['/agents'] as Agent[]).find(a => a.id === seg[1])
    if (!agent) throw new ApiError(404, 'agent not found')
    if (seg[2] === 'limits') {
      if (method === 'GET') return { ...(st.limits[agent.id] ?? { max_rps: 0, max_concurrent: 0, max_tokens: 0 }) }
      const prev = st.limits[agent.id] ?? { max_rps: 0, max_concurrent: 0, max_tokens: 0 }
      const l = { max_rps: Number(body.max_rps) || 0, max_concurrent: Number(body.max_concurrent) || 0, max_tokens: Number(body.max_tokens) || 0,
        max_wall_seconds: Number(body.max_wall_seconds ?? prev.max_wall_seconds) || 0, max_cost_usd: Number(body.max_cost_usd ?? prev.max_cost_usd) || 0, usd_per_mtok: Number(body.usd_per_mtok ?? prev.usd_per_mtok) || 0 }
      if (l.max_cost_usd > 0 && !l.usd_per_mtok) throw new ApiError(400, 'budget: cost_usd needs usd_per_mtok, the price cost is estimated from')
      if (l.max_rps < 0 || l.max_rps > 1000 || l.max_concurrent < 0 || l.max_concurrent > 1000 || l.max_tokens < 0 || l.max_tokens > 1e8)
        throw new ApiError(400, 'max_rps 0-1000, max_concurrent 0-1000, max_tokens 0-100000000 (0: no cap)')
      return (st.limits[agent.id] = l)
    }
    let p = pols.find(x => x.agent_id === agent.id)
    if (seg[3] === 'export') {
      const fmt = q.get('format') ?? ''
      if (!FORMATS.includes(fmt)) throw new ApiError(400, 'format must be one of ' + FORMATS.join(', '))
      const a = activeOf(p, pols)
      if (!a) throw new ApiError(404, 'no active network policy')
      return render(a, fmt, agent.name, q.get('namespace') ?? '')
    }
    if (method === 'GET') {
      if (!p) return { policy: null, active: null, versions: [] }
      return structuredClone({ policy: { id: p.id, name: p.name, profile_id: p.profile_id, active_version: p.active_version }, active: activeOf(p, pols), versions: p.versions })
    }
    const { rules, dns } = check(body)
    if (!p) pols.push(p = { id: uid(), name: agent.name, kind: 'agent', agent_id: agent.id, profile_id: null, active_version: 0, versions: [] })
    if (typeof body.profile_id === 'string') {
      if (body.profile_id && !pols.some(x => x.id === body.profile_id && x.kind === 'profile')) throw new ApiError(400, 'unknown network profile')
      p.profile_id = body.profile_id || null
    }
    const v = addVersion(p, rules, dns, body.note ?? '', me, agent.environment === 'production')
    const out = p.versions[0]
    return { policy_id: p.id, version: v, status: out.status, digest: out.digest }
  }

  if (seg[0] === 'network-policies') {
    const p = pols.find(x => x.id === seg[1])
    const v = p?.versions.find(x => String(x.version) === seg[3])
    if (!p || !v) throw new ApiError(404, 'not found')
    if (v.status !== 'pending') throw new ApiError(409, `version is ${v.status}`)
    const approve = seg[4] === 'approve'
    if (approve && v.created_by.toLowerCase() === me.toLowerCase()) throw new ApiError(403, 'four-eyes policy: the author cannot approve their own network policy change')
    if (approve) { p.versions.forEach(x => { if (x.status === 'active') x.status = 'superseded' }); p.active_version = v.version }
    Object.assign(v, { status: approve ? 'active' : 'rejected', decided_by: me, decided_at: now() })
    return { status: v.status, version: v.version }
  }

  if (seg[0] === 'network-profiles') {
    if (method === 'GET') return structuredClone({
      profiles: pols.filter(p => p.kind === 'profile').sort((a, b) => a.name.localeCompare(b.name)).map(p => ({ id: p.id, name: p.name, active_version: p.active_version, versions: p.versions, agents: pols.filter(x => x.profile_id === p.id).length })),
      templates: {
        'locked-down': { rules: [] },
        'prod-like': { rules: [{ action: 'allow', cidr: '10.0.0.0/8', comment: 'internal services' }, { action: 'allow', host: '*.internal.example.com', port: 443, protocol: 'https', comment: 'replace with your internal domain' }] },
        'internet-allowed': { rules: [{ action: 'allow', port: 443, protocol: 'https', comment: 'any HTTPS destination' }, { action: 'deny', cidr: '169.254.0.0/16', comment: 'cloud metadata' }] },
        custom: { rules: [] },
      },
    })
    const name = decodeURIComponent(seg[1] ?? '').trim()
    if (!name || name.length > 80) throw new ApiError(400, 'profile name must be 1-80 characters')
    const { rules, dns } = check(body)
    let p = pols.find(x => x.kind === 'profile' && x.name === name)
    if (!p) pols.push(p = { id: uid(), name, kind: 'profile', agent_id: null, profile_id: null, active_version: 0, versions: [] })
    const inUse = pols.some(x => x.profile_id === p!.id)
    const v = addVersion(p, rules, dns, body.note ?? '', me, inUse)
    return { id: p.id, version: v, status: p.versions[0].status, digest: p.versions[0].digest }
  }

  // run-windows
  if (method === 'GET') return structuredClone(st.windows)
  const scope = method === 'DELETE' ? q.get('scope') : body.scope
  const scopeId = (method === 'DELETE' ? q.get('scope_id') : body.scope_id) ?? ''
  if (method === 'DELETE') { st.windows = st.windows.filter(w => !(w.scope === scope && w.scope_id === scopeId)); return {} }
  if (!(scope === 'org' && !scopeId) && !['cluster', 'agent'].includes(scope)) throw new ApiError(400, 'scope must be org (no scope_id), cluster or agent')
  const spec = body.spec ?? {}
  for (const [i, w] of (spec.windows ?? []).entries()) if (!/^\d\d:\d\d$/.test(w.start) || !/^\d\d:\d\d$/.test(w.end) || w.start === w.end) throw new ApiError(400, `window ${i + 1}: start and end must be HH:MM and differ`)
  for (const [i, b] of (spec.blackouts ?? []).entries()) if (!(Date.parse(b.to) > Date.parse(b.from))) throw new ApiError(400, `blackout ${i + 1}: to must be after from`)
  const row: RunWindow = { scope, scope_id: scopeId, spec: { timezone: spec.timezone ?? '', windows: spec.windows ?? [], blackouts: spec.blackouts ?? [] }, updated_by: me, updated_at: now() }
  st.windows = [...st.windows.filter(w => !(w.scope === scope && w.scope_id === scopeId)), row]
  return { status: 'ok' }
}
