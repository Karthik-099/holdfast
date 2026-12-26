// Demo identity and access for the fictional Acme Inc.: teams, service accounts, scoped tokens, SSO mapping, MFA and tenants.
import { ApiError, type Role } from '../api'

type Db = Record<string, any> // eslint-disable-line @typescript-eslint/no-explicit-any

const now = () => new Date().toISOString()
const ago = (d: number) => new Date(Date.now() - d * 864e5).toISOString()
const uid = () => crypto.randomUUID()
const SUPPORT_TEAM = '9f1c2b7e-3a4d-4e5f-8a9b-0c1d2e3f4a5b'
const FINANCE_TEAM = '8e0b1a6d-2c3b-4d4e-9f8a-1b2c3d4e5f6a'
const SUPPORT_AGENT = '2d3e6324-4e79-4e57-9787-a7329c5ad7b3'
const ORDER_AGENT = '41b30bc9-c1dc-4240-b796-23cfee486186'
const FINANCE_AGENT = '3a868d76-a692-4c1d-92a0-503f5e76b766'
const SCOPES = ['read', 'gate:read', 'runs:create', 'runs:read', 'findings:read', 'sightings:write', 'canaries:generate', 'halts:create', 'vulns:read', 'eval:run', 'eval:import', 'scim']

interface State {
  teams: Db[]; members: Record<string, { user_id: string; role: Role; source: string }[]>; resources: Record<string, { kind: string; id: string }[]>
  scoped: Record<string, boolean>; sas: Db[]; saTokens: Record<string, Db[]>; mfa: Db; pendingTotp: boolean; requireMFA: boolean; orgs: Db[]
}
let st: State | null = null
function state(db: Db): State {
  if (st) return st
  const users: Db[] = db['/users']
  const by = (e: string) => users.find(u => u.email.startsWith(e))?.id ?? users[0].id
  const ci = uid()
  st = {
    teams: [
      { id: SUPPORT_TEAM, name: 'support-ai', description: 'Customer support copilots and the order assistant', source: 'idp', created_at: ago(40) },
      { id: FINANCE_TEAM, name: 'finance-ai', description: 'Finance analyst agent and its runner', source: 'manual', created_at: ago(25) },
    ],
    members: {
      [SUPPORT_TEAM]: [{ user_id: by('maya'), role: 'admin', source: 'manual' }, { user_id: by('priya'), role: 'operator', source: 'idp' }, { user_id: by('sam'), role: 'approver', source: 'idp' }],
      [FINANCE_TEAM]: [{ user_id: by('sam'), role: 'approver', source: 'manual' }, { user_id: by('lena'), role: 'auditor', source: 'manual' }],
    },
    resources: { [SUPPORT_TEAM]: [{ kind: 'agent', id: SUPPORT_AGENT }, { kind: 'agent', id: ORDER_AGENT }], [FINANCE_TEAM]: [{ kind: 'agent', id: FINANCE_AGENT }] },
    scoped: { [by('priya')]: true },
    sas: [
      { id: ci, name: 'ci-release-gate', role: 'operator', disabled: false, description: 'GitHub Actions release gate', created_at: ago(30) },
      { id: uid(), name: 'scim', role: 'viewer', disabled: false, description: 'SCIM provisioning from the identity provider', created_at: ago(60) },
    ],
    saTokens: { [ci]: [{ id: uid(), name: 'release-pipeline', scopes: ['gate:read', 'runs:read'], team_id: SUPPORT_TEAM, ip_allow: ['203.0.113.0/24'], expires_at: ago(-60), last_used_at: ago(0.2), created_by: 'maya.chen@acme.example', created_at: ago(30) }] },
    mfa: { totp_enabled: true, recovery_codes_left: 8, security_keys: 1, required: false, available: true }, pendingTotp: false, requireMFA: false,
    orgs: [
      { id: db['/me'].org_id, name: 'Acme Inc.', suspended: false, users: users.length, admins: 1, agents: db['/agents'].length, created_at: ago(120) },
      { id: uid(), name: 'Acme Labs (sandbox)', suspended: false, users: 3, admins: 1, agents: 2, created_at: ago(45) },
      { id: uid(), name: 'Globex Pilot', suspended: true, users: 2, admins: 1, agents: 0, created_at: ago(90) },
    ],
  }
  return st
}

const err = (s: number, m: string) => new ApiError(s, m)
const secret = () => Array.from({ length: 32 }, () => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'[Math.floor(Math.random() * 32)]).join('')
const codes = () => Array.from({ length: 10 }, () => { const c = uid().replace(/-/g, '').slice(0, 10); return c.slice(0, 5) + '-' + c.slice(5) })
const tok = () => 'hft_demo_' + uid().replace(/-/g, '')

function teamRow(s: State, t: Db, me: string) {
  const res = s.resources[t.id] ?? []
  return { ...t, members: (s.members[t.id] ?? []).length, agents: res.filter(r => r.kind === 'agent').length,
    my_role: (s.members[t.id] ?? []).find(m => m.user_id === me)?.role ?? null }
}

// handleIdentity answers the identity routes; undefined means "not mine".
export function handleIdentity(method: string, seg: string[], body: Db, db: Db): unknown {
  const s = state(db)
  const me = db['/me']
  const users: Db[] = db['/users']
  const [a, b, c, d, e] = seg
  if (a === 'me' && method === 'GET') {
    const teams = Object.fromEntries(Object.entries(s.members).flatMap(([t, ms]) => ms.filter(m => m.user_id === me.user_id).map(m => [t, m.role])))
    return { ...me, teams, superadmin: true }
  }
  if (a === 'auth' && b === 'mfa') return { status: 'ok' } // the demo signs in without a second factor
  if (a === 'mfa') {
    if (method === 'GET') return { ...s.mfa, required: s.requireMFA }
    if (b === 'totp' && !c) { if (s.mfa.totp_enabled) throw err(409, 'an authenticator app is already enrolled; turn it off first'); s.pendingTotp = true; const k = secret(); return { secret: k, otpauth_url: `otpauth://totp/Holdfast:${encodeURIComponent(me.email)}?secret=${k}&issuer=Holdfast&algorithm=SHA1&digits=6&period=30` } }
    if (c === 'activate') {
      if (!s.pendingTotp) throw err(409, 'start enrolment first')
      if (!/^\d{6}$/.test(body.code ?? '')) throw err(400, 'that code is not valid; check the time on your device')
      s.pendingTotp = false; s.mfa.totp_enabled = true; s.mfa.recovery_codes_left = 10
      return { status: 'ok', recovery_codes: codes() }
    }
    if (c === 'disable') { if (!body.code && !body.password) throw err(403, 'a current code from your authenticator app (or your password) is required'); s.mfa.totp_enabled = false; s.mfa.recovery_codes_left = 0; return { status: 'ok' } }
  }
  if (a === 'users' && (c === 'mfa-reset' || c === 'access')) {
    if (c === 'access') s.scoped[b] = !!body.team_scoped
    return { status: 'ok' }
  }
  if (a === 'identity') {
    if (b === 'preview') {
      const g: string[] = body.groups ?? []
      const roleMap: Record<string, Role> = { 'acme-security-admins': 'admin', 'acme-security': 'approver', 'acme-engineering': 'operator', 'acme-auditors': 'auditor' }
      const teamMap: Record<string, [string, Role]> = { 'acme-support-eng': ['support-ai', 'operator'], 'acme-support-leads': ['support-ai', 'approver'], 'acme-finance-eng': ['finance-ai', 'operator'] }
      const rank: Record<string, number> = { viewer: 1, auditor: 1, operator: 2, approver: 3, admin: 4 }
      let role: Role | '' = ''
      for (const x of g) if (roleMap[x] && (!role || rank[roleMap[x]] > rank[role])) role = roleMap[x]
      const teams: Record<string, Role> = {}
      for (const x of g) { const t = teamMap[x]; if (t && (!teams[t[0]] || rank[t[1]] > rank[teams[t[0]]])) teams[t[0]] = t[1] }
      return { allowed: g.some(x => x.startsWith('acme-')), role: role || 'viewer', role_managed: !!role, teams }
    }
    if (b === 'settings') { s.requireMFA = !!body.require_mfa_local; return { status: 'ok' } }
    return {
      oidc_enabled: true, default_role: 'viewer', groups_claim: 'groups',
      role_map: { 'acme-security-admins': 'admin', 'acme-security': 'approver', 'acme-engineering': 'operator', 'acme-auditors': 'auditor' },
      team_map: { 'acme-support-eng': 'support-ai:operator', 'acme-support-leads': 'support-ai:approver', 'acme-finance-eng': 'finance-ai:operator' },
      required_groups: ['acme-security', 'acme-security-admins', 'acme-engineering', 'acme-auditors', 'acme-support-eng', 'acme-support-leads', 'acme-finance-eng'],
      require_mfa_local: s.requireMFA, mfa_available: true,
      scim_base_url: 'https://holdfast.acme.example/scim/v2', token_exchange_url: 'https://holdfast.acme.example/api/v1/auth/token-exchange',
      ci_trust: [
        { name: 'github-release', issuer: 'https://token.actions.githubusercontent.com', audience: 'holdfast', service_account: 'ci-release-gate', scopes: ['gate:read', 'runs:read'], team: 'support-ai', claims: { repository: 'acme/support-copilot', ref: 'refs/heads/main' }, org: me.org_id },
        { name: 'gitlab-nightly', issuer: 'https://gitlab.acme.example', audience: 'holdfast', service_account: 'ci-release-gate', scopes: ['runs:create', 'runs:read'], team: '', claims: { project_path: 'ai/finance-analyst' }, org: me.org_id },
      ],
      scopes: SCOPES, superadmin: true,
    }
  }
  if (a === 'teams') {
    if (!b) {
      if (method === 'POST') {
        if (s.teams.some(t => t.name === body.name)) throw err(409, 'a team with that name exists')
        const t = { id: uid(), name: body.name, description: body.description ?? '', source: 'manual', created_at: now() }
        s.teams.push(t); s.members[t.id] = []; s.resources[t.id] = []
        return { id: t.id }
      }
      return s.teams.map(t => teamRow(s, t, me.user_id)).sort((x, y) => String((x as Db).name).localeCompare(String((y as Db).name)))
    }
    const t = s.teams.find(x => x.id === b)
    if (!t) throw err(404, 'not found')
    if (c === 'members') {
      const list = s.members[b]
      const i = list.findIndex(m => m.user_id === d)
      if (method === 'DELETE') { if (i >= 0) list.splice(i, 1); return { status: 'deleted' } }
      if (i >= 0) Object.assign(list[i], { role: body.role, source: 'manual' }); else list.push({ user_id: d, role: body.role, source: 'manual' })
      return { status: 'ok' }
    }
    if (c === 'resources') {
      for (const k of Object.keys(s.resources)) s.resources[k] = s.resources[k].filter(r => !(r.kind === d && r.id === e))
      if (method === 'PUT') s.resources[b].push({ kind: d, id: e })
      return { status: 'ok' }
    }
    if (method === 'PATCH') { Object.assign(t, body); return { status: 'ok' } }
    if (method === 'DELETE') {
      if (s.resources[b]?.length) throw err(409, 'the team still owns agents, clusters, runs or other resources: move them first')
      s.teams = s.teams.filter(x => x.id !== b); return { status: 'deleted' }
    }
    const names: Record<string, Db[]> = { agent: db['/agents'], cluster: db['/clusters'], schedule: db['/schedules'] ?? [], canary: [] }
    return {
      ...teamRow(s, t, me.user_id),
      members_list: s.members[b].map(m => { const u = users.find(x => x.id === m.user_id) ?? {}; return { ...m, email: u.email, name: u.name, org_role: u.role, team_scoped: !!s.scoped[m.user_id] } })
        .sort((x, y) => String(x.email).localeCompare(String(y.email))),
      resources: s.resources[b].map(r => ({ ...r, name: names[r.kind]?.find(x => x.id === r.id)?.name ?? r.id })),
    }
  }
  if (a === 'service-accounts') {
    if (!b) {
      if (method === 'POST') {
        if (body.role === 'admin') throw err(400, 'service accounts cannot be admins: give them the narrowest role and scopes the job needs')
        if (s.sas.some(x => x.name === body.name)) throw err(409, 'a service account with that name exists')
        const sa = { id: uid(), name: body.name, role: body.role, disabled: false, description: body.description || body.name, created_at: now() }
        s.sas.push(sa); return { id: sa.id }
      }
      return s.sas.map(x => { const ts = s.saTokens[x.id] ?? []; return { ...x, tokens: ts.length, last_used_at: ts.map(t => t.last_used_at).filter(Boolean).sort().pop() ?? null } })
    }
    if (!c) { s.sas = s.sas.filter(x => x.id !== b); delete s.saTokens[b]; return { status: 'deleted' } }
    const list = s.saTokens[b] ??= []
    if (method === 'GET') return list
    if (method === 'DELETE') { s.saTokens[b] = list.filter(t => t.id !== d); return { status: 'deleted' } }
    if (!body.scopes?.length) throw err(400, `scopes: name at least one of ${SCOPES.join(', ')}`)
    const hours = (body.days ?? 0) * 24 + (body.hours ?? 0)
    const t = { id: uid(), name: body.name, scopes: [...body.scopes].sort(), team_id: body.team_id ?? null, ip_allow: body.ip_allow ?? [], expires_at: new Date(Date.now() + hours * 36e5).toISOString(), last_used_at: null, created_by: me.email, created_at: now() }
    list.unshift(t)
    return { token: tok(), expires_at: t.expires_at, scopes: t.scopes }
  }
  if (a === 'tokens' && method === 'POST') {
    db['/tokens'].unshift({ id: uid(), name: body.name, expires_at: new Date(Date.now() + (body.days ?? 90) * 864e5).toISOString(), last_used_at: null, created_at: now(), scopes: body.scopes ?? null, team_id: body.team_id ?? null })
    return { token: tok() }
  }
  if (a === 'sys' && b === 'orgs') {
    if (!c) {
      if (method === 'GET') return s.orgs
      const o = { id: uid(), name: body.name, suspended: false, users: 1, admins: 1, agents: 0, created_at: now() }
      s.orgs.push(o); return { id: o.id, admin_id: uid() } // the demo instance uses SSO: no generated password
    }
    const o = s.orgs.find(x => x.id === c)
    if (!o) throw err(404, 'not found')
    if (d === 'admins') { o.admins++; o.users++; return { id: uid() } }
    if (o.id === me.org_id) throw err(400, 'you cannot suspend your own org')
    o.suspended = !!body.suspended; return { status: 'ok' }
  }
  return undefined
}
