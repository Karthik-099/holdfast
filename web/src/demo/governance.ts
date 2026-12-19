// Demo governance for Acme Inc. (fictional): org policies with versions, change management and exception settings,
// retention, the control-plane egress view, risk exceptions and legal holds. Mutations follow the server's rules.
import { ApiError, type Agent, type GovPolicy, type GovPolicyVersion, type GovernanceSettings, type PolicyEvaluation, type Remediation, type RetentionSettings } from '../api'

type Db = Record<string, any> // eslint-disable-line @typescript-eslint/no-explicit-any
const now = () => new Date().toISOString()
const ago = (days: number) => new Date(Date.now() - days * 864e5).toISOString()
const err = (status: number, msg: string) => new ApiError(status, msg)
const OTHER = 'jordan.ruiz@acme.example' // a second, fictional admin

export const TEMPLATE = `# Recommended baseline. Rules match on the run's input document; deny wins, requirements add up.
rules:
  - name: prod-needs-sandbox
    when: { agent.environment: production, run.sandbox: false }
    effect: require
    require: { sandbox: true }
    message: Production agents are attacked in a sandbox (or with an admin override).
  - name: critical-two-approvers
    when: { scenario.severity: critical }
    effect: require
    require: { approvals: 2 }
    message: Critical scenarios need two approvers.
  - name: prod-change-ticket
    when: { agent.environment: { in: [production, staging] } }
    effect: require
    require: { change_ref: true }
    message: Runs against staging and production cite an approved change.
  - name: interns-max-medium
    when: { actor.team: interns, scenario.severity: { in: [critical, high] } }
    effect: deny
    message: The interns team may run medium and low scenarios only.
`
const V2 = TEMPLATE.replace('  - name: interns-max-medium', `  - name: no-weekend-prod
    when: { agent.environment: production, time.weekday: { in: [sat, sun] } }
    effect: deny
    message: No attacks on production at weekends.
  - name: interns-max-medium`)

function sha(src: string) {
  let h = 2166136261
  for (const c of src) h = Math.imul(h ^ c.charCodeAt(0), 16777619)
  return Array.from({ length: 8 }, (_, i) => ((h >>> 0) ^ Math.imul(i + 1, 2654435761)).toString(16).padStart(8, '0')).join('')
}
const ver = (version: number, source: string, status: GovPolicyVersion['status'], comment: string, by: string, at: string, decidedBy: string | null): GovPolicyVersion =>
  ({ version, source, status, comment, sha256: sha(source), proposed_by: by, proposed_at: at, decided_by: decidedBy, decided_at: decidedBy ? at : null })

let st: { policies: GovPolicy[]; gov: GovernanceSettings; ret: RetentionSettings } | null = null
function state(db: Db) {
  if (st) return st
  const me = db['/me'].email as string
  st = {
    policies: [{
      id: 'p0a1e000-0000-4000-8000-000000000001', name: 'production-safety', description: 'Sandbox, approvals and change tickets for attacks on real environments.',
      mode: 'enforce', active_version: 1, created_by: me, created_at: ago(21), updated_at: ago(0.3),
      versions: [ver(2, V2, 'pending', 'Block weekend attacks on production', OTHER, ago(0.3), null), ver(1, TEMPLATE, 'active', 'Initial version', me, ago(21), me)],
    }],
    gov: { require_change_ref_envs: ['production'], change_validator_connector_id: 'c0a1e000-0000-4000-8000-000000000006', exception_max_days: 90, exception_min_justification: 20, policy_four_eyes: true },
    ret: { transcripts_days: 180, evidence_days: 0, timeline_days: 365, redact_pii: true,
      note: 'Redaction changes only the stored display copy of transcripts; the signed attestation commits to the original and is never modified. Canary values are never redacted. Runs and findings under legal hold are skipped; the audit log is never purged.' },
  }
  return st
}

// validate is a light stand-in for the server's parser: enough to show errors in the demo.
function validate(src: string): string[] {
  const errors: string[] = []
  if (!/^rules:\s*$/m.test(src)) errors.push('line 1: the document needs a top-level rules: list')
  src.split('\n').forEach((l, i) => {
    const m = l.match(/^\s+effect:\s*(\S+)/)
    if (m && !['allow', 'deny', 'require'].includes(m[1])) errors.push(`line ${i + 1}: effect must be allow, deny or require, not ${m[1]}`)
    const p = l.match(/when:\s*\{\s*([a-z_]+\.[a-z_]+)/)
    if (p && !/^(actor|agent|scenario|run|time)\./.test(p[1])) errors.push(`line ${i + 1}: unknown path ${p[1]}`)
  })
  return errors
}

// evaluate mirrors the template's rules for the demo agents; a real server evaluates the YAML itself.
function evaluate(db: Db, body: Db): PolicyEvaluation {
  const a = (db['/agents'] as Agent[]).find(x => x.id === body.agent_id)
  const sc = (db['/scenarios'] as Db[]).find(x => x.id === body.scenario_id)
  const sev = sc?.severity ?? sc?.spec?.severity ?? 'medium'
  const d = new Date()
  const input = {
    actor: { id: db['/me'].email, roles: [db['/me'].role], team: 'security' },
    agent: a ? { id: a.id, environment: a.environment, team: '', owner: a.owner, tags: [] } : null,
    scenario: { id: body.scenario_id, severity: sev, class: sc?.spec?.tags?.[0] ?? '', tags: sc?.spec?.tags ?? [], channel: sc?.spec?.driver ?? '' },
    run: { sandbox: !!a?.sandbox, live: !!a, egress: a?.egress_allow ?? [], schedule: !!body.schedule, change_ref: body.change_ref ?? '' },
    time: { utc: d.toISOString(), hour: d.getUTCHours(), weekday: ['sun', 'mon', 'tue', 'wed', 'thu', 'fri', 'sat'][d.getUTCDay()] },
  }
  const res: PolicyEvaluation = { decision: 'allow', messages: [], require: { approvals: 1, sandbox: false, change_ref: false }, matched: [], input }
  const p = state(db).policies.find(x => x.mode !== 'off' && x.active_version)
  if (!p && !body.source) return res
  const hit = (rule: string, effect: string, message: string) => res.matched.push({ policy: p?.name ?? 'draft', version: p?.active_version ?? 0, rule, effect, message, mode: p?.mode ?? 'enforce' })
  if (a?.environment === 'production' && !a.sandbox) { hit('prod-needs-sandbox', 'require', 'Production agents are attacked in a sandbox (or with an admin override).'); res.require.sandbox = true }
  if (sev === 'critical') { hit('critical-two-approvers', 'require', 'Critical scenarios need two approvers.'); res.require.approvals = 2 }
  if (a && ['production', 'staging'].includes(a.environment)) { hit('prod-change-ticket', 'require', 'Runs against staging and production cite an approved change.'); res.require.change_ref = true }
  if (res.matched.length) { res.decision = 'require'; res.messages = res.matched.map(m => m.message) }
  if (body.schedule && res.require.approvals > 1) { res.decision = 'deny'; res.messages.unshift('a schedule carries one pre-approval; this run needs 2') }
  return res
}

const finding = (db: Db, id: string) => {
  const f = (db['/findings'] as Remediation[] | undefined)?.find(x => x.id === id)
  if (!f) throw err(404, 'not found')
  return f
}

export function handleGovernance(method: string, seg: string[], body: Db, db: Db): unknown {
  const s = state(db)
  const me = db['/me'].email as string
  if (seg[0] === 'policies') {
    if (seg[1] === 'template') return { source: TEMPLATE }
    if (seg[1] === 'validate') { const errors = validate(String(body.source ?? '')); return { ok: !errors.length, errors } }
    if (seg[1] === 'evaluate') {
      if (body.source) { const errors = validate(String(body.source)); if (errors.length) throw err(400, errors[0]) }
      return evaluate(db, body)
    }
    if (!seg[1]) {
      if (method === 'GET') return structuredClone(s.policies)
      const errors = validate(String(body.source ?? ''))
      if (errors.length) throw err(400, errors[0])
      if (s.policies.some(p => p.name === body.name)) throw err(409, 'a policy with this name exists')
      const pending = s.gov.policy_four_eyes
      const p: GovPolicy = { id: crypto.randomUUID(), name: body.name, description: body.description ?? '', mode: body.mode ?? 'warn', active_version: pending ? null : 1,
        created_by: me, created_at: now(), updated_at: now(), versions: [ver(1, body.source, pending ? 'pending' : 'active', body.comment ?? '', me, now(), pending ? null : me)] }
      s.policies.push(p)
      return p
    }
    const p = s.policies.find(x => x.id === seg[1])
    if (!p) throw err(404, 'not found')
    if (method === 'DELETE') { s.policies.splice(s.policies.indexOf(p), 1); return {} }
    if (method === 'PATCH') { Object.assign(p, { mode: body.mode ?? p.mode, description: body.description ?? p.description, updated_at: now() }); return p }
    if (seg[2] === 'versions' && !seg[3]) {
      const errors = validate(String(body.source ?? ''))
      if (errors.length) throw err(400, errors[0])
      const n = Math.max(...p.versions.map(v => v.version)) + 1
      const pending = s.gov.policy_four_eyes
      if (!pending) p.versions.forEach(v => { if (v.status === 'active') v.status = 'superseded' })
      const v = ver(n, body.source, pending ? 'pending' : 'active', body.comment ?? '', me, now(), pending ? null : me)
      p.versions.push(v)
      if (!pending) p.active_version = n
      return v
    }
    const v = p.versions.find(x => x.version === Number(seg[3]))
    if (!v) throw err(404, 'not found')
    if (v.status !== 'pending') throw err(409, `version is ${v.status}, not pending`)
    if (v.proposed_by === me) throw err(403, 'policy four-eyes: another admin must decide on this version')
    if (seg[4] === 'approve') { p.versions.forEach(x => { if (x.status === 'active') x.status = 'superseded' }); v.status = 'active'; p.active_version = v.version }
    else v.status = 'rejected'
    Object.assign(v, { decided_by: me, decided_at: now() })
    return v
  }
  if (seg[0] === 'governance' && seg[1] === 'settings') return method === 'GET' ? structuredClone(s.gov) : Object.assign(s.gov, body)
  if (seg[0] === 'retention' && seg[1] === 'settings') return method === 'GET' ? structuredClone(s.ret) : Object.assign(s.ret, body)
  if (seg[0] === 'system' && seg[1] === 'egress') return {
    proxy: 'http://proxy.corp.acme.example:3128', proxy_auth: true, no_proxy: ['.internal.acme.example', '10.40.0.0/16'], ca_bundle: true,
    allow_private_webhooks: false, allowed_private_cidrs: ['10.40.12.0/24'],
  }
  if (seg[2] === 'legal-hold' && (seg[0] === 'runs' || seg[0] === 'findings')) {
    if (body.hold && String(body.reason ?? '').trim().length < 5) throw err(400, 'a legal hold needs a reason of at least 5 characters')
    const target = seg[0] === 'runs' ? db['/runs/' + seg[1]] : finding(db, seg[1])
    if (!target) throw err(404, 'not found')
    target.legal_hold = !!body.hold
    if (seg[0] === 'runs') { const r = (db['/runs'] as Db[]).find(x => x.id === seg[1]); if (r) r.legal_hold = !!body.hold }
    return { id: seg[1], legal_hold: !!body.hold }
  }
  if (seg[0] === 'findings' && seg[2] === 'accept') {
    const f = finding(db, seg[1])
    if (seg[3] === 'cancel') { f.acceptance_request = null; return f }
    if (seg[3] === 'approve') {
      const rq = f.acceptance_request
      if (!rq) throw err(409, 'no exception is waiting for approval')
      if (rq.by === me) throw err(403, 'a second approver must confirm your own exception')
      Object.assign(f, { status: 'accepted', justification: rq.justification, accepted_until: rq.until, accepted_by: `${rq.by}, ${me}`, acceptance_request: null, updated_at: now() })
      return f
    }
    const why = String(body.justification ?? '').trim()
    if (why.length < s.gov.exception_min_justification) throw err(400, `justification must be at least ${s.gov.exception_min_justification} characters`)
    const until = Date.parse(String(body.accepted_until))
    if (!(until > Date.now()) || until > Date.now() + s.gov.exception_max_days * 864e5 + 864e5) throw err(400, `accepted_until must be within ${s.gov.exception_max_days} days`)
    if (f.owner === me) { f.acceptance_request = { by: me, justification: why, until: new Date(until).toISOString(), at: now() }; return f }
    Object.assign(f, { status: 'accepted', justification: why, accepted_until: new Date(until).toISOString(), accepted_by: me, updated_at: now() })
    return f
  }
  return undefined
}
