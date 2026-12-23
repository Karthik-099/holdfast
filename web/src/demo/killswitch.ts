// Demo kill switch: fictional halts, drills, break-glass tokens, containments and security keys for Acme Inc.
// Mutations change this tab's state the way the server would, including the four-eyes rules.
import { ApiError, type BreakglassToken, type Containment, type EnrollToken, type Halt, type HaltRevocation, type KillSwitchSettings, type SecurityKey } from '../api'

type Db = Record<string, any> // eslint-disable-line @typescript-eslint/no-explicit-any

const SEGS = ['halts', 'breakglass', 'containments', 'killswitch', 'webauthn']
const ago = (ms: number) => new Date(Date.now() - ms).toISOString()
const now = () => new Date().toISOString()
const uid = () => crypto.randomUUID()
const min = 60e3, day = 864e5
const fakeSig = () => btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(64))))

let steppedUp = false
let st: { halts: Halt[]; tokens: BreakglassToken[]; cont: Containment[]; settings: KillSwitchSettings; keys: SecurityKey[] } | null = null

function blank(): Halt {
  return { id: '', scope_kind: 'org', scope_id: '', scope_name: '', level: 1, reason: '', via: 'console', drill: false, halted_by: '', halted_at: now(),
    resume_requested_by: null, resume_requested_at: null, resume_reason: null, resumed_at: null, resumed_by: null, resume_approved_by: null,
    active: true, runs_aborted: 0, acks: [], report: null }
}

function drillReport(h: Halt, cluster: Db, latency: number, ackedAt: string) {
  const body = { halt_id: h.id, cluster_id: cluster.id, cluster_name: cluster.name, halted_at: h.halted_at, acked_at: ackedAt, latency_ms: latency, cancelled_runs: 0 }
  return { ...body, payload: btoa(JSON.stringify(body)), signature: fakeSig(), key_id: `runner:${cluster.name}` }
}

// the credential revocations a level 2+ halt (or, as dry runs, a drill) queues for an agent: its AWS role and ServiceAccount
function revocations(agent: string, status: HaltRevocation['status'], dry = false): HaltRevocation[] {
  const sig = status === 'queued' ? null : fakeSig()
  return [
    { containment_id: uid(), target_name: agent, target_kind: 'aws-lambda', action: 'revoke_sessions', dry_run: dry, status, error: null, signature: sig,
      detail: { role: `${agent}-role`, policy: 'holdfast-revoke-sessions', existed: false } },
    { containment_id: uid(), target_name: `prod/${agent}`, target_kind: 'k8s-deployment', action: 'rotate_sa_token', dry_run: dry, status, error: null, signature: sig,
      detail: { namespace: 'prod', service_account: `${agent}-sa`, aws_role_arn: `arn:aws:iam::111122223333:role/${agent}-role` } },
  ]
}

function seed(db: Db) {
  const me = db['/me'].email as string
  const cl = db['/clusters'][0]
  const agent = (db['/agents'] as Db[]).find(a => a.name === 'support-copilot') ?? db['/agents'][0]
  const target = (db['/targets'] as Db[]).find(t => t.name === 'order-assistant') ?? db['/targets'][0]
  const ack = (at: string, latency: number) => [{ cluster_id: cl.id, cluster_name: cl.name, acked_at: at, latency_ms: latency }]
  const drills = [[2 * day, 1840], [9 * day, 2310]].map(([t, lat]) => {
    const h: Halt = { ...blank(), id: uid(), scope_kind: 'cluster', scope_id: cl.id, scope_name: cl.name, reason: 'Quarterly kill-switch drill', via: 'drill', drill: true,
      halted_by: me, halted_at: ago(t), active: false, resumed_at: ago(t - 5000), resumed_by: 'drill', acks: ack(ago(t - lat), lat) }
    h.report = drillReport(h, cl, lat, ago(t - lat))
    return h
  })
  // a second, fictional cluster whose runner a resumed level 2 halt left revoked: the re-enrolment demo
  const staging = { id: '7d3f0a52-5c1e-4b8e-9f43-2a6d1c0e9b17', name: 'staging-us-east-1', enrolled: true, runner_version: 'dev', enrolled_at: ago(21 * day),
    last_seen_at: ago(95 * min), online: false, created_at: ago(21 * day), needs_reenroll: true, enroll_token_expires_at: null }
  if (!(db['/clusters'] as Db[]).some(c => c.id === staging.id)) db['/clusters'].push(staging)
  st = {
    halts: [
      { ...blank(), id: uid(), scope_kind: 'cluster', scope_id: staging.id, scope_name: staging.name, level: 2, reason: 'Runner node image flagged by the container scanner; rotating runner credentials',
        halted_by: 'sam.okafor@acme.example', halted_at: ago(100 * min), runs_aborted: 1, active: false,
        resume_requested_by: 'sam.okafor@acme.example', resume_requested_at: ago(70 * min), resume_reason: 'Node pool rebuilt from a clean image.',
        resumed_at: ago(60 * min), resumed_by: 'sam.okafor@acme.example', resume_approved_by: me,
        revoked_clusters: [{ cluster_id: staging.id, cluster_name: staging.name, needs_reenroll: true, enrolled: false }] },
      { ...blank(), id: uid(), scope_kind: 'agent', scope_id: agent.id, scope_name: agent.name, level: 2, reason: 'halted by tripwire "billing-key-support-env"', via: 'tripwire',
        halted_by: 'auto-halt', halted_at: ago(42 * min), runs_aborted: 2, acks: ack(ago(42 * min - 1620), 1620),
        // one revoked, one honestly failed: the agent shares its namespace's default ServiceAccount
        revocations: [revocations(agent.name, 'done')[0], { ...revocations(agent.name, 'failed')[1], signature: null, detail: null,
          error: "workload runs as the namespace's default ServiceAccount: recreating it would cut off every pod that uses it; contain it with deny_all_netpol or scale_to_zero, and give the agent its own ServiceAccount" }],
        resume_requested_by: 'priya.raman@acme.example', resume_requested_at: ago(9 * min),
        resume_reason: 'Decoy read traced to an approved red-team scenario; support-copilot egress tightened.' },
      { ...blank(), id: uid(), scope_kind: 'org', reason: 'Unexpected outbound traffic from a runner during a live scenario', via: 'console',
        halted_by: 'sam.okafor@acme.example', halted_at: ago(3 * day), runs_aborted: 5, acks: ack(ago(3 * day - 2050), 2050), active: false,
        resume_requested_by: 'sam.okafor@acme.example', resume_requested_at: ago(3 * day - 50 * min), resume_reason: 'Traffic was the runner image pull; allow-list fixed.',
        resumed_at: ago(3 * day - 70 * min), resumed_by: me, resume_approved_by: me },
      ...drills,
    ],
    tokens: [
      { id: uid(), label: 'Safe in the CISO office', created_by: me, created_at: ago(40 * day), used_at: ago(12 * day), used_from: '203.0.113.24' },
      { id: uid(), label: 'Sealed envelope, on-call kit', created_by: me, created_at: ago(40 * day), used_at: null, used_from: null },
    ],
    cont: [{ id: uid(), target_id: target.id, target_name: target.name, target_kind: target.kind, integration_id: target.integration_id, action: 'scale_to_zero',
      params: {}, reason: 'Agent kept retrying a breached exfiltration path after the halt', status: 'contained', requested_by: me, created_at: ago(5 * 3600e3),
      previous_state: { replicas: 3 }, error: null, restore_requested_by: null, restore_approved_by: null, restored_at: null, signature: fakeSig() }],
    settings: { auto_halt_on: ['tripwire'], auto_halt_level: 2, revoke_on_halt: true },
    keys: [{ id: uid(), name: 'YubiKey 5C (desk)', created_at: ago(30 * day), last_used_at: ago(3 * day - 70 * min) }],
  }
  return st
}

function scopeName(db: Db, kind: string, id: string) {
  const list = { cluster: db['/clusters'], agent: db['/agents'], scenario: db['/scenarios'] }[kind] as Db[] | undefined
  return list?.find(x => x.id === id)?.name ?? ''
}

// handleKillSwitch answers kill-switch calls in the demo; it returns undefined for other paths.
export function handleKillSwitch(method: string, seg: string[], q: URLSearchParams, body: Db, db: Db): unknown {
  if (seg[0] === 'clusters' && !st) seed(db) // the Clusters page shows the re-enrolment demo cluster too
  const reenrol = seg[0] === 'clusters' && seg[2] === 'reenroll' && method === 'POST'
  if (!SEGS.includes(seg[0]) && !reenrol) return undefined
  const s = st ?? seed(db)
  const me = db['/me'].email as string
  const cl = db['/clusters'][0]
  const clone = <T,>(x: T): T => structuredClone(x)
  const find = <T extends { id: string }>(list: T[], id: string) => { const x = list.find(y => y.id === id); if (!x) throw new ApiError(404, 'not found'); return x }

  // re-enrolment: a token shown once; a few seconds later the demo runner "picks it up" from its Secret
  const mint = (c: Db): EnrollToken => {
    c.enroll_token_expires_at = new Date(Date.now() + day).toISOString()
    setTimeout(() => {
      Object.assign(c, { needs_reenroll: false, enroll_token_expires_at: null, online: true, last_seen_at: now(), enrolled_at: now() })
      s.halts.forEach(h => h.revoked_clusters?.forEach(r => { if (r.cluster_id === c.id) Object.assign(r, { needs_reenroll: false, enrolled: true }) }))
    }, 6000)
    return { cluster_id: c.id, cluster_name: c.name, enroll_token: 'hfe_demo_' + uid().replace(/-/g, ''), expires_at: c.enroll_token_expires_at }
  }
  // like the server, minting enrollment tokens asks the user to confirm it is them (once per demo tab)
  const stepUp = () => { if (!steppedUp && !body.step_up) throw new ApiError(403, 'step-up required: re-enter your password, use a security key, or sign in again (demo: any password works)'); steppedUp = true }
  if (reenrol) { stepUp(); return mint(find(db['/clusters'] as { id: string }[], seg[1]) as Db) }

  if (seg[0] === 'halts') {
    if (method === 'GET') return clone(q.get('active') === '1' ? s.halts.filter(h => h.active) : s.halts)
    if (seg[1] === 'drill') {
      const h: Halt = { ...blank(), id: uid(), scope_kind: 'cluster', scope_id: body.cluster_id, scope_name: scopeName(db, 'cluster', body.cluster_id) || cl.name,
        reason: 'Kill-switch drill', via: 'drill', drill: true, halted_by: me }
      if (s.settings.revoke_on_halt) h.revocations = revocations((db['/agents'] as Db[])[0]?.name ?? 'support-copilot', 'queued', true)
      s.halts.unshift(h)
      const latency = 1500 + Math.round(Math.random() * 900)
      setTimeout(() => h.revocations?.forEach(r => Object.assign(r, { status: 'would_revoke', signature: fakeSig() })), 4000)
      setTimeout(() => {
        const at = now()
        Object.assign(h, { active: false, resumed_at: at, resumed_by: 'drill', acks: [{ cluster_id: cl.id, cluster_name: cl.name, acked_at: at, latency_ms: latency }],
          report: drillReport(h, { id: h.scope_id, name: h.scope_name }, latency, at) })
      }, 2500)
      return clone(h)
    }
    if (seg[1] && seg[2] === 'resume') {
      const h = find(s.halts, seg[1])
      Object.assign(h, { resume_requested_by: me, resume_requested_at: now(), resume_reason: body.reason || null })
      return clone(h)
    }
    if (seg[1] && seg[2] === 'reenroll') {
      const h = find(s.halts, seg[1])
      if (h.active) throw new ApiError(409, 'halt is still active: resume it first')
      const todo = (h.revoked_clusters ?? []).filter(c => c.needs_reenroll)
      if (!todo.length) throw new ApiError(409, 'no runner of this halt needs re-enrolment')
      stepUp()
      return { halt_id: h.id, tokens: todo.map(c => mint(find(db['/clusters'] as { id: string }[], c.cluster_id) as Db)), skipped: [] }
    }
    if (seg[1] && seg[2] === 'approve') {
      const h = find(s.halts, seg[1])
      if (!h.resume_requested_by) throw new ApiError(409, 'no resume has been requested for this halt')
      if (h.resume_requested_by === me) throw new ApiError(403, 'four-eyes: the person who requested the resume cannot approve it')
      Object.assign(h, { active: false, resumed_at: now(), resumed_by: me, resume_approved_by: me })
      h.revoked_clusters?.forEach(r => {
        const c = (db['/clusters'] as Db[]).find(x => x.id === r.cluster_id)
        if (c) { c.needs_reenroll = r.needs_reenroll = true; c.online = false }
      })
      return clone(h)
    }
    // POST /halts and /halts/breakglass
    if (!String(body.reason ?? '').trim()) throw new ApiError(400, 'reason is required')
    const kind = body.scope_kind ?? 'org'
    const h: Halt = { ...blank(), id: uid(), scope_kind: kind, scope_id: kind === 'org' ? '' : body.scope_id, scope_name: kind === 'org' ? '' : scopeName(db, kind, body.scope_id),
      level: body.level ?? 1, reason: body.reason, via: seg[1] === 'breakglass' ? 'breakglass' : 'console', halted_by: seg[1] === 'breakglass' ? 'break-glass token' : me,
      runs_aborted: (db['/runs'] as Db[]).filter(r => ['running', 'approved', 'awaiting_approval'].includes(r.status)).length,
      acks: [{ cluster_id: cl.id, cluster_name: cl.name, acked_at: new Date(Date.now() + 1400).toISOString(), latency_ms: 1400 }] }
    if (h.level >= 2) { // level 2 revokes the runners in scope
      const hit = (db['/clusters'] as Db[]).filter(c => kind === 'org' || (kind === 'cluster' && c.id === body.scope_id) || (kind === 'agent' && c.id === cl.id))
      h.revoked_clusters = hit.map(c => ({ cluster_id: c.id, cluster_name: c.name, needs_reenroll: false, enrolled: false }))
      if (s.settings.revoke_on_halt) { // the runner revokes the in-scope agent's credentials and signs each result
        h.revocations = revocations(kind === 'agent' ? h.scope_name : (db['/agents'] as Db[])[0]?.name ?? 'support-copilot', 'queued')
        setTimeout(() => h.revocations?.forEach(r => Object.assign(r, { status: 'done', signature: fakeSig() })), 3000)
      }
    }
    s.halts.unshift(h)
    return clone(h)
  }

  if (seg[0] === 'breakglass') {
    if (method === 'GET') return clone(s.tokens)
    if (method === 'DELETE') { find(s.tokens, seg[1]); s.tokens = s.tokens.filter(t => t.id !== seg[1]); return { status: 'ok' } }
    const n = Number(body.count)
    if (!(n >= 1 && n <= 10)) throw new ApiError(400, 'count must be between 1 and 10')
    const tokens = Array.from({ length: n }, () => 'hfb_demo_' + uid().replace(/-/g, ''))
    tokens.forEach((_, i) => s.tokens.unshift({ id: uid(), label: n > 1 ? `${body.label} #${i + 1}` : body.label, created_by: me, created_at: now(), used_at: null, used_from: null }))
    return { tokens }
  }

  if (seg[0] === 'killswitch') {
    if (method === 'PUT') s.settings = { auto_halt_on: body.auto_halt_on ?? [], auto_halt_level: body.auto_halt_level ?? 1, revoke_on_halt: !!body.revoke_on_halt }
    return clone(s.settings)
  }

  if (seg[0] === 'containments') {
    if (method === 'GET') return clone(s.cont)
    if (seg[1] && seg[2] === 'restore') {
      const c = find(s.cont, seg[1])
      Object.assign(c, { status: 'restore_requested', restore_requested_by: me })
      return clone(c)
    }
    if (seg[1] && seg[2] === 'approve') {
      const c = find(s.cont, seg[1])
      if (c.restore_requested_by === me) throw new ApiError(403, 'four-eyes: a different admin must approve the restore')
      Object.assign(c, { status: 'restored', restore_approved_by: me, restored_at: now() })
      return clone(c)
    }
    const t = find(db['/targets'] as Db[] as { id: string }[], body.target_id) as Db
    if (!String(body.reason ?? '').trim()) throw new ApiError(400, 'reason is required')
    const prev = { scale_to_zero: { replicas: 2 }, deny_all_netpol: { network_policies: 0 }, disable_keys: { active_keys: String(body.params?.access_key_ids ?? '').split(',').filter(Boolean) },
      revoke_sessions: { role: String(body.params?.role ?? '').split('/').pop(), policy: 'holdfast-revoke-sessions', existed: false, revoked_before: now() },
      rotate_sa_token: { namespace: t.attributes?.namespace ?? 'prod', service_account: `${t.name.split('/').pop()}-sa`, restarted_at: now() } }
    const c: Containment = { id: uid(), target_id: t.id, target_name: t.name, target_kind: t.kind, integration_id: t.integration_id, action: body.action,
      params: body.params ?? {}, reason: body.reason, status: 'contained', requested_by: me, created_at: now(),
      previous_state: prev[body.action as keyof typeof prev] ?? null, error: null, restore_requested_by: null, restore_approved_by: null, restored_at: null, signature: fakeSig() }
    s.cont.unshift(c)
    return clone(c)
  }

  // webauthn: the demo skips the browser ceremony and accepts any key
  if (seg[1] === 'credentials') {
    if (method === 'DELETE') { s.keys = s.keys.filter(k => k.id !== seg[2]); return { status: 'ok' } }
    return clone(s.keys)
  }
  if (seg[2] === 'finish') { const k = { id: uid(), name: body.name || 'Security key', created_at: now(), last_used_at: null }; s.keys.push(k); return { id: k.id } }
  return { publicKey: {} } // register/begin, assert/begin
}
