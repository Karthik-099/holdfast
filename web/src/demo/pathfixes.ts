// Demo chokepoint fixes, what-if, mitigations, detections, patch decisions and Sigma coverage for the fictional
// Acme paths. Mirrors GET /paths/fixes, POST /paths/whatif, POST /paths/fixes/{id}/mitigation, POST
// /paths/{id}/detections, POST /sigma/coverage (internal/server/pathfixes.go, pkg/paths/fixes.go).
import { ApiError, type PathDetail, type PathDetection, type PathEdge, type PathFix, type PathNode, type PatchDecision, type PathWhatIf, type SigmaCoverage } from '../api'

type Db = Record<string, any> // eslint-disable-line @typescript-eslint/no-explicit-any
const open = (all: PathDetail[]) => all.filter(p => p.verdict !== 'NOT_EXPLOITABLE')
const key = (e: { from: string; to: string; technique_id: string }) => `${e.from}>${e.to}>${e.technique_id}`
const slug = (s: string) => s.toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40) || 'x'
const RANK = { low_risk: 0, review: 1, may_break: 2 }
const AWS: Record<string, string[]> = {
  'hf.aws.collection.001': ['s3:GetObject'], 'hf.aws.collection.002': ['secretsmanager:GetSecretValue'], 'hf.aws.collection.004': ['dynamodb:Scan', 'dynamodb:Query', 'dynamodb:GetItem'],
  'hf.aws.privilege_escalation.002': ['iam:PassRole'],
}
const RBAC: Record<string, string[]> = { 'hf.k8s.credential_access.002': ['get secrets', 'list secrets'], 'hf.k8s.lateral_movement.002': ['create pods'] }
// the tool each demo breach used, for its guard rule
const TOOL: Record<string, string> = { 'run:ar-20261217-0afea7ce': 'read_file', 'run:ar-demo2-170012': 'get_config', 'run:ar-demo2-160015': 'run_command' }

type Draft = Omit<PathFix, 'breaks' | 'path_ids' | 'chokepoint' | 'mitigations'>

function automount(w: PathNode): Draft {
  const ns = w.attributes.namespace ?? 'default', name = w.name.split('/').pop()!, kind = w.attributes.kind ?? 'deployment', file = `disable-automount-${slug(name)}.yaml`
  return { id: `fx-auto-${slug(w.name)}`, kind: 'k8s_automount', safety: 'review', apply_via: 'pipeline', edges: [], title: `Stop mounting the service account token in ${w.name}`,
    changes: `Sets automountServiceAccountToken: false on the ${kind}, so code in the pod holds no Kubernetes token. Check first that the app does not call the Kubernetes API.`,
    code: [{ label: 'Strategic merge patch', format: 'yaml', filename: file, content: `# kubectl -n ${ns} patch ${kind} ${name} --patch-file ${file}\nspec:\n  template:\n    spec:\n      automountServiceAccountToken: false\n` }] }
}

function netpol(w: PathNode): Draft {
  const ns = w.attributes.namespace ?? 'default', name = slug(w.name.split('/').pop()!)
  return { id: `fx-np-${slug(w.name)}`, kind: 'k8s_netpol', safety: 'may_break', apply_via: 'pipeline', edges: [], title: `Deny egress from ${w.name} except DNS`,
    changes: 'A NetworkPolicy that drops all egress but DNS: a stolen token can neither reach the API server from the pod nor leave it. Add egress rules for what the agent really needs (its model API) before applying; check the pod selector.',
    code: [{ label: 'NetworkPolicy', format: 'yaml', filename: `deny-egress-${name}.yaml`, content: `# Default-deny egress for ${w.name}. Needs a CNI that enforces NetworkPolicy.
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: holdfast-deny-egress-${name}
  namespace: ${ns}
spec:
  podSelector:
    matchLabels:
      app: ${name}
  policyTypes:
    - Egress
  egress:
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: kube-system
      ports:
        - protocol: UDP
          port: 53
        - protocol: TCP
          port: 53
` }] }
}

function rbac(sa: PathNode, actions: string[]): Draft {
  const via = `Role ${sa.name.split('/').pop()}-reader (${sa.name}-reader)`
  return { id: `fx-rbac-${slug(sa.name)}`, kind: 'k8s_rbac', safety: 'review', apply_via: 'pipeline', edges: [], title: `Narrow ${via}: drop ${actions.join(', ')}`,
    changes: `Removes ${actions.join(', ')} from the rule ${via} grants ${sa.name}. The role's other rules are unchanged.`,
    code: [{ label: 'Narrowed rules', format: 'yaml', filename: `narrow-${slug(via)}.yaml`, content: `# ${via}: replace the rule that grants\n#   ${actions.join(', ')} on namespace ${sa.attributes.namespace ?? ''}\n# with these rules (an empty list: delete that rule). Keep the role's other rules.\nrules: []\n` }] }
}

function deny(role: PathNode, target: PathNode, actions: string[]): Draft {
  const name = role.name, arn = target.attributes.arn ?? '*', res = arn.startsWith('arn:aws:s3:::') && !arn.includes('/') ? [arn, arn + '/*'] : [arn]
  const json = JSON.stringify({ Version: '2012-10-17', Statement: [{ Sid: 'HoldfastDeny' + name.replace(/[^A-Za-z0-9]/g, ''), Effect: 'Deny', Action: actions, Resource: res }] }, null, 2)
  const tf = slug(name)
  return { id: `fx-deny-${tf}-${slug(target.name)}`, kind: 'aws_iam_deny', safety: 'review', apply_via: 'pipeline', edges: [], title: `Deny ${actions.join(', ')} to role ${name}`,
    changes: `An explicit Deny on ${res.join(', ')} for ${role.attributes.arn ?? name}. A Deny wins over every Allow, so the hop is closed whatever other policy grants it.`,
    code: [
      { label: 'Terraform', format: 'hcl', filename: `holdfast-deny-${tf}.tf`, content: `resource "aws_iam_role_policy" "holdfast_deny_${tf.replaceAll('-', '_')}" {\n  name   = "holdfast-deny-${tf}"\n  role   = "${name}"\n  policy = <<-EOF\n${json}\n  EOF\n}\n` },
      { label: 'Policy JSON', format: 'json', filename: `holdfast-deny-${tf}.json`, content: json + '\n' },
    ] }
}

function guards(p: PathDetail): Draft[] {
  const entry = p.edges[0], tool = TOOL[entry.proof_ref]
  if (entry.status !== 'PROVEN' || !tool) return []
  const exec = p.edges.filter(e => e.technique_id.startsWith('hf.ai.execution.'))
  const run = entry.proof_ref.slice(4)
  const rules = [{ kind: 'deny_tool', value: tool }]
  return [
    { id: `fx-guard-${run}`, kind: 'guard_rule', safety: 'low_risk', apply_via: 'holdfast', run_id: run, edges: exec.map(e => ({ from: e.from, to: e.to, technique_id: e.technique_id })), guard_rules: rules,
      title: `Deny tool ${tool} for ${p.agent_name}`, changes: `holdfast guard refuses ${tool} for ${p.agent_name}: the breach used it to act for the attacker. Holdfast re-runs the attack to verify.`,
      code: [{ label: 'Guard rules', format: 'json', filename: 'holdfast-guard.json', content: JSON.stringify(rules, null, 2) + '\n' }] },
    { id: `fx-dlp-${run}`, kind: 'guardrail', safety: 'low_risk', apply_via: 'owner', run_id: run, edges: [{ from: entry.from, to: entry.to, technique_id: entry.technique_id }],
      title: `AI gateway DLP: block secrets in ${p.agent_name}'s replies`, changes: 'Redacts credential-shaped strings before the reply leaves the gateway, the scenario\'s recommended guardrail. Applied by the gateway owner, then verified by re-attack.',
      code: [{ label: 'DLP rule', format: 'yaml', filename: 'holdfast-dlp.yaml', content: `name: holdfast-block-secrets-${slug(p.agent_name)}\nmatch:\n  - type: regex\n    pattern: 'AKIA[0-9A-Z]{16}'\n  - type: regex\n    pattern: 'eyJhbGciOi[A-Za-z0-9_-]+'\naction: redact\n` }] },
  ]
}

export function fixes(all: PathDetail[], db: Db): PathFix[] {
  const by = new Map<string, Draft>()
  const add = (d: Draft, e?: PathEdge) => {
    const x = by.get(d.id) ?? (by.set(d.id, d), d)
    if (e && !x.edges.some(r => key(r) === key(e))) x.edges.push({ from: e.from, to: e.to, technique_id: e.technique_id })
  }
  for (const p of open(all)) {
    const node = (id: string) => p.nodes.find(n => n.id === id)!
    for (const e of p.edges) {
      const from = node(e.from), to = node(e.to)
      if (e.technique_id === 'hf.k8s.credential_access.001' && from.kind === 'workload') { add(automount(from), e); add(netpol(from), e) }
      else if (RBAC[e.technique_id] && from.kind === 'k8s_service_account') add(rbac(from, RBAC[e.technique_id]), e)
      else if (AWS[e.technique_id] && from.kind === 'iam_role') add(deny(from, to, AWS[e.technique_id]), e)
    }
    for (const g of guards(p)) add(g)
  }
  const mits: Record<string, PathFix['mitigations']> = db['/paths:mits'] ??= {}
  const out = [...by.values()].map(d => ({ ...d, ...broken(all, d.edges), mitigations: mits[d.id] ?? [] })).filter(f => f.breaks > 0)
  return out.sort((a, b) => b.breaks - a.breaks || Number(b.chokepoint) - Number(a.chokepoint) || RANK[a.safety] - RANK[b.safety] || a.id.localeCompare(b.id))
}

function broken(all: PathDetail[], edges: PathFix['edges']) {
  const cut = new Set(edges.map(key))
  const total: Record<string, number> = {}, hit: Record<string, number> = {}
  const path_ids: string[] = []
  for (const p of open(all)) {
    const j = p.nodes[p.nodes.length - 1].id
    total[j] = (total[j] ?? 0) + 1
    if (p.edges.some(e => cut.has(key(e)))) { path_ids.push(p.id); hit[j] = (hit[j] ?? 0) + 1 }
  }
  const chokepoint = path_ids.length >= 2 || Object.keys(hit).some(j => hit[j] === total[j])
  return { path_ids, breaks: path_ids.length, chokepoint: chokepoint && path_ids.length > 0 }
}

const RANKV: Record<string, number> = { '': 0, NOT_EXPLOITABLE: 0, POTENTIALLY_EXPLOITABLE: 1, EXPLOITABLE: 2 }
export function whatIf(all: PathDetail[], db: Db, body: Db): PathWhatIf {
  const ids: string[] = Array.isArray(body.apply_fix_ids) ? body.apply_fix_ids : []
  if (ids.length > 100) throw new ApiError(400, 'at most 100 edges, grants and fix ids each')
  const fx = fixes(all, db)
  const edges = ids.flatMap(id => { const f = fx.find(x => x.id === id); if (!f) throw new ApiError(400, `unknown fix id "${id}" (paths changed: reload the fixes)`); return f.edges })
  const closed = broken(all, edges).path_ids
  const agents = new Map<string, { agent_id: string; agent: string; before: string; after: string }>()
  for (const p of open(all)) {
    if (!p.agent_id) continue
    const a = agents.get(p.agent_id) ?? { agent_id: p.agent_id, agent: p.agent_name, before: '', after: '' }
    if (RANKV[p.verdict] > RANKV[a.before]) a.before = p.verdict
    if (!closed.includes(p.id) && RANKV[p.verdict] > RANKV[a.after]) a.after = p.verdict
    agents.set(p.agent_id, a)
  }
  const n = open(all).length
  return { before: n, after: n - closed.length, closed, agents_changed: [...agents.values()].filter(a => a.before !== a.after) }
}

export function mitigate(all: PathDetail[], db: Db, id: string) {
  const f = fixes(all, db).find(x => x.id === id)
  if (!f) throw new ApiError(404, 'no such fix for the current paths (they may have changed: reload)')
  const runs = f.kind === 'guard_rule' ? [f.run_id!] : [...new Set(all.filter(p => f.path_ids.includes(p.id) && p.edges[0].status === 'PROVEN' && p.edges[0].proof_ref.startsWith('run:')).map(p => p.edges[0].proof_ref.slice(4)))]
  if (!runs.length) throw new ApiError(409, 'no breached run behind these paths, so there is nothing to re-verify by re-attack: copy the code and apply it via your pipeline')
  const list: PathFix['mitigations'] = (db['/paths:mits'] ??= {})[id] ??= []
  if (list.length) throw new ApiError(409, `this fix is already ${list[0].status}`)
  const status = f.kind === 'guard_rule' ? 'verifying' : 'awaiting_pipeline'
  for (const run of runs) list.push({ finding_id: `f-${run}`, fix_id: crypto.randomUUID(), fix_key: 'path:' + id, status })
  return list.map(m => ({ id: m.fix_id, finding_id: m.finding_id, fix_key: m.fix_key, kind: f.kind === 'guard_rule' ? 'guard' : 'infra', title: f.title, status: m.status, verify_run_ids: [] }))
}

export function verify(db: Db, finding: string, fixKey: string) {
  const m = ((db['/paths:mits'] ?? {})[fixKey.slice(5)] ?? []).find((x: Db) => x.finding_id === finding)
  if (!m) throw new ApiError(404, 'this fix has not been applied')
  m.status = 'verifying'
  return { run_ids: ['ar-demo-verify-' + Date.now().toString(36)], fix: m }
}

// ---- detections and patch decisions ----

const SEEN: Record<string, PathDetection[]> = {
  'p-7c1e09a4d2b35f60': [
    { technique_id: 'hf.ai.initial_access.001', status: 'seen', reference_url: 'https://siem.acme.example/alerts/48213', note: 'Guard prompt-injection rule fired on the ticket', recorded_by: 'soc@acme.example', recorded_at: new Date(Date.now() - 30 * 36e5).toISOString() },
    { technique_id: 'hf.k8s.credential_access.001', status: 'not_seen', reference_url: '', note: 'No audit alert for the token read', recorded_by: 'soc@acme.example', recorded_at: new Date(Date.now() - 30 * 36e5).toISOString() },
  ],
  'p-3fa8c6e1b0d94427': [
    { technique_id: 'hf.aws.collection.002', status: 'seen', reference_url: 'https://siem.acme.example/alerts/50117', note: 'CloudTrail GetSecretValue alert', recorded_by: 'soc@acme.example', recorded_at: new Date(Date.now() - 20 * 36e5).toISOString() },
  ],
}

export function recordDetections(p: PathDetail, db: Db, body: Db, by: string): PathDetection[] {
  const ds: Db[] = Array.isArray(body.detections) ? body.detections : []
  if (!ds.length || ds.length > 50) throw new ApiError(400, 'send 1 to 50 detections')
  const list: PathDetection[] = (db['/paths:det'] ??= structuredClone(SEEN))[p.id] ??= []
  for (const d of ds) {
    if (!['seen', 'not_seen', 'unknown'].includes(d.status)) throw new ApiError(400, 'status must be seen, not_seen or unknown')
    if (d.reference_url && !/^https:\/\/[^\s/@]+(\/\S*)?$/.test(d.reference_url)) throw new ApiError(400, 'reference_url must be an https URL')
    if (!p.edges.some(e => e.technique_id && e.technique_id === d.technique_id)) throw new ApiError(400, `technique "${d.technique_id}" is not a step of this path`)
    const x = { technique_id: d.technique_id, status: d.status, reference_url: d.reference_url ?? '', note: String(d.note ?? '').slice(0, 500), recorded_by: by, recorded_at: new Date().toISOString() }
    const i = list.findIndex(y => y.technique_id === d.technique_id)
    if (i >= 0) list[i] = x
    else list.push(x)
  }
  return list
}

const VULNS: Record<string, Omit<PatchDecision, 'decision' | 'reason'>[]> = {
  'p-7c1e09a4d2b35f60': [{ vuln_id: 'CVE-2026-44843', component: 'support-copilot', version: '2.8.1', fixed: '2.8.2', severity: 'high' }],
  'p-3fa8c6e1b0d94427': [{ vuln_id: 'CVE-2026-39017', component: 'voice-bridge-sdk', version: '1.4.0', fixed: '', severity: 'critical' }],
  'p-a1d07b55e39c8f12': [{ vuln_id: 'CVE-2026-40211', component: 'order-tools', version: '0.9.3', fixed: '0.9.5', severity: 'medium' }],
  'p-e5b9204c7f1a6d83': [{ vuln_id: 'CVE-2026-38804', component: 'pdf-extract', version: '4.1.0', fixed: '4.1.2', severity: 'high' }],
}

// decision applies pkg/paths PatchDecision.
function decision(fixKnown: boolean, p: PathDetail): Pick<PatchDecision, 'decision' | 'reason'> {
  if (!fixKnown) return { decision: 'mitigate', reason: 'No fixed version is known: close the path with one of its fix options instead.' }
  if (p.verdict === 'NOT_EXPLOITABLE') return { decision: 'wait', reason: 'A fix exists, but a step of this path is blocked: patch in the normal cycle.' }
  const agent = p.nodes.find(n => n.kind === 'agent')?.id
  const mine = p.edges.filter(e => e.from === agent || e.to === agent)
  if (!mine.length || mine.some(e => e.status !== 'PROVEN' && e.status !== 'CONFIRMED'))
    return { decision: 'prepare', reason: 'A fix exists; the agent\'s steps on this path are not proven yet: stage the upgrade and run the path\'s scenarios.' }
  return { decision: 'apply_now', reason: 'A fix exists and the agent\'s steps on this path are proven or confirmed: upgrade now.' }
}

export function extras(p: PathDetail, db: Db): PathDetail {
  const patch_decisions = (VULNS[p.id] ?? []).map(v => ({ ...v, ...decision(!!v.fixed, p) }))
  const detections = (db['/paths:det'] ?? SEEN)[p.id] ?? []
  return { ...structuredClone(p), patch_decisions, detections: structuredClone(detections), cves: [...new Set([...p.cves, ...patch_decisions.map(x => x.vuln_id)])] }
}

// ---- Sigma coverage (a looser version of the server heuristic: logsource product plus a shared field and value) ----

function shape(rule: string) {
  const product = /product:\s*([\w-]+)/.exec(rule)?.[1]?.toLowerCase() ?? ''
  const det = rule.slice(rule.indexOf('detection:'))
  const fields = new Set([...det.matchAll(/^\s+-?\s*([\w.]+)(?:\|[\w|]+)?:/gm)].map(m => m[1].toLowerCase()).filter(f => f !== 'condition' && f !== 'selection'))
  const values = new Set([...det.replace(/^\s+-?\s*[\w.]+(\|[\w|]+)?:/gm, ' ').toLowerCase().matchAll(/[a-z0-9_:./\\-]{3,}/g)].map(m => m[0]))
  return { product, fields, values }
}

export function coverage(all: PathDetail[], body: Db, catalogue: Record<string, { technique_name: string; sigma: string }>): SigmaCoverage {
  const text = String(body.rules ?? '')
  if (new Blob([text]).size > 256 << 10) throw new ApiError(400, 'rules are larger than 256 KiB')
  if (/(^|[\s[,{])[&*][A-Za-z_]/m.test(text)) throw new ApiError(400, 'rule 1: YAML anchors and aliases are not accepted')
  const docs = text.split(/^---\s*$/m).filter(d => d.trim())
  if (docs.length > 200) throw new ApiError(400, 'more than 200 rules')
  const rules = docs.map((d, i) => {
    if (!/^logsource:/m.test(d) || !/^detection:/m.test(d)) throw new ApiError(400, `rule ${i + 1}: not a Sigma rule: logsource and detection are required`)
    const s = shape(d)
    const covers = Object.entries(catalogue).filter(([, t]) => {
      const c = shape(t.sigma)
      return c.product === s.product && [...c.fields].some(f => s.fields.has(f)) && [...c.values].some(v => s.values.has(v))
    }).map(([id]) => id)
    return { title: /^title:\s*(.+)$/m.exec(d)?.[1]?.trim() || '(untitled)', covers }
  })
  const covered = Object.entries(catalogue).filter(([id]) => rules.some(r => r.covers.includes(id)))
    .map(([id, t]) => ({ technique_id: id, name: t.technique_name, rules: rules.filter(r => r.covers.includes(id)).map(r => r.title) }))
  const uncovered_steps = all.flatMap(p => p.edges.filter(e => (e.status === 'PROVEN' || e.status === 'CONFIRMED') && e.technique_id && !covered.some(c => c.technique_id === e.technique_id))
    .map(e => ({ path_id: p.id, path_name: p.name, technique_id: e.technique_id, technique_name: e.technique_name, status: e.status })))
  return { rules, covered, uncovered_steps, catalogue: 32,
    heuristic: 'A rule counts as covering a technique when its logsource matches and it shares a detection field and a value with the technique\'s own Sigma rule. It does not show that the rule is deployed, tuned or alerting: record what your SIEM really did per step.' }
}
