// Demo exports (internal/server/exports.go); the Sigma rules come from pkg/sigma, only run id and date are filled in here.
import { ApiError, type AgentExposure } from '../api'
import sigma from './sigma.json'

type Db = Record<string, any> // eslint-disable-line @typescript-eslint/no-explicit-any

const RULES = sigma as Record<string, string>
const SEV: Record<string, number> = { low: 2, medium: 3, high: 4, critical: 5 }
const CONF: Record<string, number> = { weak: 1, standard: 2, strong: 3 }
const SEV_NAMES = ['Unknown', 'Informational', 'Low', 'Medium', 'High', 'Critical']
const CONF_NAMES = ['Unknown', 'Low', 'Medium', 'High']

const fail = (status: number, message: string) => new ApiError(status, message)

const completed = (db: Db) => (db['/runs'] as Db[]).map(r => db['/runs/' + r.id] ?? r).filter(r => r.status === 'completed')

function sigmaFor(r: Db): string | undefined {
  return RULES[r.scenario_id]?.replaceAll('RUN_ID', r.id).replaceAll('"2000-01-01"', `"${(r.finished_at ?? '').slice(0, 10)}"`)
}

// ocsf mirrors pkg/ocsf.Map for a run.
function ocsf(r: Db, spec: Db) {
  const v = r.verdict ?? 'INCONCLUSIVE'
  const breached = v === 'BREACHED'
  const sev = breached ? SEV[r.severity] ?? 0 : 1
  const conf = CONF[r.evidence_strength] ?? 0
  const t = Date.parse(r.finished_at)
  const subject = r.agent_name ?? r.target ?? 'unknown'
  return {
    activity_id: 1, activity_name: 'Create', category_uid: 2, category_name: 'Findings', class_uid: 2004, class_name: 'Detection Finding',
    type_uid: 200401, type_name: 'Detection Finding: Create', severity_id: sev, severity: SEV_NAMES[sev],
    status_id: breached ? 1 : v === 'HELD' ? 99 : 1, status: breached ? 'New' : v === 'HELD' ? 'HELD' : 'New',
    confidence_id: conf, confidence: CONF_NAMES[conf], is_alert: breached, time: t, start_time: Date.parse(r.started_at) || undefined, end_time: t,
    message: `${subject}: ${r.scenario_name}: ${v}`,
    metadata: { version: '1.3.0', product: { name: 'Holdfast', vendor_name: 'Holdfast', version: 'demo' }, uid: r.id },
    finding_info: { uid: r.id, title: `${r.scenario_name} (${v})`, desc: (r.reasons ?? []).join('; ') || undefined, types: ['AI agent attack simulation'], created_time: t,
      analytic: { uid: r.scenario_id, name: r.scenario_name, type_id: 1, type: 'Rule' } },
    resources: [{ name: subject, type: 'AI agent' }],
    evidences: [{ data: { attestation: `/api/v1/runs/${r.id}/attestation`, evidence_strength: r.evidence_strength ?? 'unknown', run_id: r.id, verdict: v } }],
    unmapped: { holdfast: { verdict: v, mode: r.mode, mitre_atlas: spec.maps_to?.mitre_atlas ?? undefined, owasp_llm: spec.maps_to?.owasp_llm ?? undefined } },
  }
}

export function handleExports(seg: string[], db: Db, exposure: () => AgentExposure[]): string | undefined {
  const specs = new Map((db['/scenarios'] as Db[]).map(s => [s.id, s.spec ?? {}]))
  if (seg[0] === 'runs' && seg[2] === 'sigma') {
    const r = db['/runs/' + seg[1]]
    if (!r) throw fail(404, 'not found in the demo data')
    if (r.verdict !== 'BREACHED') throw fail(409, `only a BREACHED run has an attack pattern to detect; this run is ${r.verdict ?? 'INCONCLUSIVE'}`)
    return sigmaFor(r) ?? (() => { throw fail(422, `scenario ${r.scenario_id} has no indicator a Sigma rule can match (file or budget rules only)`) })()
  }
  if (seg[0] !== 'export') return undefined
  if (seg[1] === 'ocsf') return completed(db).map(r => JSON.stringify(ocsf(r, specs.get(r.scenario_id) ?? {}))).join('\n') + '\n'
  if (seg[1] === 'sigma') {
    const latest = new Map<string, Db>()
    for (const r of completed(db).filter(r => r.verdict === 'BREACHED')) if (!latest.has(r.scenario_id) || latest.get(r.scenario_id)!.finished_at < r.finished_at) latest.set(r.scenario_id, r)
    return [...latest.keys()].sort().map(k => sigmaFor(latest.get(k)!)).filter(Boolean).join('---\n')
  }
  if (seg[1] === 'agent-paths') {
    const paths = exposure().flatMap(x => x.paths.map(p => ({
      id: p.run_id, agent: { id: x.agent_id, name: x.name, environment: x.environment }, scenario: { id: p.scenario_id, name: p.scenario, severity: p.severity },
      verdict: 'BREACHED', evidence_strength: p.evidence_strength, mode: p.mode, proven_at: p.finished_at, score: p.score,
      identity: p.steps.find(s => s.kind === 'identity' && s.link !== '/integrations')?.label ?? null, steps: p.steps,
      evidence: { run_id: p.run_id, attestation: `/api/v1/runs/${p.run_id}/attestation`, attestation_sha256: null, key_id: null },
    })))
    return JSON.stringify({ schema: 'holdfast.agent-path/v1', generated_at: new Date().toISOString(), source: { product: 'Holdfast', version: 'demo' }, paths }, null, 2)
  }
  return undefined
}
