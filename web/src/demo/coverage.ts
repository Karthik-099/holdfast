// Demo framework coverage, computed like pkg/compliance.Build; regenerate coverage-map.json with HOLDFAST_UPDATE_DEMO=1 go test ./pkg/compliance -run TestWriteDemoCoverageMap.
import { ApiError, type FrameworkReport, type CoverageControl, type CoverageRun, type CoverageStatus, type CoverageSummary } from '../api'
import map from './coverage-map.json'

type Db = Record<string, any> // eslint-disable-line @typescript-eslint/no-explicit-any

const MAP = map as { disclaimer: string; frameworks: { param: string; framework: string; name: string; controls: { id: string; title: string; evidences: string }[] }[]; scenarios: Record<string, string[]> }

function status(scenarios: number, runs: CoverageRun[]): CoverageStatus {
  if (!runs.length) return scenarios ? 'NOT_TESTED' : 'NO_SCENARIO'
  if (runs.some(r => r.verdict === 'BREACHED')) return 'BREACHED'
  return runs.every(r => r.verdict === 'HELD' && r.evidence_strength !== 'weak') ? 'HELD' : 'INCONCLUSIVE'
}

function build(fw: (typeof MAP.frameworks)[number], db: Db): FrameworkReport {
  const latest = new Map<string, CoverageRun>()
  for (const r of (db['/runs'] ?? []) as Db[]) {
    if (r.status !== 'completed' && r.status !== 'failed') continue
    const run: CoverageRun = { run_id: r.id, scenario_id: r.scenario_id, target: r.agent_name ?? r.target, verdict: r.verdict ?? 'INCONCLUSIVE',
      evidence_strength: r.evidence_strength ?? undefined, finished_at: r.finished_at, evidence: `/api/v1/runs/${r.id}/attestation` }
    const k = run.scenario_id + '\0' + run.target
    if (!latest.has(k) || latest.get(k)!.finished_at < run.finished_at) latest.set(k, run)
  }
  const byControl = new Map<string, string[]>()
  for (const [id, keys] of Object.entries(MAP.scenarios))
    for (const k of keys) if (k.startsWith(fw.framework + ':')) { const c = k.slice(fw.framework.length + 1); byControl.set(c, [...(byControl.get(c) ?? []), id]) }
  const listed = new Set(fw.controls.map(c => c.id))
  const defs = [...fw.controls, ...[...byControl.keys()].filter(id => !listed.has(id)).sort().map(id => ({ id, title: id, evidences: 'Cited by scenarios; not defined in the shipped pack.' }))]
  const summary: CoverageSummary = { controls: 0, tested: 0, held: 0, breached: 0, inconclusive: 0, not_tested: 0, no_scenario: 0, coverage_pct: 0 }
  const controls: CoverageControl[] = defs.map(d => {
    const scenarios = [...new Set(byControl.get(d.id) ?? [])].sort()
    const runs = [...latest.values()].filter(r => scenarios.includes(r.scenario_id)).sort((a, b) => b.finished_at.localeCompare(a.finished_at))
    const st = status(scenarios.length, runs)
    summary.controls++
    if (runs.length) summary.tested++
    summary[({ HELD: 'held', BREACHED: 'breached', INCONCLUSIVE: 'inconclusive', NOT_TESTED: 'not_tested', NO_SCENARIO: 'no_scenario' } as const)[st]]++
    return { ...d, status: st, scenarios, runs, unlisted: !listed.has(d.id) || undefined }
  })
  summary.coverage_pct = summary.controls ? Math.floor((summary.tested * 100) / summary.controls) : 0
  return { framework: fw.framework, param: fw.param, name: fw.name, org: 'Acme Inc.', generated: new Date().toISOString(), disclaimer: MAP.disclaimer, summary, controls }
}

export function handleCoverage(method: string, path: string, q: URLSearchParams, db: Db): unknown {
  if (method !== 'GET' || path !== '/reports/coverage') return undefined
  const param = q.get('framework')
  if (!param) return MAP.frameworks.map(f => { const c = build(f, db); return { param: f.param, framework: f.framework, name: f.name, summary: c.summary } })
  const fw = MAP.frameworks.find(f => f.param === param)
  if (!fw) throw new ApiError(400, `unknown framework "${param}"`)
  return build(fw, db)
}
