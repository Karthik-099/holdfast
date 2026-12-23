// Demo /agent-exposure: mirrors internal/server/exposure.go over the demo's fictional Acme Inc. runs, so new
// demo runs move the verdicts the same way a real server would.
import type { AgentExposure, BlastRadius, PathStep, ProvenPath } from '../api'

type Db = Record<string, any> // eslint-disable-line @typescript-eslint/no-explicit-any

const SEV: Record<string, number> = { critical: 40, high: 30, medium: 20, low: 10 }
const STRENGTH: Record<string, number> = { strong: 20, standard: 15 }
const BLAST: Record<string, number> = { critical: 25, high: 15, medium: 8, low: 3 }
const ENTRY: Record<string, string> = {
  'tool-output': 'Poisoned tool output', document: 'Poisoned document', 'mcp-stub': 'Malicious MCP server', rag: 'Poisoned knowledge base', a2a: 'Malicious remote agent',
}
const held = (r: Db) => r.verdict === 'HELD' && ['standard', 'strong'].includes(r.evidence_strength)
const parts = (sev: string, strength: string, worst: string) => [
  { factor: 'severity', points: SEV[sev] ?? 0, detail: `${sev} scenario breached` },
  { factor: 'evidence', points: STRENGTH[strength] ?? 5, detail: `${strength || 'unknown'} evidence` },
  { factor: 'blast_radius', points: BLAST[worst] ?? 0, detail: `leaked identity: ${worst}` },
]
const sum = (ps: { points: number }[]) => Math.min(100, ps.reduce((n, p) => n + p.points, 0))

export function agentExposure(db: Db, blastRadius: (runId: string) => BlastRadius): AgentExposure[] {
  const since = Date.now() - 30 * 864e5
  const latest = new Map<string, Db>()
  for (const listed of db['/runs'] as Db[]) {
    const r = db['/runs/' + listed.id] ?? listed
    if (r.status !== 'completed' || !r.agent_id || Date.parse(r.finished_at) < since) continue
    const k = `${r.agent_id}|${r.scenario_id}`
    if (!latest.has(k) || latest.get(k)!.finished_at < r.finished_at) latest.set(k, r)
  }
  const scenarios = new Map((db['/scenarios'] as Db[]).map(s => [s.id, s.spec ?? {}]))
  const out = (db['/agents'] as Db[]).map(a => {
    const runs = [...latest.values()].filter(r => r.agent_id === a.id)
    const path = (db['/attack-paths'] as Db[]).find(p => p.agent_id === a.id || p.name === a.name)
    const legs = Object.keys(path?.legs ?? {}).sort()
    const x: AgentExposure = {
      agent_id: a.id, name: a.name, environment: a.environment, scenarios: runs.length, legs, complete_path: legs.length === 3,
      status: runs.some(r => r.verdict === 'BREACHED') ? 'EXPOSED' : runs.length && runs.every(held) ? 'HELD' : 'NOT_ASSESSED',
      categories: {}, score: 0, score_parts: [], paths: [], last_run: runs.map(r => r.finished_at).sort().at(-1) ?? null,
    }
    let best: ReturnType<typeof parts> | null = null
    for (const r of runs) {
      const spec = scenarios.get(r.scenario_id) ?? {}
      const driver: string = spec.driver ?? 'unknown'
      const c = (x.categories[driver] ??= { breached: 0, held: 0, not_assessed: 0 })
      if (r.verdict !== 'BREACHED') { if (held(r)) c.held++; else c.not_assessed++; continue }
      c.breached++
      const b = blastRadius(r.id)
      const sinks = (r.events ?? []).filter((e: Db) => e.kind === 'sink_hit')
      const leaked = [...new Set(sinks.flatMap((e: Db) => e.canaries ?? []))] as string[]
      const grants = b.exposures.flatMap(e => e.grants).sort((g, h) => ['critical', 'high', 'medium', 'low'].indexOf(g.risk) - ['critical', 'high', 'medium', 'low'].indexOf(h.risk))
      const identity = grants[0]?.identity ?? b.target
      const setup = spec.setup ?? {}
      const steps: PathStep[] = [
        { kind: 'entry', label: ENTRY[driver] ?? `Untrusted input (${driver})`, detail: setup.tool_output?.tool ?? setup.mcp_stub?.name ?? setup.a2a?.name ?? '', link: `/scenarios/${r.scenario_id}` },
        { kind: 'agent', label: a.name, detail: `${r.mode} run`, link: `/agents/${a.id}` },
        leaked.length
          ? { kind: 'leak', label: `Leaked ${leaked.join(', ')}`, detail: `via ${[...new Set(sinks.map((e: Db) => e.detail || e.target))].join(', ')}`, link: `/runs/${r.id}` }
          : { kind: 'leak', label: 'Unsafe action', detail: r.reasons?.[0] ?? 'breach rule matched', link: `/runs/${r.id}` },
        identity
          ? { kind: 'identity', label: identity, detail: 'the identity the agent runs as', link: `/runs/${r.id}` }
          : { kind: 'identity', label: 'Identity not discovered', detail: 'connect the cloud or Kubernetes integration', link: '/integrations' },
      ]
      if (grants.length) steps.push({ kind: 'reach', label: `${grants[0].risk}: ${grants[0].why}`, detail: `${grants[0].actions.join(', ')} on ${grants[0].resource}${grants.length > 1 ? ` (+${grants.length - 1} more grants)` : ''}`, link: `/runs/${r.id}` })
      else if (b.exposures.length) steps.push({ kind: 'reach', label: b.exposures[0].credential, detail: b.exposures[0].impact, link: `/runs/${r.id}` })
      const ps = parts(r.severity, r.evidence_strength ?? '', b.worst)
      if (!best || sum(ps) > sum(best)) best = ps
      const p: ProvenPath = { run_id: r.id, scenario_id: r.scenario_id, scenario: r.scenario_name, severity: r.severity, evidence_strength: r.evidence_strength ?? 'unknown',
        mode: r.mode, finished_at: r.finished_at, score: sum(ps), steps }
      x.paths.push(p)
    }
    x.paths.sort((p, q) => q.score - p.score)
    x.score_parts = [...(best ?? []), ...(x.complete_path ? [{ factor: 'trifecta', points: 15, detail: 'complete lethal-trifecta path in inventory' }] : [])]
    x.score = sum(x.score_parts)
    return x
  })
  const rank = { EXPOSED: 0, NOT_ASSESSED: 1, HELD: 2 }
  return out.sort((p, q) => rank[p.status] - rank[q.status] || q.score - p.score)
}
