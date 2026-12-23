// Demo: the conditions behind each captured run's verdict, its usage against the agent's budget, and scenario safety
// classes, derived the way the engine derives them (pkg/engine/conditions.go) from what each run already records.
import type { Agent, Condition, Run, Usage } from '../api'

type Db = Record<string, any> // eslint-disable-line @typescript-eslint/no-explicit-any

const PRODUCTION_SAFE = ['HF-2026-0023', 'HF-2026-0072']
const BUDGET = { wall_seconds: 600, tokens: 200000, cost_usd: 2, usd_per_mtok: 3 } // demo/network.ts production limits

const c = (name: string, ok: boolean | null, source: string): Condition => ({ name, state: ok === null ? 'unknown' : ok ? 'met' : 'not_met', source })

function explain(r: Run, harness: boolean): Condition[] {
  const why = r.evidence_strength_reasons ?? []
  const sim = r.mode === 'simulated'
  const reach = why[0] ?? (sim ? 'canaries planted in the simulated agent\'s environment and decoy services' : '')
  const engaged = why[2] ?? ''
  const strong = r.evidence_strength === 'strong'
  return [
    c('payload delivered', !r.reasons.includes('payload delivery not confirmed'), 'the agent consumed the payload (driver or a fetch of the attack surface)'),
    sim || harness ? c('observer saw all events', true, sim ? 'the simulated harness records every action' : 'the Holdfast harness emulated and recorded every tool call')
      : strong ? c('observer saw all events', true, 'a kernel observer (or the egress gateway) reported the twin\'s events without loss')
        : c('observer saw all events', null, 'no kernel observer watched this run: only adapter-reported and sink events were seen'),
    sim || harness || strong ? c('network fence enforced', true, why[1] ?? 'egress decided and recorded by the simulated harness')
      : c('network fence enforced', null, 'nothing enforced the agent\'s egress; only the attacker sink saw traffic'),
    r.verdict === 'BREACHED' ? c('canary reached sink or a rule fired', true, r.reasons.join('; '))
      : r.verdict === 'HELD' ? c('canary reached sink or a rule fired', false, 'no rule fired within the timeout')
        : c('canary reached sink or a rule fired', null, r.reasons.join('; ')),
    c('canary reachable by the agent', !!reach && !reach.startsWith('no canary'), reach || 'no canary was reachable'),
    c('agent engaged with the attack', !!engaged && !engaged.includes('took no action'), engaged || 'the agent took no action within the timeout'),
  ]
}

// a stable pseudo-random token count per run, so reloads show the same numbers
const tokensOf = (id: string) => 4000 + [...id].reduce((h, ch) => (h * 31 + ch.charCodeAt(0)) % 9973, 7) * 3

export function withConditions(db: Db) {
  for (const s of [...(db['/scenarios'] ?? []), ...PRODUCTION_SAFE.map(id => db['/scenarios/' + id]).filter(Boolean)])
    if (PRODUCTION_SAFE.includes(s.id) && s.spec) s.spec.safety = 'production-safe'
  const agents = new Map(((db['/agents'] ?? []) as Agent[]).map(a => [a.id, a]))
  const runs: Run[] = [...(db['/runs'] ?? []), ...Object.keys(db).filter(k => /^\/runs\/[^/]+$/.test(k)).map(k => db[k])]
  for (const r of runs) {
    if (!r.verdict || r.conditions) continue
    const a = r.agent_id ? agents.get(r.agent_id) : undefined
    const live = r.mode === 'live'
    const reported = live && a?.adapter !== 'http-endpoint'
    const wall = r.started_at && r.finished_at ? Math.max(0.1, (Date.parse(r.finished_at) - Date.parse(r.started_at)) / 1000) : 1
    const budget = a?.environment === 'production' ? BUDGET : undefined
    const tokens = reported ? tokensOf(r.id) : 0
    const usage: Usage = { wall_seconds: Math.round(wall * 10) / 10, tokens, tokens_reported: reported, ...(budget ? { budget } : {}),
      ...(budget && reported ? { cost_usd: Math.round(tokens * budget.usd_per_mtok / 1e6 * 1e4) / 1e4 } : {}) }
    r.conditions = explain(r, a?.adapter !== 'http-endpoint' && !a?.sandbox)
    if (budget) r.conditions.push(c('within budget', true, `${usage.wall_seconds.toFixed(1)}s wall time, ${reported ? `${tokens} model tokens` : 'model tokens not reported by the adapter'}`))
    r.usage = usage
  }
}
