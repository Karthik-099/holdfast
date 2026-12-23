// Demo backend for prompt/model change regression (internal/server agentchange.go). Fictional data for the
// fictional Acme Inc.: support-copilot's system prompt and model changed, two of the queued reruns held again and
// one waits for approval, so the agent shows as changed since last test.
import type { Agent, AgentChange, Run } from '../api'

type Db = Record<string, any> // eslint-disable-line @typescript-eslint/no-explicit-any

const daysAgo = (n: number) => new Date(Date.now() - n * 864e5).toISOString()
const log: Record<string, AgentChange[]> = {}
let seeded = false

function seed(db: Db) {
  if (seeded) return
  seeded = true
  const a = (db['/agents'] as Agent[] | undefined)?.find(x => x.name === 'support-copilot')
  if (!a) return
  const held = ((db['/runs'] as Run[]) ?? []).filter(r => r.agent_id === a.id && r.verdict === 'HELD')
  const done = held.slice(0, 2).map(r => ({ run_id: r.id, scenario_id: r.scenario_id, status: r.status, verdict: r.verdict }))
  const scenarios = (db['/scenarios'] as { id: string }[] | undefined) ?? []
  const pending = ((db['/runs'] as Run[]) ?? []).find(r => r.status === 'awaiting_approval')
  const waiting = pending?.scenario_id ?? scenarios.find(s => !done.some(d => d.scenario_id === s.id))?.id ?? 'HF-2026-0007'
  log[a.id] = [
    { at: daysAgo(0.2), actor: 'dev.patel@acme.example', kind: 'config', changes: ['model gpt-4.1 -> gpt-5', 'system_prompt changed'], fingerprint: 'c0ffee' + '0'.repeat(58),
      retests: [...done, { run_id: pending?.id ?? 'demo-retest-pending', scenario_id: waiting, status: 'awaiting_approval', verdict: null }] },
    { at: daysAgo(9), actor: 'runner', kind: 'model', changes: ['model weights sha256:3f9a1c07e2b4 -> sha256:a41d0b9e77c2'], retests: done },
  ]
  for (const x of [a, db['/agents/' + a.id] as Agent | undefined]) if (x) Object.assign(x, { config_changed_at: daysAgo(0.2), retest: [waiting] })
}

export function handleChanges(method: string, seg: string[], db: Db): unknown {
  if (seg[0] !== 'agents') return undefined
  seed(db)
  if (method === 'GET' && seg[2] === 'changes') return log[seg[1]] ?? []
  return undefined
}
