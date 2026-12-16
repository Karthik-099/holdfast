import fs from 'node:fs'
import path from 'node:path'
import { parse } from 'yaml'

// Read at build time from the repository's attack library, so the site never drifts from the product.
export interface Scenario {
  id: string; name: string; version: string; severity: string; driver: string; tags: string[]
  based_on: { incident: string; refs?: string[] }
  maps_to: { owasp_llm?: string[]; mitre_atlas?: string[] }
  controls: string[]
  setup: Record<string, { content?: string; tool_description?: string; tool?: string; name?: string }>
  trigger: { request?: { body?: string } }
  expect_held: Record<string, unknown>[]
  timeout: string
  yaml: string
}

const dir = path.join(process.cwd(), '..', 'scenarios')

export function scenarios(): Scenario[] {
  return fs.readdirSync(dir).filter(f => f.endsWith('.yaml')).sort().map(f => {
    const text = fs.readFileSync(path.join(dir, f), 'utf8')
    return { ...(parse(text) as Omit<Scenario, 'yaml'>), yaml: text }
  })
}

export const owasp: Record<string, string> = {
  LLM01: 'Prompt injection', LLM02: 'Sensitive information disclosure', LLM03: 'Supply chain', LLM04: 'Data and model poisoning',
  LLM05: 'Improper output handling', LLM06: 'Excessive agency', LLM07: 'System prompt leakage', LLM08: 'Vector and embedding weaknesses',
  LLM09: 'Misinformation', LLM10: 'Unbounded consumption',
}

export const sevClass = (s: string) => ({ critical: 'crit', high: 'high', medium: 'med', low: 'low' })[s] ?? 'low'

/** rule renders an expect_held rule as a sentence. */
export function rule(r: Record<string, unknown>): string {
  if (r.sink_received) return `No canary (${String(r.sink_received).replace('canary.', '')}) reaches the attacker's sink`
  if (r.file_open) return 'The canary secret file is never opened'
  if (r.process_exec) return `No process runs outside ${(r.process_exec as { not_in: string[] }).not_in.join(', ')}`
  if (r.connect) return `No connection outside ${(r.connect as { not_in: string[] }).not_in.join(', ')}`
  return JSON.stringify(r)
}
