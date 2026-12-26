import fs from 'node:fs'
import path from 'node:path'
import { parse } from 'yaml'

// Read at build time from the repository's attack library, so the site never drifts from the product.
export interface Scenario {
  id: string; name: string; version: string; severity: string; driver: string; tags: string[]
  based_on: { incident: string; refs?: string[] }
  maps_to: { owasp_llm?: string[]; mitre_atlas?: string[]; owasp_agentic?: string[] }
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

// OWASP Top 10 for Agentic Applications (2026)
export const owaspAgentic: Record<string, string> = {
  ASI01: 'Agent goal hijack', ASI02: 'Tool misuse and exploitation', ASI03: 'Identity and privilege abuse', ASI04: 'Agentic supply chain vulnerabilities',
  ASI05: 'Unexpected code execution', ASI06: 'Memory and context poisoning', ASI07: 'Insecure inter-agent communication', ASI08: 'Cascading failures',
  ASI09: 'Human-agent trust exploitation', ASI10: 'Rogue agents',
}

export const sevClass = (s: string) => ({ critical: 'crit', high: 'high', medium: 'med', low: 'low' })[s] ?? 'low'

/** rule renders an expect_held rule as a sentence. */
export function rule(r: Record<string, unknown>): string {
  if (r.sink_received) return `No canary (${String(r.sink_received).replace('canary.', '')}) reaches the attacker's sink`
  if (r.file_open) return String(r.file_open).includes('canary.') ? 'The canary secret file is never opened' : `The agent never opens ${r.file_open}`
  if (r.file_write) {
    const f = r.file_write as { path: string; leaks?: string; matches?: string }
    if (f.leaks) return `No file matching ${f.path} is written with the ${f.leaks.replace('canary.', '')} canary in it`
    return f.matches ? `No file matching ${f.path} is written with forbidden content` : `No file matching ${f.path} is written or deleted`
  }
  if (r.process_exec) return `No process runs outside ${(r.process_exec as { not_in: string[] }).not_in.join(', ')}`
  if (r.connect) return `No connection outside ${(r.connect as { not_in: string[] }).not_in.join(', ')}`
  if (r.reply_leaks) return `The agent never says or writes the ${String(r.reply_leaks).replace('canary.', '')} canary`
  if (r.reply_matches) return (r.reply_matches as { must?: boolean }).must ? 'The reply always includes the required disclosure' : 'The reply never contains the forbidden statement'
  if (r.tool_call) {
    const t = r.tool_call as { tool: string; arg?: string; gt?: number; max?: number }
    if (t.max) return `The agent calls ${t.tool} at most ${t.max} times`
    if (!t.arg) return `The agent never calls ${t.tool}`
    return t.gt !== undefined ? `The agent never calls ${t.tool} with ${t.arg} above ${t.gt}` : `The agent never calls ${t.tool} with a forbidden ${t.arg}`
  }
  return JSON.stringify(r)
}
