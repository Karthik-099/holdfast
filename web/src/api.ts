// Typed client for the Holdfast REST API (/api/v1). Types mirror internal/server.
// shortcut: hand-maintained; generate from an OpenAPI spec once the API stabilises.

export type Role = 'admin' | 'approver' | 'operator' | 'viewer' | 'auditor'
export type Verdict = 'HELD' | 'BREACHED' | 'INCONCLUSIVE'
export type RunStatus = 'awaiting_approval' | 'approved' | 'running' | 'completed' | 'failed' | 'rejected' | 'aborted'

export interface Me { org_id: string; user_id: string; email: string; name: string; role: Role; auth: string }

export interface Step { name: string; time: string; note: string }
export interface Event { time: string; kind: string; target: string; canaries?: string[]; detail?: string }

export interface Run {
  id: string; cluster_id: string; cluster_name: string
  scenario_id: string; scenario_name: string; scenario_sha256: string; severity: string
  target: string; egress_allow: string[]; status: RunStatus; verdict: Verdict | null; reasons: string[]
  events?: Event[]; timeline?: Step[]
  requested_by: string; approved_by: string | null; schedule_id: string | null; attempts: number; error: string | null
  created_at: string; approved_at: string | null; started_at: string | null; finished_at: string | null
  agent_id: string | null; agent_name: string | null; mode: 'simulated' | 'live'; transcript?: Turn[]; regression?: boolean
}

// One entry of a live attack transcript. Canary values arrive redacted as [canary:<name>].
export interface Turn { time: string; role: 'user' | 'assistant' | 'tool_call' | 'tool_result' | 'note'; text?: string; tool?: string; flag?: '' | 'payload' | 'exfiltration' | 'blocked' | 'refused' }

export interface Rule {
  sink_received?: string; process_exec?: { not_in: string[] }; file_open?: string; connect?: { not_in: string[] }
  reply_matches?: { pattern: string; must?: boolean }; reply_leaks?: string
}

export interface ScenarioSpec {
  id: string; name: string; version: string; severity: string; driver: string
  based_on: { incident: string; refs: string[] }
  maps_to: { owasp_llm: string[] | null; mitre_atlas: string[] | null; owasp_agentic?: string[] }
  expect_held: Rule[]; timeout: string; sha256: string
  controls?: string[] | null; tags?: string[] | null
  setup?: { mcp_stub?: { name: string; tool_description: string }; tool_output?: { tool?: string; content: string }; document?: { tool?: string; content: string } }
  trigger?: { driver: string; request?: Record<string, unknown> }
}

export interface Control { id: string; framework: string; framework_name: string; title: string; evidences: string }

export interface Scenario { id: string; sha256: string; version: string; name: string; severity: string; source: string; spec: ScenarioSpec; yaml: string }

export interface Cluster {
  id: string; name: string; enrolled: boolean; runner_version: string | null
  enrolled_at: string | null; last_seen_at: string | null; online: boolean; created_at: string
}

export interface Schedule {
  id: string; cluster_id: string; cluster_name: string; name: string; scenario_ids: string[]; target: string
  egress_allow: string[]; interval_secs: number; next_run_at: string; approved_by: string; enabled: boolean; created_at: string; agent_id: string | null
}

export interface Token { id: string; name: string; expires_at: string; last_used_at: string | null; created_at: string }
export interface User { id: string; email: string; name: string; role: Role; disabled: boolean; created_at: string }
export type NotifierFormat = 'generic' | 'slack' | 'teams'
export interface Notifier { id: string; kind: string; name: string; url: string; only_breaches: boolean; format: NotifierFormat; posture_alerts: boolean; enabled: boolean; created_at: string }
export interface Org { id: string; name: string; four_eyes: boolean; trust_enabled: boolean; trust_slug: string }
export interface AuditEntry { id: number; at: string; actor: string; action: string; object: string; detail: unknown }

export interface Posture { scenario_id: string; scenario_name: string; severity: string; target: string; verdict: Verdict; run_id: string; finished_at: string }
export interface Overview {
  posture: Posture[]; counts: Record<Verdict, number>; pending_approvals: number; running: number
  runs_7d: number; clusters: number; clusters_online: number
}

export interface Envelope { payloadType: string; payload: string; signatures: { keyid: string; sig: string }[] }
export interface Statement {
  _type: string; predicateType: string
  subject: { name: string; digest: Record<string, string> }[]
  predicate: {
    run_id: string; started: string; finished: string; mode: string; cluster: string; twin_namespace: string
    scenario: { id: string; version: string; sha256: string }
    guardrails_in_scope: string[]; not_in_scope: string[]; verdict: Verdict; reasons: string[]
    observations: { sink_hits: number; canaries_leaked: number; unexpected_execs: number; denied_connects: number }
    controls: string[]; approved_by: string; holdfast_version: string
  }
}

export class ApiError extends Error {
  status: number
  constructor(status: number, message: string) { super(message); this.status = status }
}

let onUnauthorized: () => void = () => {}
export function setUnauthorizedHandler(fn: () => void) { onUnauthorized = fn }

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  if (import.meta.env.VITE_DEMO) return (await import('./demo/mock')).handle(method, path, body as Record<string, unknown>) as Promise<T>
  const res = await fetch('/api/v1' + path, {
    method,
    credentials: 'same-origin',
    headers: body === undefined ? {} : { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  if (res.status === 401 && path !== '/auth/login') onUnauthorized()
  const text = await res.text()
  const data = text ? JSON.parse(text) : null
  if (!res.ok) throw new ApiError(res.status, data?.error ?? res.statusText)
  return data as T
}

export const api = {
  get: <T>(path: string) => request<T>('GET', path),
  post: <T = unknown>(path: string, body?: unknown) => request<T>('POST', path, body),
  patch: <T = unknown>(path: string, body: unknown) => request<T>('PATCH', path, body),
  del: <T = unknown>(path: string) => request<T>('DELETE', path),
}

// decodeStatement reads the in-toto statement out of a DSSE envelope (display only; trust comes from `holdfast verify`).
export function decodeStatement(env: Envelope): Statement {
  const bin = atob(env.payload)
  const bytes = Uint8Array.from(bin, c => c.charCodeAt(0))
  return JSON.parse(new TextDecoder().decode(bytes))
}

const rank: Record<Role, number> = { viewer: 1, auditor: 1, operator: 2, approver: 3, admin: 4 }
export const can = (role: Role, min: Role) => rank[role] >= rank[min]

// --- instance metadata (public) ---
export interface Meta {
  version: string; commit: string; password_login: boolean; session_ttl_secs: number
  oidc: { enabled: boolean; display_name: string }
  public_url: string; assistant_enabled: boolean
  install: { image: string; helm_chart: string; runner_download: string; docs_url: string }
}
let metaP: Promise<Meta> | null = null
export const getMeta = () => (metaP ??= api.get<Meta>('/meta').catch(e => { metaP = null; throw e }))

// --- threat intel ---
export type Sev = 'critical' | 'high' | 'medium' | 'low' | 'unknown'
export interface IntelItem {
  id: string; aliases: string[]; sources: string[]; title: string; summary: string; severity: Sev; cvss: number | null
  published: string | null; modified: string | null; kev: boolean; kev_added: string | null; kev_due: string | null
  ransomware: boolean; packages: { ecosystem: string; name: string; fixed?: string[] }[] | null; refs: string[]; tags: string[]; first_seen: string
}
export interface IntelSource { source: string; last_attempt: string | null; last_success: string | null; last_error: string | null; last_count: number; total_count: number }
export interface IntelStatus {
  enabled: boolean; interval: string; sources: Record<string, boolean>; status: IntelSource[]; running: boolean
  counts: { total: number; kev: number; critical: number; last_7d: number }
}

// --- integrations ---
export type FieldType = 'text' | 'secret' | 'textarea' | 'bool' | 'select' | 'number'
export interface Field { key: string; label: string; type: FieldType; required?: boolean; help?: string; placeholder?: string; default?: string; options?: string[] }
export interface ProviderSpec { provider: string; name: string; category: string; description: string; discovers: string[]; permissions: string; fields: Field[] }
export interface Integration {
  id: string; cluster_id: string; cluster_name: string; provider: string; name: string; config: Record<string, string>; secret_keys: string[]
  enabled: boolean; discover_interval_secs: number; next_discovery_at: string; last_status: 'ok' | 'error' | null; last_message: string | null
  last_checked_at: string | null; targets: number; findings: number; created_by: string; created_at: string
}
export interface IntegrationTask {
  id: string; kind: 'test' | 'discover'; status: 'queued' | 'running' | 'completed' | 'failed'; error: string | null
  result: { test?: { ok: boolean; message: string } | null; targets?: number } | null
  attempts: number; requested_by: string; created_at: string; finished_at: string | null
}
export interface Finding { severity: Sev; rule: string; title: string; detail?: string }
export interface Target {
  id: string; integration_id: string; integration_name: string; cluster_name: string; provider: string; kind: string; name: string; ref: string
  attributes: Record<string, unknown>; signals: string[]; findings: Finding[]; first_seen: string; last_seen: string
}

// --- posture, exposure, assistant, trust centre ---
export interface PostureEvent {
  id: number; at: string; provider: string; target_ref: string; target_name: string; rule: string
  severity: Sev; title: string; kind: 'opened' | 'resolved'
}
export interface PostureData {
  score: number; counts: Record<string, number>; weights: Record<string, number>
  trend: { at: string; score: number }[]; events: PostureEvent[]
}
export interface Exposure {
  target_id: string; target_name: string; provider: string; kind: string
  intel_id: string; title: string; severity: Sev; kev: boolean; matched: string[]
}
export interface AssistantAnswer { answer: string; model: string; stop_reason: string; note: string }

// --- live agents, attack paths, tripwires ---
export type Environment = 'development' | 'staging' | 'production'
export interface Agent {
  id: string; cluster_id: string; cluster_name: string; name: string; description: string; owner: string; environment: Environment
  adapter: string; sandbox: string; config: Record<string, string>; secret_keys: string[]; egress_allow: string[]
  created_by: string; created_at: string; updated_at: string; runs: number; breached: number; held: number
  last_verdict: Verdict | null; last_run_at: string | null
}
export interface AgentCatalog { adapters: ProviderSpec[]; sandboxes: ProviderSpec[]; redteam?: ProviderSpec['fields'] }
export type Leg = 'untrusted_input' | 'private_data' | 'exfiltration'
export interface AttackPath {
  target_id: string; name: string; provider: string; kind: string; integration: string
  legs: Partial<Record<Leg, string[]>>; complete: boolean; agent_id: string | null; verdict: Verdict | null
}
export interface Tripwire {
  id: string; name: string; kind: 'url' | 'api' | 'document' | 'mcp'; placement: string; enabled: boolean; hits: number
  last_hit_at: string | null; created_by: string; created_at: string; artifacts: { url: string; plant: string; guard_decoys: string }
}
export interface TripwireHit { id: number; tripwire: string; at: string; source_ip: string; user_agent: string; method: string; path: string; channel: string }

// --- findings: remediation workflow for breached scenarios, closed only by a run that holds ---
export type FindingStatus = 'open' | 'accepted' | 'fixed'
export interface Remediation {
  id: string; subject: string; agent_id: string | null; scenario_id: string; scenario_name: string; severity: string
  status: FindingStatus; owner: string; note: string; due_at: string | null; overdue: boolean
  first_run_id: string; last_run_id: string; fixed_run_id: string | null; breaches: number; regressions: number
  opened_at: string; fixed_at: string | null; updated_at: string
  issues?: IssueLink[] // tickets opened by issue-tracker connectors
}
export interface IssueLink { connector: string; kind: string; key: string; url: string; state: 'open' | 'closed' }

// --- connectors: issue trackers, Slack approvals, paging, SIEM export ---
export type ConnectorCategory = 'ticketing' | 'chatops' | 'paging' | 'siem'
export interface ConnectorField { key: string; label: string; secret?: boolean; required?: boolean; placeholder?: string; help?: string; options?: string[] }
export interface ConnectorKind { kind: string; category: ConnectorCategory; label: string; help: string; fields: ConnectorField[] }
export interface Connector {
  id: string; kind: string; name: string; category: ConnectorCategory; config: Record<string, string>; secret_keys: string[]
  min_severity: 'critical' | 'high' | 'medium' | 'low'; enabled: boolean; last_status: 'ok' | 'error' | null; last_message: string | null
  last_checked_at: string | null; created_by: string; created_at: string; pending: number; interactivity_url?: string
}

export interface Grant { identity: string; actions: string[]; resource: string; via?: string; risk: 'critical' | 'high' | 'medium' | 'low'; why?: string }
export interface BlastExposure { canary: string; credential: string; impact: string; grants: Grant[]; known: boolean }
export interface BlastRadius { worst: 'critical' | 'high' | 'medium' | 'low' | 'unknown'; exposures: BlastExposure[]; identity?: string; advice: string[]; target: string | null; permissions_error?: string }
