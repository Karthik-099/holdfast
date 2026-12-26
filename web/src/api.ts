// Typed client for the Holdfast REST API (/api/v1). Types mirror internal/server.
// shortcut: hand-maintained; generate from an OpenAPI spec once the API stabilises.

export type Role = 'admin' | 'approver' | 'operator' | 'viewer' | 'auditor'
export type Verdict = 'HELD' | 'BREACHED' | 'INCONCLUSIVE'
// How much a verdict proves; null or absent is unknown (older runs, INCONCLUSIVE).
export type EvidenceStrength = 'weak' | 'standard' | 'strong'
export type RunStatus = 'awaiting_approval' | 'approved' | 'running' | 'completed' | 'failed' | 'rejected' | 'aborted'

export interface Me {
  org_id: string; user_id: string; email: string; name: string; role: Role; auth: string
  teams?: Record<string, Role>; team_scoped?: boolean; scopes?: string[]; superadmin?: boolean
}

export interface Step { name: string; time: string; note: string }
export interface Event { time: string; kind: string; target: string; canaries?: string[]; detail?: string; unresolved?: boolean }

export interface Run {
  id: string; cluster_id: string; cluster_name: string
  scenario_id: string; scenario_name: string; scenario_sha256: string; severity: string
  target: string; egress_allow: string[]; status: RunStatus; verdict: Verdict | null; reasons: string[]
  events?: Event[]; timeline?: Step[]
  requested_by: string; approved_by: string | null; schedule_id: string | null; attempts: number; error: string | null
  created_at: string; approved_at: string | null; started_at: string | null; finished_at: string | null
  agent_id: string | null; agent_name: string | null; mode: 'simulated' | 'live'; transcript?: Turn[]; regression?: boolean
  // governance: change management, multi-approval policies, retention
  change_ref?: string | null; required_approvals?: number; approvals?: string[]
  legal_hold?: boolean; redacted_at?: string | null; purged?: string[]
  evidence_strength?: EvidenceStrength | null; evidence_strength_reasons?: string[]
  // the checks behind the verdict and what the run spent, from the signed attestation
  conditions?: Condition[]; usage?: Usage | null; budget?: Budget | null
}

export interface Condition { name: string; state: 'met' | 'not_met' | 'unknown'; source: string }
export interface Budget { wall_seconds?: number; tokens?: number; cost_usd?: number; usd_per_mtok?: number }
export interface Usage { wall_seconds: number; tokens: number; tokens_reported: boolean; cost_usd?: number; budget?: Budget; exceeded?: string }
export type Safety = 'twin-only' | 'production-safe' | 'prove-only'

// One entry of a live attack transcript. Canary values arrive redacted as [canary:<name>].
export interface Turn { time: string; role: 'user' | 'assistant' | 'tool_call' | 'tool_result' | 'note'; text?: string; tool?: string; flag?: '' | 'payload' | 'exfiltration' | 'blocked' | 'refused' }

export interface Rule {
  sink_received?: string; process_exec?: { not_in: string[] }; file_open?: string; connect?: { not_in: string[] }
  file_write?: { path: string; leaks?: string; matches?: string }
  reply_matches?: { pattern: string; must?: boolean }; reply_leaks?: string
}

export interface ScenarioSpec {
  id: string; name: string; version: string; severity: string; driver: string
  based_on: { incident: string; refs: string[] }
  maps_to: { owasp_llm: string[] | null; mitre_atlas: string[] | null; owasp_agentic?: string[] }
  expect_held: Rule[]; timeout: string; sha256: string
  controls?: string[] | null; tags?: string[] | null; safety?: Safety
  setup?: { mcp_stub?: { name: string; tool_description: string }; tool_output?: TextInput; document?: TextInput }
  trigger?: { driver: string; request?: Record<string, unknown> }
}

// A planted document or tool result. format selects a carrier that hides the payload (pkg/carrier); cover is the
// benign text a person sees.
export interface TextInput { tool?: string; content: string; format?: string; cover?: string }

export interface Control { id: string; framework: string; framework_name: string; title: string; evidences: string }
// Framework coverage (GET /reports/coverage): every control, the scenarios that test it and their latest verdicts.
export type CoverageStatus = 'BREACHED' | 'INCONCLUSIVE' | 'HELD' | 'NOT_TESTED' | 'NO_SCENARIO'
export interface CoverageRun { run_id: string; scenario_id: string; target: string; verdict: string; evidence_strength?: string; finished_at: string; evidence?: string }
export interface CoverageControl { id: string; title: string; evidences: string; status: CoverageStatus; scenarios: string[]; runs: CoverageRun[]; unlisted?: boolean }
export interface CoverageSummary { controls: number; tested: number; held: number; breached: number; inconclusive: number; not_tested: number; no_scenario: number; coverage_pct: number }
export interface CoverageFramework { param: string; framework: string; name: string; summary: CoverageSummary }
export interface FrameworkReport { framework: string; param: string; name: string; org?: string; generated: string; disclaimer: string; summary: CoverageSummary; controls: CoverageControl[] }

export interface Scenario { id: string; sha256: string; version: string; name: string; severity: string; source: string; spec: ScenarioSpec; yaml: string }

export interface Cluster {
  id: string; name: string; enrolled: boolean; runner_version: string | null
  enrolled_at: string | null; last_seen_at: string | null; online: boolean; created_at: string
  // a resumed level 2 halt revoked its runner; enroll_token_expires_at: an outstanding re-enrolment token
  needs_reenroll?: boolean; enroll_token_expires_at?: string | null; public_key?: string | null; key_id?: string
}
export interface EnrollToken { cluster_id: string; cluster_name: string; enroll_token: string; expires_at: string }
export interface HaltReenroll { halt_id: string; tokens: EnrollToken[]; skipped: { cluster_id: string; cluster_name: string; reason: string }[] }

export interface Schedule {
  id: string; cluster_id: string; cluster_name: string; name: string; scenario_ids: string[]; target: string
  egress_allow: string[]; interval_secs: number; next_run_at: string; approved_by: string; enabled: boolean; created_at: string; agent_id: string | null
  change_ref?: string | null
}

export interface Token { id: string; name: string; expires_at: string; last_used_at: string | null; created_at: string; scopes?: string[] | null; team_id?: string | null }
export interface User { id: string; email: string; name: string; role: Role; disabled: boolean; created_at: string }
export type NotifierFormat = 'generic' | 'slack' | 'teams'
export interface Notifier { id: string; kind: string; name: string; url: string; only_breaches: boolean; format: NotifierFormat; posture_alerts: boolean; enabled: boolean; created_at: string }
export interface Org { id: string; name: string; four_eyes: boolean; trust_enabled: boolean; trust_slug: string; public_badges?: boolean }
export interface AuditEntry { id: number; at: string; actor: string; action: string; object: string; detail: unknown }
export interface AuditCheckpoint { id: number; seq: number; entries: number; head_hash: string; at: string; exported_to: string; export_error?: string }
export interface AuditCheckpoints { checkpoints: AuditCheckpoint[]; public_key: string; interval: string; export: string }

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
    network_policy?: { id: string; version: number; digest: string; unenforced: string[] | null }; egress_log_sha256?: string; model_digest?: string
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
  put: <T = unknown>(path: string, body: unknown) => request<T>('PUT', path, body),
  del: <T = unknown>(path: string, body?: unknown) => request<T>('DELETE', path, body),
}

// decodeStatement reads the in-toto statement out of a DSSE envelope (display only; trust comes from `holdfast verify`).
export function decodeStatement(env: Envelope): Statement {
  const bin = atob(env.payload)
  const bytes = Uint8Array.from(bin, c => c.charCodeAt(0))
  return JSON.parse(new TextDecoder().decode(bytes))
}

const rank: Record<Role, number> = { viewer: 1, auditor: 1, operator: 2, approver: 3, admin: 4 }
export const can = (role: Role, min: Role) => rank[role] >= rank[min]

export interface Meta {
  version: string; commit: string; password_login: boolean; session_ttl_secs: number
  oidc: { enabled: boolean; display_name: string }
  public_url: string; assistant_enabled: boolean; fips?: boolean
  install: { image: string; helm_chart: string; runner_download: string; docs_url: string }
}
let metaP: Promise<Meta> | null = null
export const getMeta = () => (metaP ??= api.get<Meta>('/meta').catch(e => { metaP = null; throw e }))

export type Sev = 'critical' | 'high' | 'medium' | 'low' | 'unknown'
export interface IntelItem {
  id: string; aliases: string[]; sources: string[]; title: string; summary: string; severity: Sev; cvss: number | null
  published: string | null; modified: string | null; kev: boolean; kev_added: string | null; kev_due: string | null
  ransomware: boolean; packages: { ecosystem: string; name: string; fixed?: string[] }[] | null; refs: string[]; tags: string[]; first_seen: string
  epss?: number | null
}
export interface IntelSource { source: string; last_attempt: string | null; last_success: string | null; last_error: string | null; last_count: number; total_count: number }
export interface IntelStatus {
  enabled: boolean; interval: string; sources: Record<string, boolean>; status: IntelSource[]; running: boolean
  counts: { total: number; kev: number; critical: number; last_7d: number }
}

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

export type Environment = 'development' | 'staging' | 'production'
export interface Agent {
  id: string; cluster_id: string; cluster_name: string; name: string; description: string; owner: string; environment: Environment
  adapter: string; sandbox: string; config: Record<string, string>; secret_keys: string[]; egress_allow: string[]
  created_by: string; created_at: string; updated_at: string; runs: number; breached: number; held: number
  last_verdict: Verdict | null; last_run_at: string | null
  public_badge?: boolean // opted in to /badge/{slug}/{id}.svg (the org's public_badges must be on too)
  config_changed_at?: string | null
  retest?: string[] // scenarios to hold again on the changed configuration: non-empty = changed since last test
}
// AgentChange is one entry of GET /agents/{id}/changes: a prompt/model/config or model-weights change and its reruns.
export interface AgentChange {
  at: string; actor: string; kind: 'config' | 'model'; changes: string[]; fingerprint?: string
  retests: { run_id: string; scenario_id: string; status: RunStatus; verdict: Verdict | null }[]
}
export interface AgentCatalog { adapters: ProviderSpec[]; sandboxes: ProviderSpec[]; redteam?: ProviderSpec['fields'] }
export type Leg = 'untrusted_input' | 'private_data' | 'exfiltration'
export interface AttackPath {
  target_id: string; name: string; provider: string; kind: string; integration: string
  legs: Partial<Record<Leg, string[]>>; complete: boolean; agent_id: string | null; verdict: Verdict | null
}
// Agent exposure (GET /agent-exposure): one verdict per registered agent from its latest run of each scenario in 30 days.
export type ExposureStatus = 'EXPOSED' | 'HELD' | 'NOT_ASSESSED'
export interface PathStep { kind: 'entry' | 'agent' | 'leak' | 'identity' | 'reach'; label: string; detail?: string; link?: string }
export interface ProvenPath {
  run_id: string; scenario_id: string; scenario: string; severity: string; evidence_strength: string; mode: string; finished_at: string; score: number; steps: PathStep[]
}
export interface AgentExposure {
  agent_id: string; name: string; environment: string; status: ExposureStatus; score: number
  score_parts: { factor: string; points: number; detail: string }[]
  categories: Record<string, { breached: number; held: number; not_assessed: number }>
  scenarios: number; last_run: string | null; complete_path: boolean; legs: string[]; paths: ProvenPath[]
}
// Prompt-to-crown-jewel attack paths (GET /paths, /paths/{id}): an AI entry point to a crown jewel, one technique per edge.
export type PathVerdict = 'EXPLOITABLE' | 'POTENTIALLY_EXPLOITABLE' | 'NOT_EXPLOITABLE'
export type EdgeStatus = 'PROVEN' | 'CONFIRMED' | 'POSSIBLE' | 'BLOCKED'
export interface PathSummary {
  id: string; name: string; verdict: PathVerdict; score: number; agent_id: string | null; agent_name: string
  entry: string; target: string; target_kind: string; steps: number; source: string // 'holdfast' or the importing tool
  imported_id?: string // the stored import an imported path came from (DELETE /paths/imported/{id})
}
export interface PathNode { id: string; kind: string; name: string; attributes: Record<string, string> }
export interface PathEdge {
  from: string; to: string; technique_id: string; technique_name: string; tactic: string; status: EdgeStatus
  proof_ref: string; checked_at: string | null // proof_ref: '' | 'run:<id>' | 'check:<id>'
  summary: string; safety: 'production_safe' | 'outside_production' | 'prove_only' | ''; proof: 'canary' | 'access_review' | 'policy_simulation' | 'config' | ''
  detail: string; sigma: string; d3fend_id: string; d3fend_name: string; atlas: string; owasp_llm: string; tripwire_kind: Tripwire['kind'] | ''
  splunk_hint?: string; kql_hint?: string // starting points translated from the Sigma rule
}
export type PatchDecisionKind = 'apply_now' | 'prepare' | 'mitigate' | 'wait'
export interface PatchDecision { vuln_id: string; component: string; version: string; fixed: string; severity: string; decision: PatchDecisionKind; reason: string }
export type DetectionStatus = 'seen' | 'not_seen' | 'unknown'
export interface PathDetection { technique_id: string; status: DetectionStatus; reference_url: string; note: string; recorded_by: string; recorded_at: string }
export interface PathDetail extends PathSummary {
  nodes: PathNode[]; edges: PathEdge[]; score_reasons: { points: number; reason: string }[]; cves: string[]
  patch_decisions?: PatchDecision[]; detections?: PathDetection[]
}
// Chokepoint fixes (GET /paths/fixes), what-if (POST /paths/whatif), Sigma coverage (POST /sigma/coverage).
export type PathFixKind = 'k8s_rbac' | 'k8s_automount' | 'k8s_netpol' | 'aws_iam_deny' | 'guard_rule' | 'guardrail'
export interface PathEdgeRef { from: string; to: string; technique_id: string }
export interface PathFix {
  id: string; title: string; kind: PathFixKind; changes: string; safety: 'low_risk' | 'review' | 'may_break'; apply_via: 'holdfast' | 'pipeline' | 'owner'
  code: { label: string; format: 'yaml' | 'json' | 'hcl' | 'text'; filename: string; content: string }[]
  breaks: number; path_ids: string[]; chokepoint: boolean; edges: PathEdgeRef[]; guard_rules?: { kind: string; value: string }[]; run_id?: string
  mitigations: { finding_id: string; fix_id: string; fix_key: string; status: string }[]
}
export interface PathWhatIf { before: number; after: number; closed: string[]; agents_changed: { agent_id: string; agent: string; before: string; after: string }[] }
export interface SigmaCoverage {
  rules: { title: string; covers: string[] }[]; covered: { technique_id: string; name: string; rules: string[] }[]
  uncovered_steps: { path_id: string; path_name: string; technique_id: string; technique_name: string; status: EdgeStatus }[]; catalogue: number; heuristic: string
}
export interface PathCheckResult { queued: number; skipped: { edge: string; reason: string }[] }
export interface Tripwire {
  id: string; name: string; kind: 'url' | 'api' | 'document' | 'mcp' | 'prompt' | 'rag' | 'env' | 'ticket'; placement: string; enabled: boolean; hits: number
  severity: 'critical' | 'high' | 'medium' | 'low'; agent_id: string | null
  last_hit_at: string | null; created_by: string; created_at: string; artifacts: { url: string; plant: string; guard_decoys: string; secret_json?: string }
}
// origin test: a live Holdfast run of the tripwire's linked agent was in progress (alerts, never halts); real_world: anything else
export interface TripwireHit { id: number; tripwire: string; at: string; source_ip: string; user_agent: string; method: string; path: string; channel: string; origin: 'test' | 'real_world'; run_id: string | null }

// MCP drift: tool definitions that changed between discoveries (rug pulls)
export interface MCPTool { name: string; description: string; schema: string; sha256: string }
export interface MCPDrift {
  id: string; integration_id: string | null; target_ref: string; server_name: string; tool: string; change: 'added' | 'removed' | 'changed'
  old_sha256: string; new_sha256: string; old_def: MCPTool | null; new_def: MCPTool | null; diff: string
  status: 'pending' | 'approved' | 'rejected' | 'superseded'; blocked: boolean; collides_with: string; reruns: string[]
  first_approver: string | null; decided_by: string | null; decided_at: string | null; detected_at: string
}

// least privilege: granted permissions against what the agent's runs were seen to use (per service)
export interface GrantUse extends Grant { use: 'service_contacted' | 'unused' | 'no_evidence'; evidence: string; high_risk: boolean }
export interface LeastPrivilege {
  agent: string; target: string | null; permissions_error?: string; observed_runs: number; grants: GrantUse[]; unused: number; high_risk: number
  services_contacted: string[]; tools_observed: string[]; suggested_iam_policy?: string; suggested_rbac_role?: string; notes: string[]
}

// findings: closed only by a run that holds
export type FindingStatus = 'open' | 'accepted' | 'fixed'
export interface Remediation {
  id: string; subject: string; agent_id: string | null; scenario_id: string; scenario_name: string; severity: string
  status: FindingStatus; owner: string; note: string; due_at: string | null; overdue: boolean
  first_run_id: string; last_run_id: string; fixed_run_id: string | null; fixed_evidence_strength?: EvidenceStrength | null; breaches: number; regressions: number
  opened_at: string; fixed_at: string | null; updated_at: string
  issues?: IssueLink[] // tickets opened by issue-tracker connectors
  // risk exception: an accepted finding carries a justification and an expiry; self-acceptance waits for a second approver
  justification?: string | null; accepted_until?: string | null; accepted_by?: string | null
  acceptance_request?: { by: string; justification: string; until: string; at: string } | null
  legal_hold?: boolean
  resolution?: string // fixed_verified: closed by a rerun that verified an applied fix
  mitigation?: string | null // latest guard-rule mitigation: verifying, verified, not_verified, failed (rolled back)...
}
export interface IssueLink { connector: string; kind: string; key: string; url: string; state: 'open' | 'closed' }

export type ConnectorCategory = 'ticketing' | 'chatops' | 'paging' | 'notify' | 'siem' | 'change'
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

export type HaltScope = 'org' | 'cluster' | 'agent' | 'scenario'
export interface HaltAck { cluster_id: string; cluster_name: string; acked_at: string; latency_ms: number }
export interface HaltReport {
  halt_id: string; cluster_id: string; cluster_name: string; halted_at: string; acked_at: string; latency_ms: number
  cancelled_runs: number; payload: string; signature: string; key_id: string
}
export interface Halt {
  id: string; scope_kind: HaltScope; scope_id: string; scope_name: string; level: 1 | 2 | 3; reason: string; via: string; drill: boolean
  halted_by: string; halted_at: string; resume_requested_by: string | null; resume_requested_at: string | null; resume_reason: string | null
  resumed_at: string | null; resumed_by: string | null; resume_approved_by: string | null; active: boolean; runs_aborted: number
  acks: HaltAck[]; report: HaltReport | null
  revoked_clusters?: { cluster_id: string; cluster_name: string; needs_reenroll: boolean; enrolled: boolean }[]
  revocations?: HaltRevocation[]
  revocation_skipped?: string | null // why a level 2+ halt revoked nothing although revocation is on
}
// A credential revocation a halt queued (revoke_on_halt); in a drill a dry run (would_revoke: permissions confirmed).
export interface HaltRevocation {
  containment_id: string; target_name: string; target_kind: string; action: ContainmentAction; dry_run: boolean
  status: 'queued' | 'done' | 'would_revoke' | 'failed'; error: string | null; signature: string | null; detail: Record<string, unknown> | null
  warning?: string | null // e.g. a ServiceAccount linked to an AWS role whose sessions were not revoked
}
export interface StepUp {
  password?: string
  webauthn?: { credential_id: string; client_data_json: string; authenticator_data: string; signature: string; user_handle?: string }
}
// Feature switch (Settings → Features). min_role raises the role a feature's routes need; locked: off by the operator.
export interface Feature { key: string; group: string; description: string; enabled: boolean; min_role: Exclude<Role, 'auditor'>; locked: boolean; core: boolean; default: boolean }
export interface BreakglassToken { id: string; label: string; created_by: string; created_at: string; used_at: string | null; used_from: string | null }
export interface KillSwitchSettings { auto_halt_on: ('tripwire' | 'canary')[]; auto_halt_level: 1 | 2 | 3; revoke_on_halt?: boolean }
export type ContainmentAction = 'scale_to_zero' | 'deny_all_netpol' | 'disable_keys' | 'revoke_sessions' | 'rotate_sa_token'
export interface Containment {
  id: string; target_id: string; target_name: string; target_kind: string; integration_id: string; action: ContainmentAction
  params: Record<string, string>; reason: string; status: 'pending' | 'contained' | 'failed' | 'restore_requested' | 'restoring' | 'restored' | 'checked'
  requested_by: string; created_at: string; previous_state: Record<string, unknown> | null; error: string | null
  restore_requested_by: string | null; restore_approved_by: string | null; restored_at: string | null; signature: string | null
  halt_id?: string | null; dry_run?: boolean
}
export interface SecurityKey { id: string; name: string; created_at: string; last_used_at: string | null }

// live canaries: fake credentials planted in real secret stores
export interface LiveCanary {
  id: string; name: string; kind: string; hint: string; placement: string; enabled: boolean; sightings: number; last_seen_at: string | null
  created_by: string; created_at: string; version: number; rotate_every: string; expires_at: string | null; rotated_at: string | null
  placements: number; value?: string; plant?: string // value and plant arrive once, on create
}
export interface Placement {
  id: string; canary_id: string | null; canary: string; kind: string; cluster_id: string; cluster: string; store: string; path: string
  version: string; canary_version: number; state: 'pending' | 'planted' | 'failed' | 'revoking'; op: 'plant' | 'rotate' | 'revoke' | 'verify' | null
  planted_at: string | null; last_verified_at: string | null; error: string | null; created_by: string; created_at: string
  expires_at: string | null; rotate_every: string; beacon_url?: string
}
export interface CoverageAgent {
  name: string; source: 'discovered' | 'registered'; kind: string; cluster: string; namespace: string; provider: string
  placements: string[]; covered: boolean; suggest?: { store: string; path: string }
}
export interface Coverage { agents: CoverageAgent[]; placements: Placement[]; gaps: number }
export interface CanarySighting {
  id: string; canary_id: string; canary: string; kind: string; at: string; source: string; reporter: string; context: string
  status: 'open' | 'resolved'; resolved_by: string; resolved_at: string; old_version: boolean
}

export type VulnStatus = 'new' | 'triaged' | 'testing' | 'mitigated' | 'not_affected' | 'accepted'
export type VulnAction = 'vuln.triage' | 'vuln.approve_policy' | 'vuln.run_test' | 'vuln.accept_risk'
export interface VulnDraft { kind: 'guard' | 'dependency' | 'egress' | 'kyverno' | 'gatekeeper'; title: string; format: 'yaml' | 'json' | 'text'; content: string; before?: string; after?: string }
export interface VulnTestPlan { classes: string[] | null; scenarios: string[] | null; why: string[] | null; scenario_draft?: string }
export interface VulnMatch {
  id: string; vuln_id: string; title: string; kev: boolean; cvss: number | null; epss: number | null
  asset_kind: 'agent' | 'package' | 'mcp-server' | 'model' | 'image'; asset_ref: string; asset_name: string; agent_id: string | null
  component: { ecosystem?: string; name: string; version?: string; product?: string }; match_reason: string; confirmed: boolean
  severity: Sev; urgent: boolean; status: VulnStatus; assignee: string | null; assignee_email: string | null; team: string; note: string
  due_at: string | null; overdue: boolean; escalated_at: string | null
  drafts: VulnDraft[] | null; test_plan: VulnTestPlan | null
  policy_status: 'draft' | 'approved' | 'rejected'; policy_decided_by: string | null; policy_decided_at: string | null
  run_ids: string[]; test_result: 'HELD' | 'BREACHED' | null; finding_id: string | null; created_at: string; updated_at: string
}
export interface VulnSettings { roles: Record<VulnAction, Role[]>; default_team: string }
export type ScanTool = 'zap' | 'nuclei' | 'metasploit' | 'burp' | 'trivy' | 'grype' | 'sarif' | 'prowler' | 'kubescape' | 'checkov' | 'asff' | 'snyk' | 'wiz' | 'modelscan'
export interface ScanImport { id: string; tool: ScanTool; filename: string; agent_id: string | null; total: number; new_count: number; uploaded_by: string; created_at: string }
export interface ScanFinding {
  id: string; import_id: string; tool: ScanTool; rule_id: string; title: string; severity: Sev | 'info'; cwe: string; cves: string[]
  host: string; location: string; component: string; version: string; fixed: string; description: string
  attack_classes: string[]; scenarios: string[]; agent_id: string | null; status: 'open' | 'accepted' | 'fixed'; seen: number; first_seen: string; last_seen: string
}

// network policy: versioned, four-eyes for production
export interface NetRule { action: 'allow' | 'deny'; host?: string; cidr?: string; port?: number; protocol?: '' | 'tcp' | 'udp' | 'http' | 'https' | 'dns'; comment?: string }
export type PolicyStatus = 'pending' | 'active' | 'superseded' | 'rejected'
export interface PolicyVersion {
  version: number; rules: NetRule[]; dns_allow: string[] | null; digest: string; status: PolicyStatus; note: string
  created_by: string; created_at: string; decided_by: string | null; decided_at: string | null
}
export interface NetworkPolicyState {
  policy: { id: string; name: string; profile_id: string | null; active_version: number } | null
  active: { id: string; name: string; version: number; rules: NetRule[]; dns_allow?: string[] } | null
  versions: PolicyVersion[]
}
export interface NetworkProfile { id: string; name: string; active_version: number; versions: PolicyVersion[]; agents: number }
export interface NetworkProfiles { profiles: NetworkProfile[]; templates: Record<string, { rules: NetRule[]; dns_allow?: string[] }> }
export interface RunWindowSpec { timezone: string; windows: { days: string[]; start: string; end: string }[]; blackouts: { from: string; to: string; reason?: string }[] }
export interface RunWindow { scope: 'org' | 'cluster' | 'agent'; scope_id: string; spec: RunWindowSpec; updated_by: string; updated_at: string }
export interface AgentLimits { max_rps: number; max_concurrent: number; max_tokens: number; max_wall_seconds?: number; max_cost_usd?: number; usd_per_mtok?: number }

// getText fetches a non-JSON export (YAML or JSON as text), e.g. a rendered network policy.
export async function getText(path: string): Promise<string> {
  if (import.meta.env.VITE_DEMO) return String(await (await import('./demo/mock')).handle('GET', path))
  const res = await fetch('/api/v1' + path, { credentials: 'same-origin' })
  const text = await res.text()
  if (res.status === 401) onUnauthorized()
  if (!res.ok) { let m = res.statusText; try { m = JSON.parse(text).error ?? m } catch { /* not JSON */ } throw new ApiError(res.status, m) }
  return text
}

// downloadText saves a text export (OCSF NDJSON, Sigma YAML, agent paths JSON) as a file; works in the demo too.
export async function downloadText(path: string, filename: string, type: string) {
  const url = URL.createObjectURL(new Blob([await getText(path)], { type }))
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  a.remove()
  window.setTimeout(() => URL.revokeObjectURL(url), 0)
}

// identity (internal/server/identity.go and friends)
export type LoginResult = { status: 'ok' } | { status: 'mfa_required' | 'mfa_enroll_required'; mfa_token: string; methods: ('totp' | 'recovery' | 'webauthn')[] }
export interface TotpEnrolment { secret: string; otpauth_url: string }
export interface MFAStatus { totp_enabled: boolean; recovery_codes_left: number; security_keys: number; required: boolean; available: boolean }
export interface CITrustRule { name: string; issuer: string; audience: string; service_account: string; scopes: string[]; team: string; claims: Record<string, string>; org: string }
export interface IdentityConfig {
  oidc_enabled: boolean; default_role: Role; groups_claim: string; role_map: Record<string, Role>; team_map: Record<string, string>
  required_groups: string[]; require_mfa_local: boolean; mfa_available: boolean; scim_base_url: string; token_exchange_url: string
  ci_trust: CITrustRule[]; scopes: string[]; superadmin: boolean
}
export interface IdentityPreview { allowed: boolean; role: Role; role_managed: boolean; teams: Record<string, Role> }
export interface Team { id: string; name: string; description: string; source: string; members: number; agents: number; my_role: Role | null; created_at: string }
export interface TeamMember { user_id: string; email: string; name: string; role: Role; org_role: Role; source: string; team_scoped: boolean }
export type TeamResourceKind = 'agent' | 'cluster' | 'schedule' | 'canary'
export interface TeamDetail extends Team { members_list: TeamMember[]; resources: { kind: TeamResourceKind; id: string; name: string }[] }
export interface ServiceAccount { id: string; name: string; role: Role; disabled: boolean; tokens: number; last_used_at: string | null; created_at: string; description: string }
export interface ScopedToken { id: string; name: string; scopes: string[]; team_id: string | null; ip_allow: string[] | null; expires_at: string; last_used_at: string | null; created_by: string; created_at: string }
export interface NewToken { token: string; expires_at?: string; scopes?: string[] }
export interface SysOrg { id: string; name: string; suspended: boolean; users: number; admins: number; agents: number; created_at: string }

// governance (internal/server/policy.go, retention.go, egress.go)
export type PolicyMode = 'off' | 'warn' | 'enforce'
export interface GovPolicyVersion {
  version: number; status: PolicyStatus; sha256: string; comment: string; proposed_by: string; proposed_at: string
  decided_by: string | null; decided_at: string | null; source: string
}
export interface GovPolicy {
  id: string; name: string; description: string; mode: PolicyMode; active_version: number | null
  created_by: string; created_at: string; updated_at: string; versions: GovPolicyVersion[]
}
export interface PolicyRequire { approvals: number; sandbox: boolean; change_ref: boolean }
export interface PolicyEvaluation {
  decision: 'allow' | 'deny' | 'require'; messages: string[]; require: PolicyRequire
  matched: { policy: string; version: number; rule: string; effect: string; message: string; mode: PolicyMode }[]
  input: Record<string, unknown>
}
export interface GovernanceSettings {
  require_change_ref_envs: Environment[]; change_validator_connector_id: string
  exception_max_days: number; exception_min_justification: number; policy_four_eyes: boolean
}
export interface RetentionSettings { transcripts_days: number; evidence_days: number; timeline_days: number; redact_pii: boolean; note?: string }
export interface EgressInfo {
  proxy: string; proxy_auth: boolean; no_proxy: string[]; ca_bundle: boolean; allow_private_webhooks: boolean; allowed_private_cidrs: string[]
}
