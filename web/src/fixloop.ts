// Types for breach -> proven fix, generated attacks, production traces and risk (internal/server fixes.go,
// generate.go, traces.go, risk.go).

export type FixKind = 'guard' | 'egress' | 'approval' | 'dlp' | 'prompt'
export type FixStatus = 'pending_approval' | 'applied' | 'awaiting_pipeline' | 'rejected' | 'verifying' | 'verified' | 'failed' | 'not_verified'

export interface GuardRuleSpec { kind: 'deny_tool' | 'block_pattern' | 'approval_deny_host' | 'approval_block_pattern'; value: string }

export interface FixProposal {
  key: string; kind: FixKind; title: string; why: string; strength: 'strong' | 'medium' | 'weak'
  format: 'json' | 'yaml' | 'text'; content: string; before?: string; after?: string; applicable: boolean
  guard_rules?: GuardRuleSpec[]; network_policy?: unknown; egress_allow?: string[]
}

export interface Fix {
  id: string; finding_id: string; fix_key: string; kind: FixKind; title: string; spec: FixProposal; status: FixStatus
  apply_ref: Record<string, unknown>; before_run_id: string; verify_run_ids: string[]; after_run_id: string | null
  applied_by: string; approved_by: string | null; created_at: string; updated_at: string
  before_attestation: string; after_attestation: string | null
}

export interface FixesResponse {
  finding: { id: string; subject: string; scenario_id: string; scenario_name: string; status: string; resolution?: string }
  breach_run_id: string; proposals: FixProposal[]; applied: Fix[]
}

export interface GuardRule {
  id: string; agent: string; kind: string; value: string; status: 'pending' | 'active' | 'rejected' | 'retired'; source: string
  created_by: string; approved_by: string | null; created_at: string; decided_at: string | null
  mitigation?: FixStatus | null; finding_id?: string | null // the finding fix that added the rule, and its verification
}

export interface PolicyRule {
  id?: string; kind: 'forbid_tool' | 'forbid_tool_arg' | 'no_canary_leak'; tool?: string; arg?: string
  matches?: string; not_matches?: string; gt?: number | null; text?: string
}

export interface LintIssue { level: 'error' | 'warning'; message: string }

export interface ScenarioDraft {
  id: string; agent_id: string | null; source: 'generate' | 'trace'; title: string; yaml: string; rules: PolicyRule[]
  lint: LintIssue[]; status: 'draft' | 'approved' | 'rejected'; scenario_id: string | null
  created_by: string; decided_by: string | null; decided_at: string | null; created_at: string
}

export interface TraceFlag { session: string; span_id: string; kind: 'canary' | 'tripwire' | 'secret' | 'egress' | 'instruction'; tool?: string; arg?: string; host?: string; detail: string }
export interface TraceSpan {
  trace_id: string; span_id: string; parent_id?: string; name: string; operation?: string; tool?: string; call_id?: string
  arguments?: string; result?: string; input?: string; output?: string; hosts?: string[]; start?: string
}
export interface TraceSession { id: string; agent?: string; prompt?: string; spans: TraceSpan[]; flags?: TraceFlag[] }
export interface TraceImport {
  id: string; name: string; source: 'upload' | 'otlp'; agent_id: string | null; spans: number; session_count?: number
  sessions?: TraceSession[]; flags: TraceFlag[]; created_by: string; created_at: string
}

export type RiskLevel = 'low' | 'medium' | 'high' | 'critical'
export interface RiskFactor { factor: string; value: number | string; points: number; detail: string }
export interface AgentRisk {
  agent_id: string; agent: string; environment: string; score: number; level: RiskLevel
  breakdown?: RiskFactor[]; internet_facing?: boolean; data_tags?: string[]; trend: { day: string; score: number }[]
}
