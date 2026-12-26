// Types for the Evaluate API (/api/v1/eval/*). They mirror pkg/conv (snake_case JSON) and the planned endpoints.
import { api } from './api'

export type Speaker = 'caller' | 'agent' | 'system'
export interface Turn { idx: number; speaker: Speaker; text: string; start_ms: number; end_ms: number; interrupted?: boolean; features?: Record<string, number>; tags?: string[] }
export interface ToolCall { turn_idx: number; name: string; args?: Record<string, unknown>; result?: string; status?: string; latency_ms?: number }
export interface Segment { speaker: Speaker; start_ms: number; end_ms: number }
export interface Vote { judge: string; label?: string; value: number; reason?: string }
export interface MetricResult { metric: string; version?: string; kind: string; value: number; label?: string; pass?: boolean; undecided?: boolean; explanation?: string; votes?: Vote[] }
export interface Conversation {
  id: string; source: 'sim' | 'prod'; channel: string; agent_id?: string; scenario_id?: string; persona_id?: string
  conditions?: string[]; seed?: number; repeat?: number; started_at: string; ended_at: string; end_reason?: string
  turns: Turn[]; tools?: ToolCall[]; segments?: Segment[]; sample_rate?: number; audio_sha256?: string
  metadata?: Record<string, string>; metrics?: MetricResult[]; verdict?: string; passed?: boolean
  audio_url?: string; waveform?: { caller: number[]; agent: number[] }
}
export interface Aggregate { n: number; mean: number; p50: number; p95: number; min: number; max: number }
export interface RunSummary {
  id: string; suite: string; agent_id: string; agent_version?: string; mode: string; started_at: string; ended_at: string
  conversations: number; passed: number; undecided: number; pass_rate: number; ci_low: number; ci_high: number
  pass_at_k?: Record<string, number>; pass_hat_k?: Record<string, number>; metrics?: Record<string, Aggregate>
  flaky?: string[]; verdicts?: Record<string, number>
}
export interface Suite { id: string; name: string; scenarios: string[]; personas: string[]; conditions: string[]; repeats: number; mode: 'text' | 'audio'; description?: string; agent_id?: string }
export interface Persona { id: string; name: string; description: string; traits: string[]; accent: string; pace: 'slow' | 'normal' | 'fast'; emotion: string; language: string; goal?: string; adversarial?: boolean }
export interface MetricRow { metric: string; base: number; head: number; delta: number; p_value: number; significant: boolean }
export interface Comparison { base: RunSummary; head: RunSummary; metrics: MetricRow[]; scenarios: { id: string; base_pass: boolean; head_pass: boolean }[] }
export interface MetricDef { id: string; kind: string; description: string; threshold?: string; kappa?: number; agreement?: number; gating?: boolean; judges?: string[]; labelled?: number }
export interface Hist { bins: number[]; counts: number[] }
export interface Drift { metric: string; agent_id?: string; baseline: Hist; current: Hist; psi: number; ks_p: number; drifted: boolean }
export interface Improvement { id: string; conversation_id: string; title: string; diff: string; before: RunSummary; after: RunSummary; status: 'proposed' | 'verifying' | 'verified' | 'merged' | 'rejected'; evidence_id?: string; pr_body: string; created_at?: string; agent_id?: string }
export interface Benchmark { id: string; name: string; description?: string; rows: { system: string; task_success: number; latency_p95: number; barge_in_ms: number; redteam_held_rate: number }[] }
export interface Page<T> { items: T[]; next_cursor?: string }

export const evalApi = {
  suites: () => api.get<Suite[]>('/eval/suites'),
  personas: () => api.get<Persona[]>('/eval/personas'),
  runs: () => api.get<RunSummary[]>('/eval/runs'),
  run: (id: string) => api.get<RunSummary>(`/eval/runs/${encodeURIComponent(id)}`),
  runConversations: (id: string) => api.get<Conversation[]>(`/eval/runs/${encodeURIComponent(id)}/conversations`),
  startRun: (b: { suite: string; agent_id: string; mode: string; repeats: number; seed?: number }) => api.post<{ id: string }>('/eval/runs', b),
  compare: (base: string, head: string) => api.get<Comparison>(`/eval/compare?base=${encodeURIComponent(base)}&head=${encodeURIComponent(head)}`),
  conversations: (q: Record<string, string>) => api.get<Page<Conversation>>('/eval/conversations?' + new URLSearchParams(q)),
  conversation: (id: string) => api.get<Conversation>(`/eval/conversations/${encodeURIComponent(id)}`),
  toScenario: (id: string) => api.post<{ scenario_yaml: string }>(`/eval/conversations/${encodeURIComponent(id)}/to-scenario`, {}),
  metrics: () => api.get<MetricDef[]>('/eval/metrics'),
  drift: (agent: string, metric: string) => api.get<Drift>(`/eval/drift?agent_id=${encodeURIComponent(agent)}&metric=${encodeURIComponent(metric)}`),
  improvements: () => api.get<Improvement[]>('/eval/improvements'),
  benchmarks: () => api.get<Benchmark[]>('/eval/benchmarks'),
}

// Platform reads the voice platform from an agent id ("acme-dental-livekit"); unknown ids show as custom.
export function platform(agent = ''): string {
  return ['livekit', 'vapi', 'retell', 'pipecat'].find(p => agent.includes(p)) ?? 'custom'
}
// wilson is the 95% Wilson score interval for k passes out of n.
export function wilson(k: number, n: number, z = 1.96): [number, number] {
  if (!n) return [0, 1]
  const p = k / n, d = 1 + z * z / n, c = p + z * z / (2 * n), h = z * Math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
  return [Math.max(0, (c - h) / d), Math.min(1, (c + h) / d)]
}
export const pct = (x: number | undefined, d = 0) => x === undefined || Number.isNaN(x) ? '—' : (x * 100).toFixed(d) + '%'
export const ms = (x: number | undefined) => x === undefined || Number.isNaN(x) ? '—' : x >= 10000 ? (x / 1000).toFixed(1) + 's' : Math.round(x) + ' ms'
export const clock = (t: number) => `${Math.floor(t / 60000)}:${String(Math.floor(t / 1000) % 60).padStart(2, '0')}`
