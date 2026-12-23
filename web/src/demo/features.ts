// Demo feature switches for Acme Inc. (fictional). Mirrors the server registry (internal/server/features.go):
// a few changed from the default, and multi-org admin locked off by the operator, so every state shows.
import { ApiError, type Feature } from '../api'

const f = (key: string, group: string, description: string, over: Partial<Feature> = {}): Feature =>
  ({ key, group, description, enabled: true, min_role: 'viewer', locked: false, core: group === 'core', default: true, ...over })

const connectors = [['jira', 'Jira Cloud', 'ticketing'], ['linear', 'Linear', 'ticketing'], ['github', 'GitHub Issues', 'ticketing'], ['slack', 'Slack approvals', 'chatops'],
  ['pagerduty', 'PagerDuty', 'paging'], ['opsgenie', 'Opsgenie', 'paging'], ['splunk', 'Splunk HEC', 'siem'], ['datadog', 'Datadog Logs', 'siem'],
  ['otlp', 'OpenTelemetry (OTLP/HTTP logs)', 'siem'], ['servicenow_incident', 'ServiceNow incidents', 'ticketing'], ['teams', 'Microsoft Teams (Workflows)', 'chatops'],
  ['email', 'Email (SMTP)', 'notify'], ['sentinel', 'Microsoft Sentinel', 'siem'], ['elastic', 'Elastic', 'siem'], ['chronicle', 'Google SecOps (Chronicle)', 'siem'],
  ['servicenow', 'ServiceNow change validation', 'change'], ['change_webhook', 'Change validation webhook', 'change'],
  ['google_chat', 'Google Chat', 'notify'], ['discord', 'Discord', 'notify'], ['azure_devops', 'Azure DevOps Boards', 'ticketing'], ['sumologic', 'Sumo Logic', 'siem'], ['loki', 'Grafana Loki', 'siem']]

const features: Feature[] = [
  f('core.auth', 'core', 'Sign-in, sessions, API tokens and security keys'),
  f('core.runs', 'core', 'Attack runs, approvals and verdicts'),
  f('core.killswitch', 'core', 'Halts, break-glass, runner halt and incident webhooks'),
  f('core.audit', 'core', 'Hash-chained audit log and its signed checkpoints'),
  f('core.evidence', 'core', 'Signed attestations and evidence signing'),
  f('identity.scim', 'identity', 'SCIM 2.0 user and group provisioning'),
  f('identity.mfa', 'identity', 'Authenticator-app (TOTP) enrollment in the console'),
  f('identity.ci_exchange', 'identity', 'CI OIDC token exchange (keyless CI sign-in)'),
  f('identity.service_accounts', 'identity', 'Service accounts and their tokens', { min_role: 'admin' }),
  f('identity.teams', 'identity', 'Teams, team members and team-owned resources'),
  f('identity.group_mapping', 'identity', 'Identity-provider group to role and team mapping settings'),
  f('identity.multi_org', 'identity', 'Multi-org administration (super-admins)', { enabled: false, locked: true }),
  f('governance.policy_as_code', 'governance', 'Policy-as-code: versioned policies, validation and approval'),
  f('governance.risk_exceptions', 'governance', 'Risk acceptance of findings (exceptions keep expiring when off)', { min_role: 'approver' }),
  f('governance.retention', 'governance', 'Retention purges, PII redaction settings and legal hold'),
  f('canary.placements', 'canaries', 'Canary placements in secret stores'),
  f('canary.beacons', 'canaries', 'Canary beacons that report a stolen secret when it is used'),
  f('canary.honey', 'canaries', 'Honey records (decoy files and rows) for canaries'),
  f('canary.eso_generate', 'canaries', 'External Secrets Operator canary generator'),
  f('intel.vulns', 'intel', 'Threat intel feed and CVE matching against your inventory'),
  f('intel.imports', 'intel', 'Scanner result imports'),
  f('fix.proposals', 'prove-and-fix', 'Fix proposals, approval and apply'),
  f('fix.guard_rules', 'prove-and-fix', 'Guard rules learned from breaches'),
  f('fix.generated_attacks', 'prove-and-fix', "Attacks generated from an agent's policy"),
  f('fix.traces', 'prove-and-fix', 'Production trace import and replay as tests'),
  f('fix.risk', 'prove-and-fix', 'Agent risk score and daily trend'),
  f('evidence.pack', 'evidence', 'Downloadable signed evidence pack'),
  f('evidence.checkpoint_export', 'evidence', 'Export of signed audit checkpoints to write-once storage (signing continues when off)'),
  f('evidence.executive_report', 'evidence', 'Executive report'),
  f('evidence.public_badges', 'evidence', 'Public trust page and per-agent badges'),
  f('assistant', 'assistant', 'Ask-AI assistant in the console'),
  ...connectors.map(([k, label, cat]) => f('connector.' + k, 'connectors', `${label} connector (${cat})`, k === 'chronicle' ? { enabled: false } : {})),
]

let steppedUp = false

export function handleFeatures(method: string, seg: string[], body: Record<string, unknown>): unknown {
  if (seg[0] !== 'features') return undefined
  if (method === 'GET' && !seg[1]) return structuredClone(features)
  const x = features.find(y => y.key === decodeURIComponent(seg[1] ?? ''))
  if (!x || method !== 'PUT') throw new ApiError(404, 'not found')
  if (x.core) throw new ApiError(400, `${x.key} is a core safety feature and cannot be changed`)
  if (x.locked) throw new ApiError(403, `${x.key} is locked off by the server operator`)
  // like a server whose session is older than the step-up window: the first change asks the user to confirm it is them
  if (!steppedUp && !body.step_up) throw new ApiError(403, 'step-up required: re-enter your password, use a security key, or sign in again (demo: any password works)')
  steppedUp = true
  if (typeof body.enabled === 'boolean') x.enabled = body.enabled
  if (typeof body.min_role === 'string') x.min_role = body.min_role as Feature['min_role']
  return structuredClone(x)
}
