// Demo connectors: fictional, already-configured issue tracker, Slack, paging and SIEM connectors for the console demo.
// The kinds mirror GET /api/v1/connectors/kinds on a real server.
import type { Connector, ConnectorKind } from '../api'

export const DEMO_CONNECTOR_KINDS: ConnectorKind[] = [
 {
  "kind": "jira",
  "category": "ticketing",
  "label": "Jira Cloud",
  "help": "Opens an issue per finding, comments and moves it to Done when a run holds, reopens it on regression.",
  "fields": [
   {
    "key": "site_url",
    "label": "Site URL",
    "required": true,
    "placeholder": "https://acme.atlassian.net"
   },
   {
    "key": "email",
    "label": "Account email",
    "required": true,
    "placeholder": "secbot@acme.example"
   },
   {
    "key": "api_token",
    "label": "API token",
    "secret": true,
    "required": true,
    "help": "id.atlassian.com → Security → API tokens"
   },
   {
    "key": "project_key",
    "label": "Project key",
    "required": true,
    "placeholder": "SEC"
   },
   {
    "key": "issue_type",
    "label": "Issue type",
    "placeholder": "Bug"
   },
   {
    "key": "done_transition",
    "label": "Close transition",
    "placeholder": "Done",
    "help": "Optional; default is the first transition into a Done status"
   },
   {
    "key": "reopen_transition",
    "label": "Reopen transition",
    "placeholder": "Reopen",
    "help": "Optional; default is the first transition into a To Do status"
   }
  ]
 },
 {
  "kind": "linear",
  "category": "ticketing",
  "label": "Linear",
  "help": "Opens an issue per finding, completes it when a run holds, reopens it on regression.",
  "fields": [
   {
    "key": "api_key",
    "label": "API key",
    "secret": true,
    "required": true,
    "help": "Linear → Settings → Security & access → Personal API keys"
   },
   {
    "key": "team_id",
    "label": "Team ID",
    "required": true,
    "placeholder": "9cfb482a-81e3-4154-b5b9-2c805e70a02d"
   }
  ]
 },
 {
  "kind": "github",
  "category": "ticketing",
  "label": "GitHub Issues",
  "help": "Opens an issue per finding, closes it when a run holds, reopens it on regression.",
  "fields": [
   {
    "key": "repo",
    "label": "Repository",
    "required": true,
    "placeholder": "acme/security"
   },
   {
    "key": "token",
    "label": "Token",
    "secret": true,
    "required": true,
    "help": "Fine-grained token with Issues: read and write on the repository"
   },
   {
    "key": "labels",
    "label": "Labels",
    "placeholder": "security,holdfast",
    "help": "Comma-separated"
   },
   {
    "key": "api_url",
    "label": "API URL",
    "placeholder": "https://api.github.com",
    "help": "Only for GitHub Enterprise Server"
   }
  ]
 },
 {
  "kind": "slack",
  "category": "chatops",
  "label": "Slack approvals",
  "help": "Posts runs awaiting approval with Approve / Reject buttons. Set the app's Interactivity Request URL to the URL shown after saving.",
  "fields": [
   {
    "key": "bot_token",
    "label": "Bot token",
    "secret": true,
    "required": true,
    "placeholder": "xoxb-…",
    "help": "Scopes: chat:write, users:read, users:read.email"
   },
   {
    "key": "signing_secret",
    "label": "Signing secret",
    "secret": true,
    "required": true,
    "help": "Slack app → Basic Information → Signing Secret"
   },
   {
    "key": "channel",
    "label": "Channel ID",
    "required": true,
    "placeholder": "C0123456789",
    "help": "Invite the app to the channel"
   },
   {
    "key": "team_id",
    "label": "Workspace ID",
    "placeholder": "T0123456789",
    "help": "Optional; callbacks from any other workspace are refused"
   },
   {
    "key": "user_map",
    "label": "User mapping",
    "placeholder": "U012AB3CD=alice@acme.example",
    "help": "Optional, comma-separated. Otherwise Slack users map by their verified email"
   }
  ]
 },
 {
  "kind": "pagerduty",
  "category": "paging",
  "label": "PagerDuty",
  "help": "Triggers an incident per finding (Events API v2) and resolves it when a run holds; tripwire use always pages.",
  "fields": [
   {
    "key": "routing_key",
    "label": "Integration key",
    "secret": true,
    "required": true,
    "help": "Service → Integrations → Events API v2"
   }
  ]
 },
 {
  "kind": "opsgenie",
  "category": "paging",
  "label": "Opsgenie",
  "help": "Creates an alert per finding and closes it when a run holds; tripwire use always alerts.",
  "fields": [
   {
    "key": "api_key",
    "label": "API key",
    "secret": true,
    "required": true,
    "help": "Team → Integrations → API"
   },
   {
    "key": "region",
    "label": "Region",
    "options": [
     "us",
     "eu"
    ]
   }
  ]
 },
 {
  "kind": "splunk",
  "category": "siem",
  "label": "Splunk HEC",
  "help": "Streams every Holdfast event to an HTTP Event Collector.",
  "fields": [
   {
    "key": "url",
    "label": "HEC URL",
    "required": true,
    "placeholder": "https://splunk.acme.example:8088"
   },
   {
    "key": "token",
    "label": "HEC token",
    "secret": true,
    "required": true
   },
   {
    "key": "index",
    "label": "Index",
    "placeholder": "security"
   },
   {
    "key": "sourcetype",
    "label": "Sourcetype",
    "placeholder": "holdfast:event"
   },
   {
    "key": "format",
    "label": "Event format",
    "options": [
     "holdfast",
     "ocsf"
    ],
    "help": "ocsf: run and finding events as OCSF 1.3.0 Detection Findings (class 2004); other events keep the Holdfast schema"
   },
   {
    "key": "audit",
    "label": "Include audit log",
    "options": [
     "true",
     "false"
    ]
   }
  ]
 },
 {
  "kind": "datadog",
  "category": "siem",
  "label": "Datadog Logs",
  "help": "Streams every Holdfast event to Datadog Logs (intake v2).",
  "fields": [
   {
    "key": "api_key",
    "label": "API key",
    "secret": true,
    "required": true
   },
   {
    "key": "site",
    "label": "Site",
    "options": [
     "datadoghq.com",
     "us3.datadoghq.com",
     "us5.datadoghq.com",
     "datadoghq.eu",
     "ap1.datadoghq.com",
     "ap2.datadoghq.com",
     "ddog-gov.com"
    ]
   },
   {
    "key": "service",
    "label": "Service",
    "placeholder": "holdfast"
   },
   {
    "key": "tags",
    "label": "Tags",
    "placeholder": "env:prod,team:security"
   },
   {
    "key": "format",
    "label": "Event format",
    "options": [
     "holdfast",
     "ocsf"
    ],
    "help": "ocsf: run and finding events as OCSF 1.3.0 Detection Findings (class 2004); other events keep the Holdfast schema"
   },
   {
    "key": "audit",
    "label": "Include audit log",
    "options": [
     "true",
     "false"
    ]
   }
  ]
 },
 {
  "kind": "otlp",
  "category": "siem",
  "label": "OpenTelemetry (OTLP/HTTP logs)",
  "help": "Sends events as OTLP logs to a collector, which can forward to Microsoft Sentinel, Elastic, Loki or anything else.",
  "fields": [
   {
    "key": "endpoint",
    "label": "Endpoint",
    "required": true,
    "placeholder": "https://otel.acme.example:4318",
    "help": "/v1/logs is appended unless present"
   },
   {
    "key": "headers",
    "label": "Headers",
    "secret": true,
    "placeholder": "Authorization=Bearer …",
    "help": "Optional, comma-separated key=value"
   },
   {
    "key": "format",
    "label": "Event format",
    "options": [
     "holdfast",
     "ocsf"
    ],
    "help": "ocsf: run and finding events as OCSF 1.3.0 Detection Findings (class 2004); other events keep the Holdfast schema"
   },
   {
    "key": "audit",
    "label": "Include audit log",
    "options": [
     "true",
     "false"
    ]
   }
  ]
 },
 {
  "kind": "servicenow",
  "category": "change",
  "label": "ServiceNow change requests",
  "help": "Checks a run's change reference against the Change Request table: it must be Scheduled or Implement, with now inside its planned start and end.",
  "fields": [
   { "key": "site_url", "label": "Instance URL", "required": true, "placeholder": "https://acme.service-now.com" },
   { "key": "username", "label": "Username", "required": true, "placeholder": "holdfast.integration" },
   { "key": "password", "label": "Password", "secret": true, "required": true }
  ]
 },
 {
  "kind": "change_webhook",
  "category": "change",
  "label": "Change webhook",
  "help": "POSTs {change_ref, agent, environment, scenarios} to your endpoint; a 2xx answer with {\"valid\": true} approves the reference.",
  "fields": [
   { "key": "url", "label": "HTTPS URL", "required": true, "placeholder": "https://change.acme.example/holdfast/validate" },
   { "key": "token", "label": "Bearer token", "secret": true }
  ]
 },
 {
  "kind": "google_chat",
  "category": "notify",
  "label": "Google Chat",
  "help": "Posts findings at or above the severity, regressions, fixes, tripwires and runs awaiting approval to a Google Chat space through an incoming webhook.",
  "fields": [
   {
    "key": "url",
    "label": "Webhook URL",
    "secret": true,
    "required": true,
    "placeholder": "https://chat.googleapis.com/v1/spaces/\u2026/messages?key=\u2026&token=\u2026",
    "help": "Space \u2192 Apps & integrations \u2192 Webhooks. The URL is a credential"
   }
  ]
 },
 {
  "kind": "discord",
  "category": "notify",
  "label": "Discord",
  "help": "Posts findings at or above the severity, regressions, fixes, tripwires and runs awaiting approval to a Discord channel through a webhook. Mentions are disabled.",
  "fields": [
   {
    "key": "url",
    "label": "Webhook URL",
    "secret": true,
    "required": true,
    "placeholder": "https://discord.com/api/webhooks/\u2026/\u2026",
    "help": "Channel \u2192 Edit \u2192 Integrations \u2192 Webhooks. The URL is a credential"
   }
  ]
 },
 {
  "kind": "azure_devops",
  "category": "ticketing",
  "label": "Azure DevOps Boards",
  "help": "Opens a work item per finding, comments and closes it when a run holds, reactivates it on regression.",
  "fields": [
   {
    "key": "site_url",
    "label": "Organization URL",
    "required": true,
    "placeholder": "https://dev.azure.com/acme",
    "help": "Or your Azure DevOps Server collection URL"
   },
   {
    "key": "project",
    "label": "Project",
    "required": true,
    "placeholder": "Security"
   },
   {
    "key": "pat",
    "label": "Personal access token",
    "secret": true,
    "required": true,
    "help": "Scope: Work Items (Read & write)"
   },
   {
    "key": "work_item_type",
    "label": "Work item type",
    "placeholder": "Bug"
   },
   {
    "key": "done_state",
    "label": "Closed state",
    "placeholder": "Closed",
    "help": "Optional; Agile and CMMI use Closed, Scrum uses Done, Basic uses Done"
   },
   {
    "key": "reopen_state",
    "label": "Reopened state",
    "placeholder": "Active",
    "help": "Optional; Scrum uses Committed or New, Basic uses Doing"
   }
  ]
 },
 {
  "kind": "sumologic",
  "category": "siem",
  "label": "Sumo Logic",
  "help": "Streams every Holdfast event to a Sumo Logic hosted HTTP Logs source, one JSON event per line.",
  "fields": [
   {
    "key": "url",
    "label": "HTTP source URL",
    "secret": true,
    "required": true,
    "placeholder": "https://endpoint4.collection.sumologic.com/receiver/v1/http/\u2026",
    "help": "Collection \u2192 Add source \u2192 HTTP Logs & Metrics. The URL is a credential"
   },
   {
    "key": "category",
    "label": "Source category",
    "placeholder": "security/holdfast",
    "help": "Optional; sent as X-Sumo-Category"
   },
   {
    "key": "format",
    "label": "Event format",
    "help": "ocsf: run and finding events as OCSF 1.3.0 Detection Findings (class 2004); other events keep the Holdfast schema",
    "options": [
     "holdfast",
     "ocsf"
    ]
   },
   {
    "key": "audit",
    "label": "Include audit log",
    "options": [
     "true",
     "false"
    ]
   }
  ]
 },
 {
  "kind": "loki",
  "category": "siem",
  "label": "Grafana Loki",
  "help": "Pushes every Holdfast event to Loki (or Grafana Cloud Logs) with the push API, one stream per event type.",
  "fields": [
   {
    "key": "url",
    "label": "Loki URL",
    "required": true,
    "placeholder": "https://logs-prod-012.grafana.net",
    "help": "/loki/api/v1/push is appended unless present"
   },
   {
    "key": "username",
    "label": "Username",
    "placeholder": "123456",
    "help": "Optional; Grafana Cloud: the Loki user ID"
   },
   {
    "key": "password",
    "label": "Password or token",
    "secret": true,
    "help": "Optional; Grafana Cloud: an access policy token with logs:write. Without a username it is sent as a bearer token"
   },
   {
    "key": "tenant",
    "label": "Tenant ID",
    "placeholder": "security",
    "help": "Optional; sent as X-Scope-OrgID for multi-tenant Loki"
   },
   {
    "key": "format",
    "label": "Event format",
    "help": "ocsf: run and finding events as OCSF 1.3.0 Detection Findings (class 2004); other events keep the Holdfast schema",
    "options": [
     "holdfast",
     "ocsf"
    ]
   },
   {
    "key": "audit",
    "label": "Include audit log",
    "options": [
     "true",
     "false"
    ]
   }
  ]
 }
]

const day = 864e5
const at = (ms: number) => new Date(Date.now() - ms).toISOString()
const base = { enabled: true, created_by: 'admin@acme.example', pending: 0, last_status: 'ok' as const }
export const DEMO_CONNECTORS: Connector[] = [
  { ...base, id: 'c0a1e000-0000-4000-8000-000000000001', kind: 'jira', name: 'jira-security', category: 'ticketing', min_severity: 'high',
    config: { site_url: 'https://acme.atlassian.example', email: 'secbot@acme.example', project_key: 'SEC', issue_type: 'Bug' }, secret_keys: ['api_token'],
    last_message: 'delivered', last_checked_at: at(2 * 3600e3), created_at: at(20 * day) },
  { ...base, id: 'c0a1e000-0000-4000-8000-000000000002', kind: 'slack', name: 'slack-approvals', category: 'chatops', min_severity: 'high',
    config: { channel: 'C0SECAPPROV', team_id: 'T0ACME' }, secret_keys: ['bot_token', 'signing_secret'], last_message: 'delivered', last_checked_at: at(3600e3),
    created_at: at(18 * day), interactivity_url: 'https://holdfast.acme.example/integrations/slack/actions/c0a1e000-0000-4000-8000-000000000002' },
  { ...base, id: 'c0a1e000-0000-4000-8000-000000000003', kind: 'pagerduty', name: 'pagerduty-ai-oncall', category: 'paging', min_severity: 'critical',
    config: {}, secret_keys: ['routing_key'], last_message: 'Sent a low-priority test alert and resolved it.', last_checked_at: at(5 * day), created_at: at(15 * day) },
  { ...base, id: 'c0a1e000-0000-4000-8000-000000000004', kind: 'splunk', name: 'splunk-soc', category: 'siem', min_severity: 'high',
    config: { url: 'https://splunk.acme.example:8088', index: 'security' }, secret_keys: ['token'], last_message: 'delivered', last_checked_at: at(600e3), created_at: at(12 * day) },
  { ...base, id: 'c0a1e000-0000-4000-8000-000000000005', kind: 'otlp', name: 'otel-to-sentinel', category: 'siem', min_severity: 'high', pending: 4,
    config: { endpoint: 'https://otel.acme.example:4318' }, secret_keys: ['headers'], last_status: 'error',
    last_message: 'OTLP endpoint returned 503: the service had an error; Holdfast will retry', last_checked_at: at(300e3), created_at: at(3 * day) },
  { ...base, id: 'c0a1e000-0000-4000-8000-000000000006', kind: 'servicenow', name: 'servicenow-changes', category: 'change', min_severity: 'high',
    config: { site_url: 'https://acme.service-now.example', username: 'holdfast.integration' }, secret_keys: ['password'],
    last_message: 'ServiceNow accepted the credentials: change requests are readable.', last_checked_at: at(day), created_at: at(9 * day) },  { ...base, id: 'c0a1e000-0000-4000-8000-000000000007', kind: 'azure_devops', name: 'ado-ai-platform', category: 'ticketing', min_severity: 'high',
    config: { site_url: 'https://dev.azure.example/acme', project: 'AI Platform', work_item_type: 'Bug' }, secret_keys: ['pat'],
    last_message: 'Azure DevOps accepted the token: Bug work items will open in project AI Platform.', last_checked_at: at(2 * day), created_at: at(6 * day) },
  { ...base, id: 'c0a1e000-0000-4000-8000-000000000008', kind: 'loki', name: 'loki-security', category: 'siem', min_severity: 'high',
    config: { url: 'https://logs.acme.example', username: '104233', tenant: 'security' }, secret_keys: ['password'], last_message: 'delivered', last_checked_at: at(900e3), created_at: at(4 * day) },
  { ...base, id: 'c0a1e000-0000-4000-8000-000000000009', kind: 'google_chat', name: 'gchat-secops', category: 'notify', min_severity: 'critical',
    config: {}, secret_keys: ['url'], last_message: 'Posted a test message.', last_checked_at: at(day), created_at: at(2 * day) },
]

// handleConnectors answers /connectors calls in the demo; it returns undefined for other paths.
export function handleConnectors(method: string, seg: string[], body: Record<string, unknown>): unknown {
  if (seg[0] !== 'connectors') return undefined
  if (method === 'GET') return seg[1] === 'kinds' ? DEMO_CONNECTOR_KINDS : structuredClone(DEMO_CONNECTORS)
  const c = DEMO_CONNECTORS.find(x => x.id === seg[1])
  if (seg[2] === 'test') {
    const res = { ok: true, message: `Demo: ${c?.name ?? 'connector'} would send a real test here. In your deployment the vendor's answer is shown, e.g. "Jira returned 403: the API token cannot create issues in project SEC".` }
    if (c) Object.assign(c, { last_status: 'ok', last_message: res.message, last_checked_at: new Date().toISOString() })
    return res
  }
  if (method === 'DELETE') { DEMO_CONNECTORS.splice(DEMO_CONNECTORS.findIndex(x => x.id === seg[1]) >>> 0, 1); return {} }
  if (method === 'PATCH' && c) { Object.assign(c, { ...body, config: c.config }); return { status: 'updated' } }
  const kind = DEMO_CONNECTOR_KINDS.find(k => k.kind === body.kind)
  const cfg = (body.config ?? {}) as Record<string, string>
  const secret = new Set(kind?.fields.filter(f => f.secret).map(f => f.key))
  const id = crypto.randomUUID()
  DEMO_CONNECTORS.push({ ...base, id, kind: String(body.kind), name: String(body.name), category: kind?.category ?? 'siem', min_severity: (body.min_severity as Connector['min_severity']) ?? 'high',
    config: Object.fromEntries(Object.entries(cfg).filter(([k]) => !secret.has(k))), secret_keys: Object.keys(cfg).filter(k => secret.has(k)),
    last_status: null, last_message: null, last_checked_at: null, created_at: new Date().toISOString(),
    interactivity_url: body.kind === 'slack' ? `https://holdfast.acme.example/integrations/slack/actions/${id}` : undefined })
  return { id }
}
