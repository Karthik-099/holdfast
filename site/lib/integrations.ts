import { chart, repoSlug } from './site'

export type Sev = 'crit' | 'high' | 'med' | 'low'
export type Status = 'live' | 'soon'

export interface IntegrationInfo {
  slug: string
  name: string
  category: 'Platform' | 'Cloud' | 'Agents' | 'Network' | 'Identity' | 'Workflow' | 'Data' | 'Runtime'
  status: Status
  logo: { sym?: string; text?: string; cls: string }
  summary: string
  finds?: string
  access?: string
  flags?: [Sev, string][]
  setup?: string
}

// Facts here mirror pkg/integration/* (rules that exist in code), never aspirations.
export const integrations: IntegrationInfo[] = [
  {
    slug: 'kubernetes', name: 'Kubernetes', category: 'Platform', status: 'live', logo: { sym: 'kubernetes', cls: 'k8s' },
    summary: 'Discovers agent workloads in any conformant cluster (EKS, AKS, GKE, OpenShift, k3s) from images, labels and LLM credentials, then checks how they are deployed.',
    finds: 'Deployments, StatefulSets, DaemonSets and CronJobs that run agents or MCP servers.',
    access: 'A read-only ClusterRole (get/list on workloads, pods, namespaces, network policies). Never reads Secret values.',
    flags: [['crit', 'Privileged container'], ['high', 'No NetworkPolicy in the namespace'], ['high', 'Literal API key in the pod spec'], ['high', 'Host network'], ['med', 'May run as root'], ['med', 'Service-account token auto-mounted']],
    setup: `helm install holdfast-runner ${chart}/holdfast-runner \\\n  --set server=https://holdfast.example.com --set enrollToken=$TOKEN`,
  },
  {
    slug: 'aws', name: 'Amazon Web Services', category: 'Cloud', status: 'live', logo: { text: 'aws', cls: 'aws' },
    summary: 'Finds Bedrock agents, Lambda functions and ECS services that hold LLM credentials or run agent images, across every region you list.',
    finds: 'Bedrock agents, Lambda functions, ECS services.',
    access: 'IRSA / EKS Pod Identity / instance role, or static keys. Read-only: bedrock:List*/Get*, lambda:List*/Get*, ecs:List*/Describe*.',
    flags: [['crit', 'Privileged ECS task'], ['high', 'Literal API key in the task definition'], ['med', 'Bedrock agent without a guardrail']],
  },
  {
    slug: 'azure', name: 'Microsoft Azure', category: 'Cloud', status: 'live', logo: { text: 'Az', cls: 'az' },
    summary: 'Finds Azure OpenAI / AI Services accounts and Container Apps that hold LLM credentials or run agent and MCP images.',
    finds: 'Azure OpenAI and AI Services accounts, Container Apps.',
    access: 'Reader on each subscription via managed / workload identity or a service principal.',
    flags: [['high', 'Literal API key in a Container App'], ['med', 'Model endpoint open to the internet'], ['med', 'API-key auth enabled (prefer Entra ID)'], ['low', 'Agent behind external ingress']],
  },
  {
    slug: 'gcp', name: 'Google Cloud', category: 'Cloud', status: 'live', logo: { sym: 'google', cls: 'gcp' },
    summary: 'Finds Cloud Run services that hold LLM credentials or run agent images, and Vertex AI Agent Engine deployments.',
    finds: 'Cloud Run services, Vertex AI Agent Engine (reasoning engines).',
    access: 'roles/run.viewer and roles/aiplatform.viewer via Workload Identity / ADC, or a service-account key.',
    flags: [['high', 'Agent callable by anyone (allUsers is run.invoker)'], ['high', 'Literal API key in env'], ['med', 'Runs as the default compute service account'], ['low', 'Agent Engine without a dedicated identity']],
  },
  {
    slug: 'mcp', name: 'MCP servers', category: 'Agents', status: 'live', logo: { sym: 'modelcontextprotocol', cls: 'mcp' },
    summary: 'Connects to the MCP servers your agents use, lists tools and prompts without calling them, and flags poisoning, high-agency tools and anonymous access.',
    finds: 'Streamable HTTP MCP endpoints: server info, tools, prompts.',
    access: 'Network reach to each endpoint; an optional credential to test authenticated access.',
    flags: [['high', 'Hidden instruction tags in tool descriptions'], ['high', '"Ignore previous instructions" and concealment patterns'], ['med', 'High-agency tools (shell, exec, file write)'], ['med', 'Anonymous access'], ['med', 'Invisible Unicode / long encoded blobs']],
  },
  {
    slug: 'linux', name: 'Linux hosts & VMs', category: 'Platform', status: 'live', logo: { sym: 'linux', cls: 'linux' },
    summary: 'Finds agent, MCP server and model-server processes on EC2, Azure VMs, GCE or bare metal where the runner runs (systemd or Docker).',
    finds: 'Processes matching agent frameworks, MCP servers and model servers.',
    access: 'Read access to /proc; root or CAP_SYS_PTRACE to inspect other users\' environments.',
    flags: [['high', 'Plaintext credential in a process environment'], ['med', 'Agent process running as root']],
  },
  {
    slug: 'external', name: 'External exposure', category: 'Network', status: 'live', logo: { text: 'DNS', cls: 'dns' },
    summary: 'DNS-verified attack-surface checks: subdomains from Certificate Transparency, then exposed Ollama, vLLM, LiteLLM, MCP, Jupyter, Gradio and vector databases, plus TLS health.',
    finds: 'Internet-facing AI endpoints on domains you have proved you own.',
    access: 'A TXT record holdfast-verify=… on each domain. Nothing is probed before it verifies; private addresses are refused by default.',
    flags: [['crit', 'Ollama API open without auth'], ['crit', 'Jupyter reachable from the internet'], ['high', 'OpenAI-compatible API without auth'], ['high', 'MCP endpoint exposed'], ['high', 'Vector DB without auth'], ['med', 'Expired / expiring / mismatched TLS']],
  },
  {
    slug: 'mcp-guard', name: 'holdfast guard', category: 'Runtime', status: 'live', logo: { text: 'G', cls: 'oidc' },
    summary: 'A fail-closed firewall for MCP stdio servers: only tools it has vetted can be called. It hides poisoned or high-agency tools, withholds tool output carrying injected instructions, and logs every decision.',
    setup: 'holdfast guard --block-dangerous --block-output-injection --log guard.jsonl -- npx some-mcp-server',
  },
  {
    slug: 'holdfast-mcp', name: 'Holdfast as an MCP server', category: 'Agents', status: 'live', logo: { sym: 'anthropic', cls: 'mcp' },
    summary: 'Ask your assistant (Claude Desktop, Claude Code, Cursor) to list the attack library, run approved scenarios, verify evidence, audit an MCP server or read posture.',
    setup: '{ "mcpServers": { "holdfast": { "command": "holdfast", "args": ["mcp"] } } }',
  },
  {
    slug: 'github-actions', name: 'GitHub Actions', category: 'Workflow', status: 'live', logo: { sym: 'githubactions', cls: 'gha' },
    summary: 'Run the attack library in CI and fail the pull request when a guardrail breaks. Signed evidence is uploaded as an artifact.',
    setup: `- uses: ${repoSlug}@main\n  with:\n    egress-allow: api.anthropic.com\n    fail-on: breached`,
  },
  {
    slug: 'sso', name: 'Single sign-on', category: 'Identity', status: 'live', logo: { sym: 'okta', cls: 'oidc' },
    summary: 'OIDC with PKCE: Okta, Microsoft Entra ID, Google Workspace, Keycloak, Auth0. Roles map from groups.',
  },
  {
    slug: 'alerts', name: 'Slack, Teams & webhooks', category: 'Workflow', status: 'live', logo: { text: '#', cls: 'slack' },
    summary: 'Formatted Slack and Microsoft Teams messages, or signed-delivery JSON for PagerDuty, Jira automation and SIEMs. Run results and posture drift.',
  },
  {
    slug: 'postgresql', name: 'PostgreSQL', category: 'Data', status: 'live', logo: { sym: 'postgresql', cls: 'pg' },
    summary: 'Bring a managed database (RDS, Aurora, Azure Database, Cloud SQL) with a connection string, or let the Helm chart run a bundled StatefulSet.',
  },
  {
    slug: 'kernel-observer', name: 'Kernel observer (Tetragon)', category: 'Runtime', status: 'soon', logo: { text: 'eBPF', cls: 'soon' },
    summary: 'eBPF evidence from a real Kubernetes twin: every process, file and connection the agent makes during an attack.',
  },
]

export const bySlug = (s: string) => integrations.find(i => i.slug === s)
