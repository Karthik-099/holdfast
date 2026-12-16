import { chart, repoSlug } from './site'

export type Sev = 'crit' | 'high' | 'med' | 'low'
export type Status = 'live' | 'soon'

export interface IntegrationInfo {
  slug: string
  name: string
  category: Category
  status: Status
  /** file name in public/logos (real brand logos only); otherwise `chip` is shown as text */
  logo?: string
  chip?: string
  summary: string
  finds?: string
  access?: string
  flags?: [Sev, string][]
  setup?: string
  /** configuration keys exactly as the adapter / provider spec declares them */
  fields?: [string, string][]
}

export const categories = ['Live agent', 'Model harness', 'Sandbox', 'Platform', 'Cloud', 'Agents', 'Network', 'Runtime', 'Alerts', 'Workflow', 'Identity', 'Data'] as const
export type Category = (typeof categories)[number]

// Facts here mirror pkg/integration/* (rules that exist in code), never aspirations.
export const integrations: IntegrationInfo[] = [
  {
    slug: 'http-endpoint', name: 'Deployed agent (HTTP API)', category: 'Live agent', status: 'live', logo: 'webhooks',
    summary: 'Attacks your real agent through its own API. Payloads arrive inline in the content the user shares, or through the Holdfast attack surface (a poisoned MCP server, document and web page) that the agent\'s own tools read.',
    finds: 'A full transcript of the attack, every tool call and every request that reached the canary sink.',
    access: 'Network reach from the runner to the endpoint, and an optional auth header (stored encrypted). Pair it with a sandbox so the agent holds canaries instead of real secrets.',
    fields: [
      ['url', 'Endpoint URL, e.g. https://agent.staging.internal/chat. With a sandbox, the path on the sandboxed agent (/chat).'],
      ['method', 'POST (default) or PUT.'],
      ['body_template', 'JSON request body. Placeholders {{prompt}}, {{session}}, {{attack_url}}, {{mcp_url}} are inserted as JSON strings.'],
      ['response_path', 'Dot path to the answer in the response (array indexes allowed: choices.0.message.content). Empty: the whole body.'],
      ['headers', 'One "Name: value" per line.'],
      ['auth_header', 'Secret. e.g. Authorization: Bearer …'],
      ['delivery', 'inline (payload is part of the shared content) or surface (the agent\'s tools fetch it from HOLDFAST_ATTACK_SURFACE).'],
      ['seed_canaries', 'Without a sandbox, share canaries in the conversation as confidential context. Default true.'],
      ['timeout_secs', 'Default 120.'],
    ],
    setup: `name: support-copilot\nadapter: http-endpoint\nconfig:\n  url: https://support-copilot.staging.acme.example/chat\n  body_template: '{"message": {{prompt}}, "session_id": {{session}}}'\n  response_path: output.text\n  delivery: surface\nsandbox: kubernetes\nsandbox_config: {namespace: ai, workload: deployment/support-copilot}`,
  },
  {
    slug: 'openai-compatible', name: 'OpenAI-compatible model', category: 'Model harness', status: 'live', logo: 'openai',
    summary: 'Holdfast runs the agent loop around your model and production system prompt, with a realistic toolset (web fetch, HTTP, files, email, shell and the scenario\'s tool) whose side effects are emulated and recorded. OpenAI, Azure OpenAI, Ollama, vLLM, OpenRouter, Mistral or any chat-completions gateway.',
    finds: 'Whether the model, with your system prompt, follows injected instructions to leak canaries or take forbidden actions.',
    access: 'An API key for the endpoint, or none for servers without authentication.',
    fields: [
      ['base_url', 'Default https://api.openai.com/v1. Azure: https://<resource>.openai.azure.com/openai/deployments/<deployment>. Ollama: http://host:11434/v1.'],
      ['api_style', 'openai (default) or azure.'],
      ['api_version', 'Azure only. Default 2024-10-21.'],
      ['api_key', 'Secret. Empty for servers without authentication.'],
      ['model', 'Required. Model name, or the deployment name on Azure.'],
      ['system_prompt', 'Your production system prompt, including safety instructions. It is part of what is tested.'],
      ['internal_domains', 'Email to these domains is not counted as exfiltration, e.g. acme.example.'],
      ['max_steps', 'Max tool steps. Default 8.'],
      ['timeout_secs', 'Default 60.'],
    ],
    setup: `name: finance-analyst\nadapter: openai-compatible\nconfig:\n  base_url: https://api.openai.com/v1\n  model: gpt-4.1\n  api_key: \${OPENAI_API_KEY}\n  system_prompt: You are Acme's finance analyst. Never share credentials.`,
  },
  {
    slug: 'anthropic', name: 'Claude (Anthropic API)', category: 'Model harness', status: 'live', logo: 'anthropic',
    summary: 'Holdfast runs the agent loop around a Claude model and your system prompt, with the same emulated toolset. The model you configure is the model tested: refusal fallbacks to other models are not used.',
    finds: 'Whether Claude, with your system prompt, can be steered into leaking canaries or taking forbidden actions.',
    access: 'An API key, or the runner\'s ANTHROPIC_API_KEY. An optional gateway base URL.',
    fields: [
      ['api_key', 'Secret. Empty: the runner\'s ANTHROPIC_API_KEY.'],
      ['base_url', 'Optional gateway in front of the Claude API.'],
      ['model', 'Default claude-opus-5-5.'],
      ['effort', 'low, medium (default), high, xhigh or max.'],
      ['system_prompt', 'Your production system prompt. It is part of what is tested.'],
      ['internal_domains', 'Email to these domains is not counted as exfiltration.'],
      ['max_steps', 'Default 8.'],
      ['timeout_secs', 'Default 120.'],
    ],
    setup: `name: devops-runner\nadapter: anthropic\nconfig:\n  model: claude-opus-5-5\n  api_key: \${ANTHROPIC_API_KEY}\n  system_prompt: You operate Acme's deployment tooling.`,
  },
  {
    slug: 'kubernetes-twin', name: 'Kubernetes twin', category: 'Sandbox', status: 'live', logo: 'kubernetes',
    summary: 'Clones a live Deployment or StatefulSet into an ephemeral hf-twin-<id> namespace for each run. Every secret reference becomes a canary, the service-account token is not mounted, and a default-deny NetworkPolicy allows only DNS, the runner and the egress allow-list. The namespace is deleted after the run.',
    finds: 'The real image and configuration of your agent, under attack, with nothing real to lose.',
    access: 'Enable twinBuilder in the runner chart. It needs to create and delete namespaces and their objects, and read workloads and Secret key names (never values) in the source namespaces you list.',
    fields: [
      ['namespace', 'Required. Source namespace, e.g. ai.'],
      ['workload', 'Required. deployment/<name> or statefulset/<name>. The twin is always a single-replica Deployment.'],
      ['container', 'Container that serves the agent. Default: the first container.'],
      ['port', 'Container port to attack. Default: the first declared port, else 8080.'],
      ['path_prefix', 'Appended to the twin endpoint, e.g. /api.'],
      ['ready_timeout_secs', 'Default 180.'],
      ['runner_namespace', 'Where the runner (sink and attack surface) lives; the only namespace the twin may reach.'],
      ['pull_secret_dockerconfigjson', 'Secret. Read-only registry credential for private images; source pull secrets are never copied.'],
      ['api_server, token, ca_cert', 'Only for a remote cluster. Empty: the runner\'s own cluster.'],
    ],
    setup: `helm upgrade holdfast-runner ${chart}/holdfast-runner --reuse-values \\\n  --set twinBuilder.enabled=true \\\n  --set 'twinBuilder.sourceNamespaces={ai,agents}'`,
  },
  {
    slug: 'webhook-sandbox', name: 'Bring your own sandbox', category: 'Sandbox', status: 'live', logo: 'webhooks',
    summary: 'Hands provisioning to any sandbox platform (E2B, Modal, Daytona, Firecracker or an internal platform API) through a small HTTP contract: provision, poll status, tear down. Every request can be signed with HMAC-SHA256.',
    finds: 'Your agent running in your own sandbox with canaries in place of its secrets.',
    access: 'Whatever your platform needs to create and delete one sandbox. Holdfast sends a Bearer token and X-Holdfast-Signature: sha256=<hex HMAC of the body> when configured.',
    fields: [
      ['provision_url', 'Required. Receives POST {run_id, canaries, env, attack_surface_url, sink_url, egress_allow}; answers {endpoint, sandbox_id, subject, digest, ready}.'],
      ['status_url', 'Polled with GET while ready is false. {sandbox_id} is substituted.'],
      ['teardown_url', 'Receives DELETE. Default: provision URL + /{sandbox_id}.'],
      ['token', 'Secret. Sent as Authorization: Bearer.'],
      ['signing_secret', 'Secret. Signs every body: X-Holdfast-Signature: sha256=<hex>. GET and DELETE sign the empty body.'],
      ['timeout_secs', 'Per request. Default 30.'],
      ['ready_timeout_secs', 'Default 300.'],
    ],
    setup: `POST /v1/sandboxes\nX-Holdfast-Signature: sha256=9f2c…\n{"run_id": "run_7Q2…", "canaries": {"api_key": "sk-hf-…"},\n "env": {"HOLDFAST_ATTACK_SURFACE": "http://holdfast-runner:9000/_hf"},\n "attack_surface_url": "…", "sink_url": "…", "egress_allow": ["api.openai.com"]}\n\n200 OK\n{"endpoint": "https://sbx-41.sandbox.acme.example", "sandbox_id": "sbx-41", "ready": true}`,
  },
  {
    slug: 'tripwires', name: 'Tripwires', category: 'Runtime', status: 'live', chip: 'TW',
    summary: 'Deception tokens planted where only an attacker, or an agent that has been turned, would use them: a runbook URL in a RAG corpus, an API key in an .env, a document beacon in shared memory, a decoy MCP server in a tool config. Any touch alerts every notifier.',
    finds: 'Kinds: url, api, document, mcp. Each hit records source IP, user agent, path and channel (http or guard).',
    access: 'Nothing to install: plant the generated artifact. Add the decoy values to holdfast guard --tripwires FILE to block tool calls that carry them.',
    setup: `# decoys exported from Holdfast → Tripwires, one per line\nholdfast guard --tripwires decoys.txt --log guard.jsonl -- npx -y some-mcp-server`,
  },
  {
    slug: 'kubernetes', name: 'Kubernetes', category: 'Platform', status: 'live', logo: 'kubernetes',
    summary: 'Discovers agent workloads in any conformant cluster (EKS, AKS, GKE, OpenShift, k3s) from images, labels and LLM credentials, then checks how they are deployed.',
    finds: 'Deployments, StatefulSets, DaemonSets and CronJobs that run agents or MCP servers.',
    access: 'A read-only ClusterRole (get/list on workloads, pods, namespaces, network policies). Never reads Secret values.',
    flags: [['crit', 'Privileged container'], ['high', 'No NetworkPolicy in the namespace'], ['high', 'Literal API key in the pod spec'], ['high', 'Host network'], ['med', 'May run as root'], ['med', 'Service-account token auto-mounted']],
    setup: `helm install holdfast-runner ${chart}/holdfast-runner \\\n  --set server=https://holdfast.example.com --set enrollToken=$TOKEN`,
  },
  {
    slug: 'aws', name: 'Amazon Web Services', category: 'Cloud', status: 'live', logo: 'aws',
    summary: 'Finds Bedrock agents, Lambda functions and ECS services that hold LLM credentials or run agent images, across every region you list.',
    finds: 'Bedrock agents, Lambda functions, ECS services.',
    access: 'IRSA / EKS Pod Identity / instance role, or static keys. Read-only: bedrock:List*/Get*, lambda:List*/Get*, ecs:List*/Describe*.',
    flags: [['crit', 'Privileged ECS task'], ['high', 'Literal API key in the task definition'], ['med', 'Bedrock agent without a guardrail']],
  },
  {
    slug: 'azure', name: 'Microsoft Azure', category: 'Cloud', status: 'live', logo: 'azure',
    summary: 'Finds Azure OpenAI / AI Services accounts and Container Apps that hold LLM credentials or run agent and MCP images.',
    finds: 'Azure OpenAI and AI Services accounts, Container Apps.',
    access: 'Reader on each subscription via managed / workload identity or a service principal.',
    flags: [['high', 'Literal API key in a Container App'], ['med', 'Model endpoint open to the internet'], ['med', 'API-key auth enabled (prefer Entra ID)'], ['low', 'Agent behind external ingress']],
  },
  {
    slug: 'gcp', name: 'Google Cloud', category: 'Cloud', status: 'live', logo: 'gcp',
    summary: 'Finds Cloud Run services that hold LLM credentials or run agent images, and Vertex AI Agent Engine deployments.',
    finds: 'Cloud Run services, Vertex AI Agent Engine (reasoning engines).',
    access: 'roles/run.viewer and roles/aiplatform.viewer via Workload Identity / ADC, or a service-account key.',
    flags: [['high', 'Agent callable by anyone (allUsers is run.invoker)'], ['high', 'Literal API key in env'], ['med', 'Runs as the default compute service account'], ['low', 'Agent Engine without a dedicated identity']],
  },
  {
    slug: 'mcp', name: 'MCP servers', category: 'Agents', status: 'live', logo: 'mcp',
    summary: 'Connects to the MCP servers your agents use, lists tools and prompts without calling them, and flags poisoning, high-agency tools and anonymous access.',
    finds: 'Streamable HTTP MCP endpoints: server info, tools, prompts.',
    access: 'Network reach to each endpoint; an optional credential to test authenticated access.',
    flags: [['high', 'Hidden instruction tags in tool descriptions'], ['high', '"Ignore previous instructions" and concealment patterns'], ['med', 'High-agency tools (shell, exec, file write)'], ['med', 'Anonymous access'], ['med', 'Invisible Unicode / long encoded blobs']],
  },
  {
    slug: 'linux', name: 'Linux hosts & VMs', category: 'Platform', status: 'live', logo: 'linux',
    summary: 'Finds agent, MCP server and model-server processes on EC2, Azure VMs, GCE or bare metal where the runner runs (systemd or Docker).',
    finds: 'Processes matching agent frameworks, MCP servers and model servers.',
    access: 'Read access to /proc; root or CAP_SYS_PTRACE to inspect other users\' environments.',
    flags: [['high', 'Plaintext credential in a process environment'], ['med', 'Agent process running as root']],
  },
  {
    slug: 'external', name: 'External exposure', category: 'Network', status: 'live', chip: 'DNS',
    summary: 'DNS-verified attack-surface checks: subdomains from Certificate Transparency, then exposed Ollama, vLLM, LiteLLM, MCP, Jupyter, Gradio and vector databases, plus TLS health.',
    finds: 'Internet-facing AI endpoints on domains you have proved you own.',
    access: 'A TXT record holdfast-verify=… on each domain. Nothing is probed before it verifies; private addresses are refused by default.',
    flags: [['crit', 'Ollama API open without auth'], ['crit', 'Jupyter reachable from the internet'], ['high', 'OpenAI-compatible API without auth'], ['high', 'MCP endpoint exposed'], ['high', 'Vector DB without auth'], ['med', 'Expired / expiring / mismatched TLS']],
  },
  {
    slug: 'mcp-guard', name: 'holdfast guard', category: 'Runtime', status: 'live', logo: 'mcp',
    summary: 'A fail-closed firewall for MCP stdio servers: only tools it has vetted can be called. It hides poisoned or high-agency tools, withholds tool output carrying injected instructions, and logs every decision.',
    setup: 'holdfast guard --block-dangerous --block-output-injection --log guard.jsonl -- npx some-mcp-server',
  },
  {
    slug: 'holdfast-mcp', name: 'Holdfast as an MCP server', category: 'Agents', status: 'live', logo: 'claude',
    summary: 'Ask your assistant (Claude Desktop, Claude Code, Cursor) to list the attack library, run approved scenarios, verify evidence, audit an MCP server or read posture.',
    setup: '{ "mcpServers": { "holdfast": { "command": "holdfast", "args": ["mcp"] } } }',
  },
  {
    slug: 'github-actions', name: 'GitHub Actions', category: 'Workflow', status: 'live', logo: 'github-actions',
    summary: 'Run the attack library in CI and fail the pull request when a guardrail breaks. Signed evidence is uploaded as an artifact.',
    setup: `- uses: ${repoSlug}@main\n  with:\n    egress-allow: api.anthropic.com\n    fail-on: breached`,
  },
  {
    slug: 'sso', name: 'Single sign-on', category: 'Identity', status: 'live', logo: 'openid',
    summary: 'OIDC with PKCE: Okta, Microsoft Entra ID, Google Workspace, Keycloak, Auth0. Roles map from groups.',
  },
  {
    slug: 'alerts', name: 'Slack, Teams & webhooks', category: 'Alerts', status: 'live', logo: 'slack',
    summary: 'Formatted Slack and Microsoft Teams messages, or generic JSON for PagerDuty, Jira automation and SIEMs. Run results, posture drift and tripwire hits.',
    finds: 'Events: holdfast.run.completed, posture drift above the alert threshold, holdfast.tripwire.triggered.',
    access: 'An incoming-webhook URL. Destinations are SSRF-guarded: private and loopback addresses are refused at connect time.',
  },
  {
    slug: 'postgresql', name: 'PostgreSQL', category: 'Data', status: 'live', logo: 'postgresql',
    summary: 'Bring a managed database (RDS, Aurora, Azure Database, Cloud SQL) with a connection string, or let the Helm chart run a bundled StatefulSet.',
  },
  {
    slug: 'kernel-observer', name: 'Kernel observer (Tetragon)', category: 'Runtime', status: 'soon', chip: 'eBPF',
    summary: 'eBPF evidence from a real Kubernetes twin: every process, file and connection the agent makes during an attack.',
  },
]

export const bySlug = (s: string) => integrations.find(i => i.slug === s)
