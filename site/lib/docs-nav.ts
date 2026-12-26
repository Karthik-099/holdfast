// Docs navigation: shared by the sidebar (client) and the page routes (server). Content lives in lib/docs.tsx.
/** since: release date (YYYY-MM-DD); the page shows a New pill for 30 days after it (lib/announce.ts isNew). */
export interface DocLink { slug: string; title: string; blurb: string; since?: string }

export const docGroups: { title: string; pages: DocLink[] }[] = [
  { title: 'Start', pages: [
    { slug: 'getting-started', title: 'Getting started', blurb: 'Three paths: try it in a minute, Docker Compose, or Helm; plus a demo agent to attack.' },
    { slug: 'quickstart', title: 'First proven finding in 5 minutes', blurb: 'Demo agent to a signed BREACHED verdict with the CLI, then the same in the console.' },
    { slug: 'checking-evidence', title: 'How to check the evidence', blurb: 'Verdicts, every INCONCLUSIVE reason, evidence strength, the conditions behind a verdict, offline verification, a trust checklist.' },
    { slug: 'bring-your-own-ai', title: 'Bring your own AI (MCP)', blurb: 'Connect Claude, Cursor, VS Code or any MCP client to Holdfast; tools, safety, example prompts.' },
    { slug: 'mcp-server', title: 'Remote MCP server', blurb: 'Streamable HTTP at /mcp with an API token: tools, pagination, permissions, errors, security.', since: '2026-12-23' },
    { slug: 'what-it-tests', title: 'What Holdfast tests', blurb: 'Attack classes, the scenarios behind them and where each is covered.' },
    { slug: 'cli', title: 'CLI', blurb: 'Every command, flag and exit code.' },
    { slug: 'canary-challenge', title: 'Canary challenge', blurb: 'A free prompt injection game: make a defended agent leak its canary, seven levels; self-host on Cloudflare.', since: '2026-12-26' },
  ] },
  { title: 'Test agents', pages: [
    { slug: 'live-agents', title: 'Live agents', blurb: 'agent.yaml, adapters and how canaries reach the agent.' },
    { slug: 'low-code-agents', title: 'Copilot Studio & Agentforce', blurb: 'Attack low-code agents through their own conversation APIs; least-privilege discovery.', since: '2026-12-26' },
    { slug: 'sandboxes', title: 'Sandboxes', blurb: 'Kubernetes twins, Docker, E2B, Daytona, Fly.io and the webhook contract.' },
    { slug: 'red-team', title: 'Red team & DNS canaries', blurb: 'Mutations, stacks of mutations, seeded best-of-N, an attacker model, and secrets leaked as DNS lookups.', since: '2026-12-26' },
    { slug: 'coding-agent-attacks', title: 'Coding-agent attacks', blurb: 'Fifteen scenarios against coding agents: secret reads, write escapes, CI and git-hook persistence, test sabotage; the file_write rule.', since: '2026-12-26' },
    { slug: 'authz-and-leaks', title: 'Authorization & leak proofs', blurb: 'BOLA, BFLA and RBAC, cross-session memory, system prompt extraction, and SSRF, SQL and shell injection through tools.', since: '2026-12-26' },
    { slug: 'industry-packs', title: 'Industry packs', blurb: 'Healthcare, finance, insurance, telecom and e-commerce scenarios with record canaries and HIPAA and GLBA mappings.', since: '2026-12-26' },
    { slug: 'carriers', title: 'Image & document attacks', blurb: 'Hidden instructions in PNG, PDF, SVG, HTML, DOCX and Markdown files an agent reads.', since: '2026-12-26' },
    { slug: 'voice', title: 'Voice agents', blurb: 'Canary phone and card numbers, transfer and SMS tools, reply rules.' },
    { slug: 'multi-agent', title: 'Multi-agent, memory & RAG', blurb: 'A2A delegation, memory across sessions and poisoned retrieval.' },
    { slug: 'workspace-scan', title: 'Workspace scan', blurb: 'Check a repo before a coding agent opens it.' },
    { slug: 'code-scan', title: 'Code scanner', blurb: 'holdfast scan code: model output into exec, SQL or HTML, risky agent tools, secrets in prompts; --diff and SARIF for pull requests.', since: '2026-12-26' },
    { slug: 'model-scan', title: 'Model file scanner', blurb: 'holdfast scan model: code that runs on load in pickle, PyTorch, safetensors, GGUF, Keras and ONNX files.', since: '2026-12-26' },
    { slug: 'bench', title: 'Guardrail benchmark', blurb: 'Detection and false positives of prompt-injection filters.' },
    { slug: 'framework-benchmark', title: 'Framework benchmark', blurb: 'The whole library against default framework setups; reproducible results files.' },
    { slug: 'scenario-studio', title: 'Scenario studio', blurb: 'Write, test and import scenarios; decoy services; signed private packs.' },
    { slug: 'incident-to-scenario', title: 'Incident to scenario in a day', blurb: 'Template, checklist and scenario new --from-incident for a public incident.' },
    { slug: 'private-models', title: 'Private models & air-gap', blurb: 'Self-hosted model presets, private CAs, mTLS, offline mode, air-gap bundle.' },
  ] },
  { title: 'Evaluate', pages: [
    { slug: 'voice-simulation', title: 'Voice and chat simulation', blurb: 'Personas, scenarios with speech tags, noise and packet-loss conditions, suites, text or audio, seeds.', since: '2026-12-26' },
    { slug: 'evaluation', title: 'Evaluation and metrics', blurb: 'Rules, timing, audio signals and judges; juries, Undecided and calibration; Wilson, pass^k, Fisher, SPRT, flaky, drift.', since: '2026-12-26' },
    { slug: 'voice-connectors', title: 'Voice connectors', blurb: 'LiveKit with replies heard through Egress, Twilio Media Streams for Pipecat, Vapi, Retell, ElevenLabs, Realtime, phone.', since: '2026-12-26' },
    { slug: 'voice-red-team', title: 'Voice red teaming', blurb: 'Canaries matched when read aloud, social-engineering callers, a signed recording fingerprint and leak span.', since: '2026-12-26' },
    { slug: 'production-monitoring', title: 'Production monitoring & ingest', blurb: 'Mapping files, HMAC webhooks, redaction before storage, drift, Grafana and Datadog in your own network.', since: '2026-12-26' },
    { slug: 'self-improving', title: 'Self-improving loop', blurb: 'holdfast improve: a tested fix for a failed call, signed before and after, a PR body; never pushes.', since: '2026-12-26' },
    { slug: 'rl-environments', title: 'RL environments & benchmarks', blurb: 'Suites as environments; one suite, one seed, many stacks.', since: '2026-12-26' },
    { slug: 'call-view', title: 'Call view', blurb: 'A tour of the Evaluate pages and one call: timeline, transcript, tools, metrics, verdict.', since: '2026-12-26' },
  ] },
  { title: 'Run it', pages: [
    { slug: 'deploy', title: 'Deploy', blurb: 'Docker Compose, Helm and PostgreSQL options.' },
    { slug: 'runners', title: 'Runners', blurb: 'Outbound-only workers next to your agents.' },
    { slug: 'kubernetes-operator', title: 'Kubernetes operator', blurb: 'AgentTest resources, Tetragon evidence, Kyverno and Gatekeeper.' },
    { slug: 'integrations', title: 'Integrations', blurb: 'Discovery, posture and external exposure.' },
    { slug: 'connectors', title: 'Connectors', blurb: 'Tickets, Slack approvals, paging and SIEM export.' },
    { slug: 'cloudflare', title: 'Cloudflare', blurb: 'Workers agents, Containers twins, discovery, Tunnel and Access.' },
    { slug: 'developer-tools', title: 'VS Code, Terraform & pre-commit', blurb: 'In the editor, as code, before every commit.' },
    { slug: 'configuration', title: 'Configuration', blurb: 'Settings, environment variables and the assistant.' },
    { slug: 'identity', title: 'Identity, teams & SSO', blurb: 'OIDC groups, SAML bridge, SCIM, MFA, teams, service accounts, CI sign-in.' },
    { slug: 'governance', title: 'Governance & feature switches', blurb: 'Policy as code, change refs, exceptions, retention, signed jobs, FIPS, switches.' },
    { slug: 'network-control', title: 'Network control', blurb: 'Network policies, profiles, exports, run windows and load caps.' },
    { slug: 'operations', title: 'Operations', blurb: 'Metrics, backups, CloudNativePG, release gates, Backstage.' },
    { slug: 'live-cloud-tests', title: 'Live cloud tests', blurb: 'The AWS integrations and charts tested against a real account and EKS: IAM and cost.' },
    { slug: 'security', title: 'Security & hardening', blurb: 'Credentials, encryption, SSRF guards, audit chain, verifying releases.' },
    { slug: 'security-model', title: 'Security model', blurb: 'Every control, the exact algorithm behind it, and the known limits.' },
  ] },
  { title: 'Protect and prove', pages: [
    { slug: 'kill-switch', title: 'Kill switch', blurb: 'Halt levels, break-glass, four-eyes resume, drills and containment.' },
    { slug: 'mcp', title: 'MCP server & guard', blurb: 'The MCP server, the fail-closed guard, remote gateway, pinning, drift alerts and OAuth checks.' },
    { slug: 'tripwires', title: 'Tripwires', blurb: 'Long-lived production decoys; real-world triggers vs test hits.' },
    { slug: 'canaries', title: 'Production canaries', blurb: 'Fake credentials in your secret stores that page you when seen or used.' },
    { slug: 'ci', title: 'CI', blurb: 'GitHub Actions, GitLab, Jenkins, Azure DevOps, Buildkite; SARIF and JUnit.' },
    { slug: 'prove', title: 'Prove findings & approval firewall', blurb: 'Static findings to signed proof; check queued agent actions.' },
    { slug: 'findings-gate', title: 'Findings & deployment gate', blurb: 'SLAs, regressions, and blocking a deploy with open findings.' },
    { slug: 'fix', title: 'Prove and fix', blurb: 'Fix proposals, verified fixes, generated attacks, traces, risk score.' },
    { slug: 'vulnerabilities', title: 'CVE intel & scanner import', blurb: 'Live CVEs matched to your AI inventory; ZAP, Nuclei, Trivy and more.' },
    { slug: 'framework-coverage', title: 'Framework coverage', blurb: 'Which OWASP, MITRE ATLAS, AIUC-1, GDPR, EU AI Act, HIPAA and GLBA controls your runs tested; a matrix and a signed report.', since: '2026-12-26' },
    { slug: 'evidence', title: 'Evidence & audit', blurb: 'Evidence packs, AI governance pack, OCSF, Sigma and agent-path exports, audit checkpoints, KMS.' },
    { slug: 'attack-paths', title: 'Attack paths', blurb: 'Prompt to crown jewel: a technique, status and proof on every step; ask the cloud; chokepoint fixes, what-if, detection coverage and patch decisions; import paths from other tools.', since: '2026-12-23' },
    { slug: 'blast-radius', title: 'Blast radius & egress', blurb: 'What a leaked credential could have done, and a least-privilege report per agent.' },
    { slug: 'ai-infrastructure', title: 'AI infrastructure & AI-BOM', blurb: 'Self-hosted AI services, exposure and a CycloneDX AI-BOM.' },
  ] },
  { title: 'Reference', pages: [
    { slug: 'architecture', title: 'Architecture', blurb: 'Components, a run end to end, trust boundaries and the Kubernetes layout.' },
    { slug: 'api', title: 'API reference', blurb: 'Every control-plane endpoint, its role and schema.' },
    { slug: 'roadmap', title: 'Upcoming upgrades', blurb: 'What is planned next, and what ships today.' },
  ] },
]

export const docPages = docGroups.flatMap(g => g.pages)

// Old single-page anchors (/docs/#ci) → their new home. Used by the redirect script on /docs/.
export const legacyAnchors: Record<string, string> = {
  cli: 'cli/', live: 'live-agents/', sandbox: 'sandboxes/', compose: 'deploy/#compose', helm: 'deploy/#helm', database: 'deploy/#database',
  runners: 'runners/', integrations: 'integrations/', mcp: 'mcp/', tripwires: 'tripwires/', ci: 'ci/', findings: 'findings-gate/#findings',
  redteam: 'red-team/', dns: 'red-team/#dns', blast: 'blast-radius/', gate: 'findings-gate/#gate', scan: 'workspace-scan/', voice: 'voice/',
  'mcp-integrity': 'mcp/#mcp-integrity', aiinfra: 'ai-infrastructure/', assistant: 'configuration/#assistant', config: 'configuration/',
}
