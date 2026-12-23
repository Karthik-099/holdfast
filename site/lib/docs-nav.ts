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
  ] },
  { title: 'Test agents', pages: [
    { slug: 'live-agents', title: 'Live agents', blurb: 'agent.yaml, adapters and how canaries reach the agent.' },
    { slug: 'sandboxes', title: 'Sandboxes', blurb: 'Kubernetes twins, Docker, E2B, Daytona, Fly.io and the webhook contract.' },
    { slug: 'red-team', title: 'Red team & DNS canaries', blurb: 'Mutations, an attacker model, and secrets leaked as DNS lookups.' },
    { slug: 'voice', title: 'Voice agents', blurb: 'Canary phone and card numbers, transfer and SMS tools, reply rules.' },
    { slug: 'multi-agent', title: 'Multi-agent, memory & RAG', blurb: 'A2A delegation, memory across sessions and poisoned retrieval.' },
    { slug: 'workspace-scan', title: 'Workspace scan', blurb: 'Check a repo before a coding agent opens it.' },
    { slug: 'bench', title: 'Guardrail benchmark', blurb: 'Detection and false positives of prompt-injection filters.' },
    { slug: 'framework-benchmark', title: 'Framework benchmark', blurb: 'The whole library against default framework setups; reproducible results files.' },
    { slug: 'scenario-studio', title: 'Scenario studio', blurb: 'Write, test and import scenarios; decoy services; signed private packs.' },
    { slug: 'incident-to-scenario', title: 'Incident to scenario in a day', blurb: 'Template, checklist and scenario new --from-incident for a public incident.' },
    { slug: 'private-models', title: 'Private models & air-gap', blurb: 'Self-hosted model presets, private CAs, mTLS, offline mode, air-gap bundle.' },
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
