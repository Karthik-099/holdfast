// Docs navigation: shared by the sidebar (client) and the page routes (server). Content lives in lib/docs.tsx.
export interface DocLink { slug: string; title: string; blurb: string }

export const docGroups: { title: string; pages: DocLink[] }[] = [
  { title: 'Start', pages: [
    { slug: 'getting-started', title: 'Getting started', blurb: 'Three paths: try it in a minute, Docker Compose, or Helm.' },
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
    { slug: 'security', title: 'Security & hardening', blurb: 'Credentials, encryption, SSRF guards, audit chain, verifying releases.' },
  ] },
  { title: 'Protect and prove', pages: [
    { slug: 'mcp', title: 'MCP server & guard', blurb: 'The MCP server, the fail-closed guard, pinning and OAuth checks.' },
    { slug: 'tripwires', title: 'Tripwires', blurb: 'Decoys that alert when anything touches them.' },
    { slug: 'canaries', title: 'Production canaries', blurb: 'Fake credentials in production that page you when seen.' },
    { slug: 'ci', title: 'CI', blurb: 'GitHub Actions, GitLab, Jenkins, Azure DevOps, Buildkite; SARIF and JUnit.' },
    { slug: 'prove', title: 'Prove findings & approval firewall', blurb: 'Static findings to signed proof; check queued agent actions.' },
    { slug: 'findings-gate', title: 'Findings & deployment gate', blurb: 'SLAs, regressions, and blocking a deploy with open findings.' },
    { slug: 'blast-radius', title: 'Blast radius & egress', blurb: 'What a leaked credential could have done.' },
    { slug: 'ai-infrastructure', title: 'AI infrastructure & AI-BOM', blurb: 'Self-hosted AI services, exposure and a CycloneDX AI-BOM.' },
  ] },
  { title: 'Reference', pages: [
    { slug: 'architecture', title: 'Architecture', blurb: 'Components, a run end to end, trust boundaries and the Kubernetes layout.' },
    { slug: 'api', title: 'API reference', blurb: 'Every control-plane endpoint, its role and schema.' },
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
