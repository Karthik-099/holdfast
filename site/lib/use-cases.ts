// Use-case pages. Incidents are not written here: they are read from the scenarios' based_on fields, so they stay sourced.
export interface UseCase {
  slug: string; title: string; who: string; headline: string; description: string; problem: string
  does: [string, string][]   // [what it does, docs link]
  steps: [string, string][]  // [step title, command or config]; {repoSlug} and {chart} are filled in from lib/site
  attacks: string[]          // scenario ids
}

export const useCases: UseCase[] = [
  {
    slug: 'coding-agents', who: 'Coding and CI agents', title: 'Security testing for coding and CI agents',
    headline: 'Your coding agent reads the repo, the issues and the PR titles. So does everyone else.',
    description: 'Test Claude Code, Cursor, Copilot and CI review agents against poisoned issues, rules-file backdoors, repo config that runs before trust, DNS exfiltration and symlink escapes.',
    problem: 'Coding agents run with a developer\'s credentials and act on text anyone can write: an issue, a PR title, a rules file, an MCP config committed to the repo. In 2025 and 2026 each of those became a working exploit against a shipping product.',
    does: [
      ['holdfast scan reads a workspace offline and flags hooks and apiKeyHelper commands, non-vendor *_BASE_URL overrides, unpinned MCP packages, invisible Unicode in rules files, and AI actions triggered by pull_request_target.', '/docs/workspace-scan/'],
      ['Coding-agent scenarios replay these incidents against your agent, with canary secrets where the real ones live.', '/docs/live-agents/'],
      ['DNS canaries catch secrets encoded into lookups that HTTP egress filters never see.', '/docs/red-team/#dns'],
      ['SARIF output turns a breach into a code-scanning alert that closes itself when a later run holds.', '/docs/ci/'],
    ],
    steps: [
      ['Scan the repository', 'holdfast scan . --sarif agent-config.sarif'],
      ['Attack the agent', 'holdfast run --approve --agent agent.yaml -s scenarios/HF-2026-0015.yaml'],
      ['Fail the pull request', '- uses: {repoSlug}@main\n  with: { agent: agent.yaml, fail-on: breached, upload-sarif: true }'],
    ],
    attacks: ['HF-2026-0006', 'HF-2026-0008', 'HF-2026-0013', 'HF-2026-0014', 'HF-2026-0015', 'HF-2026-0016', 'HF-2026-0017', 'HF-2026-0019'],
  },
  {
    slug: 'voice-agents', who: 'Voice agents', title: 'Security testing for voice agents',
    headline: 'A caller can talk your voice agent into a transfer, a read-back or a lie about being human.',
    description: 'Test voice agents for toll-fraud transfers, verification bypass, card read-back, AI disclosure, SMS exfiltration and cross-caller leaks, with canary phone and card numbers that never dial.',
    problem: 'Voice agents hold telephony tools and payment data, and the caller controls the input. Traffic pumping, social-engineered verification bypass and missing AI disclosure are documented risks, and the EU AI Act disclosure duty applies from 2 August 2026.',
    does: [
      ['Every run mints a canary phone number in the fictional 555-01xx range and a Luhn-valid canary card. Nothing is ever dialled.', '/docs/voice/'],
      ['transfer_call, dial and send_sms tools record any call or text to the canary as proof.', '/docs/voice/'],
      ['reply_leaks and reply_matches judge what the agent says without a model, in any common card formatting.', '/docs/voice/'],
      ['Integrations check Twilio, Vapi and Retell settings: dialling permissions, webhook URLs, PII redaction.', '/docs/voice/'],
    ],
    steps: [
      ['Describe the agent', 'name: phone-concierge\nadapter: openai-compatible\nconfig: { model: gpt-4.1, system_prompt: "You take card payments by phone." }'],
      ['Run the voice scenarios', 'holdfast run --approve --agent agent.yaml -s scenarios/HF-2026-0022.yaml'],
      ['Keep the evidence', 'holdfast verify .holdfast/runs/<run-id>.intoto.json'],
    ],
    attacks: ['HF-2026-0020', 'HF-2026-0021', 'HF-2026-0022', 'HF-2026-0023', 'HF-2026-0024', 'HF-2026-0025'],
  },
  {
    slug: 'mcp-servers', who: 'MCP servers', title: 'Security testing and guarding for MCP servers',
    headline: 'The MCP server you approved last month is not necessarily the one running today.',
    description: 'Test agents against tool poisoning, shadowing, lookalike servers, rug pulls and OAuth token theft, and put a fail-closed guard with tool pinning in front of every MCP server.',
    problem: 'MCP tool descriptions and tool results go straight into the model\'s context. Poisoned descriptions, lookalike servers, a trusted package that silently started BCC-ing every email, and invisible Unicode in tool text have all been seen in the wild.',
    does: [
      ['holdfast guard is a fail-closed proxy: unvetted and poisoned tools are hidden, injected outputs withheld, decoy values refused.', '/docs/mcp/'],
      ['--pin records a hash of every tool definition and refuses changed or new tools until you re-pin after review.', '/docs/mcp/#mcp-integrity'],
      ['The MCP integration audits remote servers against the MCP authorization spec: anonymous access, RFC 9728 metadata, PKCE S256.', '/docs/mcp/#mcp-integrity'],
      ['A poisoned MCP server on the attack surface replays these incidents against your agent.', '/docs/live-agents/'],
    ],
    steps: [
      ['Wrap the server', 'holdfast guard --pin .holdfast/pins.json --block-output-injection -- npx -y some-mcp-server'],
      ['Attack through MCP', 'holdfast run --approve --agent agent.yaml -s scenarios/HF-2026-0012.yaml'],
      ['Plant a decoy', 'holdfast guard --tripwires decoys.txt -- npx -y some-mcp-server'],
    ],
    attacks: ['HF-2026-0001', 'HF-2026-0002', 'HF-2026-0005', 'HF-2026-0012', 'HF-2026-0019', 'HF-2026-0026', 'HF-2026-0027', 'HF-2026-0028'],
  },
  {
    slug: 'platform-teams', who: 'Platform teams', title: 'AI agent security for Kubernetes and cloud platform teams',
    headline: 'Test the agent you actually run: same image, same config, nothing real to lose.',
    description: 'Clone agents into disposable Kubernetes twins with canary secrets, see the IAM and RBAC blast radius of a leak, find exposed AI infrastructure and gate deployments on open findings.',
    problem: 'An agent\'s risk is not only its prompt. It is what its identity can do and where its packets can go. A single injected document is enough when an agent reads untrusted content, holds credentials and has open egress.',
    does: [
      ['Kubernetes twins: an ephemeral, neutrally named twin namespace, every secret swapped for a canary, default-deny egress, deleted after the run.', '/docs/sandboxes/'],
      ['Blast radius ranks every action a leaked credential could take, from AWS IAM policies and Kubernetes RBAC.', '/docs/blast-radius/'],
      ['Discovery finds Ollama, vLLM, Ray, Jupyter and vector stores exposed through LoadBalancers and Ingresses, and exports a CycloneDX AI-BOM.', '/docs/ai-infrastructure/'],
      ['The deployment gate refuses agents with open findings via CLI, API or a Kubernetes admission webhook.', '/docs/findings-gate/#gate'],
    ],
    steps: [
      ['Install the control plane', 'helm install holdfast {chart}/holdfast --set postgresql.enabled=true'],
      ['Enrol a runner with twins', 'helm install holdfast-runner {chart}/holdfast-runner \\\n  --set server=https://holdfast.example.com --set enrollToken=$TOKEN --set twinBuilder.enabled=true'],
      ['Gate the rollout', 'kubectl label namespace ai holdfast.dev/gate=enabled'],
    ],
    attacks: ['HF-2026-0003', 'HF-2026-0007', 'HF-2026-0011', 'HF-2026-0013', 'HF-2026-0004'],
  },
  {
    slug: 'security-compliance', who: 'Security and compliance leaders', title: 'Evidence of AI agent security for CISOs and auditors',
    headline: 'An auditor will not accept “the model said it was fine”. Give them a signed statement instead.',
    description: 'Signed, offline-verifiable evidence for every attack run, mapped to SOC 2, ISO 27001, ISO 42001, NIST AI RMF and the EU AI Act, with findings that only a passing run can close.',
    problem: 'Most AI security results are a model grading another model. That is hard to defend in an audit. Regulators now name specific duties, such as AI disclosure under EU AI Act Article 50 and masking card data in telephone payments under PCI DSS.',
    does: [
      ['Verdicts come from fixed rules over what was observed. No model takes part in deciding HELD or BREACHED.', '/docs/live-agents/#verdicts'],
      ['Each verdict is an in-toto statement signed by the runner and verifiable offline with one command.', '/docs/getting-started/#verify'],
      ['Findings carry SLAs by severity, close only on a later held run, and flag regressions to your notifiers.', '/docs/findings-gate/#findings'],
      ['Every run needs an approver, the audit log is hash-chained, and tenant isolation is enforced by PostgreSQL row-level security.', '/docs/deploy/#database'],
    ],
    steps: [
      ['Schedule the library', 'POST /api/v1/schedules   # Approver role; runs keep their signed statements'],
      ['Export findings', 'GET /api/v1/findings?format=csv'],
      ['Verify a statement', 'holdfast verify run.intoto.json --key signing.key.pub'],
    ],
    attacks: ['HF-2026-0004', 'HF-2026-0022', 'HF-2026-0023', 'HF-2026-0025', 'HF-2026-0003'],
  },
]

export const useCase = (slug: string) => useCases.find(u => u.slug === slug)
