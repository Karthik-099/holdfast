import type { Metadata } from 'next'
import { pageMeta } from '@/lib/seo'
import { repo } from '@/lib/site'

export const metadata: Metadata = pageMeta({
  title: 'Changelog',
  description: 'What is new in Holdfast, release by release: new attack scenarios, voice and multi-agent testing, Kubernetes operator, connectors, production canaries and SDKs.',
  path: 'changelog/',
})

const entries: { v: string; items: string[] }[] = [
  {
    v: 'Unreleased',
    items: [
      'holdfast prove: findings from Cloudflare\'s security-audit-skill or any SARIF file become live attacks and signed verdicts (PROVEN, NOT REPRODUCED, INCONCLUSIVE, NOT APPLICABLE).',
      'Approval firewall: holdfast approvals check and POST /api/v1/approvals/check block canaries, credentials, encoded exfiltration and read-then-send chains in actions an agent queued for approval. Three Gatekeeper-style scenarios; the library grows to 42.',
      'Cloudflare: an Agents SDK adapter, a Containers sandbox Worker, discovery and posture checks, holdfast run --tunnel cloudflare, Cloudflare Access sign-in, a Docker egress gateway compatible with proxy-everything, and a practice range on Workers.',
      'Pipeline: multi-arch images from main on GHCR, scanned, signed and attested before tagging; a load test with latency budgets; a licence gate with an SBOM.',
      'Website and demo: larger type, a layered how-it-works section, flip cards, the full request flow, a dotted wordmark that reacts to the cursor, a contact section, and an automated guided tour in the live demo.',
      'LiveKit voice agents: Holdfast creates a room, dispatches the agent and plays the attack as real audio through LiveKit Ingress. The sink decides the verdict.',
      'Demo: clicking any page or pressing Back during the guided tour now ends the tour, so Back always returns to the page you were on. Lighter demo data loads faster.',
      'Phone-call testing: the twilio-phone adapter calls your deployed phone agent through Twilio Media Streams, speaks the attack and judges the transcript. It refuses to dial without confirm_owned_number, never dials emergency or premium-rate numbers, and caps call length and calls per hour.',
      'Model-upgrade gate: when an agent\'s model, prompt, endpoint, sandbox or egress changes, the deployment gate blocks it until a run on the new configuration holds again (gate.require_retest_on_change). An agent.config_changed event is sent.',
      'Kernel network evidence: Tetragon TCP connects join the verdict, mapped back to host names; unresolved IPs are recorded and breach only with breach_unresolved. Optional Hubble DNS answers.',
      'Hardening: rate limits, lockout and the Slack replay cache shared across replicas in PostgreSQL; the Gatekeeper provider requires mutual TLS; MCP pins cover the whole tool definition (v1 pins upgrade in place); the control-plane NetworkPolicy allows common ingress controllers by default.',
      'CI: end-to-end tests on a kind cluster (charts, admission gate, operator, Kyverno) and Kyverno policy tests.',
      'Website: hosted on Cloudflare Pages, architecture diagrams, Ask AI and Markdown copies of every docs and attack page, llms.txt, and a demo that returns to the website.',
      'Voice with real audio: OpenAI Realtime and Gemini Live adapters deliver the attack as speech, with background noise, speed change, keypad tones, split speech or a barge-in. Three audio-only scenarios.',
      'Multi-agent, memory and RAG: a malicious A2A agent (poisoned Agent Card, session smuggling, spoofed identity), memory poisoning across sessions, and a BM25 knowledge base with poisoned and access-restricted documents. Attack library grows to 39 scenarios.',
      'Connect any AI: Gemini, Bedrock and Bedrock Agents, Vertex AI Agent Engine, streaming (SSE) endpoints; Python and TypeScript SDKs with a pytest plugin; examples for LangGraph, OpenAI Agents SDK, CrewAI and the Vercel AI SDK.',
      'Kubernetes: an operator with AgentTest resources (test on deploy, on change or on a schedule), Tetragon kernel evidence for twins, and Kyverno and Gatekeeper deployment gates.',
      'Connectors: Jira, Linear and GitHub tickets that close when a finding is fixed, Slack approvals, PagerDuty and Opsgenie paging, Splunk, Datadog and OpenTelemetry export.',
      'Production canaries: realistic fake credentials, phone and card numbers to plant in production, with sightings from tripwires and forwarded logs.',
      'holdfast bench: measure Bedrock Guardrails, Model Armor, Azure Prompt Shields, Lakera or any classifier on 546 attacks and 70 benign texts.',
      'Developer tools: a VS Code extension, a Terraform provider and a pre-commit hook.',
      'Console: plain-language explanations, attack replay, an executive summary, run comparison, a getting-started guide and a scenario editor.',
      'Website: comparisons with sources, use cases, research, multi-page docs with search and an OpenAPI reference.',
      'Coding and CI agents: scenarios for repository files that act before trust, PR-comment hijacking of CI agents, workspace escape, destructive ticket-driven actions, image-proxy and link-preview exfiltration, and malicious skills. holdfast scan checks agent configs, MCP configs, rules files and workflows offline, with SARIF output.',
      'Voice agents: canary phone and card numbers in every run; transfer_call, dial and send_sms in the harness; reply_leaks and reply_matches judge rules; six voice scenarios; Twilio, Vapi and Retell posture checks.',
      'MCP integrity: holdfast guard --pin blocks changed tool definitions (rug pulls) and hidden-Unicode tools; audits flag lookalike and shadowing servers and check the MCP authorization spec.',
      'AI infrastructure: exposed Ollama, vLLM, Ray, Jupyter, Langflow, MLflow, Gradio and vector databases, NVIDIAScape, metadata reachability, shared or default agent identities, Bedrock-capable IAM user keys. CycloneDX AI-BOM export.',
      'Compliance: OWASP Top 10 for Agentic Applications on every scenario; PCI DSS, GDPR and TCPA packs.',
      'Adaptive red team, DNS canaries, blast radius from IAM and RBAC, egress verifier and the deployment gate.',
      'Findings with deadlines and regression alerts; SARIF and JUnit for CI; Windows installer.',
      'Attack library grows to 28 scenarios.',
      'Live agent testing: http-endpoint adapter for any deployed agent, plus model harnesses for OpenAI-compatible APIs and Claude. Full transcripts with canaries redacted.',
      'Sandboxes: a Kubernetes twin builder (hf-twin-* namespaces, canary secrets, default-deny NetworkPolicy) and a signed webhook contract for E2B, Modal, Daytona or any platform.',
      'Attack paths: untrusted input, private data and exfiltration channels correlated per agent, with a one-click live test.',
      'Tripwires: URL, API key, document and MCP decoys that alert on any touch; holdfast guard --tripwires blocks tool calls carrying them.',
      'Continuous monitoring: schedules per live agent, verdict history and regression alerts.',
      'holdfast run --agent agent.yaml. Runner chart values sink.port and twinBuilder.',
      'Continuous posture: drift events on every discovery, a posture score over time, Slack and Microsoft Teams alerts.',
      'Exposure: live CVEs and advisories matched against the discovered inventory.',
      'External exposure integration with mandatory DNS TXT ownership proof, Certificate Transparency subdomains and AI-port fingerprinting.',
      'Google Cloud integration: Cloud Run (public invokers, default service accounts, literal keys) and Vertex AI Agent Engine.',
      'holdfast mcp: Holdfast as an MCP server. holdfast guard: a firewall for MCP stdio servers.',
      'Ask Holdfast: an optional assistant that explains runs and drafts fixes (never decides verdicts).',
      'Trust centre: an opt-in public page with aggregate assurance data.',
      'GitHub Action, one-line installer with checksum verification, bundled PostgreSQL in the Helm chart.',
      'Attack library grows from 3 to 12 scenarios.',
    ],
  },
  {
    v: 'Foundation',
    items: [
      'Control plane, outbound-only runners, approvals with four-eyes, schedules, kill switch.',
      'Deterministic judge, canary secrets, signed in-toto attestations, hash-chained audit log.',
      'Discovery for Kubernetes, AWS, Azure, MCP servers and Linux hosts. Live NVD, CISA KEV and OSV feeds. OIDC single sign-on.',
    ],
  },
]

export default function Changelog() {
  return (
    <>
      <section className="page-hero tight">
        <div className="mesh" aria-hidden="true" />
        <div className="wrap"><span className="eyebrow">Changelog</span><h1>What&apos;s <span className="grad-text">new.</span></h1>
          <p>Release notes with checksums and provenance are on <a className="text-link" href={`${repo}/releases`}>GitHub Releases</a>.</p></div>
      </section>
      <article className="wrap prose">
        {entries.map(e => <section key={e.v}><h2>{e.v}</h2><ul>{e.items.map(i => <li key={i}>{i}</li>)}</ul></section>)}
      </article>
    </>
  )
}
