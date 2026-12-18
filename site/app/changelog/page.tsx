import type { Metadata } from 'next'
import { repo } from '@/lib/site'

export const metadata: Metadata = { title: 'Changelog', description: 'What is new in Holdfast.', alternates: { canonical: 'changelog/' } }

const entries: { v: string; items: string[] }[] = [
  {
    v: 'Unreleased',
    items: [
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
