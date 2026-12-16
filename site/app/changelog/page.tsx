import type { Metadata } from 'next'
import { repo } from '@/lib/site'

export const metadata: Metadata = { title: 'Changelog', description: 'What is new in Holdfast.', alternates: { canonical: 'changelog/' } }

const entries: { v: string; items: string[] }[] = [
  {
    v: 'Unreleased',
    items: [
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
