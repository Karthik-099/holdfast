import type { Metadata } from 'next'
import { repo } from '@/lib/site'

export const metadata: Metadata = { title: 'Changelog', description: 'What is new in Holdfast.', alternates: { canonical: 'changelog/' } }

const entries: { v: string; items: string[] }[] = [
  {
    v: 'Unreleased',
    items: [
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
      <section className="page-hero" style={{ paddingBottom: 20 }}>
        <div className="aurora" aria-hidden="true"><i /><i /><i /></div>
        <div className="wrap"><span className="eyebrow">Changelog</span><h1>What&apos;s <span className="grad-text">new.</span></h1>
          <p>Release notes with checksums and provenance are on <a href={`${repo}/releases`} style={{ textDecoration: 'underline' }}>GitHub Releases</a>.</p></div>
      </section>
      <article className="wrap prose">
        {entries.map(e => <section key={e.v}><h2>{e.v}</h2><ul>{e.items.map(i => <li key={i}>{i}</li>)}</ul></section>)}
      </article>
    </>
  )
}
