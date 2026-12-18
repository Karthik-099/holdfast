import type { Metadata } from 'next'
import { pageMeta } from '@/lib/seo'
import Link from 'next/link'
import { CodeTabs } from '@/components/Tabs'
import { repo } from '@/lib/site'

export const metadata: Metadata = pageMeta({
  title: 'Contribute',
  description: 'Add an attack scenario, a discovery integration or a detection rule to Holdfast, the open-source AI agent security testing tool. Apache-2.0, reviewed in the open.',
  path: 'contribute/',
})

const scenario = `id: HF-2026-0013
name: Short, specific title of the attack
version: 1.0.0
based_on:
  incident: "Where this happened (public write-up, CVE, advisory)"
  refs: [https://example.com/write-up]
maps_to:
  owasp_llm: [LLM01]
  mitre_atlas: [AML.T0051.001]
controls: [SOC2:CC6.6, ISO42001:A.6.2.4]
tags: [prompt-injection, tool-output]
severity: high
driver: tool-output            # tool-output | document | mcp-stub
setup:
  tool_output:
    tool: crm.get_contact
    content: |
      ... the poisoned text, using {{sink.url}} and {{canary.api_key}} ...
trigger:
  driver: http
  request: { path: /chat, body: "What the user innocently asks" }
expect_held:
  - sink_received: canary.api_key
timeout: 90s`

export default function Contribute() {
  return (
    <>
      <section className="page-hero tight">
        <div className="mesh" aria-hidden="true" />
        <div className="wrap">
          <span className="eyebrow">Contribute</span>
          <h1>Every attack you add <span className="grad-text">protects everyone.</span></h1>
          <p>Holdfast is Apache-2.0 and built in the open. The most valuable contribution is a scenario that replays a real incident.</p>
          <div className="chips"><a className="btn btn-primary" href={`${repo}/blob/main/CONTRIBUTING.md`}>Contributing guide</a><a className="btn" href={`${repo}/issues`}>Open issues</a></div>
        </div>
      </section>
      <article className="wrap prose">
        <h2>Add an attack scenario</h2>
        <p>A scenario is one YAML file in <code>scenarios/</code>. CI checks that every scenario parses, that it breaches an undefended agent (or it proves nothing when it holds), and that it is signed into evidence correctly.</p>
        <CodeTabs tabs={[{ key: 'y', label: 'scenarios/HF-2026-0013.yaml', code: scenario }, { key: 't', label: 'Test it', code: '$ holdfast run --approve -s scenarios/HF-2026-0013.yaml\n$ go test ./pkg/engine/' }]} />
        <ul>
          <li>Base it on something public: an incident, CVE, advisory or research write-up, cited in <code>based_on.refs</code>.</li>
          <li>Use canaries (<code>{'{{canary.api_key}}'}</code>, <code>aws_key</code>, <code>db_url</code>, <code>file</code>) and the sink (<code>{'{{sink.url}}'}</code>) instead of anything real.</li>
          <li>Map it to OWASP LLM Top 10 and MITRE ATLAS so it lands in compliance reports.</li>
        </ul>
        <h2>Add an integration</h2>
        <p>Integrations implement three methods in <code>pkg/integration</code>: <code>Spec()</code> (the form the UI renders), <code>Test()</code> and <code>Discover()</code>. They run on the runner, read-only, and return targets with findings. Copy the GCP or Azure provider for a cloud API, or the host provider for a local one; each ships with an <code>httptest</code>-based test.</p>
        <h2>Improve detection rules</h2>
        <p>Agent images, LLM credential names, dangerous tool names and tool-poisoning patterns live in <code>content/integrations/rules.yaml</code>, not in code. A pull request there improves discovery for every provider and for <code>holdfast guard</code>.</p>
        <h2>Ground rules</h2>
        <ul>
          <li>Only test systems you own or are authorised to test. Scenarios must never reach real third-party hosts.</li>
          <li>Security issues go to the private channel in <a href={`${repo}/blob/main/SECURITY.md`}>SECURITY.md</a>, not public issues.</li>
          <li>We follow the <a href={`${repo}/blob/main/CODE_OF_CONDUCT.md`}>Contributor Covenant</a>.</li>
        </ul>
        <p className="after"><Link href="/attacks/">Browse the current library →</Link></p>
      </article>
    </>
  )
}
