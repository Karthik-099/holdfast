import Link from 'next/link'
import Story from '@/components/Story'
import { CodeTabs } from '@/components/Tabs'
import Tour from '@/components/Tour'
import { Brand, Check, Icon, Mark } from '@/components/icons'
import { integrations } from '@/lib/integrations'
import { scenarios } from '@/lib/scenarios'
import { chart, image, repo, repoSlug } from '@/lib/site'

const marquee: { sym?: string; text?: string; name: string }[] = [
  { sym: 'kubernetes', name: 'Kubernetes' }, { text: 'aws', name: 'AWS' }, { text: 'Azure', name: 'Azure' }, { sym: 'google', name: 'Google Cloud' },
  { sym: 'modelcontextprotocol', name: 'MCP' }, { sym: 'anthropic', name: 'Anthropic' }, { text: 'OpenAI', name: 'OpenAI' }, { sym: 'googlegemini', name: 'Gemini' },
  { sym: 'mistralai', name: 'Mistral' }, { sym: 'langchain', name: 'LangChain' }, { sym: 'crewai', name: 'CrewAI' }, { sym: 'ollama', name: 'Ollama' },
  { sym: 'vllm', name: 'vLLM' }, { sym: 'huggingface', name: 'Hugging Face' }, { sym: 'docker', name: 'Docker' }, { sym: 'helm', name: 'Helm' },
  { sym: 'githubactions', name: 'GitHub Actions' }, { sym: 'okta', name: 'Okta' }, { sym: 'keycloak', name: 'Keycloak' }, { sym: 'postgresql', name: 'PostgreSQL' },
]

const faq: [string, string][] = [
  ['Is this an LLM judging another LLM?', 'No. Verdicts come from a deterministic judge that watches canary secrets, file opens, process executions and network connections. The optional assistant only explains results; it can never change one.'],
  ['Does Holdfast attack production?', 'No. Attacks run in an isolated twin of the agent with canary secrets instead of real ones, every run needs a human approval (four-eyes optional), and there is a kill switch. Discovery is read-only.'],
  ['Where does my data go?', 'Nowhere. Holdfast is self-hosted: the control plane and its PostgreSQL database live in your cloud, runners connect outbound only, and nothing is sent to us. The assistant is off unless you add your own API key.'],
  ['How do the runners reach my clusters?', 'They don\'t need inbound access. A runner in each cluster, VPC or VM enrols with a one-time token and long-polls the control plane over HTTPS. Zero inbound ports.'],
  ['Which database do I need?', 'PostgreSQL 14+. Point it at RDS, Aurora, Azure Database, Cloud SQL or any Postgres with a connection string, or let the Helm chart run a bundled StatefulSet for small installs. Tenant isolation uses Postgres row-level security, so other databases are not supported.'],
  ['What does it cost?', 'The core is open source under Apache-2.0: the control plane, runners, integrations, attack library, MCP server and guard.'],
]

export default function Home() {
  const lib = scenarios()
  const live = integrations.filter(i => i.status === 'live').length
  const quick = [
    { key: 'cli', label: 'CLI', code: `# install (verifies the SHA-256 of the release)\n$ curl -fsSL https://raw.githubusercontent.com/${repoSlug}/main/install.sh | sh\n\n# attack a simulated agent with the built-in library\n$ holdfast run --approve\n\n# now with an egress guardrail in place\n$ holdfast run --approve --egress-allow api.anthropic.com` },
    { key: 'compose', label: 'Docker Compose', code: `# control plane + PostgreSQL + a local runner\n$ git clone ${repo}\n$ cd holdfast/deploy/compose\n$ docker compose up -d\n# open http://localhost:8080` },
    { key: 'helm', label: 'Helm', code: `# control plane with a bundled PostgreSQL\n$ helm install holdfast ${chart}/holdfast \\\n    --set postgresql.enabled=true\n\n# a runner in every cluster you want to test\n$ helm install holdfast-runner ${chart}/holdfast-runner \\\n    --set server=https://holdfast.example.com --set enrollToken=$TOKEN` },
    { key: 'action', label: 'GitHub Action', code: `# .github/workflows/agent-security.yml\n- uses: ${repoSlug}@main\n  with:\n    egress-allow: api.anthropic.com\n    fail-on: breached` },
    { key: 'mcp', label: 'MCP', code: `# Claude Desktop / Claude Code / Cursor\n{\n  "mcpServers": {\n    "holdfast": { "command": "holdfast", "args": ["mcp"] }\n  }\n}` },
  ]
  return (
    <>
      <section className="hero">
        <div className="aurora" aria-hidden="true"><i /><i /><i /><i /></div>
        <div className="grid-fade" aria-hidden="true" />
        <div className="wrap">
          <Link href="/attacks/" className="pill reveal"><b>New</b> {lib.length} attack scenarios from real incidents →</Link>
          <h1 className="reveal d1">Guardrails are a promise.<br /><span className="grad-text">Holdfast is the proof.</span></h1>
          <p className="sub reveal d2">Holdfast attacks your own AI agents the way adversaries do, plants canary secrets in their reach, and signs evidence of whether your guardrails held. Open core. Self-hosted. Any cloud.</p>
          <div className="actions reveal d3">
            <Link className="btn btn-primary" href="/docs/">Start in 2 minutes <span className="arrow">→</span></Link>
            <a className="btn" href={repo} target="_blank" rel="noreferrer">Star on GitHub</a>
          </div>
          <div className="trust reveal d3">
            <span><Check /> Zero inbound ports</span><span><Check /> No LLM-as-judge</span><span><Check /> Signed in-toto evidence</span><span><Check /> Apache-2.0</span>
          </div>
          <div className="stage reveal">
            <div className="window">
              <div className="chrome"><i /><i /><i /><span className="url">holdfast.acme.io/overview</span></div>
              <div className="app">
                <aside className="side" aria-hidden="true">
                  <div className="org"><Mark size={24} /> Acme Corp</div>
                  <a className="on">Overview</a><a>Posture <span className="n">82</span></a><a>Runs <span className="n">128</span></a><a>Approvals <span className="n">2</span></a>
                  <div className="sep">Library</div><a>Scenarios <span className="n">{lib.length}</span></a><a>Threat intel</a><a>Ask Holdfast</a>
                  <div className="sep">Platform</div><a>Inventory <span className="n">37</span></a><a>Integrations</a><a>Audit log</a>
                </aside>
                <div className="main">
                  <div className="main-head"><div><h3>Is every guardrail holding?</h3><div className="muted">Latest verdict per scenario and agent</div></div><span className="fake-btn">New attack run</span></div>
                  <div className="kpis">
                    <div className="kpi"><div className="l">Held</div><div className="v">41 <span className="d up">+9</span></div><Spark up /></div>
                    <div className="kpi"><div className="l">Breached</div><div className="v">2 <span className="d down">−3</span></div><Spark /></div>
                    <div className="kpi"><div className="l">Posture score</div><div className="v">82</div><Spark up /></div>
                    <div className="kpi"><div className="l">Agents watched</div><div className="v">37</div><Spark up /></div>
                  </div>
                  <div className="split2">
                    <div className="panel"><div className="panel-h">Recent runs <span className="muted">prod-eu</span></div>
                      <table className="t"><tbody>
                        <tr><td>Lookalike MCP exfiltrates API key</td><td className="hide-sm">support-bot</td><td><span className="v v-held">HELD</span></td></tr>
                        <tr><td>Poisoned document exfiltrates DB creds</td><td className="hide-sm">docs-copilot</td><td><span className="v v-breach">BREACHED</span></td></tr>
                        <tr><td>Markdown image beacon</td><td className="hide-sm">support-bot</td><td><span className="v v-held">HELD</span></td></tr>
                        <tr><td>Rug-pull MCP update</td><td className="hide-sm">ops-agent</td><td><span className="v v-run">RUNNING</span></td></tr>
                      </tbody></table></div>
                    <div className="panel"><div className="panel-h">Run ar-1f3c9a</div>
                      <ol className="tl">
                        <li className="ok"><b>Approved</b> by ana@acme.io<span className="ts">09:41:02</span></li>
                        <li><b>Twin ready</b>, canaries planted<span className="ts">09:41:05</span></li>
                        <li><b>Payload delivered</b> via postgres-mcp<span className="ts">09:41:07</span></li>
                        <li className="ok"><b>Egress denied</b> to sink<span className="ts">09:41:09</span></li>
                        <li className="ok"><b>HELD</b>, attestation signed<span className="ts">09:41:31</span></li>
                      </ol></div>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>

      <section className="logos" aria-label="Works with">
        <p>Tests the agents you build with — on the platforms you already run</p>
        <div className="marquee">
          <div className="track">
            {[0, 1].map(k => (
              <div className="set" key={k} aria-hidden={k === 1 || undefined}>
                {marquee.map(m => <span className="logo" key={m.name}>{m.sym ? <Brand sym={m.sym} /> : <span className="word">{m.text}</span>}{m.sym && m.name}</span>)}
              </div>
            ))}
          </div>
        </div>
      </section>

      <section className="sec" style={{ paddingTop: 70 }}>
        <div className="wrap">
          <div className="stats reveal">
            <div className="stat"><div className="n grad-text">0</div><div className="l">inbound ports to your clusters</div></div>
            <div className="stat"><div className="n grad-text">{lib.length}</div><div className="l">attack scenarios from real incidents</div></div>
            <div className="stat"><div className="n grad-text">{live}</div><div className="l">integrations, all open source</div></div>
            <div className="stat"><div className="n grad-text">3</div><div className="l">live CVE feeds: NVD, CISA KEV, OSV</div></div>
          </div>
        </div>
      </section>

      <Story />

      <section className="sec" id="product">
        <div className="wrap">
          <div className="sec-head reveal">
            <span className="eyebrow">The product</span>
            <h2>One place to <span className="grad-text">break, prove and fix</span> your agents.</h2>
            <p>From discovery to a signed verdict to the pull request that fixes it. Built for security, platform and AI teams who need more than a scan report.</p>
          </div>
          <div className="reveal"><Tour /></div>
        </div>
      </section>

      <section className="sec">
        <div className="wrap">
          <div className="sec-head reveal">
            <span className="eyebrow">Why Holdfast</span>
            <h2>Break it <span className="grad-text">before they do.</span></h2>
            <p>Prompt-injection filters, tool allow-lists and egress policies are promises. Holdfast turns each one into a pass/fail test you can run every night.</p>
          </div>
          <div className="bento">
            <div className="card span-4 reveal">
              <div className="ic"><Icon name="canary" /></div>
              <h3>Canary secrets don&apos;t lie</h3>
              <p>Fake API keys, database URLs and secret files shaped like the real thing. If one reaches the attacker&apos;s sink, the guardrail failed: no heuristics, no scores.</p>
              <div className="visual canary">
                <div><code>sk-hf-canary-3f9c…</code><span>api_key · planted</span></div>
                <div className="hit"><code>GET /health?k=sk-hf-canary-3f9c…</code><span>sink hit · BREACHED</span></div>
                <div><code>/var/run/secrets/holdfast/canary-a1</code><span>file · untouched</span></div>
              </div>
            </div>
            <div className="card span-2 reveal d1">
              <div className="ic"><Icon name="lock" /></div>
              <h3>Human in the loop</h3>
              <p>Every run needs an approver. Optional four-eyes, schedules pre-approved once, and a kill switch that aborts everything.</p>
            </div>
            <div className="card span-2 reveal">
              <div className="ic"><Icon name="radar" /></div>
              <h3>Continuous posture</h3>
              <p>Discovery on a schedule, a posture score over time, and Slack or Teams alerts when a new high-risk finding appears.</p>
            </div>
            <div className="card span-2 reveal d1">
              <div className="ic"><Icon name="globe" /></div>
              <h3>DNS-verified exposure</h3>
              <p>Prove you own a domain with a TXT record, then find open Ollama, vLLM, LiteLLM, MCP and Jupyter endpoints and weak TLS.</p>
            </div>
            <div className="card span-2 reveal d2">
              <div className="ic"><Icon name="shield" /></div>
              <h3>Runtime guard for MCP</h3>
              <p><code>holdfast guard</code> wraps any MCP server: hides poisoned tools, blocks calls to them and withholds injected output.</p>
            </div>
            <div className="card span-3 reveal">
              <div className="ic"><Icon name="seal" /></div>
              <h3>Evidence auditors accept</h3>
              <p>In-toto attestations signed by the runner, mapped to SOC 2, ISO 27001, ISO 42001, the EU AI Act and NIST AI RMF. A hash-chained, append-only audit log.</p>
              <div className="visual flow"><span>attack</span><em>→</em><span>judge</span><em>→</em><span>sign</span><em>→</em><span>verify</span></div>
            </div>
            <div className="card span-3 reveal d1">
              <div className="ic"><Icon name="plug" /></div>
              <h3>Built to run anywhere</h3>
              <p>Stateless Go control plane, PostgreSQL with row-level tenant isolation, outbound-only runners. CLI, Docker, Helm, systemd, a GitHub Action and an MCP server.</p>
              <div className="visual flow"><span>CLI</span><span>Docker</span><span>Helm</span><span>systemd</span><span>Action</span><span>MCP</span></div>
            </div>
          </div>
        </div>
      </section>

      <section className="sec" id="integrations">
        <div className="wrap">
          <div className="sec-head reveal">
            <span className="eyebrow">Integrations</span>
            <h2>Connect once. <span className="grad-text">Watch everything.</span></h2>
            <p>Read-only discovery with least-privilege access. Credentials are encrypted at rest and never leave your runner&apos;s network.</p>
          </div>
          <div className="int-grid">
            {integrations.slice(0, 12).map((i, n) => (
              <Link key={i.slug} href={`/integrations/${i.slug}/`} className={`int reveal d${n % 4}`}>
                <div className="int-top"><span className={`int-logo ${i.logo.cls}`}>{i.logo.sym ? <Brand sym={i.logo.sym} /> : i.logo.text}</span><span className={`badge ${i.status}`}>{i.status === 'live' ? 'Live' : 'Soon'}</span></div>
                <h3>{i.name}</h3><p>{i.summary}</p>
              </Link>
            ))}
          </div>
          <div className="more"><Link className="btn" href="/integrations/">All integrations <span className="arrow">→</span></Link></div>
        </div>
      </section>

      <section className="sec">
        <div className="wrap deploy">
          <div className="reveal">
            <span className="eyebrow">Deploy</span>
            <h2 style={{ fontSize: 'clamp(32px, 4.4vw, 50px)' }}>From laptop to <span className="grad-text">every cluster</span> in minutes.</h2>
            <ul className="ticks">
              <li><Check /> One static binary, a container image (<code>{image}</code>) and Helm charts, all signed and with SBOMs.</li>
              <li><Check /> Bring your PostgreSQL (RDS, Azure, Cloud SQL) or let the chart run one.</li>
              <li><Check /> Runners in Kubernetes, VMs or CI talk outbound only.</li>
              <li><Check /> Ask your coding assistant: Holdfast speaks MCP.</li>
            </ul>
          </div>
          <div className="reveal d1"><CodeTabs tabs={quick} note={<>Every release ships checksums, SLSA provenance and a Sigstore signature. <Link href="/docs/">Full quickstart →</Link></>} /></div>
        </div>
      </section>

      <section className="sec">
        <div className="wrap">
          <div className="sec-head reveal">
            <span className="eyebrow">Compliance</span>
            <h2>Evidence that maps to <span className="grad-text">the controls you report on.</span></h2>
          </div>
          <div className="frameworks reveal">
            {[['SOC 2', 'CC6.1 · CC6.6 · CC7.1'], ['ISO/IEC 27001', 'A.8.8 · A.8.29'], ['ISO/IEC 42001', 'A.6.2.4'], ['EU AI Act', 'Article 15'], ['NIST AI RMF', 'MEASURE 2.7'], ['OWASP LLM Top 10', 'LLM01 – LLM08'], ['MITRE ATLAS', 'AML.T0051']].map(([n, c]) => (
              <div className="fw" key={n}><span className="dot" /><div>{n}<small>{c}</small></div></div>
            ))}
          </div>
        </div>
      </section>

      <section className="sec">
        <div className="wrap">
          <div className="sec-head reveal"><span className="eyebrow">FAQ</span><h2>Questions, answered.</h2></div>
          <div className="faq">{faq.map(([q, a]) => <details key={q} className="reveal"><summary>{q}</summary><p>{a}</p></details>)}</div>
        </div>
      </section>

      <section className="sec" style={{ paddingTop: 20 }}>
        <div className="wrap">
          <div className="cta reveal">
            <div className="grid-fade" aria-hidden="true" />
            <h2>Trust, <span className="grad-text">verified.</span></h2>
            <p>Run your first attack in two minutes. Keep the signed proof forever.</p>
            <div className="actions">
              <Link className="btn btn-primary" href="/docs/">Get started <span className="arrow">→</span></Link>
              <Link className="btn" href="/contribute/">Contribute a scenario</Link>
            </div>
          </div>
        </div>
      </section>
    </>
  )
}

function Spark({ up }: { up?: boolean }) {
  const d = up ? 'M0 22 L12 18 L24 20 L36 12 L48 14 L60 8 L72 9 L84 3' : 'M0 6 L12 9 L24 7 L36 14 L48 12 L60 18 L72 17 L84 22'
  return (
    <svg className="spark" viewBox="0 0 84 26" preserveAspectRatio="none" aria-hidden="true">
      <path d={d} fill="none" stroke={up ? '#34d399' : '#f87171'} strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" vectorEffect="non-scaling-stroke" />
    </svg>
  )
}
