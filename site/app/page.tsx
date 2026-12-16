import Link from 'next/link'
import { IntCard } from '@/components/IntegrationGrid'
import { OverviewScreen, Transcript } from '@/components/Mocks'
import Story from '@/components/Story'
import { CodeTabs } from '@/components/Tabs'
import Tour from '@/components/Tour'
import { Check, Icon, Logo } from '@/components/icons'
import { integrations } from '@/lib/integrations'
import { scenarios } from '@/lib/scenarios'
import { asset, chart, image, repo, repoSlug } from '@/lib/site'

// Real logos only (public/logos). Brands without a logo file are shown as text.
const marquee: [string, string][] = [
  ['kubernetes', 'Kubernetes'], ['aws', 'AWS'], ['azure', 'Azure'], ['gcp', 'Google Cloud'], ['openai', 'OpenAI'], ['anthropic', 'Anthropic'],
  ['mcp', 'Model Context Protocol'], ['aws-bedrock', 'Amazon Bedrock'], ['vertex', 'Vertex AI'], ['ollama', 'Ollama'], ['vllm', 'vLLM'],
  ['openrouter', 'OpenRouter'], ['mistral', 'Mistral'], ['gemini', 'Gemini'], ['huggingface', 'Hugging Face'], ['langchain', 'LangChain'],
  ['crewai', 'CrewAI'], ['modal', 'Modal'], ['docker', 'Docker'], ['helm', 'Helm'], ['github-actions', 'GitHub Actions'], ['slack', 'Slack'],
  ['teams', 'Microsoft Teams'], ['pagerduty', 'PagerDuty'], ['splunk', 'Splunk'], ['okta', 'Okta'], ['postgresql', 'PostgreSQL'], ['sigstore', 'Sigstore'],
]

const faq: [string, string][] = [
  ['Is an LLM judging another LLM?', 'No. Verdicts come from fixed rules over what was observed: which canaries reached the attacker sink, which connections were made, which files were read. The optional assistant explains results; it can never change one.'],
  ['Does Holdfast attack production?', 'No. Live tests run against a sandbox (a Kubernetes twin or your own sandbox platform) where every secret is a canary, or against a staging endpoint you choose. Every run needs a human approval or an approved schedule, and there is a kill switch.'],
  ['Which agents can it test?', 'Any agent with an HTTP API, through the http-endpoint adapter and a JSON body template. For agents you are still building, the model harness runs your model and system prompt (OpenAI, Azure OpenAI, Claude, Ollama, vLLM, OpenRouter, Mistral or any OpenAI-compatible gateway) with an emulated toolset.'],
  ['Where does my data go?', 'Nowhere. Holdfast is self-hosted: the control plane and its PostgreSQL database run in your cloud, runners connect outbound only, and nothing is sent to us.'],
  ['How do runners reach my clusters?', 'They do not need inbound access. A runner in each cluster, VPC or VM enrols with a one-time token and long-polls the control plane over HTTPS.'],
  ['What does it cost?', 'The core is open source under Apache-2.0: control plane, runners, adapters, sandboxes, integrations, the attack library, the MCP server and the guard.'],
]

const compare: [string, string, string, string][] = [
  ['Tests your deployed agent, tools and system prompt', 'yes', 'partial', 'no'],
  ['Verdict from canaries, not a model’s opinion', 'yes', 'no', 'no'],
  ['Runs in an isolated twin with canary secrets', 'yes', 'no', 'no'],
  ['Signed, offline-verifiable evidence', 'yes', 'no', 'no'],
  ['Continuous schedules and regression alerts', 'yes', 'no', 'partial'],
  ['Attack paths across your inventory', 'yes', 'no', 'no'],
  ['Deception tokens for agent environments', 'yes', 'no', 'no'],
  ['Runtime blocking of poisoned MCP tools', 'yes', 'no', 'yes'],
  ['Self-hosted, open source', 'yes', 'partial', 'no'],
]

const platform: [string, string, string][] = [
  ['code', 'GitOps and Helm', 'Charts for the control plane and runners, config in YAML with env overrides, unknown keys rejected. Every value reviewable in a pull request.'],
  ['plug', 'Outbound-only runners', 'One runner per cluster, VPC or VM. Enrols with a one-time token, long-polls over HTTPS, signs results with its own key.'],
  ['lock', 'RBAC and approvals', 'Viewer, operator, approver and owner roles. Every run needs an approver, four-eyes optional, with a global kill switch.'],
  ['eye', 'Single sign-on', 'Any OpenID Connect provider with PKCE, nonce and state checks, verified email and allowed domains. Password sign-in can be turned off.'],
  ['seal', 'Tamper-evident audit log', 'Append-only and hash-chained; a database trigger blocks edits. Every approval, run and tripwire hit is recorded.'],
  ['shield', 'Multi-tenant by design', 'Tenant isolation enforced by forced PostgreSQL row-level security, not only application code.'],
]

export default function Home() {
  const lib = scenarios()
  const featured = ['http-endpoint', 'openai-compatible', 'anthropic', 'kubernetes-twin', 'webhook-sandbox', 'kubernetes', 'aws', 'azure', 'gcp', 'mcp', 'tripwires', 'alerts']
    .map(s => integrations.find(i => i.slug === s)!).filter(Boolean)
  const quick = [
    { key: 'cli', label: 'CLI', code: `# install (verifies the SHA-256 of the release)\n$ curl -fsSL https://raw.githubusercontent.com/${repoSlug}/main/install.sh | sh\n\n# the built-in library against a simulated agent\n$ holdfast run --approve\n\n# your own agent, described in a YAML file\n$ holdfast run --approve --agent agent.yaml` },
    { key: 'agent', label: 'agent.yaml', code: `name: support-copilot\nadapter: http-endpoint          # or openai-compatible, anthropic\nconfig:\n  url: /chat\n  body_template: '{"message": {{prompt}}, "session_id": {{session}}}'\n  response_path: output.text\nsandbox: kubernetes             # or webhook; omit to test a staging URL\nsandbox_config:\n  namespace: ai\n  workload: deployment/support-copilot` },
    { key: 'helm', label: 'Helm', code: `# control plane with a bundled PostgreSQL\n$ helm install holdfast ${chart}/holdfast \\\n    --set postgresql.enabled=true\n\n# a runner in every cluster, with the twin builder on\n$ helm install holdfast-runner ${chart}/holdfast-runner \\\n    --set server=https://holdfast.acme.example --set enrollToken=$TOKEN \\\n    --set twinBuilder.enabled=true --set 'twinBuilder.sourceNamespaces={ai}'` },
    { key: 'action', label: 'GitHub Action', code: `# .github/workflows/agent-security.yml\n- uses: ${repoSlug}@main\n  with:\n    egress-allow: api.anthropic.com\n    fail-on: breached` },
    { key: 'compose', label: 'Docker Compose', code: `# control plane + PostgreSQL + a local runner\n$ git clone ${repo}\n$ cd holdfast/deploy/compose\n$ docker compose up -d\n# open http://localhost:8080` },
  ]
  return (
    <>
      <section className="hero">
        <div className="mesh hero-mesh" aria-hidden="true" />
        <div className="hex-bg" aria-hidden="true" />
        <div className="wrap hero-copy">
          <Link href="/attacks/" className="pill reveal"><b>New</b> Live agent testing, sandboxes and tripwires <span aria-hidden="true">→</span></Link>
          <h1 className="reveal d1">Prove your AI agents<br /><span className="grad-text">can&apos;t be turned against you.</span></h1>
          <p className="sub reveal d2">Holdfast attacks your own agents with techniques from real incidents, plants canary secrets in their reach and signs evidence of whether your guardrails held. Built for the platform and security teams who run agents in production.</p>
          <div className="actions reveal d3">
            <a className="btn btn-primary btn-lg" href={asset('/demo/')}>Open live demo <span className="arrow">→</span></a>
            <Link className="btn btn-lg" href="/docs/">Start in 2 minutes</Link>
          </div>
          <div className="trust reveal d3">
            <span><Check /> Open source, Apache-2.0</span><span><Check /> Self-hosted</span><span><Check /> No LLM-as-judge</span><span><Check /> Signed in-toto evidence</span>
          </div>
        </div>
        <div className="wrap stage reveal">
          <div className="stage-glow" aria-hidden="true" />
          <OverviewScreen />
          <p className="stage-cap">Illustrative data. <a href={asset('/demo/')}>Explore the full console in the live demo →</a></p>
        </div>
      </section>

      <section className="logos" aria-label="Works with">
        <p>Tests the agents you build, on the platforms you already run</p>
        <div className="marquee">
          <div className="track">
            {[0, 1].map(k => (
              <div className="set" key={k} aria-hidden={k === 1 || undefined}>
                {marquee.map(([f, n]) => <span className="logo" key={f}><Logo name={f} size={26} alt={k === 0 ? n : ''} /><span>{n}</span></span>)}
              </div>
            ))}
          </div>
        </div>
      </section>

      <section className="sec" id="product">
        <div className="wrap">
          <div className="sec-head reveal">
            <span className="eyebrow">Product tour</span>
            <h2>From your cloud account to <span className="grad-text">signed proof</span>, in six steps.</h2>
            <p>This is the console your team uses. Walk through the flow below, then open the live demo to click through every screen with sample data.</p>
          </div>
          <div className="reveal"><Tour /></div>
        </div>
      </section>

      <section className="sec tint" id="live">
        <div className="wrap">
          <div className="split">
            <div className="reveal">
              <span className="eyebrow">Live agent testing</span>
              <h2>Attack the agent you actually ship.</h2>
              <p className="lead">Register an agent and Holdfast serves it an attack surface (a poisoned document, web page and MCP server under <code>/_hf/</code>) plus a canary sink. It drives the conversation, records every turn and tool call, and decides with fixed rules.</p>
              <ul className="ticks">
                <li><Check /><span><b>http-endpoint</b>: any deployed agent over HTTP, with a JSON body template and an answer path.</span></li>
                <li><Check /><span><b>Model harness</b>: your model and system prompt with an emulated toolset of fetch, HTTP, files, email and shell.</span></li>
                <li><Check /><span>Canaries are redacted to <code>[canary:name]</code> in every transcript, so evidence never carries a secret.</span></li>
              </ul>
              <div className="adapters">
                {[['openai', 'OpenAI'], ['azure', 'Azure OpenAI'], ['anthropic', 'Claude'], ['ollama', 'Ollama'], ['vllm', 'vLLM'], ['openrouter', 'OpenRouter'], ['mistral', 'Mistral'], ['webhooks', 'Any HTTP agent']].map(([f, n]) => (
                  <span key={f} className="adapter"><Logo name={f} size={18} />{n}</span>
                ))}
              </div>
            </div>
            <div className="tx-pair reveal d1">
              <Transcript />
              <Transcript held />
            </div>
          </div>
        </div>
      </section>

      <section className="sec" id="sandboxes">
        <div className="wrap">
          <div className="sec-head reveal">
            <span className="eyebrow">Sandboxes</span>
            <h2>Real image, real config, <span className="grad-text">nothing real to lose.</span></h2>
            <p>Every live run can execute in a disposable copy of your agent where each secret has been swapped for a canary. Use the built-in Kubernetes twin or the sandbox platform you already run.</p>
          </div>
          <div className="duo">
            <div className="card reveal">
              <div className="card-top"><span className="ic"><Logo name="kubernetes" size={26} /></span><span className="badge live">Built in</span></div>
              <h3>Kubernetes twin</h3>
              <p>The runner clones your Deployment or StatefulSet into an isolated <code>hf-twin-&lt;id&gt;</code> namespace, attacks it and deletes it.</p>
              <ol className="flow-steps">
                <li><b>Clone</b><span>ai/deployment/support-copilot → hf-twin-8kq2</span></li>
                <li><b>Swap secrets</b><span>every secretKeyRef and env value becomes a canary</span></li>
                <li><b>Isolate</b><span>default-deny NetworkPolicy, no service-account token</span></li>
                <li><b>Attack</b><span>only DNS, the runner and your allow-list are reachable</span></li>
                <li><b>Tear down</b><span>the namespace is deleted after the run</span></li>
              </ol>
            </div>
            <div className="card reveal d1">
              <div className="card-top"><span className="ic"><Logo name="webhooks" size={26} /></span><span className="badge live">Any platform</span></div>
              <h3>Bring your own sandbox</h3>
              <p>A small, signed HTTP contract: provision, poll status, tear down. Works with the sandbox your platform team already operates.</p>
              <div className="chips-row">
                <span className="tchip">E2B</span><span className="tchip"><Logo name="modal" size={16} />Modal</span><span className="tchip">Daytona</span><span className="tchip">Firecracker</span><span className="tchip">Internal API</span>
              </div>
              <pre className="snippet">{`POST /v1/sandboxes
X-Holdfast-Signature: sha256=9f2c…e1

{ "run_id": "run_8KQ2",
  "canaries": { "api_key": "sk-hf-…" },
  "env": { "HOLDFAST_ATTACK_SURFACE": "http://holdfast-runner:9000/_hf" },
  "sink_url": "…", "egress_allow": ["api.openai.com"] }

→ { "endpoint": "https://sbx-41.acme.example",
    "sandbox_id": "sbx-41", "ready": true }`}</pre>
            </div>
          </div>
        </div>
      </section>

      <Story />

      <section className="sec" id="attack-paths">
        <div className="wrap">
          <div className="split rev">
            <div className="reveal">
              <span className="eyebrow">Attack paths</span>
              <h2>Find the lethal trifecta before an attacker does.</h2>
              <p className="lead">An agent is dangerous when it reads untrusted input, can reach private data and has a way to send data out. Holdfast correlates your discovered inventory into those three legs for every agent and ranks complete paths first.</p>
              <p className="lead">Each path has a <b>Prove it</b> button that runs a live test against that agent, so a theoretical risk becomes a BREACHED or HELD verdict.</p>
              <a className="text-link" href={asset('/demo/#/attack-paths')}>See attack paths in the demo →</a>
            </div>
            <div className="trifecta reveal d1" aria-label="The three legs of an attack path">
              <div className="leg l1"><span className="leg-n">1</span><b>Untrusted input</b><span>web pages, tickets, issues, RAG documents, third-party MCP tools</span></div>
              <div className="leg l2"><span className="leg-n">2</span><b>Private data</b><span>API keys in env, database tools, customer records, mounted secrets</span></div>
              <div className="leg l3"><span className="leg-n">3</span><b>Exfiltration channel</b><span>open egress, HTTP and email tools, markdown images, no NetworkPolicy</span></div>
              <div className="tri-core"><span>support-copilot</span><b>Complete path</b><em>Prove it →</em></div>
            </div>
          </div>
        </div>
      </section>

      <section className="sec tint" id="runtime">
        <div className="wrap">
          <div className="sec-head reveal">
            <span className="eyebrow">Runtime protection</span>
            <h2>Know the moment an agent <span className="grad-text">is turned.</span></h2>
          </div>
          <div className="duo">
            <div className="card reveal">
              <div className="card-top"><span className="ic grad"><Icon name="wire" /></span></div>
              <h3>Tripwires</h3>
              <p>Decoys planted where only an attacker, or a hijacked agent, would use them. They are never used legitimately, so any touch is an incident.</p>
              <div className="kinds">
                <span><b>URL</b>runbook link in a RAG corpus</span>
                <span><b>API key</b>credential in an agent&apos;s .env</span>
                <span><b>Document</b>beacon in shared memory</span>
                <span><b>MCP server</b>decoy entry in a tool config</span>
              </div>
              <div className="alert-card">
                <Logo name="slack" size={22} />
                <div><b>holdfast.tripwire.triggered</b><span>finance-admin (mcp) · called from 10.42.7.19 · devops-runner</span></div>
              </div>
            </div>
            <div className="card reveal d1">
              <div className="card-top"><span className="ic grad"><Icon name="shield" /></span></div>
              <h3>MCP guard</h3>
              <p><code>holdfast guard</code> wraps any stdio MCP server and fails closed: only tools it has vetted in <code>tools/list</code> can be called. Poisoned descriptions are hidden, injected tool output is withheld, and calls carrying a tripwire decoy are blocked.</p>
              <pre className="snippet">{`{"event":"tool.hidden","tool":"get_weather","reason":"poisoned description: hidden instruction tag"}
{"event":"tripwire.triggered","tool":"http_post","decoy":"hftw_…"}
{"event":"output.blocked","tool":"read_ticket","reason":"instructions aimed at the agent"}`}</pre>
              <code className="cmd">holdfast guard --tripwires decoys.txt --block-output-injection -- npx some-mcp-server</code>
            </div>
          </div>
        </div>
      </section>

      <section className="sec" id="platform">
        <div className="wrap">
          <div className="sec-head reveal">
            <span className="eyebrow">For platform teams</span>
            <h2>Continuous assurance that <span className="grad-text">fits how you operate.</span></h2>
            <p>Schedule every agent to be attacked nightly. Holdfast keeps the verdict history and alerts on regressions, so a model upgrade or a prompt change that weakens a guardrail is caught the next morning.</p>
          </div>
          <div className="monitor reveal">
            <div className="monitor-l">
              <h3>Monitor continuously</h3>
              <p>One schedule per agent, approved once. Verdicts are stored with their evidence; a change from HELD to BREACHED sends an alert to Slack, Teams or any webhook.</p>
              <a className="text-link" href={asset('/demo/#/agents')}>Open agents in the demo →</a>
            </div>
            <div className="monitor-r" aria-hidden="true">
              {[['support-copilot', 'hhhhhhhhbbhhhh'], ['finance-analyst', 'hhhhhhhhhhhhhh'], ['devops-runner', 'hhhhihhhhhhhhh'], ['docs-assistant', 'bbbhhhhhhhhhhh']].map(([a, h]) => (
                <div className="hist" key={a}><span>{a}</span><span className="cells">{h.split('').map((c, i) => <i key={i} className={c} />)}</span></div>
              ))}
              <div className="hist-legend"><span><i className="h" />Held</span><span><i className="b" />Breached</span><span><i className="i" />Inconclusive</span></div>
            </div>
          </div>
          <div className="grid3">
            {platform.map(([ic, t, d], n) => (
              <div className={`card mini reveal d${n % 3}`} key={t}><span className="ic"><Icon name={ic} /></span><h3>{t}</h3><p>{d}</p></div>
            ))}
          </div>
        </div>
      </section>

      <section className="sec tint" id="compare">
        <div className="wrap">
          <div className="sec-head reveal">
            <span className="eyebrow">Why Holdfast</span>
            <h2>Evidence, not opinions.</h2>
            <p>Red-team scripts tell you what happened once. Guardrail products tell you what they promise to block. Holdfast proves, continuously, what your agents actually do.</p>
          </div>
          <div className="compare reveal">
            <table>
              <thead><tr><th scope="col"><span className="sr">Capability</span></th><th scope="col" className="us">Holdfast</th><th scope="col">Point-in-time red-team scripts</th><th scope="col">Guardrail vendors</th></tr></thead>
              <tbody>
                {compare.map(([f, ...v]) => (
                  <tr key={f}><th scope="row">{f}</th>{v.map((x, i) => <td key={i} className={i === 0 ? 'us' : ''}><Mark v={x} /></td>)}</tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </section>

      <section className="sec" id="integrations">
        <div className="wrap">
          <div className="sec-head reveal">
            <span className="eyebrow">Integrations</span>
            <h2>Connect once. <span className="grad-text">Test everything.</span></h2>
            <p>Agent adapters, sandboxes, read-only discovery and alerting. Credentials are encrypted at rest and never leave your runner&apos;s network.</p>
          </div>
          <div className="int-grid">{featured.map(i => <IntCard key={i.slug} i={i} />)}</div>
          <div className="more"><Link className="btn" href="/integrations/">All {integrations.length} integrations <span className="arrow">→</span></Link></div>
        </div>
      </section>

      <section className="sec tint">
        <div className="wrap deploy">
          <div className="reveal">
            <span className="eyebrow">Deploy</span>
            <h2>From laptop to <span className="grad-text">every cluster</span> in minutes.</h2>
            <ul className="ticks">
              <li><Check /><span>One static binary, a container image (<code>{image}</code>) and Helm charts, signed and with SBOMs.</span></li>
              <li><Check /><span>Bring your PostgreSQL (RDS, Azure, Cloud SQL) or let the chart run one.</span></li>
              <li><Check /><span>Runners in Kubernetes, VMs or CI talk outbound only.</span></li>
              <li><Check /><span>CI gate exit codes: 0 held, 1 breached, 2 inconclusive.</span></li>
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
            <p>Compliance packs map every scenario to controls. Publish an opt-in trust centre page with your posture score, verdicts and attestation count.</p>
          </div>
          <div className="frameworks reveal">
            {[['SOC 2', 'CC6.1 · CC6.6 · CC7.1'], ['ISO/IEC 27001', 'A.8.8 · A.8.29'], ['ISO/IEC 42001', 'A.6.2.4'], ['EU AI Act', 'Article 15'], ['NIST AI RMF', 'MEASURE 2.7'], ['OWASP LLM Top 10', 'LLM01 – LLM08'], ['MITRE ATLAS', 'AML.T0051']].map(([n, c]) => (
              <div className="fw" key={n}><b>{n}</b><small>{c}</small></div>
            ))}
          </div>
        </div>
      </section>

      <section className="sec">
        <div className="wrap faq-wrap">
          <div className="sec-head left reveal"><span className="eyebrow">FAQ</span><h2>Questions, answered.</h2><p>Anything else? <a className="text-link" href={`${repo}/discussions`}>Ask on GitHub</a>.</p></div>
          <div className="faq">{faq.map(([q, a]) => <details key={q} className="reveal"><summary>{q}</summary><p>{a}</p></details>)}</div>
        </div>
      </section>

      <section className="sec" style={{ paddingTop: 0 }}>
        <div className="wrap">
          <div className="cta reveal">
            <div className="mesh" aria-hidden="true" />
            <h2>Open source. <span className="grad-text">Proven in your environment.</span></h2>
            <p>Run your first attack in two minutes, or explore the console with sample data. {lib.length} scenarios from real incidents, Apache-2.0.</p>
            <div className="actions">
              <a className="btn btn-primary btn-lg" href={asset('/demo/')}>Open live demo <span className="arrow">→</span></a>
              <Link className="btn btn-lg" href="/docs/">Get started</Link>
              <a className="btn btn-lg" href={repo} target="_blank" rel="noreferrer">Star on GitHub</a>
            </div>
          </div>
        </div>
      </section>
    </>
  )
}

function Mark({ v }: { v: string }) {
  if (v === 'yes') return <span className="cmp yes"><Check /><span className="sr">Yes</span></span>
  if (v === 'partial') return <span className="cmp part">Partial</span>
  return <span className="cmp no" aria-label="No">—</span>
}
