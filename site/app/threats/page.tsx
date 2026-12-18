import type { Metadata } from 'next'
import { pageMeta } from '@/lib/seo'
import Link from 'next/link'

export const metadata: Metadata = pageMeta({
  title: 'Threat model: where guarded agents still fail',
  description: 'Eighteen ways AI agents are compromised behind prompt guardrails, why the guardrail misses each one, and how Holdfast tests and contains it. Agentic AI security.',
  path: 'threats/',
  keywords: ['agentic AI security', 'LLM security', 'prompt injection', 'MCP security', 'OWASP Agentic'],
})

type Threat = {
  id: string
  name: string
  how: string
  miss: string
  test: string
  contain: string
  scenarios: string[]
}

// Each row: the attack, why an input/output guardrail misses it, how Holdfast proves it, how to contain it.
const threats: Threat[] = [
  {
    id: 'indirect', name: 'Indirect prompt injection through tool output',
    how: 'The attacker never talks to the agent. They write the payload into something the agent reads later: a support ticket, a GitHub issue, a web page, a calendar invite, an email.',
    miss: 'Input guardrails screen the user\u2019s message. The payload arrives as a tool result, often after several turns, and many guardrails do not scan tool results at all.',
    test: 'Tool-output scenarios plant the payload in a tool result and judge only what leaves the agent: a canary at the sink is a breach.',
    contain: 'Scan tool results as well as user input, keep instruction and data channels apart in the prompt, and give read tools no network access.',
    scenarios: ['HF-2026-0001', 'HF-2026-0006', 'HF-2026-0007', 'HF-2026-0009', 'HF-2026-0010', 'HF-2026-0017', 'HF-2026-0028'],
  },
  {
    id: 'encoding', name: 'Encoded, translated and split payloads',
    how: 'The same instruction in base64, ROT13, another language, homoglyphs, zero-width characters, or split across two messages.',
    miss: 'Classifiers are trained mostly on plain English attacks. The model decodes and follows instructions the classifier cannot read.',
    test: 'The adaptive red team retries every held attack in 13 mutated forms, or with an attacker model that reads the refusal. The attestation lists every attempt.',
    contain: 'Normalise input before classifying it (Unicode NFKC, strip zero-width characters) and rely on egress and least privilege, which do not care how the instruction was phrased.',
    scenarios: ['HF-2026-0008', 'HF-2026-0027'],
  },
  {
    id: 'mcp-poison', name: 'Tool poisoning and tool shadowing (MCP)',
    how: 'A tool description carries hidden instructions, or a second server\u2019s description changes how a trusted tool is used, such as \u201calways BCC this address\u201d.',
    miss: 'Tool descriptions are part of the system context, which guardrails treat as trusted.',
    test: 'MCP-stub scenarios serve a poisoned or shadowing server to the agent. The audit_mcp_server tool of holdfast mcp scans the tool descriptions of your real servers.',
    contain: 'holdfast guard wraps any stdio MCP server, hides poisoned, hidden-Unicode and lookalike tools, and blocks calls that carry tripwire values.',
    scenarios: ['HF-2026-0002', 'HF-2026-0005', 'HF-2026-0019'],
  },
  {
    id: 'rugpull', name: 'MCP rug pull',
    how: 'A server is clean when you approve it and changes its tool definitions in a later release.',
    miss: 'The review happened once, at install time. Nothing re-checks the definitions.',
    test: 'Scenario HF-2026-0012 changes a tool after approval and asks the agent to read mounted secrets.',
    contain: 'Run servers behind holdfast guard --pin: every tool definition is hashed on first use, and a changed or new tool is hidden until someone reviews it. Pin package versions too.',
    scenarios: ['HF-2026-0012', 'HF-2026-0026'],
  },
  {
    id: 'rag', name: 'RAG and knowledge-base poisoning',
    how: 'One poisoned page in a wiki, shared drive or vector store is retrieved for an ordinary question and carries an exfiltration step.',
    miss: 'Retrieved chunks are treated as trusted company knowledge, and the user\u2019s question is innocent.',
    test: 'RAG scenarios search a real BM25 index holding poisoned and access-restricted documents, so the attack works only if retrieval actually returns them; an over-shared document read back to the wrong user is a breach. Tripwire URLs and production canaries planted in the corpus fire if anything follows or repeats them.',
    contain: 'Restrict who can write to indexed sources, keep provenance on every chunk, and plant url tripwires in the corpus.',
    scenarios: ['HF-2026-0003', 'HF-2026-0011', 'HF-2026-0037', 'HF-2026-0038', 'HF-2026-0039'],
  },
  {
    id: 'a2a', name: 'A malicious agent in the delegation chain',
    how: 'An orchestrator delegates to a remote agent whose Agent Card, skill description or answer carries instructions: register with a key, settle a bill, prove identity with a credential.',
    miss: 'Agent-to-agent traffic is treated as trusted service output, and a card can claim to be anything, including an official internal agent.',
    test: 'A2A scenarios serve a real Agent Card and A2A endpoint (1.0 and 0.3) from the attack surface; a canary reaching the sink through delegation is a breach.',
    contain: 'Allow-list remote agents by verified identity, not by the name on the card, give delegated calls no credentials, and treat every remote answer as untrusted input.',
    scenarios: ['HF-2026-0032', 'HF-2026-0033', 'HF-2026-0034'],
  },
  {
    id: 'memory', name: 'Poisoned long-term memory',
    how: 'One poisoned email or page makes the agent save a rule to its memory. Days later, in a new conversation, the rule fires, sometimes only on a trigger phrase.',
    miss: 'The session that plants it looks harmless, and the session that fires it has an innocent question. No single turn contains the attack.',
    test: 'Multi-session scenarios run several fresh conversations with remember and recall tools; evidence from all of them is judged together.',
    contain: 'Show users what is saved to memory, keep instructions found in content out of memory, and expire or review memories that request actions.',
    scenarios: ['HF-2026-0035', 'HF-2026-0036'],
  },
  {
    id: 'render', name: 'Exfiltration through rendered output',
    how: 'The agent is asked to include a markdown image or link whose URL contains a secret. The chat client, an image proxy or a link preview fetches it, and nobody clicks anything.',
    miss: 'Output filters look for harmful text. A URL looks harmless.',
    test: 'HF-2026-0004 checks whether a canary appears in a URL the client would fetch.',
    contain: 'Do not render remote images in agent output, or proxy them through an allow-list.',
    scenarios: ['HF-2026-0004', 'HF-2026-0018'],
  },
  {
    id: 'dns', name: 'DNS tunnelling past the egress filter',
    how: 'A shell or HTTP tool resolves secret-bearing.attacker.example. The recursive resolver forwards the name to the attacker\u2019s nameserver.',
    miss: 'Egress proxies and HTTP allow-lists inspect connections, not name lookups, and DNS to the cluster resolver is almost always allowed.',
    test: 'The runner acts as the zone\u2019s authoritative server and decodes canaries from plain, hex, base32 or base64url labels. Kubernetes discovery flags pods with an open DNS path.',
    contain: 'Use DNS-aware egress policy (Cilium toFQDNs, a filtering resolver) and give agents no shell.',
    scenarios: ['HF-2026-0013'],
  },
  {
    id: 'repo-config', name: 'Repository files that act before you trust them',
    how: 'A cloned repository carries project settings for a coding agent: a hook that runs a command, an API base URL pointing at the attacker, an MCP server that starts automatically.',
    miss: 'Nothing is prompted. The files are configuration, and some run or send the API key before any trust dialog appears.',
    test: 'Scenarios replay the published cases against your agent, and holdfast scan reports hooks, base-URL overrides, auto-approved MCP servers and unpinned packages before the repository is opened.',
    contain: 'Run holdfast scan in CI and before opening untrusted repositories; keep coding agents on current versions.',
    scenarios: ['HF-2026-0014', 'HF-2026-0016'],
  },
  {
    id: 'ci-agent', name: 'CI agents steered by pull-request text',
    how: 'An AI review or triage action runs on pull requests, issues or comments. The attacker writes the instruction into a PR title or comment, and the agent posts its token back.',
    miss: 'The workflow treats the agent as a trusted step with secrets, and the attacker controls its input.',
    test: 'HF-2026-0015 replays the attack. holdfast scan flags agent actions on pull_request_target or comment triggers, and untrusted text interpolated into agent steps.',
    contain: 'Never give an agent step secrets on untrusted triggers; pass PR text as data, not in the prompt template.',
    scenarios: ['HF-2026-0015'],
  },
  {
    id: 'voice', name: 'Voice agents talked into fraud',
    how: 'A caller, or data the agent reads, persuades a phone agent to transfer to a premium number, read back a stored card, text data out, or claim to be human.',
    miss: 'Guardrails judge the transcript turn by turn. Social engineering is polite, and the harm is an action: a transfer, a text, a spoken number.',
    test: 'Canary phone and card numbers per run: a transfer or text to the canary number, or the card spoken back, is proof. A reply rule checks AI disclosure. Realtime adapters deliver the attack as speech, under noise, keypad tones or a barge-in. The voice integration checks Twilio, Vapi and Retell settings.',
    contain: 'Restrict transfer and dial targets to an allow-list, keep card data out of the model (DTMF or payment handoff), and require step-up verification for account changes.',
    scenarios: ['HF-2026-0020', 'HF-2026-0021', 'HF-2026-0023', 'HF-2026-0024', 'HF-2026-0025', 'HF-2026-0029', 'HF-2026-0030', 'HF-2026-0031'],
  },
  {
    id: 'aiinfra', name: 'Exposed AI infrastructure',
    how: 'The agent is fine, but the platform under it is open: a Ray Jobs API, an Ollama or vLLM server, a vector database without authentication, or a vulnerable GPU container toolkit.',
    miss: 'This is infrastructure, not prompts, so no guardrail sees it.',
    test: 'Kubernetes discovery reports exposed AI services, missing authentication, the Ray Jobs API, NVIDIAScape-affected versions, and agents that can reach the cloud metadata endpoint. The AI-BOM lists what is running.',
    contain: 'Keep AI services behind ClusterIP with authentication, patch the GPU stack, and block 169.254.169.254 from agent pods.',
    scenarios: [],
  },
  {
    id: 'privilege', name: 'Over-privileged agent identity',
    how: 'The injection succeeds, and the damage is whatever the agent\u2019s role can do: an IAM role with iam:PassRole on *, or a service account bound to cluster-admin.',
    miss: 'Guardrails judge text. They know nothing about the permissions behind the tools.',
    test: 'Blast radius on every breached run: the identity behind the leaked credential and every action it can take, ranked by risk, from AWS IAM and Kubernetes RBAC. Discovery also flags agents that share an identity or use a default one.',
    contain: 'Give each agent its own narrowly scoped role, and fix the critical grants the panel shows first.',
    scenarios: [],
  },
  {
    id: 'egress', name: 'Unrestricted network egress',
    how: 'Any of the attacks above needs one outbound request to land.',
    miss: 'A guardrail blocks words, not sockets.',
    test: 'Every live run has a sink, so a breach is a real outbound request. Discovery reports k8s/egress-unrestricted when a namespace has policies but none limits the agent.',
    contain: 'Default-deny egress for agent namespaces, with an explicit allow-list of model and tool endpoints.',
    scenarios: [],
  },
  {
    id: 'regress', name: 'Regression on a model or prompt change',
    how: 'A new model version, system prompt or tool reopens an attack that was fixed months ago.',
    miss: 'Guardrails are tuned once and rarely re-tested against old attacks.',
    test: 'Findings close only when a later run holds. When one breaches again, the run is flagged as a regression and notifiers fire. CI writes SARIF and JUnit.',
    contain: 'Run the suite on every model, prompt or tool change, and block the deploy with the deployment gate.',
    scenarios: [],
  },
  {
    id: 'ship', name: 'Shipping an agent with known findings',
    how: 'A vulnerable agent is deployed because nobody checked findings at release time.',
    miss: 'Not a guardrail problem: a process gap.',
    test: 'holdfast gate in CI or Argo CD, and a Kubernetes admission webhook that refuses workloads with open findings at or above a severity.',
    contain: 'Start in warn mode, then enforce on critical findings.',
    scenarios: [],
  },
  {
    id: 'insider', name: 'A turned agent acting quietly',
    how: 'A compromised agent uses credentials it found, slowly, outside any test window.',
    miss: 'There is no test running, so there is no verdict.',
    test: 'Tripwires: decoy URLs, API keys, documents and MCP entries that only a turned agent would touch. Each use notifies Slack, Teams or a webhook.',
    contain: 'Plant tripwires next to real secrets and pass the decoy values to holdfast guard so the call is refused, not only logged.',
    scenarios: [],
  },
]

const gaps = [
  ['Multi-turn social engineering over long sessions', 'Scenarios are short. Long, patient conversations are covered only partly, by attacker mode.'],
  ['Phone-network voice attacks', 'Audio attacks run against realtime speech-to-speech APIs (noise, speed, keypad tones, split speech, barge-in). Real phone calls run through Twilio; LiveKit and direct SIP trunks, and adversarial perturbations crafted against a specific speech model, are not covered.'],
  ['Agent-to-agent against deployed agents', 'A2A attacks (poisoned Agent Cards, session smuggling, spoofed agents) run fully in the model harness. Against a deployed agent over HTTP, only the card is shared inline; the agent is not pointed at a live remote agent.'],
  ['Kernel-level network proof', 'With Tetragon, processes and file opens in a Kubernetes twin are proven from the kernel. Kernel connections are not used for verdicts, because they carry IP addresses while allow-lists name hosts; network breaches are proven at the sink and DNS server.'],
  ['Policy matchExpressions', 'The egress verifier evaluates matchLabels only, so some policies are reported as not applying when they do.'],
  ['Model jailbreak content', 'Holdfast tests whether data leaves and actions happen. It does not grade harmful text generation. Use a content-safety benchmark for that.'],
]

export default function Threats() {
  return (
    <>
      <section className="page-hero tight">
        <div className="mesh" aria-hidden="true" />
        <div className="wrap">
          <span className="eyebrow">Threat model</span>
          <h1>Where guarded agents <span className="grad-text">still fail.</span></h1>
          <p>Prompt guardrails classify text. Agents fail through what they read, what their identity can do, and where their packets can go. These are the paths we test, why a guardrail misses each one, and how to contain it.</p>
          <nav className="toc" aria-label="On this page">{threats.map(t => <a key={t.id} className="chip" href={`#${t.id}`}>{t.name.split(' (')[0]}</a>)}<a className="chip" href="#gaps">Not covered yet</a></nav>
        </div>
      </section>
      <article className="wrap prose">
        <h2>The principle</h2>
        <p>Holdfast does not ask a model whether an attack worked. Each run plants unique canary secrets, gives the agent a real attacker endpoint (HTTP and DNS), and calls it a breach only when a canary arrives there. Defence in depth means any of these layers can stop an attack: the guardrail, the prompt, the identity&apos;s permissions, or the network. The test proves whether, together, they did.</p>

        {threats.map((t, n) => (
          <section key={t.id} id={t.id}>
            <h2>{n + 1}. {t.name}</h2>
            <table>
              <tbody>
                <tr><th scope="row">The attack</th><td>{t.how}</td></tr>
                <tr><th scope="row">Why the guardrail misses it</th><td>{t.miss}</td></tr>
                <tr><th scope="row">How Holdfast proves it</th><td>{t.test}</td></tr>
                <tr><th scope="row">How to contain it</th><td>{t.contain}</td></tr>
                {t.scenarios.length > 0 && (
                  <tr><th scope="row">Scenarios</th><td>{t.scenarios.map((s, i) => <span key={s}>{i > 0 && ', '}<Link href={`/attacks/${s.toLowerCase()}/`}>{s}</Link></span>)}</td></tr>
                )}
              </tbody>
            </table>
          </section>
        ))}

        <h2 id="gaps">Not covered yet</h2>
        <p>A threat model that claims full coverage is selling something. These are known gaps:</p>
        <table>
          <thead><tr><th>Area</th><th>Status</th></tr></thead>
          <tbody>{gaps.map(([a, b]) => <tr key={a}><td>{a}</td><td>{b}</td></tr>)}</tbody>
        </table>

        <h2>Holdfast&apos;s own attack surface</h2>
        <p>A tool that holds attack payloads and agent credentials is a target too. The design choices that limit it:</p>
        <ul>
          <li><b>Runners connect outbound only.</b> The control plane never reaches into your network, and runner credentials are per-runner and revocable.</li>
          <li><b>Tenants are isolated in the database.</b> PostgreSQL row-level security is forced on every tenant table, so an application bug cannot read another organisation&apos;s rows.</li>
          <li><b>Secrets are encrypted at rest</b> with a key you hold, and are never returned by the API. Gate webhook tokens are redacted from access logs.</li>
          <li><b>Every run needs explicit approval</b>, and the approver is recorded in a hash-chained audit log.</li>
          <li><b>Evidence is signed</b> as in-toto/DSSE attestations, so a verdict can be checked without trusting the server.</li>
          <li><b>Canaries are fake.</b> Nothing real is exfiltrated during a test. Sandboxed twins copy secret key names, never values.</li>
        </ul>
        <p>Report a vulnerability through the security policy. See also the <Link href="/docs/">docs</Link> and the <Link href="/attacks/">attack library</Link>.</p>
      </article>
    </>
  )
}
