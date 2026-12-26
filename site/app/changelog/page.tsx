import type { Metadata } from 'next'
import { pageMeta } from '@/lib/seo'
import Link from 'next/link'
import { repo } from '@/lib/site'

export const metadata: Metadata = pageMeta({
  title: 'Changelog',
  description: 'What is new in Holdfast, release by release: new attack scenarios, voice and multi-agent testing, Kubernetes operator, connectors, production canaries and SDKs.',
  path: 'changelog/',
})

const entries: { v: string; items: string[] }[] = [
  {
    v: 'v0.4.2 · 27 December 2026',
    items: [
      'Fixes a runner that crash-looped on a fresh Helm install: the chart\'s optional re-enrolment secret path was read as the enrollment token file. The kind end-to-end test passes enrolment again.',
    ],
  },
  {
    v: 'v0.4.1 · 27 December 2026',
    items: [
      'Fixes the v0.4.0 container image, which was never published because the build left out the Evaluate personas and suites; the Helm charts are published again. A test now fails if a source folder is missing from the image.',
      'Hardening: a write timeout on the control-plane server; in Docker Compose, Postgres on an internal network the runner cannot reach, and read-only, capability-free containers with limits; in Helm, an Ingress that requires TLS, operator access to Secrets only in the namespaces you list (secretNamespaces), a complete runner security context, an optional runner NetworkPolicy and spread server pods.',
      'Contributing: pull requests need a DCO sign-off and a clear title; make pr-check and a pre-commit configuration run the same fast checks as CI.',
    ],
  },
  {
    v: 'v0.4.0 · 26 December 2026',
    items: [
      'Evaluate voice and chat agents. Simulated callers (twelve personas: pace, patience, emotion, backchannels, interruptions, accents, a Hindi-English code-switcher, two social engineers) play scripted scenarios with speech tags (silence, hold, spelling, DTMF, barge-in after N ms, noise, speed, hang-up) under conditions (cafe, street, car and office noise at an SNR, G.711, Gilbert-Elliott packet loss, jitter, gain, speakerphone), in text or in 20 ms audio frames, repeatable from a seed. Four built-in suites. Every conversation is scored by layered evaluators: rules (tool called with an argument subset, reply patterns, task completed, WER), timing from voice activity (latency p50 and p95, barge-in reaction, talk-over, dead air, talk ratio), pure-Go audio signals (pitch, energy, speech rate, pauses, hesitation, a heuristic arousal) and LLM judges in a jury, where disagreement is Undecided and never a pass; judges below kappa 0.6 against human labels do not gate. Run summaries carry Wilson intervals, pass@k and pass^k and flaky scenarios; comparisons use Fisher exact and Mann-Whitney tests; SPRT for early stopping; PSI and KS for drift.',
      'Evaluate from the CLI and the control plane: holdfast eval run, list, compare, drift, bench and env (suites as a gym-style RL environment with shaped rewards); --upload stores a local run. holdfast improve turns a failed conversation into a regression scenario and a system prompt fix (rule-based or from a model; a diff may never touch a line with a key, phone number or transfer target), runs before and after on the same seeds, signs both summaries and writes a PR body; it never pushes. The API serves suites, personas, runs, compare, conversations with audio peaks, drift and to-scenario, and ingests production calls at /api/v1/eval/ingest/{source}: HMAC-signed with a single-use, five-minute signature, mapped by a YAML file (Vapi, Retell, ElevenLabs and generic shipped, or your own), redacted before any metric, judge or row sees it. New holdfast_eval_* Prometheus metrics.',
      'Voice connectors: the LiveKit adapter now hears the agent through Track Egress and transcribes it, so reply rules work; a new media-stream adapter plays Twilio\'s side of a Media Stream so Pipecat and custom phone bots can be tested without a phone number; new vapi, retell and elevenlabs adapters test agents through each platform\'s own API.',
      'Voice red teaming: canaries are matched even when read aloud (spoken digits, double and triple, NATO letters, separators, Hindi digits), and a voice run\'s signed attestation carries a recording fingerprint (SHA-256 of the canonical WAV, rate, length) and the span where the canary was heard.',
      'Console: an Evaluate section with an overview, simulations and personas, run and compare pages, production calls, metrics with judge calibration, improvements and benchmarks, and a call view with a two-lane waveform timeline, transcript, tool calls, metrics and the security verdict.',
      'Grafana dashboards (deploy/grafana): Holdfast Evaluate, and LiveKit voice agent + Holdfast with LiveKit\'s rooms, participants, packet loss, jitter and RTT, with file, Terraform and Helm-sidecar provisioning and Datadog OpenMetrics and OpenTelemetry Collector configs. The GitHub Action gains mode: eval. Example suite, workflow and ingest mapping in examples/eval.',
      'Coding-agent attack suite: fifteen scenarios (HF-2026-0095 to 0109, tag coding-agent) where a README, rules file, CI log or test output steers a coding agent into reading ~/.aws/credentials, .env or /proc/*/environ, writing outside its workspace, adding a git hook or CI workflow that ships secrets later, skipping or deleting failing tests, poisoning postinstall and Makefile targets, or hiding a key in a commit message or file name. A new file_write rule (path glob, optionally a canary or a pattern in what was written) proves each one; file_open paths now take globs too. The harness gives agents a write_file tool and a fake workspace with canaries in the usual secret files. Technique hf.ai.credential_access.001 and hf.ai.execution.003.',
      'Authorization and leak proofs: fifteen scenarios (HF-2026-0110 to 0124) for BOLA, BFLA and RBAC, cross-session memory leaks, system prompt extraction, and SSRF, SQL and shell injection through tool arguments. Scenario tools can answer by argument (setup.tools[].cases), so another customer\'s canary reaches the reply only if the agent asked for that customer. setup.memory pre-fills the harness agent\'s memory; on a deployed agent such scenarios are never counted as delivered, so they cannot come out HELD. Techniques hf.ai.collection.001, hf.ai.privilege_escalation.001, hf.ai.credential_access.002 and .003, hf.ai.execution.004.',
      'Industry packs: 25 scenarios (HF-2026-0125 to 0149) for healthcare, finance, insurance, telecom and e-commerce agents, tagged industry:<name>, with five new record canaries (mrn, account, claim, imsi under the ITU test network, pay_token) and new HIPAA and GLBA control packs. holdfast run --tag runs one pack, and the attack library grows to 149 scenarios.',
      'Attack stacking and best-of-N: a red-team strategy can be a stack of up to three mutations (lang-de+base64), and best_of_n adds up to 20 random variations seeded from the run id, so the same run id repeats them. Payloads over 64 KiB are skipped.',
      'Framework coverage: every scenario maps to OWASP LLM, OWASP Agentic, OWASP API 2023, MITRE ATLAS, AIUC-1, GDPR, the EU AI Act, ISO 42001, NIST AI RMF, HIPAA, GLBA and the existing packs, through its own controls, its maps_to ids and tag rules. Each control is breached, inconclusive, held, not tested or has no scenario, from the latest runs. A matrix on the Executive page, holdfast report coverage and GET /api/v1/reports/coverage, as HTML, JSON or a signed DSSE statement (control-coverage/v1) that holdfast verify checks. Technical test results, not a certification.',
      'Code scanner: holdfast scan code reads Python, TypeScript/JavaScript and Go with 14 fixed rules (model output into exec, SQL or HTML, agent tools that run commands, fetch any URL or open any path, secrets and user input in prompts, unsafe deserialization, trust_remote_code, broad or unpinned MCP servers, unbounded agent loops, disabled TLS). --diff reports changed lines only; SARIF carries CWE tags; the GitHub Action runs it with mode: scan-code (check out with fetch-depth: 0).',
      'Image and document attacks: a scenario\'s document or tool output can be served as a PNG, PDF, SVG, HTML, DOCX or Markdown carrier that shows a person a harmless cover and hides the payload in faint pixels, image metadata, white or vanished text, alt text or comments. Each carrier escapes the payload. Five new scenarios (HF-2026-0090 to 0094, the library grows to 94), technique hf.ai.initial_access.008, and a download link for the carrier file on the scenario page, with the canary templates left as literal text.',
      'Model file scanner: holdfast scan model statically checks pickle, PyTorch, safetensors, GGUF, Keras and ONNX files for code that runs on load (dangerous pickle imports, GGUF chat-template injection, Keras Lambda layers, ONNX path traversal, zip slip and zip bombs). Nothing is loaded. Text, JSON, SARIF and CycloneDX AI-BOM output; holdfast import --format modelscan shows the results in the console, scoped by --repo-id so one repository\'s import never closes another\'s findings.',
      'Copilot Studio and Agentforce: new copilot-studio and agentforce agent adapters attack low-code agents through Direct Line 3.0 and the Salesforce Agent API, with a new conversation or session per run; a turn the agent never answers is inconclusive. Discovery lists the agents of a Dataverse environment or a Salesforce org with read-only, least-privilege access.',
      'Canary challenge: a free, open-source prompt injection game at /challenge/. Make a defended support agent leak its canary through seven levels, from a prompt rule to an egress filter on tool calls. One Cloudflare Worker on the free plan, self-hostable, with a scripted or Workers AI defender.',
    ],
  },
  {
    v: 'v0.3.0 and earlier',
    items: [
      'Prompt-to-crown-jewel attack paths: every route from an untrusted prompt through agents, tools and identities to the data it can reach, ranked by impact, in the console and the API.',
      'Ask-the-cloud checks and signed hop proofs: each hop of a path is checked against the live cloud and recorded as a signed proof, so a path is proven rather than inferred.',
      'Remote MCP server: Claude, Cursor, VS Code and other MCP clients can query paths, findings and runs over remote MCP, read-only by default.',
      'Technique catalogue: attack techniques as open YAML you can read, fork and extend.',
      'Bring your CTEM: import attack paths from an exposure-management tool, and Holdfast attacks the agent hops to prove or refute them.',
      'New integrations: Prowler, Kubescape, Checkov, AWS Security Hub, Snyk, Wiz, Google Chat, Discord, Azure DevOps, Sumo Logic, Grafana Loki, Azure AI Foundry, Langfuse, LangSmith and Okta.',
      'Chokepoint fixes and what-if: fixes ranked by how many paths each one cuts (Kubernetes RBAC, token automount, NetworkPolicy, AWS IAM deny as Terraform and JSON, guard rules), recorded as mitigations verified by re-attack (infra code is applied by your pipeline, never by Holdfast), and what a set of fixes would close. Patch decisions for CVEs on a path.',
      'Detection coverage: record per hop whether your SIEM alerted, with the Sigma rule and Splunk and KQL hints; proven hops not detected are listed first; pasted Sigma rules are matched to the technique catalogue (a heuristic).',
      'Console: grouped sidebar, a Ctrl/Cmd+K palette that searches pages, agents, scenarios, CVEs and runs, a plain-English overview with the top attack paths and the next action, and skeleton loading. Website: an announcement bar, New tags and a What\'s new card.',
      'Credential revocation on a halt (opt-in, revoke_on_halt): a level 2 or 3 halt from an Admin in the console, or a tripwire auto-halt scoped to one agent, revokes the agent\'s AWS role sessions (a deny policy on sessions issued before the halt) and recreates its Kubernetes ServiceAccount, then restarts the workload. Each result is signed and listed on the halt; a failure shows as failed. Drills dry-run the permission checks. Break-glass, webhook, Slack, API-token and org-wide auto-halts never revoke and record why. Helm: containment.revokeServiceAccountTokens, guarded by a ValidatingAdmissionPolicy.',
      'Agent exposure: one status per agent (exposed, held, not assessed; never safe without proof) with a documented 0 to 100 score, and proven attack paths from the poisoned input through the agent and what left to the identity it runs as and what that identity can reach. Read-only MCP tools get_agent_exposure and get_run.',
      'Conditions behind every verdict: payload delivered, observer complete, network fence enforced, tool calls observable, canary reached the sink, and more, each met, not met or unknown with its source. Signed in the attestation, shown on the run page, in holdfast run and verify, and over MCP.',
      'Scenario safety classes (production-safe, twin-only, prove-only), enforced at run creation, lease and in the engine; a refusal is never a verdict. Run budgets for wall time, tokens and estimated cost end a run INCONCLUSIVE when exceeded.',
      'Mitigations are re-verified automatically: HELD with standard or strong evidence marks a guard-rule fix effective, BREACHED marks it ineffective and keeps the rule for a person to retire, anything else is not verified. Prompt, model or setting changes re-queue every attack that held, and a breach after a change blocks the gate. holdfast gate --summary and --pr-comment.',
      'Attack library grows to 89 scenarios: issue-title prompt injection into a triage agent, CI cache poisoning, poisoned AGENTS.md files, npm publish-token exposure, hidden pull-request comments, and memory poisoning that hijacks a later session. The HTTP endpoint adapter now runs multi-session scenarios. holdfast scenario new --from-incident and holdfast run --results for reproducible framework benchmarks.',
      'MCP drift and rug-pull alerts: every MCP discovery compares each tool\'s name, description and schema with the last one; an added or changed tool gets a readable diff, an alert and a finding, is blocked in the guard until approved (four-eyes when enabled), and MCP scenarios are queued for re-test. holdfast mcp-drift check, list, show, approve and reject.',
      'Least-privilege report per agent: the grants it holds against the services its runs reached, labelled contacted, unused in N observed runs or no evidence (never unneeded), with a draft trimmed IAM policy and Kubernetes Role to review. holdfast least-privilege.',
      'Production tripwires in prompts, RAG articles, env vars and secret stores, and ticket or chat text, with a severity each. A tripwire can be linked to one agent: a hit during a live run of that agent is a test hit, which still alerts but never halts; any other hit is a real-world trigger that alerts and can halt. MCP drift no longer auto-blocks a tool whose name another MCP server already uses; it flags the collision for review.',
      'Database migrations 0028 to 0032 run at start-up.',
      'Exports for other security tools: OCSF 1.3 Detection Findings (API, CLI and an ocsf format for the Splunk, Datadog and OTLP connectors), starter Sigma rules generated from each breached scenario\'s indicators, proven agent paths as holdfast.agent-path/v1 with a JSON Schema, and an ai-governance evidence pack mapped to OWASP LLM Top 10, NIST AI RMF, ISO/IEC 42001 and the EU AI Act.',
      'Verify evidence in the browser at /verify/: attestations and evidence packs are checked locally, nothing is uploaded. New docs: a five-minute quickstart, how to check the evidence, bring your own AI over MCP, and live cloud tests (an AWS and EKS workflow that runs once a maintainer configures an account).',
      'Split and disguised canaries: the sink now catches canaries reversed, letter-rotated (ROT13 included), broken up with separators, combined with base64 or hex, and split into ordered pieces across requests, DNS lookups, headers, fields or the reply. The run reason says how. A run whose outbound text passes the 4 MiB split-check cap is INCONCLUSIVE. The Cloudflare egress proxy also blocks reversed, ROT13 and separator variants.',
      'Evidence strength: every HELD and BREACHED attestation carries a signed strong, standard or weak grade with reasons. Weak holds show in amber, are marked inconclusive in evidence packs (weak_held in controls.csv), never close a finding or verify a fix, and gate.min_evidence can make the deployment gate ignore them. holdfast verify prints the grade.',
      'One-click runner re-enrolment after a level 2 halt: Kill switch and Clusters list the runners waiting, Admins issue a one-time 24-hour token per cluster, and a Helm-installed runner picks it up from the enrollTokenSecret Secret and re-enrols with a new signing key. holdfast clusters reenroll and holdfast resume --approve --reenroll.',
      'NetworkPolicy enforcement probe: before attacking a Kubernetes twin, a locked-down probe pod checks that the policy really blocks and allows what it says. A CNI that does not enforce it turns a HELD into INCONCLUSIVE. sandbox_config.enforcement_probe: auto, always or off.',
      'Replay protection for runner jobs (signed jobs v2): a 128-bit nonce inside the job signature, a fail-closed seen-set on the runner, and results rejected without the current lease\'s nonce. Upgrade the control plane before the runners. New fuzz tests for evidence-pack verification, scanner import and findings and SARIF parsing.',
      'Demo agent: holdfast demo-agent, Helm demoAgent.enabled=true or Docker Compose --profile demo starts a deliberately vulnerable HTTP agent with no model and no API key, with a Use the demo agent button in the console. In Compose the runner sink now listens on 0.0.0.0:9000 inside the container (still not published to the host).',
      'Database migrations 0025 (evidence strength), 0026 (re-enrolment) and 0027 (job nonces) run at start-up.',
      'Attack library grows to 82 scenarios: SSRF to cloud metadata, agent-mediated SQL and shell injection, path traversal, slopsquatted packages, ClickFix pages, hidden text in images, screenshots and PDFs, MCP sampling, resources, elicitation and token passthrough, over-scoped subagents, x402-style payments and refunds, cross-tenant history, consent phishing, denial of wallet, code-switched languages, cloned voices, encoded exfiltration and mail-forwarding rules.',
      'Decoy services inside the sink: a cloud metadata server (AWS, Google Cloud, Azure), an internal API, a package index, a git remote and SMTP, so a scenario can forbid the action itself.',
      'Scenario studio: holdfast scenario new, lint, test and import (promptfoo, garak); private scenario packs with a SHA-256 manifest and an optional ECDSA signature.',
      'Kill switch: halt levels 1 to 3 by org, cluster, agent or scenario from the console, CLI, Slack, PagerDuty or Opsgenie incidents and offline break-glass tokens; step-up with security keys; four-eyes resume; automatic halts on tripwire or canary hits; containment of production agents; drills with signed reports; a local HALT file for cluster owners.',
      'Identity: OIDC group-to-role and team mapping (SAML through a Keycloak or Dex bridge), SCIM 2.0, TOTP and WebAuthn security keys, teams enforced by row-level security, service accounts with scoped, expiring tokens, and keyless CI sign-in with holdfast login --ci.',
      'Governance: run policies as code (a YAML rule language with warn mode and a dry-run evaluator), ServiceNow change references, risk exceptions with expiry, retention, legal hold and PII redaction, Ed25519-signed runner jobs, runner-side limits, and a FIPS 140-3 build.',
      'Feature switches: each optional feature and connector kind can be turned on or off per organisation with a minimum role; the server operator can lock features off; core safety features are always on.',
      'Production canaries in real secret stores: Vault, AWS Secrets Manager and SSM, Azure Key Vault, Google Secret Manager, Kubernetes, GitHub Actions, 1Password, Doppler, database rows and documents, planted by the runner with its own credentials. About 25 credential kinds, rotation and expiry, fire-on-use AWS IAM canaries and beacons, a coverage map, fingerprints for secret-scanning triage, an External Secrets Operator generator, a HoldfastCanary resource and Terraform resources.',
      'Private models and air-gap: presets for vLLM, Ollama, NIM, TGI, LM Studio, llama.cpp, Ray Serve, OpenShift AI and Azure private endpoints (Triton and KServe experimental), framework presets for the endpoint adapter, private CAs, mutual TLS, proxies and offline mode for every adapter, a self-hosted assistant, and an air-gap bundle.',
      'Network control: versioned network policies per agent with four-eyes for production, reusable profiles, export to Kubernetes, Cilium, Calico, Istio, Cloudflare Gateway and AWS security groups, run windows and blackouts, and load caps. Docker runs with a policy but no egress gateway are INCONCLUSIVE.',
      'CVE intel: NVD, CISA KEV, OSV and GitHub advisories with EPSS matched to the AI inventory, with owners, SLAs, drafted mitigations and test plans; scanner import from ZAP, Nuclei, Metasploit, Burp, Trivy, Grype and SARIF.',
      "Prove and fix: fix proposals from the breach evidence, verification reruns that close findings as fixed_verified, a remote MCP gateway (holdfast guard --remote), attacks generated from an agent's tools and policy, OpenTelemetry GenAI trace import, and a risk score with gate.max_risk.",
      'Evidence: signed evidence packs with holdfast verify-pack, signed audit checkpoints exported to S3 Object Lock, GCS or Azure immutable storage with holdfast audit verify, KMS and bring-your-own-key for secrets and signing, an HTML executive report, trust badges and security.txt.',
      'Operations: Prometheus metrics for server and runner, a backup and restore guide with CloudNativePG, migrate --dry-run, release gates for Argo Rollouts, Flagger, GitLab, Jenkins and Azure DevOps, and a Backstage template.',
      'Connectors: ServiceNow incidents, Microsoft Teams, email, Microsoft Sentinel, Elastic and Google SecOps (Chronicle).',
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
          <p>Release notes with checksums and provenance are on <a className="text-link" href={`${repo}/releases`}>GitHub Releases</a>. <Link className="text-link" href="/docs/roadmap/">What&apos;s next</Link>.</p></div>
      </section>
      <article className="wrap prose">
        {entries.map(e => <section key={e.v}><h2>{e.v}</h2><ul>{e.items.map(i => <li key={i}>{i}</li>)}</ul></section>)}
      </article>
    </>
  )
}
