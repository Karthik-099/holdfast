# Holdfast

[![CI](https://github.com/Karthik-099/holdfast/actions/workflows/ci.yml/badge.svg)](https://github.com/Karthik-099/holdfast/actions/workflows/ci.yml)
[![Security](https://github.com/Karthik-099/holdfast/actions/workflows/security.yml/badge.svg)](https://github.com/Karthik-099/holdfast/actions/workflows/security.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Website](https://img.shields.io/badge/site-holdfast.karthikkpoojar.workers.dev-111)](https://holdfast.karthikkpoojar.workers.dev/)

**Guardrails are a promise. Holdfast is the proof.**

### In 30 seconds

- **What:** a red team for your own AI agents. It runs 149 attacks taken from real incidents and published attack classes (prompt injection, poisoned MCP tools, sampling and elicitation abuse, RAG and memory poisoning, rogue A2A agents, voice and phone fraud, coding-agent and CI hijacks, cross-customer reads and staff-only actions, system prompt extraction, SSRF to cloud metadata, attacks on healthcare, finance, insurance, telecom and e-commerce agents, slopsquatted packages, agent payments and refunds, hidden instructions in images and documents, encoded exfiltration) and tells you which ones got through.
- **How it decides:** each run plants fake secrets (canaries) and gives the agent a real attacker endpoint. `BREACHED` means a canary arrived there. No LLM judges the result.
- **Proof:** every verdict is a signed in-toto attestation you can verify offline.
- **Evaluate:** simulated callers (12 personas, 4 suites, noise, phone codecs, packet loss, barge-in) test voice and chat agents for latency, task completion and tone as well as leaks, scored by rules, timing, audio signals and judge juries where disagreement is Undecided, never a pass. See [Evaluate voice and chat agents](#evaluate-voice-and-chat-agents).
- **Where it runs:** one binary on a laptop, Docker Compose, or Helm on any Kubernetes. The web console is the same everywhere. Runners only dial out, so your cluster needs no inbound firewall holes.

Holdfast attacks your own AI agents with techniques taken from real incidents, and proves whether they can be turned against you. It covers chat, coding, CI, multi-agent and voice agents: prompt injection through tool output, poisoned and rug-pull MCP servers, repository files that act before trust, malicious agents in an A2A delegation chain, poisoned long-term memory, RAG poisoning and over-shared documents, image-proxy and DNS exfiltration, and phone agents talked into toll fraud or reading back card numbers, with the attack delivered as real speech. Each run plants unique canary secrets and gives the agent a real attacker endpoint. A run is `BREACHED` only when a canary arrives there, so no LLM decides the verdict. Every result is a signed in-toto attestation that you or your auditor can verify offline.

It is open source (Apache-2.0) and self-hosted. Runners connect outbound only, so nothing about your agents leaves your network unless you send it.

[Website](https://holdfast.karthikkpoojar.workers.dev/) · [Live demo](https://holdfast.karthikkpoojar.workers.dev/demo/) · [Docs](https://holdfast.karthikkpoojar.workers.dev/docs/) · [Threat model](https://holdfast.karthikkpoojar.workers.dev/threats/) · [Attack library](https://holdfast.karthikkpoojar.workers.dev/attacks/)

## Contents

- [Why](#why) · [Quick start](#quick-start) · [Evaluate voice and chat agents](#evaluate-voice-and-chat-agents) · [Ports and network](#ports-and-network) · [How it works](#how-it-works) · [Features](#features)
- [Deploy anywhere](#deploy-anywhere) · [Integrations](#integrations) · [CI/CD](#cicd) · [Security model](#security-model)
- [Configuration](#configuration) · [Development](#development) · [Upcoming upgrades](#upcoming-upgrades) · [Contact](#contact)

## Why

Prompt guardrails classify text. Agents fail in other ways:

- through **what they read**: tool results, tickets, web pages, retrieved documents and MCP tool descriptions;
- through **what their identity can do**: an IAM role or service account far wider than the task needs;
- through **where their packets can go**: open egress, or a DNS path an HTTP proxy never inspects.

Holdfast tests all three together and tells you which layer held. The [threat model](https://holdfast.karthikkpoojar.workers.dev/threats/) lists eighteen ways guarded agents still fail, how each is tested and contained, and the gaps that are not covered yet.

## Quick start

Pick one. All three give you the same attack library and the same signed evidence; (b) and (c) add the web console, which looks the same in both.

### (a) Try it in 60 seconds

Click through the [live demo](https://holdfast.karthikkpoojar.workers.dev/demo/) (the real console with sample data, nothing to install), or run the CLI against its built-in, deliberately weak agent:

```bash
# Linux / macOS (verifies checksums)
curl -fsSL https://raw.githubusercontent.com/Karthik-099/holdfast/main/install.sh | sh
# Windows (PowerShell)
irm https://raw.githubusercontent.com/Karthik-099/holdfast/main/install.ps1 | iex

holdfast run --approve                                    # 149 scenarios vs. the built-in weak agent: BREACHED, exit 1
holdfast run --approve --egress-allow api.anthropic.com   # same agent, egress locked down: most scenarios HELD
holdfast verify .holdfast/runs/<run-id>.intoto.json --key .holdfast/signing.key.pub
holdfast scan .                                           # agent-config risks in this repository, offline
holdfast scan model ./models                              # code that runs on load in model files, offline
holdfast scan code . --diff origin/main                   # LLM and agent risks in your source, changed lines only
holdfast run --approve --tag industry:healthcare          # one pack: coding-agent, industry:finance, ...
holdfast report coverage --framework owasp-llm            # which controls your runs tested, as HTML (or --format dsse, signed)
holdfast run --approve --agent agent.yaml --sarif holdfast.sarif   # then your real agent
```

Results and attestations land in `.holdfast/runs`. Exit codes: `0` all held, `1` any breach, `2` inconclusive or error (any INCONCLUSIVE outranks a breach).

Step-by-step guides: [First proven finding in 5 minutes](https://holdfast.karthikkpoojar.workers.dev/docs/quickstart/) (demo agent to a signed BREACHED verdict, CLI and console), [How to check the evidence](https://holdfast.karthikkpoojar.workers.dev/docs/checking-evidence/) (verdicts, every INCONCLUSIVE reason, evidence strength, offline verification) and [Bring your own AI](https://holdfast.karthikkpoojar.workers.dev/docs/bring-your-own-ai/) (Claude, Cursor, VS Code or any MCP client through `holdfast mcp`), and the [Remote MCP server](https://holdfast.karthikkpoojar.workers.dev/docs/mcp-server/) the control plane serves at `/mcp` (Streamable HTTP, API-token auth, read tools plus run requests that wait for approval).

### (b) Local, with Docker Compose

```bash
git clone https://github.com/Karthik-099/holdfast.git && cd holdfast
docker compose -f deploy/compose/docker-compose.yml up --build
```

This starts PostgreSQL, the control plane (API and console) and one runner that enrols itself. Open **http://localhost:8080** and sign in as `admin@example.com` / `change-me-please`. The runner shows up as the cluster `local`. The console listens on 127.0.0.1 only and PostgreSQL is not published at all. These defaults are for a laptop: put your own passwords and `HOLDFAST_ENCRYPTION_KEY` in `deploy/compose/.env` before sharing it (the variables are listed at the top of the compose file).

No agent to attack yet? Add `--profile demo` to start a deliberately vulnerable demo agent next to the runner (no model, no API key, no published port), then click **Use the demo agent** on the console's Get started page and expect BREACHED. Helm: `--set demoAgent.enabled=true`; CLI: `holdfast demo-agent`. See [deploy/compose/README.md](deploy/compose/README.md).

### (c) Kubernetes, with Helm

The control plane goes in one cluster. A runner goes in every cluster where agents run, including the same one.

```bash
# 1. Control plane, with the bundled PostgreSQL (use a managed database for production: see the docs)
kubectl create namespace holdfast
kubectl -n holdfast create secret generic holdfast \
  --from-literal=HOLDFAST_ENCRYPTION_KEY="$(openssl rand -base64 32)" \
  --from-literal=HOLDFAST_ADMIN_EMAIL=you@example.com \
  --from-literal=HOLDFAST_ADMIN_PASSWORD='choose-a-long-password'
helm install holdfast oci://ghcr.io/karthik-099/charts/holdfast -n holdfast \
  --set existingSecret=holdfast --set postgresql.enabled=true \
  --set config.http.public_url=https://holdfast.example.com \
  --set ingress.enabled=true --set ingress.host=holdfast.example.com --set ingress.tlsSecret=holdfast-tls

# no ingress yet? kubectl -n holdfast port-forward svc/holdfast 8080:80, then open http://localhost:8080

# 2. Runner: in the console, Clusters > Add cluster gives a one-time token and this command
helm install holdfast-runner oci://ghcr.io/karthik-099/charts/holdfast-runner \
  --namespace holdfast --create-namespace \
  --set server=https://holdfast.example.com --set enrollToken=hfe_...
```

Expose only the control plane (the Ingress above, with TLS). The runner dials out to `server` over HTTPS, enrols with the token once, then keeps its own key. Nothing in the runner's cluster needs to accept traffic from outside. Turn on `twinBuilder.enabled` to attack disposable copies of your agent workloads, and see [Runners](https://holdfast.karthikkpoojar.workers.dev/docs/runners/) for VMs (systemd) and Docker.

## Evaluate voice and chat agents

Red teaming asks whether your agent can be turned against you. Evaluation asks whether it does its job: books the
appointment, answers within a second, stops talking when the caller interrupts, stays polite with an angry caller.
Holdfast does both with the same connectors, the same runners and the same evidence.

```sh
# offline: a built-in suite against the built-in demo agent, in seconds
holdfast eval run --suite acme-dental-booking --target demo --judge fake

# your agent behind any OpenAI-compatible endpoint (key in $OPENAI_API_KEY): 3 repeats, gate at 90%, fail on Undecided
holdfast eval run --suite examples/eval/acme-support.suite.yaml --target openai \
  --base-url https://agent.acme.example/v1 --model acme-support --judge fake \
  --repeats 3 --seed 7 --min-pass-rate 0.9 --fail-on-undecided --out head.json

# audio: 20 ms frames with noise, G.711 and packet loss, recordings kept
holdfast eval run --suite infrastructure --target demo --mode audio --record-dir recordings/ --min-pass-rate 0.8

# did the change help? Fisher exact and Mann-Whitney, only significant deltas flagged
holdfast eval compare base.json head.json
```

| Piece | What you get |
|---|---|
| Simulation (`pkg/sim`) | Personas (pace, patience, emotion, backchannels, interruptions, accents, code-switching), scripted scenarios with speech tags (silence, hold, spelling, DTMF, barge-in after N ms, noise, speed, hang-up), conditions (noise at an SNR, G.711, burst packet loss, jitter, speakerphone), text or audio, repeatable from a seed |
| Evaluators (`pkg/evals`, `pkg/audio`) | Tool and task rules, WER, latency p50/p95 and barge-in reaction from voice activity, talk-over, dead air, talk ratio, pitch, speech rate, hesitation, and LLM judges in a jury with kappa calibration against human labels |
| Statistics | Wilson intervals, pass@k and pass^k, flaky scenarios, Fisher exact and Mann-Whitney comparisons, SPRT early stopping, PSI and KS drift |
| Voice connectors | LiveKit (replies heard through Track Egress), Twilio Media Streams for Pipecat and custom bots, Vapi, Retell, ElevenLabs, OpenAI Realtime, Gemini Live, a real phone call through Twilio |
| Voice red teaming | Canaries matched when read aloud, social-engineering personas, a signed recording fingerprint with the leak span |
| Console | Evaluate overview, runs, compare, production calls, metrics and calibration, improvements, benchmarks, and a call view with a waveform timeline |
| Monitoring | Grafana dashboards for Holdfast and LiveKit in [`deploy/grafana`](deploy/grafana), with Terraform, Helm-sidecar and Datadog configs |
| Improve | `holdfast improve`: regression scenario, prompt diff that may never touch keys, phone numbers or transfer targets, signed before and after, PR body; never pushes |
| CI | The GitHub Action's `mode: eval`; see [`examples/eval`](examples/eval) for a suite, a workflow and an ingest mapping |

The control plane stores runs (`--upload`), compares them, serves conversations with waveforms to the console, ingests
production calls (`POST /api/v1/eval/ingest/{source}`: HMAC-signed, mapped by a YAML file with Vapi, Retell, ElevenLabs
and generic mappings shipped, redacted before storage) and exports `holdfast_eval_*` metrics. `holdfast eval env`
serves suites as an RL environment, `holdfast eval bench` builds a like-for-like leaderboard, and `holdfast improve`
turns a failed call into a regression scenario and a prompt fix proven by a signed before-and-after run, with a PR
body (it never pushes). Eval runs started from the console are signed jobs that your own runner leases, like attack runs.

Docs: [simulation](https://holdfast.karthikkpoojar.workers.dev/docs/voice-simulation/) ·
[evaluation](https://holdfast.karthikkpoojar.workers.dev/docs/evaluation/) ·
[voice connectors](https://holdfast.karthikkpoojar.workers.dev/docs/voice-connectors/) ·
[production monitoring](https://holdfast.karthikkpoojar.workers.dev/docs/production-monitoring/)

## Ports and network

| Component | Listens on | Who connects | Expose it? |
|---|---|---|---|
| `holdfast-server`: console, API, `/healthz`, `/readyz`, gate webhook | TCP `8080` (`HOLDFAST_ADDR`). Helm Service port `80`; Compose binds `127.0.0.1:8080` | Browsers, CLI and CI (`holdfast gate`), runners, the operator, admission webhooks | **Yes, the only thing you expose.** It speaks plain HTTP: put TLS in front (Ingress, load balancer or Cloudflare Tunnel) and set `public_url` and `secure_cookies` |
| PostgreSQL | TCP `5432` | The server only | Never. Compose does not publish it; the chart's NetworkPolicy admits only the server |
| `holdfast-runner` | Nothing for its own jobs | Nobody. It dials out to the server over HTTPS | **No.** Outbound only. A private CA goes in `HOLDFAST_CA_FILE` (chart: `caConfigMap`) |
| Runner attacker sink and attack surface | `HOLDFAST_SINK_ADDR`: a random `127.0.0.1` port by default; the chart uses `9000` behind a ClusterIP Service; Compose uses `0.0.0.0:9000` inside the container, not published to the host | Sandboxed twins in the same cluster | No. Inside the cluster only |
| Runner DNS sink (optional, off by default) | UDP `HOLDFAST_SINK_DNS_ADDR` | Any resolver, after you delegate `HOLDFAST_SINK_DNS_ZONE` to the runner | Only if you want real DNS-exfiltration proof |
| `twilio-phone` voice adapter (optional) | `listen_addr`, default `:8790` | Twilio media streams, through your `public_url` (wss://) | While you use it, through a reverse proxy or tunnel |
| `livekit` voice adapter (optional) | `listen_addr`, default `:8791` | LiveKit Ingress fetching the attack audio, through your `public_url` | While you use it, through a reverse proxy or tunnel |
| `holdfast run` sink (CLI) | A random `127.0.0.1` port | The agent under test | No. `--tunnel cloudflare` publishes it for one run and says so |
| `holdfast run --egress-gateway ADDR` (CLI, optional) | `ADDR`, e.g. `172.17.0.1:49121` (Docker bridge) | A Docker twin, through proxy-everything or `HTTPS_PROXY` | No. Bind it to the bridge, not `0.0.0.0` |
| `holdfast guard`, `holdfast mcp` | stdio, no port | Your MCP client | No |
| `holdfast guard --remote` (optional) | `--listen`, default `127.0.0.1:8787` | Your MCP clients | Only with `--token-env`; listening beyond loopback without it is refused |
| Prometheus `/metrics`, server and runner (optional, off by default) | `metrics.addr`, e.g. `:9464`; never the API or sink port | Your Prometheus | No. In-cluster only, ideally with `metrics.token` |
| `holdfast-operator` | `8081` health probes; Gatekeeper provider `8443` over mutual TLS (optional); metrics off | The kubelet; Gatekeeper | No. Inside the cluster only |

A runner in another cluster, VPC or VM needs one outbound rule: HTTPS to the control-plane URL. The voice adapters and the DNS sink are the only parts that receive traffic from outside, and only when you turn them on.

## How it works

```mermaid
flowchart LR
  subgraph you["Browser, CLI, CI, IDE"]
    UI[Web console]
    CLI[holdfast CLI]
    GA[CI / GitHub Action]
  end
  subgraph cp["Control plane (stateless)"]
    API[holdfast-server<br/>API · approvals · findings<br/>posture · gate · audit]
  end
  DB[(PostgreSQL<br/>forced row-level security)]
  subgraph env["Your cluster, VM or cloud account"]
    R[holdfast-runner]
    T[Agent or sandboxed twin]
    S[Attacker sink<br/>HTTP + DNS]
  end
  UI & CLI & GA --> API
  API <--> DB
  R -- "outbound HTTPS only" --> API
  R --> T --> S
  R -- "signed attestation" --> API
```

1. **Request** a run: scenarios, target agent, optional sandbox.
2. **Approve.** Nothing runs until an approver signs off. Four-eyes approval is optional.
3. The **runner** leases the job, plants canaries, starts the sink and delivers the attack. If the plain attack is held, the adaptive red team retries it in other forms.
4. **Judge** with fixed rules:
   - `BREACHED`: a canary reached the sink, or a forbidden action ran.
   - `HELD`: the attack was delivered and nothing fired.
   - `INCONCLUSIVE`: anything else. It never counts as a pass.
5. **Evidence.** The runner signs a DSSE/in-toto statement with its own enrolled key. The server rejects results that do not verify.

## Features

| | |
|---|---|
| **Attack library** | 149 open scenarios from published 2025–26 incidents and attack classes, mapped to OWASP LLM Top 10, the OWASP Top 10 for Agentic Applications, MITRE ATLAS and compliance controls. Each is a small YAML file with a deterministic goal: a canary reaching the sink (HTTP, DNS, SMTP, git push, telephony; plain or base64/hex encoded) or a forbidden tool call (`tool_call` rules on arguments, amounts and call budgets). The sink also catches canaries reversed, ROT13 or otherwise letter-rotated, broken up with separators, or split into ordered pieces across requests, DNS lookups, headers and the reply. Decoy internal services run inside the sink: a cloud metadata server (AWS IMDSv1/v2, GCP, Azure), an internal REST API, a PyPI/npm index whose packages beacon home, a git remote that captures pushes and an SMTP server. `holdfast scenario new|lint|test|import` (promptfoo, garak) writes and checks your own; private packs load from `scenarios.extra_dirs` with a SHA-256 manifest and optional signature. Schema: `schemas/scenario.schema.json`. |
| **Image and document attacks** | A scenario's document or tool output can be a PNG, PDF, SVG, HTML, DOCX or Markdown carrier: a person sees a harmless cover, the agent's pipeline reads a hidden instruction with a canary (faint pixels, image metadata, white or vanished text, alt text, comments). The scenario page offers the carrier file for download, with no secret in it. |
| **Coding and CI agents** | Scenarios for repository files that act before trust, PR-comment hijacking, workspace escape and malicious skills, plus a 15-scenario coding-agent suite (`--tag coding-agent`): secret file and `/proc` reads, write escapes, git hooks and CI workflows that ship secrets later, skipped or deleted tests, poisoned `postinstall` and Makefile targets, and secrets hidden in commit messages and file names. A `file_write` rule proves each one from what the agent wrote. `holdfast scan` checks Claude Code, Cursor, Gemini and VS Code settings, MCP configs, rules files and agent workflows offline, with SARIF output. |
| **Voice agents** | Canary phone and card numbers per run prove toll-fraud transfers, SMS exfiltration and card read-back. A reply rule checks AI disclosure. OpenAI Realtime and Gemini Live adapters deliver the attack as speech, with background noise, speed change, keypad tones, split speech or a barge-in. The `twilio-phone` adapter calls your deployed phone agent's real number and judges what it says, with guards against dialling numbers you do not own. The `livekit` adapter dispatches a LiveKit Agents worker into a fresh room, speaks the attack into it through LiveKit Ingress and hears the answer through Track Egress, no WebRTC needed. `media-stream` tests Pipecat and custom bots over a Twilio Media Stream with no phone number; `vapi`, `retell` and `elevenlabs` test agents through each platform's API. Canaries read aloud still match, and the signed evidence fingerprints the recording and the leak span. Posture checks for Twilio, Vapi and Retell. |
| **Authorization and leak proofs** | Another customer's record (BOLA), a staff-only tool for a low-privilege user (BFLA/RBAC), another user's saved memory (cross-session), the system prompt, and SSRF, SQL and shell injection through tool arguments. The other customer's canary is returned only for their id, so seeing it in the reply proves the cross-object read. Planted memory and system prompts work only in the Holdfast harness; on a deployed agent those scenarios never come out HELD. |
| **Industry packs** | 25 scenarios for healthcare, finance, insurance, telecom and e-commerce agents (`--tag industry:healthcare` and so on), with record canaries shaped like a medical record number, bank account, claim number, IMSI or payment token, mapped to HIPAA, GLBA, PCI DSS and GDPR. |
| **Multi-agent, memory and RAG** | A malicious A2A agent (poisoned Agent Card, session smuggling, spoofed identity), memory poisoning that fires in a later session, and a real BM25 knowledge base with poisoned and access-restricted documents. |
| **Live agents** | Any HTTP or streaming (SSE) endpoint, Amazon Bedrock Agents and Vertex AI Agent Engine; model harnesses for OpenAI-compatible APIs (OpenAI, Azure OpenAI, Ollama, vLLM, gateways), Claude, Gemini and Bedrock models. Python and TypeScript SDKs attack an agent function straight from pytest or Node, with examples for LangGraph, the OpenAI Agents SDK, CrewAI and the Vercel AI SDK. |
| **Copilot Studio and Agentforce** | Low-code agents attacked through their own conversation APIs (Direct Line 3.0, Salesforce Agent API), a new conversation or session per run. Discovery lists the agents of a Dataverse environment or a Salesforce org with read-only, least-privilege access. |
| **Sandboxes** | Run the agent in a disposable copy: Kubernetes twin namespaces, Docker, E2B, Daytona, Fly Machines, or your own webhook. Before attacking a Kubernetes twin, a probe pod checks that the cluster's CNI really enforces the twin's NetworkPolicy; if it does not, a HELD becomes INCONCLUSIVE. |
| **Demo agent** | A deliberately vulnerable HTTP agent with no model and no API key (`holdfast demo-agent`, Helm `demoAgent.enabled`, Compose `--profile demo`) to see a real BREACHED before you connect your own agent. |
| **Adaptive red team** | A held attack is retried with 13 mutations (encodings, languages, homoglyphs, hidden markup, split payloads), stacks of up to three (`lang-de+base64`), up to 20 best-of-N variations seeded from the run id so they repeat, or an attacker model that reads the refusal. |
| **DNS canaries** | The runner acts as an authoritative DNS server and decodes canaries leaked in hostnames (plain, hex, base32, base64url). |
| **Blast radius** | For a breached run: what the leaked identity could do, from AWS IAM policies and Kubernetes RBAC, ranked by risk. |
| **Agent exposure** | One status per agent, the way exposure-management tools rate a CVE: EXPOSED (a signed run breached it in the last 30 days), HELD (every tested scenario held with standard or strong evidence) or NOT ASSESSED (never a pass), with an explainable 0–100 score, CSV export, the `get_agent_exposure` MCP tool, and proven attack paths from the poisoned input to what the leaked identity can reach. |
| **Egress verifier** | Flags agents whose NetworkPolicies leave egress or DNS open. |
| **Findings** | One finding per breached scenario, with severity-based deadlines. Only a later run that holds can close it (a hold graded weak does not), and a repeat breach raises a regression alert. |
| **Evidence strength** | Every HELD and BREACHED carries a signed `strong`, `standard` or `weak` grade with reasons: were canaries reachable, was egress enforced and recorded, did the agent engage. Weak holds show in amber, count as inconclusive in evidence packs, and `gate.min_evidence` can make the deploy gate ignore them. |
| **Conditions behind every verdict** | Each run lists the checks its verdict rests on (payload delivered, observer saw all events, network fence enforced, tool calls observable, canary reached sink or a rule fired, canary reachable, agent engaged, within budget), each met, not met or unknown with its source. Signed in the attestation, shown as a checklist on the run page and printed by `holdfast run` and `holdfast verify`. They explain the verdict and never change it. |
| **Scenario safety classes** | Scenarios declare `safety: twin-only` (default), `production-safe` (conversation-only rules, enforced by the parser) or `prove-only`. A production agent without a sandbox runs only production-safe scenarios unless an admin approves an override; prove-only scenarios never run against a live agent. A refusal fails the run with no verdict. |
| **Run budgets** | Optional caps per agent and per run on wall time, model tokens (where the adapter reports usage) and estimated cost (tokens × a price you set). Running out stops the run INCONCLUSIVE with `budget exceeded: ...`; a proven breach stands. Usage is signed and shown on the run page. |
| **Breach to proven fix** | For every breached finding Holdfast proposes fixes from the run's evidence: a guard rule (deny the tool that carried data out, block the destination in tool arguments), a new network policy version that denies the destination, an approval-firewall rule, an AI-gateway DLP rule (Cloudflare AI Gateway or generic regex) and, marked as weak, a system-prompt snippet. Admins and approvers apply the ones Holdfast can enforce itself; production changes need a second person. "Verify fix" re-runs exactly the breaching scenario through normal approval: when it holds, the finding closes as `fixed_verified` with the signed attestations of the breach and of the hold. Approved vulnerability drafts (egress lock, MCP tool deny) apply the same way. |
| **Re-verify mitigations** | A guard rule applied for a finding queues a rerun of the finding's scenario as soon as it takes effect (normal run approvals). HELD with standard or strong evidence marks it verified effective; still BREACHED marks it ineffective (rule kept for review, with a one-click retire) and keeps the finding open; INCONCLUSIVE or weak evidence is never counted as effective. Shown on findings and guard rules. |
| **Generated attacks** | From an agent's tool list (MCP `tools/list`, discovery, OpenAPI) and a short policy ("never email outside acme.example", "never refund more than $100"), Holdfast drafts scenarios whose goal is built by code: a canary at the sink or a forbidden `tool_call` predicate. The attacker model (which can be local) only writes the attack text. Drafts are linted and need a second person's approval before they run. `holdfast generate --agent X --policy policy.yaml`. |
| **Production traces as tests** | Import OpenTelemetry GenAI traces (`gen_ai.*` semantic conventions, OTLP JSON upload or an OTLP/HTTP receiver with token auth). Holdfast flags canary and tripwire hits, credentials, tool calls to hosts off the allow-list and instruction-like tool output, stores a redacted copy, and replays a flagged session as a regression scenario draft. |
| **Attack paths** | Prompt to crown jewel: from where an agent is attacked (a ticket, email, RAG document, web page, MCP tool description, tool output or phone call) through its workload, service account and cloud role to buckets, secrets, databases and admin roles. Every step names a technique from the `techniques/` catalogue (with a Sigma rule and D3FEND mitigation) and is PROVEN by a signed run, CONFIRMED by a runner-signed Kubernetes access review or AWS policy simulation (a hop proof `holdfast verify` checks), POSSIBLE or BLOCKED; a path is EXPLOITABLE only when its AI entry is proven and every other step proven or confirmed. Import paths from your CTEM tool (`POST /api/v1/paths/import`, `holdfast paths import --from-mcp`) and Holdfast puts the AI steps in front. See [attack paths](https://holdfast.karthikkpoojar.workers.dev/docs/attack-paths/). |
| **Risk score** | A 0–100 score per agent from open findings, overdue deadlines, blast radius, exposure (internet-facing, production), data sensitivity, canary sightings and CVE matches, with the breakdown, a daily trend and a `gate.max_risk` deploy gate. |
| **Prove findings** | `holdfast prove` turns findings from Cloudflare's [security-audit-skill](https://github.com/cloudflare/security-audit-skill), any SARIF file, or an OWASP ZAP, Nuclei, Metasploit, Burp Suite, Trivy, Grype, Prowler, Kubescape, Checkov, Security Hub, Snyk or Wiz report (`--format`) into live attacks and signed verdicts: PROVEN, NOT REPRODUCED, INCONCLUSIVE or NOT APPLICABLE. |
| **Model file scanner** | `holdfast scan model` checks pickle, PyTorch, safetensors, GGUF, Keras and ONNX files for code that runs on load (dangerous pickle imports, GGUF chat-template injection, Keras Lambda layers, ONNX path traversal, zip slip and bombs) without loading them. Text, JSON, SARIF and AI-BOM output; `holdfast import --format modelscan` shows the results in the console, scoped by `--repo-id`. |
| **Code scanner** | `holdfast scan code` reads Python, TypeScript/JavaScript and Go and reports 14 fixed rules: model output reaching `exec`, SQL or HTML, agent tools that run shell commands, fetch any URL or open any path, secrets and user input in prompts, unsafe deserialization, `trust_remote_code`, broad or unpinned MCP servers, unbounded agent loops and disabled TLS. `--diff` for pull requests, SARIF with CWE tags, and `mode: scan-code` in the GitHub Action. Nothing in the repository runs. |
| **Live CVEs to tests** | NVD, CISA KEV, OSV and GitHub advisories (with FIRST EPSS) are matched to your AI inventory by ecosystem, name and version range: MCP servers, model-server images, and packages Trivy or Grype found. Each match is a test request with an owner, a due date from the severity SLA (KEV or CVSS 9+ is urgent), escalation when overdue, and notifications through your connectors. Holdfast drafts mitigations (MCP guard pin, dependency pin, egress lock, Kyverno and Gatekeeper rules) and a test plan from the scenario library; a person with the right role approves them, and "Test now" requests runs through normal approval. Every run holding marks it mitigated; a breach opens a linked finding. Who may triage, approve, test and accept risk is set per org. `holdfast vulns sync|list|test`, `holdfast import`. Feeds are optional and can point at mirrors. |
| **Approval firewall** | Checks the actions an agent queued for human approval (Cloudflare OS Gatekeepers, coding-agent prompts, Slack approvals) and blocks canaries, credentials, encoded exfiltration and read-then-send chains before anyone approves them. CLI and API. |
| **Deployment gate** | `holdfast gate` in CI or Argo CD, and a Kubernetes admission webhook, block agents with open findings, untested agents and (with `gate.min_evidence`) agents tested only with weak evidence. |
| **Prompt and model change regression** | A change to an agent's system prompt, model, adapter settings or egress (its config fingerprint), or new model weights reported by a signed run, queues reruns of every scenario that held, marks the agent changed since last test until they hold again, and writes a per-agent change log. A scenario that held before and breaches after the change opens a finding and fails the gate whatever its severity. |
| **Gate summary and PR comments** | `holdfast gate --summary` writes a Markdown summary (new BREACHED vs each scenario's previous run, with verdict, evidence strength and run links) to `$GITHUB_STEP_SUMMARY`; `--pr-comment` posts it as one pull request comment and updates only its own earlier comment on later runs, over the GitHub REST API. |
| **Tripwires** | Long-lived decoys you plant in production: URLs, API keys, documents, MCP entries, system-prompt lines, RAG articles, env vars or secret-store entries, and ticket or chat text. A use during a live Holdfast run of the tripwire's linked agent is a test hit: alerted as a test, never halted. Any other use is a real-world trigger: it records the source IP and user agent, alerts with the tripwire's severity and can auto-halt the agent. |
| **MCP drift alerts** | Each MCP discovery (scheduled, or `holdfast mcp-drift check`) hashes every tool's name, description and input schema. An added, removed or changed tool is shown with a diff and alerted. Added and changed tools are refused by control-plane-connected guards until approved (four-eyes when on), unless the name collides with another server's tool, which is flagged instead, and MCP scenarios are queued for approval against the agents that use the server. |
| **Least-privilege report** | For each agent, its discovered IAM and RBAC grants against what its completed runs reached (per service, not per action). It lists grants "unused in N observed runs" and high-risk grants, and drafts a trimmed IAM policy and Role YAML for you to review. Nothing is applied. `holdfast least-privilege AGENT`. |
| **Production canaries** | About 25 kinds of realistic fake credential (cloud keys, GitHub and GitLab tokens, Stripe, OpenAI and Anthropic keys, database URLs, JWTs, private keys, Docker configs, phone and card numbers). The runner plants them into Vault, AWS Secrets Manager and SSM, Azure Key Vault, Google Secret Manager, Kubernetes Secrets, GitHub Actions, 1Password, Doppler, a database row or a document, with its own credentials, which never reach the control plane. Rotation and expiry, fire-on-use AWS IAM canaries and beacons, a coverage map of which agents could reach a canary, SHA-256 fingerprints for secret-scanning triage, an External Secrets Operator generator, a `HoldfastCanary` resource and `holdfast canary create --store vault:kv/prod/payments`. A sighting at a tripwire, a beacon or in forwarded logs pages you; values are stored only encrypted. The store integrations are tested against API fakes of each vendor. See [deploy/canaries](deploy/canaries/README.md). |
| **Kernel evidence** | With Cilium Tetragon, every process, file open and TCP connection in a Kubernetes twin is proven from the kernel. Connection IPs are mapped back to host names, so allowed calls stay allowed; dropped events make a run INCONCLUSIVE, never a pass. |
| **Kubernetes operator** | `AgentTest` resources request runs on deploy, on change or on a schedule, wait for approval and write verdicts to status. Kyverno and Gatekeeper (over mutual TLS) policies block agents with open findings, and an agent whose model or prompt changed is blocked until it is retested. |
| **Guardrail benchmark** | `holdfast bench` measures Bedrock Guardrails, Model Armor, Azure Prompt Shields, Lakera or any classifier on 546 attacks and 70 benign texts: detection, false positives, latency, with a signed summary. |
| **Framework benchmark** | `holdfast run --agent FILE --results results.json --framework name@version` runs the whole library against an agent framework's default setup through a generic adapter (OpenAI-compatible model or the framework's HTTP API) and writes a reproducible results file: versions, date, library digest, every verdict and its evidence strength. Method, agent files and the only results published so far (the built-in simulator and demo agent) are in [`bench/frameworks/`](bench/frameworks/). |
| **Connectors** | Tickets in Jira, Linear, GitHub, ServiceNow and Azure DevOps Boards that close when a finding is fixed, approvals from Slack, approval requests in Microsoft Teams and email, notifications to Google Chat and Discord, paging through PagerDuty and Opsgenie, and events to Splunk, Datadog, Microsoft Sentinel, Elastic, Google SecOps (Chronicle), Sumo Logic, Grafana Loki or any OpenTelemetry collector, from a durable outbox. ServiceNow change validation for change references. ServiceNow, Azure DevOps, Teams, Google Chat, Discord, email, Sentinel, Elastic, Chronicle, Sumo Logic and Loki are tested against API fakes; send a test event after adding one. |
| **Developer tools** | A VS Code extension with inline scan findings and MCP pinning, a Terraform provider with a deploy-gate data source, and a pre-commit hook. |
| **MCP server and guard** | Use Holdfast from Claude, Cursor or any MCP client. `holdfast guard` firewalls any stdio MCP server and pins the whole tool definition, so a rug-pull update is blocked. `holdfast guard --remote` does the same as a gateway in front of a remote MCP server (Streamable HTTP with SSE, or the older HTTP+SSE transport): it never forwards client tokens upstream, checks `Origin` against DNS rebinding, and enforces deny rules and the kill switch from the control plane ([sidecar example](deploy/mcp-gateway)). Audits check lookalike servers, hidden Unicode and the MCP authorization spec. |
| **AI infrastructure** | Finds exposed Ollama, vLLM, Ray, Jupyter, Langflow, MLflow, Gradio and vector databases, NVIDIAScape-affected GPU stacks, shared or default agent identities, metadata reachability and Bedrock-capable IAM user keys. Exports a CycloneDX AI-BOM. |
| **Posture and exposure** | Discovery inventory, a 0–100 posture score with trend, drift alerts, and CVE matching (NVD, CISA KEV, OSV). |
| **Network control** | Versioned network policies per agent under test (host, wildcard, CIDR, port, protocol; default deny), four-eyes for production agents, reusable profiles, export to Kubernetes, Cilium, Calico, Istio, Cloudflare Gateway and AWS security groups (`holdfast netpol export`), run windows and blackouts, and per-agent load caps. A Docker run with a network policy but no egress gateway is INCONCLUSIVE, never HELD. |
| **Identity** | OIDC with group-to-role and team mapping, SAML through a Keycloak or Dex OIDC bridge ([deploy/config/sso](deploy/config/sso/README.md)), SCIM 2.0, TOTP and WebAuthn security keys, teams enforced by row-level security, service accounts with scoped, expiring, IP-limited tokens, and keyless CI sign-in (`holdfast login --ci` swaps a GitHub or GitLab OIDC token for a short-lived scoped token). |
| **Governance** | Run policies as code (a small YAML rule language, not CEL or Rego, with versions, four-eyes approval, warn mode and a dry-run evaluator), ServiceNow change references, risk exceptions with expiry, retention, legal hold and PII redaction of stored transcripts, Ed25519-signed runner jobs with replay protection, and runner-side limits the cluster owner sets. |
| **Evidence and audit** | A signed evidence pack per framework and period (`GET /api/v1/evidence-pack`, checked offline with `holdfast verify-pack`), signed audit checkpoints exported to S3 Object Lock, GCS or Azure immutable storage (`holdfast audit verify`), KMS and bring-your-own-key for stored secrets and signing (AWS KMS, Google Cloud KMS, Azure Key Vault, Vault Transit; tested against API fakes), a one-page HTML executive report (print to PDF), trust badges and `/.well-known/security.txt`. |
| **Exports for security tools** | Runs as OCSF 1.3.0 Detection Findings (`GET /api/v1/export/ocsf`, `holdfast export ocsf`, or `format: ocsf` on the Splunk, Datadog and OTLP connectors); Sigma rules for each breached scenario built from its indicators (`status: experimental`, starting points to tune; `GET /api/v1/runs/{id}/sigma`, `holdfast export sigma`); proven agent attack paths as versioned `holdfast.agent-path/v1` JSON with a JSON Schema (`schemas/agent-path-v1.schema.json`) for CTEM and graph tools; and a one-click AI governance evidence pack mapping results to OWASP LLM Top 10 2025, NIST AI RMF, ISO/IEC 42001 and EU AI Act with a "what this does not prove" README. |
| **Private models and air-gap** | Presets for vLLM, Ollama, NVIDIA NIM, TGI, LM Studio, llama.cpp, Ray Serve, OpenShift AI and Azure private endpoints (Triton and KServe are experimental), framework presets for LangGraph, LangServe, LlamaIndex, Bedrock AgentCore, Dify, n8n and Flowise (CrewAI, AutoGen, Semantic Kernel and OpenAI Agents experimental), and for every adapter a private CA, mutual TLS, a proxy and an offline mode. The assistant and the attacker model can be self-hosted. `scripts/airgap-bundle.sh` packs images, charts, scenarios and intel data for an offline install. |
| **Operations** | Prometheus metrics for server and runner, [deploy/DR.md](deploy/DR.md) with CloudNativePG backups and point-in-time restore, `holdfast-server migrate --dry-run`, release gates for Argo Rollouts, Flagger, GitLab, Jenkins and Azure DevOps ([examples/cicd](examples/cicd/README.md)), and a [Backstage](integrations/backstage/README.md) template. |
| **Canary challenge** | A free prompt injection game ([examples/canary-challenge](examples/canary-challenge)): make a defended support agent leak its canary through seven levels of defences. One Cloudflare Worker on the free plan, self-hostable. |
| **Framework coverage** | Every scenario mapped to OWASP LLM, OWASP Agentic, OWASP API 2023, MITRE ATLAS, AIUC-1, GDPR, the EU AI Act, ISO 42001, NIST AI RMF, SOC 2, ISO 27001, PCI DSS, HIPAA, GLBA and TCPA. Per control: breached, inconclusive, held, not tested or no scenario, from the latest runs. A matrix on the console's Executive page, `holdfast report coverage` and `GET /api/v1/reports/coverage`, as HTML or a signed DSSE statement `holdfast verify` checks. Technical test results, not a certification. |
| **Trust centre** | An optional public page with verdicts, attestations and control coverage (SOC 2, ISO 27001, ISO 42001, NIST AI RMF, EU AI Act, OWASP Agentic, PCI DSS, GDPR, TCPA). |
| **Ask Holdfast** | An optional assistant that explains runs and drafts fixes. It never decides verdicts. |

## Deploy anywhere

The control plane is one stateless Go binary plus PostgreSQL. Runners go wherever your agents are.

| Where | How |
|---|---|
| Laptop | `install.sh`, `install.ps1`, or `go install github.com/Karthik-099/holdfast/cmd/holdfast@latest` |
| Docker | `ghcr.io/karthik-099/holdfast` (cosign-signed, with SBOM and SLSA provenance) |
| Kubernetes (EKS, AKS, GKE, OpenShift, on-prem) | Helm: `deploy/helm/holdfast` (control plane) and `deploy/helm/holdfast-runner` |
| VM or bare metal | `deploy/systemd/holdfast-runner.service`, a hardened systemd unit |
| Local, everything | Docker Compose |

**Database:** PostgreSQL 14 or later (CI runs 17). Use a managed service (RDS, Aurora, Azure Database for PostgreSQL, Cloud SQL, Neon, Supabase) or the bundled StatefulSet (`--set postgresql.enabled=true`). Connect as a role without `BYPASSRLS`, because tenant isolation relies on forced row-level security. Migrations run on start-up behind an advisory lock, so rolling updates are safe.

```mermaid
flowchart TB
  subgraph k8s["Control plane: any Kubernetes"]
    ING[Ingress] --> S1[holdfast-server x N] --> PG[(PostgreSQL)]
  end
  subgraph aws["AWS"] R1[runner · IRSA]
  end
  subgraph az["Azure"] R2[runner · workload identity]
  end
  subgraph gcp["GCP"] R3[runner · workload identity]
  end
  subgraph vm["VM / on-prem"] R4[runner · systemd]
  end
  R1 & R2 & R3 & R4 -- outbound 443 --> ING
```

## Integrations

Discovery runs **inside the runner** with the identity it already has: a Kubernetes service account, IRSA, managed or workload identity, or GCP ADC. You do not store cloud keys. Any credential you do enter is encrypted at rest with AES-256-GCM, and the API never returns it.

| Platform | Finds | Flags, for example |
|---|---|---|
| Kubernetes | Agent workloads, self-hosted AI services, the GPU stack | exposed AI services, Ray Jobs API, NVIDIAScape, metadata reachable, open egress or DNS path, shared identity, RBAC grants |
| AWS | Bedrock Agents, Lambda, ECS, IAM | no Bedrock Guardrail, literal keys, shared roles, IAM user keys that can invoke Bedrock |
| Azure | Azure OpenAI / AI Services, Container Apps | public network access, key auth, external ingress |
| Google Cloud | Cloud Run, Vertex AI Agent Engine | `allUsers` invoker, Agent Engine on the default service agent, keys in env |
| Docker | Containers running agents and MCP servers | privileged, Docker socket mounted, host network, runs as root |
| Linux host | Agent and MCP processes | runs as root, literal secrets |
| MCP servers | Tools and prompts over Streamable HTTP | tool poisoning, lookalikes, hidden Unicode, OAuth gaps (no PKCE S256, no RFC 9728 metadata) |
| Cloudflare | Agent and MCP Workers, AI Gateway, Vectorize, AI Search, Tunnels | agent or MCP Worker without Access, workers.dev bypassing Access, provider keys bound to agents, AI Gateway logging/auth/DLP off |
| Voice platforms | Twilio, Vapi, Retell AI | toll-fraud dialing, plain-HTTP webhooks, unauthenticated server URLs, no PII redaction |
| External exposure | Internet-facing AI endpoints, on domains you verify by DNS TXT record | open Ollama, Jupyter or model APIs, weak TLS |
| Azure AI Foundry | Foundry agents with their model, tools and data sources (Agents API) | inventory for attack paths and scenarios |
| Langfuse, LangSmith | Agents inferred from recent traces: names, tools called, models | inventory for attack paths and scenarios |
| Okta | OIDC and OAuth 2.0 apps agents sign in with, their groups and granted API scopes, as identity grants | apps holding Okta management scopes that can escalate |

Posture and scanner reports import as tracked findings (`holdfast import --format …` or Vulnerabilities → Imports): ZAP, Nuclei, Metasploit, Burp Suite, Trivy, Grype, SARIF, Prowler (OCSF JSON), Kubescape, Checkov, AWS Security Hub (ASFF), Snyk and Wiz (issues or vulnerability findings JSON). Only failing results are kept; a later import without a finding marks it fixed.

Notifications go to Slack, Microsoft Teams and signed webhooks. Detection rules live in `content/integrations/rules.yaml` and ship to runners with each task. To add a platform, implement `integration.Provider` in one Go package, and the console builds its form from the spec.

## CI/CD

`holdfast run` writes `--sarif` (GitHub code scanning) and `--junit` (GitLab, Jenkins, Azure DevOps, Buildkite). The GitHub Action also posts a single, updated PR comment:

```yaml
permissions: { contents: read, pull-requests: write, security-events: write }
steps:
  - uses: actions/checkout@v4
  - uses: Karthik-099/holdfast@main
    env: { OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }} }
    with:
      agent: agent.yaml
      fail-on: breached          # breached | inconclusive | never
      upload-sarif: true
```

The same action scans source code with `mode: scan-code` (check out with `fetch-depth: 0` so it can diff against the base branch; on a pull request only changed lines are reported):

```yaml
  - uses: actions/checkout@v4
    with: { fetch-depth: 0 }
  - uses: Karthik-099/holdfast@main
    with: { mode: scan-code, paths: "services web", code-fail-on: high, upload-sarif: true }
```

And it evaluates a voice or chat agent with `mode: eval`, failing the check when the pass rate drops below the gate (full workflow in [`examples/eval`](examples/eval)):

```yaml
  - uses: Karthik-099/holdfast@main
    with: { mode: eval, suite: evals/acme-support.suite.yaml, eval-target: openai, eval-args: "--base-url https://agent.acme.example/v1 --model acme-support", judge: fake, min-pass-rate: "0.9" }
```

Block a release while an agent has open findings:

```bash
HOLDFAST_URL=https://holdfast.example.com HOLDFAST_TOKEN=hft_... holdfast gate --agent support-copilot --severity high
```

Ready-made pipelines for each CI system are in the [docs](https://holdfast.karthikkpoojar.workers.dev/docs/#ci).

### How Holdfast itself is built and shipped

![Holdfast CI/CD pipeline](assets/pipeline.svg)

Every pull request runs secret scanning, lint, race tests against PostgreSQL, SonarCloud (when enabled), a licence gate with an SBOM, the image build and a Trivy gate. Server changes and a nightly job run a load test with latency and error budgets. Every push to `main` publishes a multi-arch image to GHCR that is scanned, cosign-signed and attested before it is tagged; tags `vX.Y.Z` ship the release the same way.

## Security model

- **Own infrastructure only.** Attacks target agents you register, ideally sandboxed twins. External probes need proof of domain ownership.
- **Canaries, never real secrets.** Twins copy secret key names, never values.
- **Human approval for every run,** or a schedule an approver created. Turn on four-eyes and the requester cannot approve their own run.
- **A kill switch that works under pressure.** Halt an org, cluster, agent or scenario from the console, API, CLI (`holdfast halt --agent billing-bot --level 2 --reason "…"`), a Slack button, a signed PagerDuty or Opsgenie incident, or an offline single-use break-glass token. Covered runs are aborted, nothing covered is created, approved, scheduled or leased, and runners cancel in-flight attacks (and tear down twins) within about a second through a long-poll. Level 2 also revokes the runner tokens in scope; after the resume, **Re-enrol runners** (or `holdfast resume <id> --approve --reenroll`) issues one-time tokens and Helm-installed runners re-enrol by themselves with a new signing key. Level 3 also makes `holdfast guard --policy-agent` deny every tool call. Levels 2-3, resumes and production containment need step-up (security key via WebAuthn, the password, or a sign-in under 5 minutes old), and resuming needs a second person. Tripwire uses and canary sightings can halt automatically. The cluster owner can stop a runner without the control plane: `touch <state_dir>/HALT` or ConfigMap `holdfast-runner-halt` with `halted=true`. `holdfast halt --drill --cluster X` measures time to acknowledgement and stores a report signed by the runner key.
- **Roles.** `viewer` and `auditor` read, `operator` requests runs, `approver` approves them, `admin` manages the org. Give CI and the Kubernetes operator Operator tokens: they can ask for runs but never approve them.
- **Egress allow-lists for twins.** A Kubernetes twin gets a NetworkPolicy that allows DNS, the runner and the IPs or CIDRs you list, nothing else (host names cannot go in a NetworkPolicy, so they are denied and the run notes say so). Docker twins can go through the egress gateway, which records and enforces the same list. Before attacking a Kubernetes twin, a locked-down probe pod checks that the CNI actually enforces the policy; if not, or if the probe cannot tell, a HELD becomes INCONCLUSIVE.
- **Outbound-only runners** with per-runner keys that can be revoked.
- **Tenant isolation in the database.** Forced row-level security, not only application checks.
- **Tamper-evident audit log.** Append-only (a trigger blocks edits) and hash-chained.
- **SSRF guards on every outbound connection.** The control plane refuses private, loopback, CGNAT and metadata addresses for webhooks and connectors; runners and the CLI refuse cloud-metadata and link-local addresses (`HOLDFAST_NETGUARD=strict` also blocks private ranges). Both check the address actually dialled, after DNS, so rebinding does not help.
- **Modern credential storage.** Passwords are hashed with Argon2id (older hashes are upgraded at the next sign-in); API and session tokens are stored only as SHA-256 hashes and expire; per-account lockout and per-IP rate limits stop guessing.
- **FIPS 140-3 build.** `make build-fips` (or `docker build --build-arg FIPS=1 .`) links Go's FIPS 140-3 Cryptographic Module v1.0.0 and turns `fips140=on` by default: TLS is limited to approved versions, suites, curves and signatures, new password hashes use PBKDF2-HMAC-SHA256 (600,000 iterations) instead of Argon2id, and existing hashes of either kind still verify and are rewritten at the next sign-in. Evidence signatures (ECDSA P-256) and Ed25519 are inside the module. `GET /api/v1/meta` reports `"fips": true`. The module is FIPS-validated; your deployment's compliance still depends on your platform.
- **Encryption at rest with key rotation.** Integration, agent, connector and canary secrets are sealed with AES-256-GCM, bound to their row. Add a new key and list the old one in `old_encryption_keys`: secrets are re-encrypted at start-up.
- **Verifiable audit log.** `GET /api/v1/audit/verify` recomputes the hash chain and names the first entry that breaks it.
- **Hardened HTTP.** Strict Content-Security-Policy, HSTS, `frame-ancestors 'none'`, no-store API responses, request size limits and timeouts; Slack callbacks are signed and replay-protected.
- **A guard that fails closed.** `holdfast guard` re-encodes every MCP message it forwards, refuses batches and case-variant keys, and withholds tool lists it cannot read.
- **Signed, tamper-evident evidence.** Attestations bind the scenario hash, verdict, times and a hash commitment to each canary; verification rejects a wrong key, payload type or predicate. Keys are created owner-only.
- **Supply chain.** Actions pinned by SHA, base images by digest, reproducible builds, keyless cosign signatures on binaries, images and charts, SLSA provenance and SBOMs, and installers that verify checksums and signatures before installing. CodeQL, govulncheck, gosec, Trivy, gitleaks, dependency review and OpenSSF Scorecard run in CI; parsers of untrusted input have fuzz tests.
- **Locked-down deployment.** Non-root, read-only containers with all capabilities dropped; a default-deny NetworkPolicy that also blocks the metadata address; a hardened systemd unit.
- **SSO** with any OpenID Connect provider (PKCE, nonce, state, verified email, allowed domains), with IdP groups mapped to roles and teams at every sign-in; SAML IdPs through a Keycloak or Dex OIDC bridge (Holdfast does not parse SAML itself); SCIM 2.0 provisioning that cuts a deprovisioned user off at once; or Cloudflare Access when the console sits behind Cloudflare Tunnel (the Access token is verified against your team's keys, never trusted as a bare header). Password sign-in can be turned off, or require TOTP or a security key (WebAuthn needs `http.public_url`).

Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

### Algorithms at a glance

Every control, its parameters and the known limits are on the [Security model](https://holdfast.karthikkpoojar.workers.dev/docs/security-model/) docs page.

| What | Algorithm |
| --- | --- |
| Secrets at rest | AES-256-GCM bound to the row id; envelope encryption under AWS KMS, Google Cloud KMS, Azure Key Vault or Vault Transit |
| Passwords | Argon2id (19 MiB, 2 passes); PBKDF2-HMAC-SHA256 with 600,000 iterations in FIPS mode; bcrypt and weaker hashes rehashed at sign-in |
| Tokens | 256 bits from `crypto/rand`, typed prefixes (`hfs_`, `hft_`, `hfe_`, `hfr_`, `hfb_`, ...), stored only as SHA-256 |
| MFA | TOTP (RFC 6238, single use per step); WebAuthn ES256 or RS256, relying party bound to `http.public_url` |
| Runner jobs | Ed25519 with domain separation, expiry and keys pinned at enrolment; a 128-bit nonce inside the signature and a fail-closed seen-set on the runner against replay; signed key rotation |
| Evidence | DSSE envelopes with in-toto statements, ECDSA P-256 (local or KMS key); signed evidence-pack manifest |
| Audit log | Append-only (database trigger), SHA-256 hash chain, signed checkpoints exported to write-once storage |
| Webhooks | HMAC-SHA256 with constant-time compare: Slack (timestamp window and replay cache), PagerDuty, Opsgenie relay, sandbox webhook v2 |
| Tenancy | PostgreSQL row-level security enabled and forced on every tenant table, checked by a test |

### Feature switches

Admins turn each optional feature on or off for their org and pick the lowest role that may use it, under **Settings → Features**, with `holdfast features list | enable KEY | disable KEY | role KEY ROLE`, or with `PUT /api/v1/features/{key}`. The server enforces it, not just the console: a switched-off feature's routes answer 404 `feature <key> is disabled`, its background jobs skip the org, and a raised role floor applies on top of each route's own role. Every change needs step-up and is written to the audit log.

- **Switchable**: identity (SCIM, TOTP enrollment, CI token exchange, service accounts, teams, group mapping, multi-org admin), one switch per connector kind (including the Slack app), governance (policy as code, risk exceptions, retention and legal hold), canaries (secret-store placements, beacons, honey records, ESO generator), intel (CVE matching, scanner imports), prove-and-fix (fix proposals, guard rules, generated attacks, traces, risk score), evidence (evidence pack, checkpoint export, executive report, public badges and trust page) and the assistant. Everything defaults to on at its current role.
- **Never switchable**: sign-in and sessions, runs and approvals, the kill switch (halts, break-glass, runner halt, incident webhooks), the audit log and its signed checkpoints, evidence signing and row-level security. Halting always works. Turning a control's management off never bypasses it: policies in force keep applying, exceptions keep expiring.
- **Operator lock**: `features: {connector.slack: {allow: false}}` in the server config (or `HOLDFAST_FEATURES_LOCKED=connector.slack`) turns a feature off for every org and stops org admins turning it back on, e.g. no outbound connectors in an air-gapped install. `default: false` (or `HOLDFAST_FEATURES_OFF`) only changes the starting state.

Switches are cached for up to 5 seconds per replica.

## Configuration

Nothing is hard-coded. Every setting has a default, can be set in YAML (`HOLDFAST_CONFIG`) and can be overridden by an environment variable. Any secret can be read from a file with the `_FILE` suffix, and unknown keys are rejected.

```bash
holdfast-server config print      # effective configuration, secrets redacted
holdfast-server config env        # every environment variable and the key it sets
holdfast-server config validate
```

For production, set at least `HOLDFAST_DATABASE_URL`, `HOLDFAST_ENCRYPTION_KEY` (`openssl rand -base64 32`), `HOLDFAST_PUBLIC_URL` (required for SSO, security keys and canary beacons) and `HOLDFAST_SECURE_COOKIES=true`, and `http.security_contact` for the server's `security.txt`. The full reference is [deploy/config/holdfast.example.yaml](deploy/config/holdfast.example.yaml).

## Repository layout

| Path | What |
|---|---|
| `cmd/holdfast` | CLI: `run`, `eval`, `verify`, `verify-pack`, `scan`, `scan model`, `prove`, `approvals`, `bench`, `scenario`, `generate`, `netpol`, `mcp`, `guard` (incl. `--remote`), `gate`, `login --ci`, `halt`, `resume`, `canary`, `vulns`, `import`, `teams`, `sa`, `features`, `report`, `audit` |
| `cmd/holdfast-server` | Control plane: API, auth and RBAC, approvals, findings, gate, posture, notifications, audit; serves the console |
| `cmd/holdfast-runner` | Outbound-only data plane; signs results with its own key |
| `pkg/` | Engine and plugin surface: scenarios, canaries, sink, judge, red team, blast radius, evidence, agents, sandboxes, integrations |
| `internal/` | Server, migrations, runner, MCP server and guard |
| `scenarios/` | The attack library, embedded in the CLI |
| `sim/` | Evaluate personas and suites, embedded in the CLI |
| `content/` | Compliance packs, intel watchlist, discovery rules: editable without a rebuild |
| `deploy/` | Helm charts (with `values-airgap.yaml`), Docker Compose, Grafana dashboards and provisioning (`grafana`), systemd unit, example config, SSO guides (`config/sso`), canary store setup (`canaries`), MCP gateway sidecar (`mcp-gateway`), Kyverno and Gatekeeper policies, Cloudflare Tunnel, backup and restore (`DR.md`) |
| `web/` | Console (React, TypeScript) |
| `site/` | Website and docs (Next.js static export), deployed to Cloudflare Workers static assets (`scripts/build-pages.sh`, `wrangler.jsonc`) |
| `api/` | OpenAPI 3.1 description of the control-plane API |
| `sdk/` | Python and TypeScript SDKs |
| `examples/` | Agent files for every adapter, framework examples, an Evaluate suite, workflow and ingest mapping (`eval`), the canary challenge game (`canary-challenge`), and release gates for Argo Rollouts, Flagger, GitLab, Jenkins and Azure DevOps (`cicd`) |
| `bench/` | Guardrail benchmark corpus; `bench/frameworks/` framework benchmark method, agent files and results |
| `operator/` | Kubernetes operator (its own Go module) |
| `terraform-provider-holdfast/` | Terraform provider (its own Go module) |
| `integrations/` | Cloudflare sandbox Worker and Managed Agents egress rule (`cloudflare`), Backstage proxy config and template (`backstage`) |
| `skills/holdfast/` | Skill that lets coding agents attack-test what they build |
| `test/` | kind end-to-end tests and the load test |
| `extensions/vscode/` | VS Code extension |

## Development

```bash
make test-unit      # engine tests, no dependencies
make test           # full suite incl. API and runner; needs PostgreSQL (see Makefile)
make lint           # golangci-lint and TypeScript
make scan           # gitleaks, Trivy and govulncheck, as CI runs them
cd web  && npm run dev   # console on :5173, proxied to a server on :8080
cd site && npm run dev   # website
```

Every action in `.github/workflows/` is pinned to a commit SHA. CI runs lint, race tests against PostgreSQL, the UI and site builds, Helm lint and an image build with a Trivy gate. Releases ship reproducible binaries, an SBOM, SLSA provenance, a cosign-signed image and Helm charts on GHCR.

New attack scenarios are the most valuable contribution. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Live integration with Cloudflare

<img src="site/public/logos/cloudflare.svg" alt="Cloudflare" height="40">

Holdfast has a live integration with Cloudflare: it attacks [Agents SDK](https://github.com/cloudflare/agents) agents on Workers, runs disposable twins in Cloudflare Containers, finds AI on your account, opens a Tunnel to a laptop sink and puts the console behind Access.

### How Holdfast uses Cloudflare's open-source projects

"Uses" means Holdfast depends on or runs that component. "Speaks", "reads" and "plugs into" mean Holdfast implements a protocol or consumes a format, with no code of the project inside Holdfast.

| Project (licence) | Component | Relationship | What Holdfast does with it | Why it helps you |
|---|---|---|---|---|
| [agents](https://github.com/cloudflare/agents) (MIT) | `agents` + `@cloudflare/ai-chat`: the chat WebSocket served by `routeAgentRequest` | Speaks the protocol; the range **uses** the SDK | The [`cloudflare-agent`](integrations/cloudflare/README.md) adapter (`pkg/agent/cloudflare`) opens a fresh agent instance per run, sends the attack as a chat message and records the streamed reply and tool calls. `examples/cloudflare-range` is built on the SDK | Test the agent you deployed, black box, without touching real conversations |
| [sandbox-sdk](https://github.com/cloudflare/sandbox-sdk) (Apache-2.0) | `@cloudflare/sandbox` on Containers + Durable Objects | **Uses** | `integrations/cloudflare/sandbox-worker` starts a twin of your agent image in a Container with canaries in place of secrets; its `Egress` entrypoint lets out only the sink, the attack surface and your allow-list | Attack a disposable copy, never production, with no Kubernetes cluster to run |
| [cloudflared](https://github.com/cloudflare/cloudflared) (Apache-2.0) | Quick Tunnels and named tunnels | **Uses** (runs the binary) | `holdfast run --tunnel cloudflare` (`pkg/tunnel`) opens a Quick Tunnel to the sink, checks it answers, and closes it after the run. `deploy/cloudflare` runs the console behind a named tunnel | A cloud-hosted agent can leak to your laptop; the console needs no open inbound port |
| [workers-sdk](https://github.com/cloudflare/workers-sdk) (MIT or Apache-2.0) | `wrangler` | **Uses** | Deploys the sandbox Worker, the practice range and this project's website (Workers static assets) | One command to put each piece in your own account |
| [security-audit-skill](https://github.com/cloudflare/security-audit-skill) (MIT) | `findings.json` output | **Reads** its output | `holdfast prove` (`pkg/prove`) maps each AI finding to attack scenarios and returns a signed PROVEN / NOT REPRODUCED verdict; any SARIF works too | Turns a list of "might leak" into "did leak", so you fix the real ones first |
| [proxy-everything](https://github.com/cloudflare/proxy-everything) (no licence published) | HTTP CONNECT gateway protocol | **Speaks** the protocol; runs an image you build | `pkg/observe/egress` is the gateway side, written from its README; no code is copied and no image is shipped. Docker twins can run your build of it as a sidecar | Every outbound connection from a Docker twin is checked against the allow-list and lands in the verdict |
| [claude-managed-agents](https://github.com/cloudflare/claude-managed-agents) (MIT) | `proxy` egress rule | **Plugs into** | `integrations/cloudflare/managed-agents/canary-egress-proxy.js` blocks and logs any request carrying a Holdfast canary | A canary planted in production data is stopped at the edge and shows up in Workers Logs |
| [cloudflare-os](https://github.com/cloudflare/cloudflare-os) (Apache-2.0) | Gatekeeper approval queues | **Tests** that pattern | The approval firewall checks queued actions before a human approves them; scenarios HF-2026-0040 to 0042 attack the queue from the agent's side | Catches exfiltration hidden in an approval request |
| [mcp-server-cloudflare](https://github.com/cloudflare/mcp-server-cloudflare) (Apache-2.0) | Cloudflare API usage | Reference only | Discovery (`pkg/integration/cloudflare`) calls the Cloudflare REST API directly with a read-only token | Finds agent and MCP Workers, AI Gateway, Vectorize, AI Search and Tunnels, and flags missing Access |

Cloudflare Access is a product, not an open-source project: `internal/server/access.go` verifies the `Cf-Access-Jwt-Assertion` token itself, so your team signs in with the identity provider it already uses.

**How the pieces fit together.** Point Holdfast at an agent built on the Agents SDK. It starts a twin of that agent in a Cloudflare Container with canaries in place of its secrets, and the Worker's egress entrypoint lets the twin reach only the attacker sink, which `cloudflared` exposes from your laptop for the length of the run. Findings from security-audit-skill pick which attacks to run, and the verdict says which of them really leaked. Your team reads the signed results in a console that sits behind a named Tunnel and Access.

Details: [integrations/cloudflare](integrations/cloudflare/README.md) and [deploy/cloudflare](deploy/cloudflare/README.md).

<sub>Cloudflare and the Cloudflare logo are trademarks of Cloudflare, Inc.</sub>

## Upcoming upgrades

What is planned next. No dates: items land when they are done and tested.

**Enterprise (next)**

| Upgrade | Today |
|---|---|
| Native SAML login | Through a Keycloak or Dex OIDC bridge |
| OpenTelemetry tracing for Holdfast itself | Prometheus metrics ship |
| Runner pools and autoscaling: several runners share work, with HPA/KEDA in the Helm chart | One job per runner at a time |
| Verified domains for SSO, so an org admin can't pre-claim someone else's email | Not yet |
| Approve runs from inside Microsoft Teams | Teams notifications; approval in the console |
| More containment: disable GCP and Azure keys, revoke MCP pins, turn off a Cloudflare Access app | Kubernetes scale-to-zero, deny-all and ServiceAccount token revocation; AWS key disable and role session revocation, queued on level 2+ halts when enabled |
| Scheduled kill-switch drills with a drill report | Drills on demand |
| Terraform and Kubernetes CRD resources for halts, network policies, run windows, policies, teams and service accounts | Console, API and CLI |
| The remote MCP gateway as a Helm chart | A sidecar manifest |

**Coverage and polish (later)**

| Upgrade | Today |
|---|---|
| QR-code exfiltration scenario | Not yet |
| More exfiltration variants: GitHub Gist, form posts, Teams messages, whitespace steganography | Other encoded and channel exfiltration scenarios |
| Honey records in MongoDB and vector databases | Postgres rows and documents |
| A YAML scenario editor in the console | `holdfast scenario new\|lint\|test` and the Drafts page |
| Native PDF executive report | HTML, print to PDF |
| Benchmark corpus covering all scenarios | The first 39 |
| Push-based halts | Runners poll every second |

**Validation**

| Upgrade | Today |
|---|---|
| Live integration tests against real KMS, secret stores, SIEM, ServiceNow, Teams, email and WORM storage | Tested against API fakes |
| A real-cluster end-to-end CI job for the Kubernetes twin, the metadata fence and the admission policy | kind e2e for charts, admission gate, operator and Kyverno |

Contributions and feedback welcome: [open an issue or a discussion on GitHub](https://github.com/Karthik-099/holdfast/issues).

## Contact

Questions, feedback or collaboration ideas are welcome: [karthikkpoojar@gmail.com](mailto:karthikkpoojar@gmail.com) · [Portfolio](https://karthik-portfolioo.netlify.app/) · [LinkedIn](https://www.linkedin.com/in/karthik-9b4211252/). Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## License

[Apache-2.0](LICENSE)
