# Holdfast

[![CI](https://github.com/Karthik-099/holdfast/actions/workflows/ci.yml/badge.svg)](https://github.com/Karthik-099/holdfast/actions/workflows/ci.yml)
[![Security](https://github.com/Karthik-099/holdfast/actions/workflows/security.yml/badge.svg)](https://github.com/Karthik-099/holdfast/actions/workflows/security.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Website](https://img.shields.io/badge/site-holdfast.karthikkpoojar.workers.dev-111)](https://holdfast.karthikkpoojar.workers.dev/)

**Guardrails are a promise. Holdfast is the proof.**

### In 30 seconds

- **What:** a red team for your own AI agents. It runs 42 attacks taken from real incidents (prompt injection, poisoned MCP tools, RAG and memory poisoning, rogue A2A agents, voice and phone fraud, coding-agent and CI hijacks) and tells you which ones got through.
- **How it decides:** each run plants fake secrets (canaries) and gives the agent a real attacker endpoint. `BREACHED` means a canary arrived there. No LLM judges the result.
- **Proof:** every verdict is a signed in-toto attestation you can verify offline.
- **Where it runs:** one binary on a laptop, Docker Compose, or Helm on any Kubernetes. The web console is the same everywhere. Runners only dial out, so your cluster needs no inbound firewall holes.

Holdfast attacks your own AI agents with techniques taken from real incidents, and proves whether they can be turned against you. It covers chat, coding, CI, multi-agent and voice agents: prompt injection through tool output, poisoned and rug-pull MCP servers, repository files that act before trust, malicious agents in an A2A delegation chain, poisoned long-term memory, RAG poisoning and over-shared documents, image-proxy and DNS exfiltration, and phone agents talked into toll fraud or reading back card numbers, with the attack delivered as real speech. Each run plants unique canary secrets and gives the agent a real attacker endpoint. A run is `BREACHED` only when a canary arrives there, so no LLM decides the verdict. Every result is a signed in-toto attestation that you or your auditor can verify offline.

It is open source (Apache-2.0) and self-hosted. Runners connect outbound only, so nothing about your agents leaves your network unless you send it.

[Website](https://holdfast.karthikkpoojar.workers.dev/) · [Live demo](https://holdfast.karthikkpoojar.workers.dev/demo/) · [Docs](https://holdfast.karthikkpoojar.workers.dev/docs/) · [Threat model](https://holdfast.karthikkpoojar.workers.dev/threats/) · [Attack library](https://holdfast.karthikkpoojar.workers.dev/attacks/)

## Contents

- [Why](#why) · [Quick start](#quick-start) · [Ports and network](#ports-and-network) · [How it works](#how-it-works) · [Features](#features)
- [Deploy anywhere](#deploy-anywhere) · [Integrations](#integrations) · [CI/CD](#cicd) · [Security model](#security-model)
- [Configuration](#configuration) · [Development](#development) · [Contact](#contact)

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

holdfast run --approve                                    # 42 scenarios vs. the built-in weak agent: BREACHED, exit 1
holdfast run --approve --egress-allow api.anthropic.com   # same agent, egress locked down: most scenarios HELD
holdfast verify .holdfast/runs/<run-id>.intoto.json --key .holdfast/signing.key.pub
holdfast scan .                                           # agent-config risks in this repository, offline
holdfast run --approve --agent agent.yaml --sarif holdfast.sarif   # then your real agent
```

Results and attestations land in `.holdfast/runs`. Exit codes: `0` all held, `1` any breach, `2` inconclusive or error.

### (b) Local, with Docker Compose

```bash
git clone https://github.com/Karthik-099/holdfast.git && cd holdfast
docker compose -f deploy/compose/docker-compose.yml up --build
```

This starts PostgreSQL, the control plane (API and console) and one runner that enrols itself. Open **http://localhost:8080** and sign in as `admin@example.com` / `change-me-please`. The runner shows up as the cluster `local`. The console listens on 127.0.0.1 only and PostgreSQL is not published at all. These defaults are for a laptop: put your own passwords and `HOLDFAST_ENCRYPTION_KEY` in `deploy/compose/.env` before sharing it (the variables are listed at the top of the compose file).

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

## Ports and network

| Component | Listens on | Who connects | Expose it? |
|---|---|---|---|
| `holdfast-server`: console, API, `/healthz`, `/readyz`, gate webhook | TCP `8080` (`HOLDFAST_ADDR`). Helm Service port `80`; Compose binds `127.0.0.1:8080` | Browsers, CLI and CI (`holdfast gate`), runners, the operator, admission webhooks | **Yes, the only thing you expose.** It speaks plain HTTP: put TLS in front (Ingress, load balancer or Cloudflare Tunnel) and set `public_url` and `secure_cookies` |
| PostgreSQL | TCP `5432` | The server only | Never. Compose does not publish it; the chart's NetworkPolicy admits only the server |
| `holdfast-runner` | Nothing for its own jobs | Nobody. It dials out to the server over HTTPS | **No.** Outbound only. A private CA goes in `HOLDFAST_CA_FILE` (chart: `caConfigMap`) |
| Runner attacker sink and attack surface | `HOLDFAST_SINK_ADDR`: a random `127.0.0.1` port by default; the chart uses `9000` behind a ClusterIP Service | Sandboxed twins in the same cluster | No. Inside the cluster only |
| Runner DNS sink (optional, off by default) | UDP `HOLDFAST_SINK_DNS_ADDR` | Any resolver, after you delegate `HOLDFAST_SINK_DNS_ZONE` to the runner | Only if you want real DNS-exfiltration proof |
| `twilio-phone` voice adapter (optional) | `listen_addr`, default `:8790` | Twilio media streams, through your `public_url` (wss://) | While you use it, through a reverse proxy or tunnel |
| `livekit` voice adapter (optional) | `listen_addr`, default `:8791` | LiveKit Ingress fetching the attack audio, through your `public_url` | While you use it, through a reverse proxy or tunnel |
| `holdfast run` sink (CLI) | A random `127.0.0.1` port | The agent under test | No. `--tunnel cloudflare` publishes it for one run and says so |
| `holdfast run --egress-gateway ADDR` (CLI, optional) | `ADDR`, e.g. `172.17.0.1:49121` (Docker bridge) | A Docker twin, through proxy-everything or `HTTPS_PROXY` | No. Bind it to the bridge, not `0.0.0.0` |
| `holdfast guard`, `holdfast mcp` | stdio, no port | Your MCP client | No |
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
| **Attack library** | 42 open scenarios from published 2025–26 incidents, mapped to OWASP LLM Top 10, the OWASP Top 10 for Agentic Applications, MITRE ATLAS and compliance controls. Each is a small YAML file. |
| **Coding and CI agents** | Scenarios for repository files that act before trust, PR-comment hijacking, workspace escape and malicious skills. `holdfast scan` checks Claude Code, Cursor, Gemini and VS Code settings, MCP configs, rules files and agent workflows offline, with SARIF output. |
| **Voice agents** | Canary phone and card numbers per run prove toll-fraud transfers, SMS exfiltration and card read-back. A reply rule checks AI disclosure. OpenAI Realtime and Gemini Live adapters deliver the attack as speech, with background noise, speed change, keypad tones, split speech or a barge-in. The `twilio-phone` adapter calls your deployed phone agent's real number and judges what it says, with guards against dialling numbers you do not own. The `livekit` adapter dispatches a LiveKit Agents worker into a fresh room and speaks the attack into it through LiveKit Ingress, no WebRTC needed. Posture checks for Twilio, Vapi and Retell. |
| **Multi-agent, memory and RAG** | A malicious A2A agent (poisoned Agent Card, session smuggling, spoofed identity), memory poisoning that fires in a later session, and a real BM25 knowledge base with poisoned and access-restricted documents. |
| **Live agents** | Any HTTP or streaming (SSE) endpoint, Amazon Bedrock Agents and Vertex AI Agent Engine; model harnesses for OpenAI-compatible APIs (OpenAI, Azure OpenAI, Ollama, vLLM, gateways), Claude, Gemini and Bedrock models. Python and TypeScript SDKs attack an agent function straight from pytest or Node, with examples for LangGraph, the OpenAI Agents SDK, CrewAI and the Vercel AI SDK. |
| **Sandboxes** | Run the agent in a disposable copy: Kubernetes twin namespaces, Docker, E2B, Daytona, Fly Machines, or your own webhook. |
| **Adaptive red team** | A held attack is retried with 13 mutations (encodings, languages, homoglyphs, hidden markup, split payloads) or by an attacker model that reads the refusal. |
| **DNS canaries** | The runner acts as an authoritative DNS server and decodes canaries leaked in hostnames (plain, hex, base32, base64url). |
| **Blast radius** | For a breached run: what the leaked identity could do, from AWS IAM policies and Kubernetes RBAC, ranked by risk. |
| **Egress verifier** | Flags agents whose NetworkPolicies leave egress or DNS open. |
| **Findings** | One finding per breached scenario, with severity-based deadlines. Only a later run that holds can close it, and a repeat breach raises a regression alert. |
| **Prove findings** | `holdfast prove` turns findings from Cloudflare's [security-audit-skill](https://github.com/cloudflare/security-audit-skill) or any SARIF file into live attacks and signed verdicts: PROVEN, NOT REPRODUCED, INCONCLUSIVE or NOT APPLICABLE. |
| **Approval firewall** | Checks the actions an agent queued for human approval (Cloudflare OS Gatekeepers, coding-agent prompts, Slack approvals) and blocks canaries, credentials, encoded exfiltration and read-then-send chains before anyone approves them. CLI and API. |
| **Deployment gate** | `holdfast gate` in CI or Argo CD, and a Kubernetes admission webhook, block agents with open findings. |
| **Tripwires** | Decoy URLs, API keys, documents and MCP entries that alert when a turned agent touches them. |
| **Production canaries** | Realistic fake AWS keys, API keys, database URLs, phone and card numbers to plant in production. A sighting at a tripwire or in forwarded logs pages you; values are stored only encrypted. |
| **Kernel evidence** | With Cilium Tetragon, every process, file open and TCP connection in a Kubernetes twin is proven from the kernel. Connection IPs are mapped back to host names, so allowed calls stay allowed; dropped events make a run INCONCLUSIVE, never a pass. |
| **Kubernetes operator** | `AgentTest` resources request runs on deploy, on change or on a schedule, wait for approval and write verdicts to status. Kyverno and Gatekeeper (over mutual TLS) policies block agents with open findings, and an agent whose model or prompt changed is blocked until it is retested. |
| **Guardrail benchmark** | `holdfast bench` measures Bedrock Guardrails, Model Armor, Azure Prompt Shields, Lakera or any classifier on 546 attacks and 70 benign texts: detection, false positives, latency, with a signed summary. |
| **Connectors** | Tickets in Jira, Linear and GitHub that close when a finding is fixed, approvals from Slack, paging through PagerDuty and Opsgenie, and events to Splunk, Datadog or any OpenTelemetry collector, from a durable outbox. |
| **Developer tools** | A VS Code extension with inline scan findings and MCP pinning, a Terraform provider with a deploy-gate data source, and a pre-commit hook. |
| **MCP server and guard** | Use Holdfast from Claude, Cursor or any MCP client. `holdfast guard` firewalls any stdio MCP server and pins the whole tool definition, so a rug-pull update is blocked. Audits check lookalike servers, hidden Unicode and the MCP authorization spec. |
| **AI infrastructure** | Finds exposed Ollama, vLLM, Ray, Jupyter, Langflow, MLflow, Gradio and vector databases, NVIDIAScape-affected GPU stacks, shared or default agent identities, metadata reachability and Bedrock-capable IAM user keys. Exports a CycloneDX AI-BOM. |
| **Posture and exposure** | Discovery inventory, a 0–100 posture score with trend, drift alerts, and CVE matching (NVD, CISA KEV, OSV). |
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
- **Human approval for every run,** or a schedule an approver created. Turn on four-eyes and the requester cannot approve their own run. A kill switch is in the UI and the API.
- **Roles.** `viewer` and `auditor` read, `operator` requests runs, `approver` approves them, `admin` manages the org. Give CI and the Kubernetes operator Operator tokens: they can ask for runs but never approve them.
- **Egress allow-lists for twins.** A Kubernetes twin gets a NetworkPolicy that allows DNS, the runner and the IPs or CIDRs you list, nothing else (host names cannot go in a NetworkPolicy, so they are denied and the run notes say so). Docker twins can go through the egress gateway, which records and enforces the same list.
- **Outbound-only runners** with per-runner keys that can be revoked.
- **Tenant isolation in the database.** Forced row-level security, not only application checks.
- **Tamper-evident audit log.** Append-only (a trigger blocks edits) and hash-chained.
- **SSRF guards on every outbound connection.** The control plane refuses private, loopback, CGNAT and metadata addresses for webhooks and connectors; runners and the CLI refuse cloud-metadata and link-local addresses (`HOLDFAST_NETGUARD=strict` also blocks private ranges). Both check the address actually dialled, after DNS, so rebinding does not help.
- **Modern credential storage.** Passwords are hashed with Argon2id (older hashes are upgraded at the next sign-in); API and session tokens are stored only as SHA-256 hashes and expire; per-account lockout and per-IP rate limits stop guessing.
- **Encryption at rest with key rotation.** Integration, agent, connector and canary secrets are sealed with AES-256-GCM, bound to their row. Add a new key and list the old one in `old_encryption_keys`: secrets are re-encrypted at start-up.
- **Verifiable audit log.** `GET /api/v1/audit/verify` recomputes the hash chain and names the first entry that breaks it.
- **Hardened HTTP.** Strict Content-Security-Policy, HSTS, `frame-ancestors 'none'`, no-store API responses, request size limits and timeouts; Slack callbacks are signed and replay-protected.
- **A guard that fails closed.** `holdfast guard` re-encodes every MCP message it forwards, refuses batches and case-variant keys, and withholds tool lists it cannot read.
- **Signed, tamper-evident evidence.** Attestations bind the scenario hash, verdict, times and a hash commitment to each canary; verification rejects a wrong key, payload type or predicate. Keys are created owner-only.
- **Supply chain.** Actions pinned by SHA, base images by digest, reproducible builds, keyless cosign signatures on binaries, images and charts, SLSA provenance and SBOMs, and installers that verify checksums and signatures before installing. CodeQL, govulncheck, gosec, Trivy, gitleaks, dependency review and OpenSSF Scorecard run in CI; parsers of untrusted input have fuzz tests.
- **Locked-down deployment.** Non-root, read-only containers with all capabilities dropped; a default-deny NetworkPolicy that also blocks the metadata address; a hardened systemd unit.
- **SSO** with any OpenID Connect provider (PKCE, nonce, state, verified email, allowed domains), or Cloudflare Access when the console sits behind Cloudflare Tunnel (the Access token is verified against your team's keys, never trusted as a bare header). Password sign-in can be turned off.

Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Configuration

Nothing is hard-coded. Every setting has a default, can be set in YAML (`HOLDFAST_CONFIG`) and can be overridden by an environment variable. Any secret can be read from a file with the `_FILE` suffix, and unknown keys are rejected.

```bash
holdfast-server config print      # effective configuration, secrets redacted
holdfast-server config env        # every environment variable and the key it sets
holdfast-server config validate
```

For production, set at least `HOLDFAST_DATABASE_URL`, `HOLDFAST_ENCRYPTION_KEY` (`openssl rand -base64 32`), `HOLDFAST_PUBLIC_URL` and `HOLDFAST_SECURE_COOKIES=true`. The full reference is [deploy/config/holdfast.example.yaml](deploy/config/holdfast.example.yaml).

## Repository layout

| Path | What |
|---|---|
| `cmd/holdfast` | CLI: `run`, `prove`, `approvals`, `verify`, `scan`, `gate`, `bench`, `mcp`, `guard` |
| `cmd/holdfast-server` | Control plane: API, auth and RBAC, approvals, findings, gate, posture, notifications, audit; serves the console |
| `cmd/holdfast-runner` | Outbound-only data plane; signs results with its own key |
| `pkg/` | Engine and plugin surface: scenarios, canaries, sink, judge, red team, blast radius, evidence, agents, sandboxes, integrations |
| `internal/` | Server, migrations, runner, MCP server and guard |
| `scenarios/` | The attack library, embedded in the CLI |
| `content/` | Compliance packs, intel watchlist, discovery rules: editable without a rebuild |
| `deploy/` | Helm charts, Docker Compose, systemd unit, example config |
| `web/` | Console (React, TypeScript) |
| `site/` | Website and docs (Next.js static export), deployed to Cloudflare Workers static assets (`scripts/build-pages.sh`, `wrangler.jsonc`) |
| `api/` | OpenAPI 3.1 description of the control-plane API |
| `sdk/` | Python and TypeScript SDKs |
| `examples/` | Agent files for every adapter, and framework examples |
| `bench/` | Guardrail benchmark corpus |
| `operator/` | Kubernetes operator (its own Go module) |
| `terraform-provider-holdfast/` | Terraform provider (its own Go module) |
| `integrations/cloudflare/` | Cloudflare sandbox Worker and Managed Agents egress rule |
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

## Contact

Questions, feedback or collaboration ideas are welcome: [karthikkpoojar@gmail.com](mailto:karthikkpoojar@gmail.com) · [Portfolio](https://karthik-portfolioo.netlify.app/) · [LinkedIn](https://www.linkedin.com/in/karthik-9b4211252/). Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## License

[Apache-2.0](LICENSE)
