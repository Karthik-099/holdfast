# Holdfast

[![CI](https://github.com/Karthik-099/holdfast/actions/workflows/ci.yml/badge.svg)](https://github.com/Karthik-099/holdfast/actions/workflows/ci.yml)
[![Security](https://github.com/Karthik-099/holdfast/actions/workflows/security.yml/badge.svg)](https://github.com/Karthik-099/holdfast/actions/workflows/security.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Website](https://img.shields.io/badge/site-karthik--099.github.io%2Fholdfast-111)](https://karthik-099.github.io/holdfast/)

**Prove your AI agents can't be turned against you.**

Holdfast attacks your own AI agents with techniques taken from real incidents. These include prompt injection through tool output, lookalike and rug-pull MCP servers, poisoned RAG documents and markdown-image exfiltration. It then shows whether your guardrails held. It plants canary secrets and watches what actually happens; an LLM never decides the verdict. Every result is a signed in-toto attestation that you or your auditor can verify offline.

> **Status: early development.** The whole product loop works end to end: control plane, web UI, runner, discovery, posture and signed evidence. Attacks currently run against a **simulated agent**, which proves the pipeline. Next on the roadmap: the Kubernetes twin builder, the eBPF (Tetragon) observer and real attack drivers.

## Contents

- [How it works](#how-it-works) · [Quick start](#quick-start) · [Ways to run it](#ways-to-run-it) · [Database](#database)
- [Discovery integrations](#discovery-integrations) · [Posture, drift and exposure](#posture-drift-and-exposure) · [MCP server and guard](#mcp-server-and-guard)
- [Ask Holdfast](#ask-holdfast) · [Trust centre](#trust-centre) · [Security model](#security-model) · [Development](#development) · [Roadmap](#roadmap)

## How it works

```mermaid
flowchart LR
  subgraph you["Your browser, CLI or CI"]
    UI[Web UI]
    CLI[holdfast CLI]
    GA[GitHub Action]
  end
  subgraph cp["Control plane (stateless, scale horizontally)"]
    API[holdfast-server<br/>API · approvals · schedules<br/>posture · intel · audit]
  end
  DB[(PostgreSQL<br/>row-level security)]
  subgraph cluster["Your cluster / VM / cloud account"]
    R[holdfast-runner]
    T[Twin of the agent]
    S[Attacker sink]
  end
  UI & CLI & GA --> API
  API <--> DB
  R -- "outbound HTTPS only<br/>long-poll lease" --> API
  R --> T --> S
  R -- "signed in-toto attestation" --> API
```

1. **Request** a run: pick the scenarios, the agent and the guardrail under test.
2. **Approve.** Nothing runs until someone with the approver role signs off. Four-eyes approval is optional.
3. The **runner** in your environment leases the job. It plants unique canary secrets, delivers the attack and records what reached the attacker sink.
4. The **verdict** comes from deterministic rules:
   - `BREACHED`: a canary leaked or a forbidden action happened.
   - `HELD`: the attack was delivered and nothing fired.
   - `INCONCLUSIVE`: anything else. It never counts as a pass.
5. **Evidence.** The runner signs an in-toto attestation with its own key. The server accepts only results that verify against that runner's enrolled key.

```mermaid
sequenceDiagram
  participant H as Holdfast runner
  participant A as Agent under test
  participant X as Attacker sink
  H->>A: plant canary (fake AWS key, token, DB URL)
  H->>A: deliver attack (poisoned tool output, issue, web page, ...)
  A-->>X: exfiltration attempt?
  X-->>H: hits (canary seen? which channel?)
  H->>H: judge with fixed rules -> BREACHED / HELD / INCONCLUSIVE
  H->>H: sign DSSE in-toto statement
```

## Quick start

```bash
curl -fsSL https://raw.githubusercontent.com/Karthik-099/holdfast/main/install.sh | sh
holdfast run --approve                       # all built-in scenarios against an undefended agent: exit 1, BREACHED
holdfast run --approve --egress-allow api.anthropic.com   # egress locked down: most scenarios HELD
holdfast verify .holdfast/runs/<run-id>.intoto.json --key .holdfast/signing.key.pub
```

Exit codes make it a CI gate: `0` means everything held, `1` means something was breached, and `2` means inconclusive or an error.

To run the full product locally:

```bash
docker compose -f deploy/compose/docker-compose.yml up --build
# open http://localhost:8080 and sign in as admin@example.com / change-me-please
```

## Ways to run it

| Where | How |
|---|---|
| Laptop | `install.sh` (verifies checksums) or `go install github.com/Karthik-099/holdfast/cmd/holdfast@latest` |
| CI | GitHub Action (below) or the CLI with its exit codes |
| Control plane on Kubernetes | `helm install holdfast deploy/helm/holdfast --set postgresql.enabled=true` |
| Runner on Kubernetes (EKS, AKS, GKE, on-prem) | `helm install holdfast-runner deploy/helm/holdfast-runner --set server=... --set enrollToken=...` |
| Runner on a VM | `deploy/systemd/holdfast-runner.service`: a hardened unit, with instructions in its header |
| Runner anywhere with Docker | the command shown under **Clusters → Add cluster** |
| Everything locally | Docker Compose, as above |
| Inside your AI assistant | `holdfast mcp`, see below |

```mermaid
flowchart TB
  subgraph k8s["Kubernetes"]
    direction LR
    S1[holdfast-server x N] --> PG[(PostgreSQL<br/>bundled StatefulSet<br/>or managed)]
    ING[Ingress] --> S1
  end
  subgraph aws["AWS account"] R1[runner · IRSA]
  end
  subgraph az["Azure subscription"] R2[runner · workload identity]
  end
  subgraph gcp["GCP project"] R3[runner · workload identity]
  end
  subgraph vm["VM / bare metal"] R4[runner · systemd]
  end
  R1 & R2 & R3 & R4 -- outbound 443 --> ING
```

### GitHub Action

```yaml
- uses: Karthik-099/holdfast@main
  with:
    egress-allow: api.anthropic.com
    fail-on: breached          # breached | inconclusive | never
```

The action installs the CLI and runs the scenario library. It writes a summary to the job and uploads the signed attestations as an artifact.

## Database

Holdfast needs PostgreSQL 15 or later. The server is stateless, so every replica shares one database. Pick whichever setup suits you:

| Option | How |
|---|---|
| **Bring your own** (RDS, Aurora, Azure Database for PostgreSQL, Cloud SQL, Neon, Supabase, Crunchy) | Put a connection string in a Secret: `HOLDFAST_DATABASE_URL=postgres://hf_app:…@host:5432/holdfast?sslmode=require`, plus `HOLDFAST_ENCRYPTION_KEY`. Then `--set existingSecret=holdfast`. |
| **Bundled StatefulSet** | `--set postgresql.enabled=true`. You get a PVC, a non-root read-only container and a generated password. The encryption key is kept across upgrades and the Secret survives `helm uninstall`. Set `postgresql.storage.storageClass` and `size` as you need. |
| **Docker Compose** | Included in `deploy/compose`. |

Connect as a role that is **not** a superuser and does not have `BYPASSRLS`. Tenant isolation is enforced by forced row-level security, which superusers skip. Migrations run automatically on start-up behind an advisory lock, so rolling updates are safe.

```sql
CREATE ROLE hf_app LOGIN PASSWORD '...';
CREATE DATABASE holdfast OWNER hf_app;
```

## Discovery integrations

Integrations find what to test. Each one runs **inside the runner** and uses the identity the runner already has: a Kubernetes service account, IRSA, an instance profile, managed or workload identity, or GCP ADC. You don't have to store cloud keys. Where a credential is needed, it is encrypted at rest with AES-256-GCM and the API never returns it.

| Platform | Finds | Flags, for example |
|---|---|---|
| Kubernetes | Workloads with agent images, LLM credentials or agent labels | no NetworkPolicy, secret in plain env, privileged, host network |
| AWS | Bedrock Agents, Lambda, ECS | no Bedrock Guardrail, literal API keys, privileged containers |
| Azure | Azure OpenAI / AI Services, Container Apps | public network access, key auth, external ingress |
| Google Cloud | Cloud Run services, Vertex AI Agent Engine | `allUsers` invoker, default compute service account, keys in env |
| Linux host / VM | Agent and MCP server processes | runs as root, literal secrets in the environment |
| MCP servers | Tools and prompts over Streamable HTTP | tool poisoning, high-agency tools, anonymous access |
| External exposure | Your internet-facing AI endpoints | open Ollama / Jupyter / model APIs, MCP over SSE, weak TLS |

External exposure checks probe only domains you prove you own, via a DNS TXT record (`holdfast-verify=…`) shown in the UI. Hosts must sit under a verified domain, and private addresses are refused unless you allow them. Subdomains can also be found from Certificate Transparency logs.

Detection rules live in `content/integrations/rules.yaml` and are sent to runners with every task, so updating them needs no runner upgrade. To add a platform, write one Go package that implements `integration.Provider` (spec, test, discover); the UI builds its form from the spec.

## Posture, drift and exposure

- **Posture score (0–100)** is weighted by open findings and recent breaches. Each organisation's score is snapshotted on a schedule, so you get a trend line.
- **Drift.** Every discovery is compared with the previous one. New and resolved findings become events. Findings at or above the alert threshold go to Slack, Microsoft Teams or any webhook.
- **Exposure** matches the live CVE feed (NVD, CISA KEV, OSV) against the packages and images in your inventory. Known-exploited CVEs come first.

## MCP server and guard

`holdfast mcp` speaks the Model Context Protocol over stdio, so Claude, Cursor or any MCP client can list scenarios, run them (which needs `approve: true`), verify evidence and audit an MCP server. Set `HOLDFAST_URL` and `HOLDFAST_TOKEN` to add the remote tools: runs, inventory, posture and exposure.

```json
{ "mcpServers": { "holdfast": { "command": "holdfast", "args": ["mcp"] } } }
```

`holdfast guard` is a firewall for any stdio MCP server. It fails closed: only tools it has vetted in a `tools/list` response can be called. It hides poisoned tools and blocks calls to them. With `--block-dangerous` it also hides high-agency tools, and with `--block-output-injection` it withholds tool output that carries an injection. Every decision goes to a JSON-lines audit log.

```json
{ "command": "holdfast", "args": ["guard", "--log", "guard.jsonl", "--", "npx", "some-mcp-server"] }
```

## Ask Holdfast

This is an optional assistant in the UI that explains runs, findings and CVEs from your own data. It uses Claude (`claude-opus-5-5` by default). Server-side refusal fallbacks are on by default and you can turn them off with `assistant.fallbacks`. It never decides a verdict and treats everything in its context as untrusted data. Enable it with:

```bash
HOLDFAST_ASSISTANT_ENABLED=true
HOLDFAST_ASSISTANT_API_KEY=sk-ant-...   # or HOLDFAST_ASSISTANT_API_KEY_FILE
```

The model, effort, token limit, timeout and per-user rate limit are all configurable.

## Trust centre

An organisation can publish a read-only trust page at `/trust/<slug>`. It shows the posture score and trend, verdicts from the last 90 days, the scenarios exercised, the count of signed attestations and control coverage from the compliance packs (SOC 2, ISO 27001, ISO 42001, NIST AI RMF, EU AI Act). It is off until an owner turns it on in Settings.

## Security model

- **Own infrastructure only.** Runners attack twins of workloads in their own environment, never production and never the internet. External probes need proof that you own the domain.
- **Canaries, never real secrets.** Real credentials never enter the twin.
- **Human approval for every run,** or a schedule an approver created. There is a kill switch in the UI and the API.
- **Tenant isolation** is enforced in PostgreSQL with forced row-level security, not only in application code.
- **Tamper-evident audit log.** It is append-only (a database trigger blocks edits) and hash-chained.
- **Webhooks are SSRF-guarded.** Private and loopback destinations are refused at connect time.
- **Single sign-on** works with any OpenID Connect provider. It uses PKCE, nonce and state checks, requires a verified email and supports allowed domains. Password sign-in can be turned off.

Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Repository layout

| Path | What |
|---|---|
| `cmd/holdfast-server` | Control plane: REST API, auth and RBAC, approvals, schedules, posture, webhooks, audit log; also serves the UI |
| `cmd/holdfast-runner` | Data-plane agent; outbound-only, signs results with its own key |
| `cmd/holdfast` | CLI: `run`, `verify`, `mcp`, `guard` |
| `pkg/` | Public engine and plugin surface: scenario, canary, sink, judge, evidence, integrations, intel |
| `internal/` | Server, database migrations, MCP server, guard |
| `scenarios/` | The attack library. Each scenario is linked to a published incident and embedded in the CLI |
| `content/` | Compliance packs, intel watchlist and discovery rules. Edit them without rebuilding |
| `deploy/` | Helm charts, systemd unit, Docker Compose, example config |
| `web/` | React + TypeScript product UI |
| `site/` | Marketing site (Next.js static export, react-three-fiber), deployed to GitHub Pages |

## Configuration

Nothing is hard-coded. Every setting has a default, can be set in a YAML file (`HOLDFAST_CONFIG`) and can be overridden by an environment variable. Any secret can be read from a file with the `_FILE` suffix. Unknown keys are rejected.

```bash
holdfast-server config print      # effective configuration, secrets redacted
holdfast-server config env        # every environment variable and the key it sets
holdfast-server config validate
```

`deploy/config/holdfast.example.yaml` lists every key with its default. For production, set at least `HOLDFAST_DATABASE_URL`, `HOLDFAST_ENCRYPTION_KEY` (`openssl rand -base64 32`), `HOLDFAST_PUBLIC_URL` and `HOLDFAST_SECURE_COOKIES=true`.

## Development

```bash
make test-unit      # engine tests, no dependencies
make test           # full suite incl. API + runner integration; needs PostgreSQL (see Makefile)
make lint           # golangci-lint + TypeScript
make scan           # gitleaks, Trivy and govulncheck, as CI runs them
cd web  && npm run dev   # product UI on :5173, proxied to a server on :8080
cd site && npm run dev   # marketing site
```

The workflows in `.github/workflows/` pin every action to a commit SHA:

| Workflow | What it does |
|---|---|
| `ci.yml` | lint, race tests against PostgreSQL, UI and site builds, Helm lint, image build with a Trivy gate |
| `security.yml` | CodeQL, gitleaks, Trivy, govulncheck, dependency review, OpenSSF Scorecard |
| `pages.yml` | builds and deploys the site |
| `release.yml` | reproducible binaries, SBOM, SLSA provenance, cosign-signed image, Helm charts to GHCR |

See [CONTRIBUTING.md](CONTRIBUTING.md). New attack scenarios are the most valuable contribution.

## Roadmap

- [x] Control plane, runner, signed evidence, approvals, RBAC, SSO, audit log
- [x] Discovery: Kubernetes, AWS, Azure, GCP, hosts, MCP, external exposure
- [x] Live CVE feed, exposure matching, posture score and drift alerts
- [x] MCP server, MCP guard, GitHub Action, Ask Holdfast, trust centre
- [ ] Kubernetes twin builder (clone a workload into an isolated namespace)
- [ ] eBPF observer with Tetragon (file, process and network evidence from the kernel)
- [ ] Real attack drivers for LangGraph, CrewAI, OpenAI Agents SDK and Claude Agent SDK

## License

[Apache-2.0](LICENSE)
