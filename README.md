# Holdfast

**Prove your AI agents can't be turned against you.**

Holdfast attacks your own AI agents with techniques from real incidents (prompt injection through tool output, lookalike MCP servers, secret exfiltration) and proves whether your guardrails held. It plants canary secrets and watches what actually happens. An LLM never decides the verdict. Every result is a signed in-toto attestation that you or your auditor can verify offline.

> **Status: early development.** The full product loop works end to end: control plane, web UI, runner, signed evidence. Attacks currently run against a **simulated agent**, which proves the pipeline. The Kubernetes twin builder, eBPF (Tetragon) observer and real attack drivers are next.

## How it works

```
 Web UI / CLI / CI ──▶ holdfast-server (API, approvals, schedules, evidence, audit) ──▶ PostgreSQL
                                   ▲
                                   │  outbound HTTPS only (runner dials out)
                     holdfast-runner in your cluster
                     canary ─▶ attack ─▶ observe ─▶ judge ─▶ sign
```

1. **Request** a run: pick scenarios, the agent, and the guardrail under test.
2. **Approve:** nothing runs until a person with the approver role signs off. Four-eyes is optional.
3. The **runner** in your cluster leases the job, plants unique canary secrets, delivers the attack, and records what reached the attacker sink.
4. **Verdict** comes from deterministic rules: `BREACHED` if a canary leaked or a forbidden action happened, `HELD` if the attack was delivered and nothing fired, `INCONCLUSIVE` otherwise. INCONCLUSIVE never counts as a pass.
5. **Evidence:** the runner signs an in-toto attestation with its own key. The server accepts only results that verify against that cluster's enrolled key.

## Quick start (local)

```bash
docker compose -f deploy/compose/docker-compose.yml up --build
# open http://localhost:8080 and sign in as admin@example.com / change-me-please
```

Then go to Scenarios, open HF-2026-0002, choose **Run this scenario**, and approve it. You get **BREACHED**. Request it again with `api.anthropic.com` in the egress allow-list and you get **HELD**. Both runs come with a downloadable signed attestation and an auditor report.

### CLI only (no server)

```bash
go build -o bin/ ./cmd/...
./bin/holdfast run -s scenarios/ --approve                                  # exit 1: BREACHED
./bin/holdfast run -s scenarios/HF-2026-0002.yaml --approve --egress-allow api.anthropic.com   # exit 0: HELD
./bin/holdfast verify .holdfast/runs/<run-id>.intoto.json --key .holdfast/signing.key.pub
```

Exit codes make it a CI gate: `0` all held, `1` any breached, `2` inconclusive or error.

## Components

| Path | What |
|---|---|
| `cmd/holdfast-server` | Control plane: REST API, auth and RBAC, approvals, schedules, webhooks, audit log, serves the UI |
| `cmd/holdfast-runner` | Data-plane agent installed per cluster; outbound-only, signs results with its own key |
| `cmd/holdfast` | Standalone CLI for laptops and CI |
| `pkg/` | Public engine and plugin surface: scenario schema, canary, sink, judge, evidence, drivers |
| `pkg/integration/*` | Discovery plugins: Kubernetes, AWS, Azure, Linux hosts/VMs, MCP servers |
| `pkg/intel` | Live vulnerability feeds: NVD, CISA KEV, OSV |
| `content/` | Data shipped with the product: compliance packs, intel watchlist, discovery rules. Edit without rebuilding. |
| `deploy/` | Helm charts (server, runner), systemd unit, Docker Compose, example config |
| `internal/server`, `internal/db` | API handlers, PostgreSQL schema with row-level-security tenancy |
| `web/` | React + TypeScript product UI (served by holdfast-server) |
| `site/` | Public marketing website: static HTML + three.js hero. `cd site && npm ci && npm run build`, then host `site/dist/` anywhere (GitHub Pages, Cloudflare Pages, S3) |
| `scenarios/` | Built-in scenario pack, each linked to a published incident |

## Discovery integrations

Integrations find what to test. Each one runs **inside the runner**, so it uses the identity the runner already has (Kubernetes service account, EKS IRSA, ECS task role, EC2 instance profile, Azure managed or workload identity) and no cloud keys have to be stored. Where a credential is needed (an MCP token, a remote cluster, an Azure service principal), it is encrypted at rest with AES-256-GCM and never returned by the API.

| Platform | Finds | Flags, for example |
|---|---|---|
| Kubernetes | Deployments and StatefulSets with agent images, LLM credentials or agent labels | no NetworkPolicy, secret in plain env, privileged, host network |
| AWS | Bedrock Agents, Lambda functions, ECS services | no Bedrock Guardrail, literal API keys, privileged containers |
| Azure | Azure OpenAI / AI Services accounts, Container Apps | public network access, key auth enabled, external ingress |
| Linux host / VM | Agent and MCP server processes | runs as root, literal secrets in the environment |
| MCP servers | Tools and prompts exposed over Streamable HTTP | tool poisoning text, high-agency tools, anonymous access |

Detection rules live in `content/integrations/rules.yaml` and are sent to runners with every task, so updating them needs no runner upgrade. A new platform is one Go package implementing `integration.Provider` (spec, test, discover); the UI renders its form from the spec.

## Live threat intel

The server keeps a local, deduplicated feed of vulnerabilities that matter to AI agents (agent frameworks, MCP servers, model serving, prompt injection), merged from NVD, CISA KEV and OSV. The watchlist in `content/intel/watchlist.yaml` decides what is relevant. Each advisory links to the scenarios that test the same weakness. Sync runs on every replica but each source is claimed by one replica at a time; set `HOLDFAST_NVD_API_KEY` for faster NVD syncs.

## Install anywhere

| Where | How |
|---|---|
| Control plane on Kubernetes | `helm install holdfast deploy/helm/holdfast --set existingSecret=holdfast` (Secret holds `HOLDFAST_DATABASE_URL`, `HOLDFAST_ENCRYPTION_KEY`) |
| Runner on Kubernetes (EKS, AKS, GKE, on-prem) | `helm install holdfast-runner deploy/helm/holdfast-runner --set server=... --set enrollToken=...` |
| Runner on a VM | `deploy/systemd/holdfast-runner.service` (hardened unit; instructions in its header) |
| Runner anywhere with Docker | the command shown under **Clusters → Add cluster** |
| Everything locally | Docker Compose, above |

The Add cluster dialog shows ready-to-paste commands for each, built from the server's `install` configuration.

## Security model

- **Own infrastructure only.** Runners attack twins of workloads in their own cluster, never production and never the internet.
- **Canaries, never real secrets.** Real credentials never enter the twin.
- **Human approval for every run,** or a schedule that an approver created. There is a kill switch in the UI and API.
- **Tenant isolation** is enforced in PostgreSQL with forced row-level security, not only in application code.
- **Tamper-evident audit log:** append-only (a database trigger blocks edits) and hash-chained.
- **Webhooks are SSRF-guarded:** private and loopback destinations are refused at connect time.
- **Single sign-on** with any OpenID Connect provider (Okta, Entra ID, Google, Keycloak): PKCE, nonce and state checks, verified email required, optional allowed domains and auto-provisioning. Password sign-in can be turned off.

## Development

```bash
make test-unit                  # engine tests, no dependencies
make test                       # full suite incl. API + runner integration; needs PostgreSQL (see Makefile)
cd web && npm run dev           # UI on :5173, proxied to a server on :8080
make lint                       # golangci-lint (vet, staticcheck, gosec, errcheck, perf) + TypeScript
make cover                      # full suite with coverage -> coverage.out
make scan                       # gitleaks, Trivy and govulncheck, as CI runs them
```

## CI/CD

All pipelines are GitHub Actions in `.github/workflows/`. Every third-party action is pinned to a commit SHA, and Dependabot keeps the pins, Go modules, npm packages and base images current.

| Workflow | Runs on | What it does |
|---|---|---|
| `ci.yml` | push to main, pull requests | golangci-lint and `go mod tidy` check; tests with the race detector against PostgreSQL 17 (non-superuser, so row-level security is exercised), with coverage; UI and site typecheck, build and `npm audit`; strict Helm lint and render; image build with a Trivy gate; optional SonarCloud quality gate. The single required check is **CI passed**. |
| `security.yml` | push, pull requests, weekly | CodeQL (Go, TypeScript, Actions; security-extended); gitleaks over the full history; Trivy over dependencies, secrets, the Dockerfile and the rendered Helm charts; Trivy on the image; govulncheck; dependency review on pull requests (blocks high-severity and copyleft licences); OpenSSF Scorecard. Findings appear under Security → Code scanning. |
| `pages.yml` | push to main (`site/**`) | Builds the marketing site and deploys it to GitHub Pages. |
| `release.yml` | tag `v*` | Verifies the tag, builds reproducible binaries for Linux and macOS (amd64, arm64) with checksums, an SPDX SBOM and SLSA provenance; builds a multi-arch image to GHCR, scans it, signs it with cosign (keyless) and attests provenance and SBOM; pushes both Helm charts to `oci://ghcr.io/<owner>/charts`. |

**SonarCloud** (optional): import the repository at sonarcloud.io and turn off its automatic analysis. Then add the repository secret `SONAR_TOKEN` and the variables `SONAR_ENABLED=true`, `SONAR_ORGANIZATION` and `SONAR_PROJECT_KEY`. For a self-hosted SonarQube, also set `SONAR_HOST_URL`.

Accepted scanner findings live in `.trivyignore`; each needs a stated reason. Intentional test fixtures that look like secrets are marked inline with `gitleaks:allow`.

## Configuration

Nothing is hard-coded: every setting has a default, can be set in a YAML file (`HOLDFAST_CONFIG`) and overridden by an environment variable, and any secret can be read from a file with the `_FILE` suffix (for Kubernetes or Docker secrets). Unknown keys are rejected, so a typo fails at start-up instead of being silently ignored.

```bash
holdfast-server config print      # effective configuration, secrets redacted
holdfast-server config env        # every environment variable and the key it sets
holdfast-server config validate
holdfast-runner config env
```

`deploy/config/holdfast.example.yaml` lists every server key with its default. For production set at least `HOLDFAST_DATABASE_URL`, `HOLDFAST_ENCRYPTION_KEY` (`openssl rand -base64 32`), `HOLDFAST_PUBLIC_URL` and `HOLDFAST_SECURE_COOKIES=true`.
