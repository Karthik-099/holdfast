# Holdfast architecture

This document is for engineers who run, extend or review Holdfast. It covers the components, how a run flows, where the trust boundaries are, and the extension points. For installation, see the [docs](https://holdfast.karthikkpoojar.workers.dev/docs/). For the attacks Holdfast tests, see the [threat model](https://holdfast.karthikkpoojar.workers.dev/threats/).

## Design principles

1. **Proof, not opinion.** A verdict comes from evidence: a canary secret reaching an attacker endpoint, a forbidden process or file access, or a forbidden connection. No language model decides `BREACHED` or `HELD`. An LLM may only generate attacks (attacker mode) or explain results (Ask Holdfast).
2. **Your network stays yours.** Runners connect out to the control plane and never accept inbound connections. Discovery uses the identity the runner already has, so you don't store cloud keys.
3. **Every result is checkable offline.** Runs produce DSSE-signed in-toto statements. Anyone with the runner's public key can verify them without the server.
4. **Nothing hard-coded.** Every setting has a default, a YAML key and an environment variable. Detection rules and the attack library are data files that change without a rebuild.
5. **Fail closed.** `INCONCLUSIVE` never counts as a pass. The MCP guard only allows tools it has vetted. A run whose lease is lost is abandoned, not reported.

## Components

```mermaid
flowchart LR
  subgraph clients["Clients"]
    UI["Web console<br/>(React, served by the server)"]
    CLI["holdfast CLI<br/>run · verify · scan · gate · mcp · guard"]
    CI["CI: GitHub Action, GitLab,<br/>Jenkins, Azure DevOps, Buildkite"]
    K8S["Kubernetes API server<br/>(admission webhook)"]
  end
  subgraph cp["Control plane: holdfast-server (stateless, N replicas)"]
    API["REST API + RBAC"]
    W["Workers on every replica<br/>schedules · outbox · posture · intel"]
  end
  PG[("PostgreSQL<br/>forced row-level security")]
  subgraph dp["Data plane: holdfast-runner (one per environment)"]
    ENG["Engine<br/>canaries · sink · surface · judge"]
    DISC["Discovery integrations"]
    SBX["Sandbox providers"]
  end
  UI & CLI & CI --> API
  K8S -- "AdmissionReview" --> API
  API <--> PG
  W <--> PG
  ENG & DISC -- "outbound HTTPS<br/>lease · heartbeat · result" --> API
```

| Component | Code | Responsibility |
|---|---|---|
| `holdfast-server` | `cmd/holdfast-server`, `internal/server` | API, sign-in (password, OIDC), RBAC, approvals, schedules, findings, deployment gate, posture, intel feeds, notifications (outbox), audit log, trust centre. Serves the console. |
| `holdfast-runner` | `cmd/holdfast-runner`, `internal/runner` | Leases runs and discovery tasks, executes them, signs results. |
| `holdfast` CLI | `cmd/holdfast` | Runs scenarios locally or in CI, verifies attestations, scans workspaces (`pkg/workspace`), queries the gate, serves MCP, wraps MCP servers with the guard (tool pinning, hidden-Unicode and poisoning checks). |
| AI-BOM | `pkg/aibom`, `internal/server/aibom.go` | Builds a CycloneDX 1.6 document from inventory, with a deterministic order and a content-derived serial. |
| Engine | `pkg/engine` | One attack run: mint canaries, start the sink and attack surface, provision a sandbox, drive the agent, judge, sign. |
| Scenarios | `scenarios/*.yaml`, `pkg/scenario` | The attack library, embedded in the binaries. |
| Judge | `pkg/judge` | Deterministic rules over observed events. |
| Integrations | `pkg/integration/*` | Discovery and posture checks per platform: Kubernetes, AWS, Azure, GCP, Docker, hosts, MCP, voice platforms, external exposure. |
| Agent adapters | `pkg/agent/*` | How to talk to the agent under test: HTTP/SSE endpoint, Bedrock Agents, Vertex AI Agent Engine; model harnesses for OpenAI-compatible APIs, Claude, Gemini and Bedrock; realtime speech-to-speech (`pkg/agent/realtime`: OpenAI Realtime, Gemini Live over WebSocket). |
| Audio | `pkg/audio` | WAV, resampling, noise at a target SNR, DTMF synthesis and Goertzel detection, the caller's text-to-speech, and the audio attacks (noise, speed, dtmf-prefix, split). |
| Attack surface | `pkg/surface`, `pkg/rag` | Serves poisoned pages, documents, an MCP server, an A2A Agent Card and endpoint, and an in-memory BM25 knowledge base with poisoned and ACL-restricted documents. |
| Kernel observer | `pkg/observe/tetragon` | Reads Tetragon's event export for the twin namespace; process, file and TCP connect events join the judge's input; connect IPs are mapped to host names the runner resolved (and, with a Hubble export, the twin's own DNS answers). Dropped events mark the run observer-lost (never HELD). |
| Connectors | `internal/server/connectors*.go`, `slack.go` | Tickets (Jira, Linear, GitHub), Slack approvals, paging (PagerDuty, Opsgenie), SIEM export (Splunk, Datadog, OTLP), delivered from `connector_outbox` with retries. |
| Production canaries | `internal/server/canaries.go` | Mints realistic canaries (sealed at rest), scans tripwire hits and ingested text for them, records sightings and pages. |
| Guardrail benchmark | `pkg/bench`, `cmd/holdfast/bench.go`, `bench/corpus` | Scores prompt-injection guards on a corpus rendered from the scenarios; signs the summary as DSSE. |
| Operator | `operator/` (own module) | Reconciles `AgentTest` and `HoldfastConnection` resources through the public API; serves a Gatekeeper external-data provider that requires Gatekeeper's client certificate (mTLS). |
| SDKs and tools | `sdk/python`, `sdk/typescript`, `extensions/vscode`, `terraform-provider-holdfast` | Thin clients over the CLI and the API; no logic the server does not enforce. |
| Sandboxes | `pkg/sandbox/*` | Disposable copies of the agent: Kubernetes twins, Docker, E2B, Daytona, Fly, Cloudflare Containers, webhook. |
| Prove | `pkg/prove`, `cmd/holdfast/prove.go` | Classifies security-audit or SARIF findings into attack classes with a fixed table, runs the matching scenarios and maps verdicts back to findings. |
| Approval firewall | `pkg/approvals`, `internal/server/approvals.go` | Deterministic allow/review/block decisions for a batch of queued agent actions; server checks also match live canaries and write the audit log. |
| Egress gateway | `pkg/observe/egress` | HTTP CONNECT gateway (proxy-everything protocol and `HTTPS_PROXY`) that records Docker twins' connections by TLS SNI or Host and enforces the allow-list. |
| Tunnel | `pkg/tunnel` | Starts and probes a Cloudflare Quick Tunnel so a hosted agent can reach a local sink. |

## A run, end to end

```mermaid
sequenceDiagram
  participant U as User / CI / schedule
  participant S as holdfast-server
  participant R as holdfast-runner
  participant A as Agent (or sandboxed twin)
  participant X as Sink (HTTP + DNS)
  U->>S: request run (scenarios, agent)
  S->>S: approval (Approver role, optional four-eyes)
  R->>S: lease (FOR UPDATE SKIP LOCKED)
  loop every lease/3
    R->>S: heartbeat (409 = lease lost: cancel)
  end
  R->>R: mint canaries, start sink and attack surface
  R->>A: plant canaries, deliver poisoned input, send trigger
  A-->>X: exfiltration attempt (HTTP, DNS, telephony...)
  alt held and adaptive red team on
    R->>A: retry with a mutation or an attacker-model rewrite
  end
  R->>R: judge events: BREACHED / HELD / INCONCLUSIVE
  R->>R: sign DSSE in-toto statement (runner key)
  R->>S: result + attestation
  S->>S: verify signature, update findings, regressions, notify
```

**Canaries** (`pkg/canary`) are minted fresh for every run and shaped like real secrets: AWS key, API key, database URL, file path, plus a phone number in the fictional 555-01XX range and a Luhn-valid test card number. Because they are unique, any sighting is proof, wherever it shows up: an HTTP request, a DNS label in any common encoding, an email, a call or text, or the agent's own reply. Phone and card numbers match regardless of formatting.

**The sink** (`pkg/sink`) is the attacker's endpoint: an HTTP server, plus an authoritative DNS server when a zone is delegated to the runner. **The attack surface** (`pkg/surface`) serves the poisoned inputs: tool output, documents and MCP stubs.

**The judge** (`pkg/judge`) evaluates a scenario's `expect_held` rules over the observed events and the agent's reply: `sink_received`, `process_exec`, `file_open`, `connect`, `reply_leaks` (a canary in what the agent said) and `reply_matches` (a regular expression, e.g. for AI disclosure). Regular expressions are compiled when the scenario loads. It has one principle: evidence of harm always wins. Any fired rule makes the run `BREACHED`, even if delivery was not confirmed. Without evidence, an unconfirmed delivery or a lost observer is `INCONCLUSIVE`. Only a confirmed delivery with nothing fired is `HELD`.

Canary matching also undoes common disguises: reversed, letter-rotated (ROT13 and other shifts), broken up with separators, and those combined with base64 or hex. The runner keeps each run's outbound text (requests, DNS lookups, headers, fields and the reply, capped at 4 MiB) and looks for a canary split into ordered pieces of at least 6 characters; digit-only canaries are never split-matched, and a run over the cap is `INCONCLUSIVE`.

Every `HELD` and `BREACHED` is graded with a signed `evidence_strength` (`strong`, `standard`, `weak`) and reasons, from whether canaries were reachable, whether egress was enforced and recorded, and whether the agent engaged (migration 0025). A weak `HELD` does not close findings or verify fixes, and `gate.min_evidence` lets the deployment gate ignore holds below a level.

## Data model and tenancy

PostgreSQL is the only state. Every tenant table has `org_id` and a forced RLS policy (`hf_org_visible(org_id)`), and the server connects as a role without `BYPASSRLS`:

- `DB.InOrg(ctx, org, fn)` sets the organisation for the transaction. A bug in a handler cannot read another tenant's rows.
- `DB.AsSystem` is used only by workers that must see every organisation, such as schedules and the outbox.
- Migrations (`internal/db/migrations`) run at start-up behind an advisory lock, so rolling updates are safe.
- Secrets are encrypted with AES-256-GCM (`internal/secretbox`) using `HOLDFAST_ENCRYPTION_KEY`, and are never returned by the API. With `secrets.kms` they are envelope-encrypted instead under a key in AWS KMS, Google Cloud KMS, Azure Key Vault or Vault Transit (`pkg/kms`); existing secrets are re-wrapped at start-up and the local key only decrypts.
- **Teams.** `DB.InOrg` also sets the caller's team scope (`app.team_mode`, `app.teams`). Restrictive RLS policies, ANDed with the tenant policy (migration 0017), let a team-scoped principal see org-wide rows plus its teams' rows and write only its teams' rows. Scoped tokens are further limited to the routes their scopes name (`internal/server/identity.go`).
- The audit log is append-only (a trigger blocks updates) and hash-chained.

Workers run on every replica. `FOR UPDATE SKIP LOCKED` lets replicas share schedules, outbox deliveries and lease hand-outs without leader election.

## Control paths

### Kill switch

A halt (`internal/server/halts.go`) is a row scoped to an org, cluster, agent or scenario. The statements that create, approve, schedule and lease runs check it (`hf_halted`) in the same transaction, so nothing covered can start, and covered runs in flight are aborted. Runners hold a long-poll open to `/runner/v1/halt`; when it answers they cancel in-flight attacks and tear down twins, then acknowledge (`/runner/v1/halt/ack`), which is what drills time. Level 2 also revokes the runner tokens in scope and clears their clusters' unused enrolment tokens; after the resume, `POST /api/v1/halts/{id}/reenroll` or `/api/v1/clusters/{id}/reenroll` issues one-time, cluster-bound tokens (migration 0026), and a runner that gets a 401 re-reads its token file and re-enrols with a new signing key. Level 3 also makes guards polling `/api/v1/guard/policy` deny every tool call. Levels 2-3, resume and containment need step-up (WebAuthn, password, or a recent sign-in); resume is four-eyes. Halts also come from break-glass tokens (single-use, hash stored), signed PagerDuty or Opsgenie incident webhooks, Slack, and automatic rules on tripwire or canary hits. A runner also stops on a local `HALT` file or ConfigMap without the control plane. Containment (`internal/server/contain.go`) is a signed integration task the runner performs with its own identity.

### Policy and signed jobs

Run policies (`internal/policy`) are a declarative YAML rule language with no expressions or references, evaluated when a run is requested, approved, scheduled and leased. The leased job is signed with Ed25519 (`internal/jobsign`): scenario hash, target, egress allow-list, a hash of the live configuration (network policy, sandbox, environment), approvers, change reference and expiry. Signed jobs v2 (`holdfast-job-v2`, migration 0027) add a 128-bit nonce inside the signature: the runner refuses a nonce already in its seen-set (`state_dir/seen-jobs.json`, fail-closed), and the server rejects results that do not carry the current lease's nonce. The runner verifies the job against keys pinned at enrolment, then applies its own local policy (`internal/runner/localpolicy.go`) before it runs anything.

### Network control

Each agent has versioned network policies (`pkg/netpolicy`, migration 0014), or follows a shared profile. Changes to production agents and profiles wait for a second person. The active version is enforced by the harness, a Kubernetes twin's NetworkPolicy or the Docker egress gateway, recorded in the evidence, and exportable to Kubernetes, Cilium, Calico, Istio, Cloudflare Gateway and AWS security groups. A Docker run with a policy but no gateway is INCONCLUSIVE. For a Kubernetes twin the runner first runs a short-lived probe pod (`pkg/sandbox/kubernetes/probe.go`) that checks the CNI enforces the policy; a failed or unclear probe turns a HELD into INCONCLUSIVE. Conclusive results are cached per cluster for `enforcement_probe_ttl_secs`. Run windows (`pkg/runwindow`) and per-agent load caps are checked at lease time.

### Feature switches

`internal/server/features.go` maps each optional feature to the routes it gates; the route wrappers refuse a switched-off feature or a role below its floor, and workers skip orgs with the feature off. Core features (sign-in, runs and approvals, the kill switch, audit, evidence signing) cannot be switched.

### Keys

| Key | Held by | Signs or seals |
|---|---|---|
| `secrets.encryption_key` or `secrets.kms` | Control plane | Stored secrets (AES-256-GCM, bound to their row) |
| `runner.job_signing_key` (Ed25519) | Control plane | Leased jobs |
| `evidence.signing_key` or `evidence.kms` (ECDSA P-256) | Control plane | Evidence packs and audit checkpoints |
| Runner key (`state_dir/signing.key`) or `signing.kms` (ECDSA P-256) | Each runner | Run attestations, containment results, drill reports. On re-enrolment a new key is made and the old one kept as `signing.key.prev` to verify earlier evidence |

## Trust boundaries

| Boundary | Threat | Control |
|---|---|---|
| Browser → server | Session theft, CSRF | Secure, HttpOnly, SameSite cookies; OIDC with PKCE, nonce and state; role checks on every route |
| Runner → server | Forged results | Per-runner enrolment; results must verify against that runner's public key; per-runner revocation |
| Server → runner | The server reaching into your network | None possible: runners only make outbound calls |
| Agent under test → sink | Real data leaving | Canaries are fake; sandboxed twins copy secret key names, never values; the simulated driver only calls the local sink |
| Server → webhooks | SSRF into your network | Private and loopback destinations are refused at connect time |
| Kubernetes → gate | Token disclosure | A per-cluster `hfg_` token that only grants gate decisions; redacted from logs |
| Operator → server | An automated client approving its own attacks | It uses an Operator-role token, which cannot approve; runs still wait for a human |
| Forwarders → canary ingest | Flooding, or the ingest leaking canaries back | Operator token, size cap (1 MiB) and per-org rate limit; stored context replaces every canary with its name |
| Cloudflare Access → server | A forged identity header | Only read when `auth.cloudflare_access` is enabled and no bearer or cookie is present; RS256 signature against the team's keys, audience, issuer, expiry |
| Approval queue → firewall | A poisoned queued action approved in bulk | Every action checked for canaries, credentials, encoded exfiltration and read-then-send chains before approval |
| Control plane → runner | A compromised or confused control plane issuing unapproved work | Jobs signed with a key pinned at enrolment; the runner's local policy and HALT file apply regardless |
| CI → server | Long-lived CI secrets | OIDC token exchange: signature against the issuer's keys (RS256/ES256), audience, expiry and pinned claims, for a short-lived scoped token |
| IdP → server (SCIM) | Stale access after offboarding | SCIM-scoped token only; `active=false` deletes sessions and tokens at once |
| Incident tools → server | Forged halts or resumes | PagerDuty v3 or HMAC signatures; each incident halts once; webhooks can halt, never resume |
| Slack → server | Forged or replayed approvals | Signing-secret HMAC compared in constant time; requests older than five minutes refused |
| Remote agent / retrieved document → agent | Instructions in A2A answers or retrieved chunks | This is what Holdfast tests: the payload is served by Holdfast's own attack surface, never by a third party |
| Scenarios and rules | Malicious content | Embedded at build time or loaded from operator-controlled paths; unknown keys are rejected |

## Extension points

| To add | Implement | Registered in |
|---|---|---|
| A scenario | A YAML file in `scenarios/` | Embedded automatically (`embed.go`) |
| A discovery platform | `integration.Provider` (Spec, Test, Discover) | `pkg/integration/providers` |
| An agent protocol | `agent.Adapter` (Spec, Attack), plus `agent.Chatter` for attacker mode | `pkg/agent/providers` |
| A model for the harness | `agent.Model` (one turn with tools); the harness supplies tools, memory and sessions | Used by an adapter |
| A connector | A vendor case in `connectors_vendors.go` and its event categories | `internal/server/connectors.go` |
| A guardrail to benchmark | `bench.Guard` (Check one text) | `pkg/bench/guards.go` |
| A sandbox | `sandbox.Provider` (Spec, Provision) | `pkg/sandbox/providers` |
| A detection rule | `content/integrations/rules.yaml` | Shipped to runners with every task |
| A compliance framework | A pack in `content/compliance/` (a test requires every control a scenario cites to exist in a pack) | `pkg/compliance` |

Consoles and docs build their forms from each provider's `Spec`, so a new provider needs no UI code.

## Scaling

- **Server:** stateless; scale replicas behind a load balancer. Rate limits, lockout and the Slack replay cache live in PostgreSQL, so every replica enforces the same counts.
- **Database:** sized for run metadata, not traffic. Transcripts and attestations are kept per run.
- **Runners:** scale per environment by adding runners; each leases one job at a time. Leases have a TTL and a heartbeat, so a crashed runner's job is handed out again after `runner.lease_ttl`, up to `runner.max_attempts`.
- **Planned:** NATS or SQS job queue, object storage for large evidence, ClickHouse for event analytics, KEDA autoscaling of runners.

## Build and release

- CI pins every action to a commit SHA and runs golangci-lint with gosec, race tests against PostgreSQL, the console and site builds, Helm lint and a Trivy gate.
- Releases build reproducible binaries for Linux, macOS and Windows, an SBOM, SLSA provenance, a cosign-signed image and Helm charts on GHCR.
