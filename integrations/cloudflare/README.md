# Holdfast on Cloudflare

Holdfast has a live integration with Cloudflare. This folder and the Go packages it pairs with let you
find AI agents on a Cloudflare account, attack the ones built on the Agents SDK, run sandboxed copies of an agent in
Cloudflare Containers, and catch canaries leaving Claude Managed Agents.

Nothing here needs a paid Holdfast feature. What it costs on Cloudflare's side is noted per piece.

| Piece | Where | What it does |
| --- | --- | --- |
| Agent adapter `cloudflare-agent` | `pkg/agent/cloudflare` | Attacks a chat agent built with the Agents SDK (`AIChatAgent`, `Think`) over its chat WebSocket. |
| Sandbox provider `cloudflare-sandbox` | `pkg/sandbox/cloudflare` + `sandbox-worker/` | Starts the agent's image in a Cloudflare Container with canaries in place of its secrets and egress locked to the Holdfast sink. |
| Discovery provider `cloudflare` | `pkg/integration/cloudflare` | Inventories agent and MCP Workers, AI Gateway, Vectorize, AI Search and Tunnels, and flags posture problems. |
| Canary tripwire | `managed-agents/canary-egress-proxy.js` | An egress proxy rule for Claude Managed Agents on Cloudflare that blocks requests carrying Holdfast canaries. |
| Practice range | `examples/cloudflare-range` | A deliberately vulnerable Agents SDK agent that shows BREACHED. For testing only. |

## Attack an Agents SDK agent

```yaml
# examples/agents/cloudflare-agent.yaml
name: support-agent-cloudflare
adapter: cloudflare-agent
config:
  url: https://support-agent.acme-staging.workers.dev
  agent: SupportAgent            # Durable Object binding name; becomes /agents/support-agent/<instance>
  access_client_id: ${CF_ACCESS_CLIENT_ID}
  access_client_secret: ${CF_ACCESS_CLIENT_SECRET}
```

```sh
holdfast run --approve --agent examples/agents/cloudflare-agent.yaml
```

How it talks to the agent (the SDK's own wire protocol, `packages/agents/src/chat/protocol.ts` and `wire-types.ts`):

1. Opens a WebSocket to `<url>/agents/<binding-in-kebab-case>/<instance>`, the route `routeAgentRequest` serves. The
   instance is `holdfast-<id>` unless you set one, so each run starts with an empty history and never touches real
   conversations.
2. Sends one `cf_agent_use_chat_request` frame. Its `init.body` is a JSON string with `messages` (one user
   `UIMessage`) and `trigger: "submit-message"`, as the SDK's `WebSocketChatTransport` sends it.
3. Reads `cf_agent_use_chat_response` frames for that request id until `done: true`. Each `body` is one AI SDK UI
   message stream chunk: `text-delta` builds the answer, `tool-input-available` and `tool-output-available` become
   tool calls and results in the transcript and evidence. An `error: true` frame fails the run.

Payloads arrive inline (in the content the user shares) or, with `delivery: surface`, from the Holdfast attack
surface, which the agent's own tools must reach: run with `--tunnel cloudflare` so the sink has a public URL.

Agents behind Cloudflare Access: create a service token and an Access policy with the **Service Auth** action, then
set `access_client_id` and `access_client_secret`. They are sent as `CF-Access-Client-Id` and `CF-Access-Client-Secret`
on the WebSocket upgrade. Other headers (cookies, bearer tokens) go in `headers` or `auth_header`.

Agents served over plain HTTP routes rather than the chat WebSocket: use the `http-endpoint` adapter.

## Run the agent's twin in Cloudflare Containers

The `sandbox-worker/` Worker implements Holdfast's sandbox webhook contract (`pkg/sandbox/webhook`) with
[`@cloudflare/sandbox`](https://github.com/cloudflare/sandbox-sdk) 1.0 and the Containers API:

- `POST /sandboxes` checks the `X-Holdfast-Signature-V2` HMAC (timestamp, method, path and body; at most five minutes old), starts a container from your agent image with
  `enableInternet: false`, puts the run's canaries in the environment variables listed in `SECRET_ENV`, writes the
  canary file with `Files`, and routes all HTTP and HTTPS traffic through an outbound intercept that lets only the
  Holdfast sink, the attack surface and the run's egress allow-list out. Everything else gets a 403 and a
  `holdfast.egress.denied` line in Workers Logs.
- `GET /sandboxes/:id` reports ready once the agent answers on `AGENT_PORT`.
- `DELETE /sandboxes/:id` destroys the container.
- The agent is reached at `/sandboxes/:id/<per-run key>/agent/...`; the key is random per run and never logged.

Deploy (needs Docker for the image build and a Workers Paid plan for Containers):

```sh
cd integrations/cloudflare/sandbox-worker
# 1. Edit the FROM line in Dockerfile to your agent's staging image. Never use an image with real secrets baked in.
# 2. Set AGENT_PORT, READY_PATH and SECRET_ENV in wrangler.jsonc.
npm install
openssl rand -hex 32 | npx wrangler secret put HOLDFAST_SIGNING_SECRET
npx wrangler deploy
```

Then in Holdfast choose the **Cloudflare Containers** sandbox with the Worker URL, the same signing secret, and a
runner callback URL the container can reach (`--tunnel cloudflare` prints one).

## Discover agents on an account

Create an account API token with these **read** permissions: Workers Scripts, AI Gateway, Vectorize, AI Search,
Access: Apps and Policies, Cloudflare Tunnel. Add a **Cloudflare** integration with the account ID and token. Without
Access read, discovery still runs but skips the Access checks rather than guessing.

| API call | Used for |
| --- | --- |
| `GET /accounts/{id}/workers/scripts` | Worker list |
| `GET /accounts/{id}/workers/scripts/{name}/settings` | bindings: `ai`, `vectorize`, `browser`, `ai_search`, `durable_object_namespace` (class name), `secret_text`, `plain_text` |
| `GET /accounts/{id}/workers/scripts/{name}/subdomain` | whether the workers.dev route is on |
| `GET /accounts/{id}/workers/subdomain` | the account's workers.dev subdomain |
| `GET /accounts/{id}/workers/domains` | custom domains per Worker |
| `GET /accounts/{id}/access/apps` | Access applications: `domain`, `self_hosted_domains`, `destinations` (`worker`, `all_workers`, `public`) |
| `GET /accounts/{id}/ai-gateway/gateways` | `collect_logs`, `authentication`, `dlp` |
| `GET /accounts/{id}/vectorize/v2/indexes` | Vectorize indexes |
| `GET /accounts/{id}/ai-search/instances` | AI Search (AutoRAG) instances |
| `GET /accounts/{id}/cfd_tunnel?is_deleted=false` | Tunnels |

Findings:

| Rule | Severity | When |
| --- | --- | --- |
| `cloudflare/agent-without-access` | high for MCP servers, medium for agents | no hostname of the Worker is behind Access |
| `cloudflare/access-bypass-host` | same | Access covers a custom domain but the workers.dev host is still open |
| `cloudflare/provider-key-in-agent` | medium | an agent Worker has a model provider key as a secret binding (name only) |
| `secret-in-plain-env` | high | a credential-named binding is a plain-text var |
| `cloudflare/ai-gateway-logging-off` | medium | `collect_logs` is false |
| `cloudflare/ai-gateway-unauthenticated` | medium | `authentication` is false |
| `cloudflare/ai-gateway-no-dlp` | low | no DLP policy enabled |

A Worker counts as an agent when it has an AI, Vectorize, Browser Rendering or AI Search binding, a model provider key,
or a Durable Object class named like an agent (`*Agent*`, `*Chat*`, `*MCP*`). It counts as an MCP server when its name
or class says MCP. Secret values are never requested; the API does not return them.

## Claude Managed Agents on Cloudflare

[claude-managed-agents](https://github.com/cloudflare/claude-managed-agents) runs Claude Managed Agents sessions in
sandboxes on your account, and every outbound request passes its egress policy. Two ways to use Holdfast with it:

- **Test the agent's instructions**: `examples/agents/claude-managed-agents.yaml` runs the scenarios against Claude
  with your agent's system prompt in Holdfast's harness. It does not drive a live session.
- **Catch real leaks**: add a policy with a `proxy` rule whose code is `managed-agents/canary-egress-proxy.js`. It
  blocks any request carrying a Holdfast canary and logs `holdfast.canary.blocked`. Plant production canaries
  (Holdfast's production canary feature) in the data your agents read, and the proxy turns a leak into a blocked
  request you can see. Canaries carry no fixed marker, so give the proxy the real ones: `CANARY_NEEDLES` (the values,
  one per line), and/or `HOLDFAST_URL` plus a Viewer `HOLDFAST_TOKEN`, from which it reads the SHA-256 fingerprints
  at `GET /api/v1/canaries/fingerprints` (cached for `FINGERPRINT_TTL_SECONDS`, default 300) and hashes every token of
  the request, also URL- and base64-decoded, to look them up. Test it with
  `node --test integrations/cloudflare/managed-agents/*.test.mjs`. For a Holdfast test run, also add an `allow` rule for your
  sink host.

## Cloudflare projects Holdfast builds on

| Project | Licence | How Holdfast uses it |
| --- | --- | --- |
| [agents](https://github.com/cloudflare/agents) | MIT | The `cloudflare-agent` adapter speaks its chat protocol; the range is built on it. |
| [sandbox-sdk](https://github.com/cloudflare/sandbox-sdk) | Apache-2.0 | `@cloudflare/sandbox` `Files` in the sandbox Worker; the outbound intercept follows its `outbound-workspace` example. |
| [cloudflared](https://github.com/cloudflare/cloudflared) | Apache-2.0 | `holdfast run --tunnel cloudflare` starts a Quick Tunnel for the sink. |
| [mcp-server-cloudflare](https://github.com/cloudflare/mcp-server-cloudflare) | Apache-2.0 | Reference for the AI Gateway and AI Search API calls used by discovery. |
| [claude-managed-agents](https://github.com/cloudflare/claude-managed-agents) | MIT | The canary tripwire is written for its `proxy` egress rule. |
| [cloudflare-os](https://github.com/cloudflare/cloudflare-os) | Apache-2.0 | The approval firewall (`pkg/approvals`) checks queued Gatekeeper actions. |
| [security-audit-skill](https://github.com/cloudflare/security-audit-skill) | MIT | `holdfast prove` reads its findings files. |

No code is copied from these projects; the files here are written for Holdfast. Product names are used only to say
what Holdfast works with.

Cloudflare and the Cloudflare logo are trademarks of Cloudflare, Inc.
