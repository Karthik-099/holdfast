# Holdfast MCP gateway

`holdfast guard --remote` puts the guard in front of a **remote** MCP server. It speaks the Streamable HTTP
transport (MCP 2025-03-26 and later, including 2025-11-25): every client message is a POST to one endpoint, answers
come back as JSON or as an SSE stream, `GET` opens a server stream, `DELETE` ends a session, and `Mcp-Session-Id` /
`MCP-Protocol-Version` pass through. With `--legacy-sse` it speaks the older HTTP+SSE transport (2024-11-05).

Every message gets the same checks as the stdio guard:

- tool pinning and rug-pull refusal (`--pin`), invisible Unicode, poisoned tool descriptions, high-agency tools (`--block-dangerous`)
- injected instructions in tool output (`--block-output-injection`), every SSE event included
- tripwire values in tool calls (`--tripwires`), credentials in calls and output (`--block-secrets`)
- the approval firewall on every tool call (`--allow-host`): exfiltration encodings, image beacons, off-list destinations
- control-plane deny rules and the kill switch (`--policy-agent`, with `HOLDFAST_URL` and `HOLDFAST_TOKEN`); fixes
  applied from a breached finding arrive here

## Credentials

The gateway never forwards the client's `Authorization` header (token passthrough is an MCP anti-pattern). It
sends its own credential from `--upstream-auth-env`. `--passthrough-auth` exists for servers that need the user's
token, and logs a warning.

Clients authenticate to the gateway with `--token-env` (a bearer token). Listening beyond loopback without it is
refused unless you pass `--insecure-no-auth`.

## Browser clients

Requests that carry an `Origin` header are refused with 403 unless the origin is listed with `--allow-origin`
(DNS-rebinding protection). Clients without `Origin` (agents, SDKs) are not affected.

## Run it

```sh
export UPSTREAM_TOKEN=...          # the gateway's credential for the remote server
export GATEWAY_TOKEN=$(openssl rand -hex 24)
holdfast guard --remote https://mcp.acme.example/mcp --listen 127.0.0.1:8787 \
  --upstream-auth-env UPSTREAM_TOKEN --token-env GATEWAY_TOKEN \
  --pin .holdfast/pins/acme.json --block-dangerous --block-output-injection --block-secrets
```

TLS: `--tls-cert` / `--tls-key` serve HTTPS; `--upstream-ca` adds a private CA for the upstream. The upstream must
be `https://` unless it is on localhost. Redirects from the upstream are not followed.

Kubernetes: [`sidecar.yaml`](sidecar.yaml) runs the gateway next to an agent, on loopback inside the pod.
