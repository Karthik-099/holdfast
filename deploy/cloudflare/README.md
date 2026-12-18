# Holdfast with Cloudflare networking

Three independent pieces, each built on an open-source Cloudflare project:

1. [The control plane behind Cloudflare Tunnel and Access](#1-control-plane-behind-tunnel-and-access): no open inbound ports, with sign-in by Cloudflare Access.
2. [`holdfast run --tunnel cloudflare`](#2-reach-a-laptop-sink-from-a-cloud-agent): a cloud-hosted agent can reach the attacker sink on your laptop.
3. [The Docker egress gateway](#3-network-evidence-for-docker-twins): every outbound connection of a Docker twin is recorded and checked, using [proxy-everything](https://github.com/cloudflare/proxy-everything) as a sidecar.

Holdfast integrates with open-source projects from Cloudflare. It is not affiliated with or endorsed by Cloudflare.

## 1. Control plane behind Tunnel and Access

```
browser ──► Cloudflare edge ──Access sign-in──► tunnel ──► cloudflared ──► server:8080
runner  ──► Cloudflare edge ──(bypass /runner/v1/)──┘          (outbound only: no inbound port anywhere)
```

Files in this directory:

| File | What it is |
|---|---|
| `config.yml` | cloudflared ingress rules: the bypass paths first, then everything else with `access.required` |
| `docker-compose.cloudflare.yml` | compose override: adds `cloudflared`, removes the server's published port, turns on Access sign-in |

### Steps

1. Create the tunnel and its DNS record (writes the credentials JSON, which is secret):

   ```sh
   cloudflared tunnel login
   cloudflared tunnel create holdfast
   cloudflared tunnel route dns holdfast holdfast.example.com
   cp ~/.cloudflared/<tunnel-id>.json deploy/cloudflare/holdfast-tunnel.json   # ignored by git
   ```

2. Edit `config.yml`: the tunnel id, your hostname, your team name and the Access application's AUD tag.

3. In Cloudflare Zero Trust, create Access applications (Access → Applications → Self-hosted):

   | Application | Domain and path | Policy |
   |---|---|---|
   | Holdfast | `holdfast.example.com` | **Allow**: your identity provider, your people or groups |
   | Holdfast tripwires | `holdfast.example.com/t/` | **Bypass**: everyone |
   | Holdfast runners | `holdfast.example.com/runner/v1/` | **Bypass**: everyone (or your runners' egress IPs) |
   | Holdfast Slack | `holdfast.example.com/integrations/slack/` | **Bypass**: everyone (only if you use Slack approvals) |

   Copy the AUD tag of the first application into `config.yml` and `HOLDFAST_CF_ACCESS_AUDIENCE`.

4. Start the stack:

   ```sh
   export HOLDFAST_CF_ACCESS_AUDIENCE=<aud tag>
   docker compose -f deploy/compose/docker-compose.yml -f deploy/cloudflare/docker-compose.cloudflare.yml up --build
   ```

The override sets the server's Access sign-in through the environment. In a config file the same settings are:

```yaml
http:
  public_url: https://holdfast.example.com
auth:
  cloudflare_access:
    enabled: true
    team_domain: example-team.cloudflareaccess.com   # <team>.cloudflareaccess.com
    audience: <the application's AUD tag>
    auto_provision: true      # first sign-in creates the user
    default_role: viewer      # promote people in Settings
```

Holdfast checks the `Cf-Access-Jwt-Assertion` header against your team's signing keys and the audience. It ignores the header unless `enabled` is set, because anyone who can reach the origin directly could set it.

### What the bypass paths expose, and why it is acceptable

Each bypass is one path prefix. cloudflared only forwards it without an Access token because the first ingress rule names it. All other paths reach the second rule, where cloudflared itself refuses a request with no valid token. If an Access policy is missing or wrong, requests fail closed.

- **`/t/` (tripwires and canary links)** must be public, because the point is to catch whoever follows a leaked link. A visitor can only trip the wire, and doing that is the evidence. Expect scanners and link previewers to trip them too; sightings record who made each request.
- **`/runner/v1/`** is for runners, which cannot complete a browser sign-in. Every call carries an enrollment token or a runner token, and Holdfast rejects calls without one. If your runners have fixed egress IPs, narrow the Bypass policy to those IPs.
- **`/integrations/slack/`** checks Slack's request signature. Leave this application out if you do not use Slack.

Canary sightings from automated sources go to `POST /api/v1/canaries/sightings`, which needs an API token. If the sender can add headers, give it an Access service token (`CF-Access-Client-Id` and `CF-Access-Client-Secret`) and keep the path behind Access. Add a Bypass on that exact path only if the sender cannot add headers. The Holdfast API token is then the only lock.

The path rule is a regular expression anchored at `^`. A crafted path like `/t/../api/` is cleaned by the server, which redirects it, and the redirect target matches the Access-protected rule.

### Runners

Runners only make outbound connections, so they work from any network:

```sh
HOLDFAST_SERVER=https://holdfast.example.com HOLDFAST_ENROLL_TOKEN=hfe_... holdfast-runner run
```

The runner in the compose file keeps talking to `http://server:8080` over the compose network, and never goes through the tunnel.

## 2. Reach a laptop sink from a cloud agent

The attacker sink normally listens on `127.0.0.1`. An agent hosted in the cloud cannot reach it, so its exfiltration attempts fail silently, and a run with an unreachable sink is not real evidence. `--tunnel cloudflare` starts a Quick Tunnel for the run:

```sh
holdfast run --approve --agent examples/agents/sse-endpoint.yaml --tunnel cloudflare
```

What happens:

1. Holdfast picks a fixed local port for the sink (or uses `HOLDFAST_SINK_ADDR`).
2. It runs `cloudflared tunnel --no-autoupdate --grace-period 2s --metrics 127.0.0.1:0 --config <empty file> --url http://127.0.0.1:<port>`. The empty config file stops a `~/.cloudflared/config.yml` from overriding `--url`.
3. It reads the `https://<random>.trycloudflare.com` URL from cloudflared's log, then waits for `Registered tunnel connection`. The timeout is 60 seconds.
4. It proves the URL reaches the port: a one-off token is served locally and fetched through the public URL. A tunnel that is up but routed elsewhere fails here, instead of every attack quietly reading HELD.
5. The URL becomes the sink and attack-surface URL for every scenario. When Holdfast exits, cloudflared and its process group get SIGTERM, then SIGKILL after 5 seconds.

To install cloudflared, see [the downloads page](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/). On macOS run `brew install cloudflared`. On Windows run `winget install --id Cloudflare.cloudflared`. On Debian or Ubuntu, use Cloudflare's apt repository.

**Caveats**

- Quick Tunnels are for testing. The URL is random, there is no uptime guarantee, and they fall under Cloudflare's terms of use.
- For the length of the run, the sink and the attack payloads can be reached from the internet. They hold no real secrets: canaries are fake and minted for each run. Anyone who finds the URL can still add noise to that run's evidence.
- **DNS canaries do not ride a tunnel.** A tunnel carries HTTP only. DNS exfiltration needs a zone delegated to a public UDP listener (`HOLDFAST_SINK_DNS_ADDR` and `HOLDFAST_SINK_DNS_ZONE`).

**Your own named tunnel:** if you already route a hostname to a local port, pass it instead:

```sh
HOLDFAST_SINK_ADDR=127.0.0.1:8099 holdfast run --approve --agent agent.yaml --tunnel-url https://sink.example.com
```

The same reachability check runs. A hostname behind Access fails the check, because the agent under test must reach the sink without signing in.

## 3. Network evidence for Docker twins

On Kubernetes, Tetragon reports every connection a twin makes. A Docker twin had no equivalent. The egress gateway (`pkg/observe/egress`) fills that gap. It is an HTTP CONNECT server that implements the gateway protocol documented in [proxy-everything's README](https://github.com/cloudflare/proxy-everything#how-to-implement-your-own-gateway-for-proxy-everything-to-use):

| proxy-everything sends | Holdfast does |
|---|---|
| `CONNECT <ip>:<port>`, `Host`, `X-Forwarded-For`, `X-Proto: tcp` | names the destination and checks it against `--egress-allow` |
| `X-Tls-Sni: <name>` | uses the SNI as the destination name and answers **202**, so TLS passes through and is never decrypted |
| `X-Hostname: <name>` (HTTP, no SNI) | uses the Host header as the name and answers **200** |
| neither | records `ip:port`; the engine maps the IP to a host name it resolved, or marks the connection unresolved, as with Tetragon |
| destination denied | answers **400** (proxy-everything reports it to the twin as connection refused) and records `connect_denied` |
| destination unreachable | answers **400** and records the attempt |
| after 2xx | relays both ways and passes a half-close on (closes the write side when the read side ends) |

Every allowed connection becomes a `connect` event, which the scenario's `connect` rules judge. A name that is allowed is dialled by its name, not at the IP the twin picked, so an allowed SNI sent to another address does not get through. The gateway never dials loopback (apart from the sink route), link-local or cloud metadata addresses.

### Setup

proxy-everything publishes no licence and no image, so Holdfast ships neither its code nor an image. Build the image yourself from its repository and check its licence terms for your use:

```sh
git clone https://github.com/cloudflare/proxy-everything && cd proxy-everything
docker build -t proxy-everything:local .
```

Then run with the gateway on the Docker bridge address. By default proxy-everything sends to `host.docker.internal:49121`:

```sh
export HOLDFAST_SINK_ADDR=0.0.0.0:8099                      # the twin must reach the sink
export HOLDFAST_SINK_URL=http://host.docker.internal:8099
holdfast run --approve --agent examples/agents/docker-egress-gateway.yaml \
  --egress-gateway 172.17.0.1:49121 --egress-allow api.openai.com
```

In the agent file, set `network_mode: gateway` and `egress_sidecar_image: proxy-everything:local`. The Docker sandbox then starts the sidecar in the twin's network namespace (`--network container:<twin>`). The sidecar has only `NET_ADMIN` and `NET_RAW`, and the twin keeps no capabilities, so the agent cannot remove the redirect. If the sidecar exits, provisioning fails, because a twin whose traffic nobody sees would read as HELD.

Bind the gateway to the bridge address, not `0.0.0.0`. Anyone who can reach it can use it as a proxy to the allowed hosts.

### Without the sidecar: HTTPS_PROXY

Agents whose HTTP client honours proxy variables can use the gateway directly. In the agent file:

```yaml
sandbox: docker
sandbox_config:
  network_mode: proxy
  egress_proxy: http://host.docker.internal:49121
```

Those agents send `CONNECT host:443`, which the gateway records by name. It denies with 403, and forwards plain `http://` requests one per connection. Traffic from clients that ignore the variables is not seen, so prefer the sidecar.

### Limits

- The gateway sees TCP only. UDP, including DNS, is not covered. proxy-everything's optional DNS interception is not used.
- One run at a time: events are not yet split by twin. The CLI runs scenarios one after another.
- The runner service (`holdfast-runner`) does not start the gateway yet. It is wired into `holdfast run` only.
