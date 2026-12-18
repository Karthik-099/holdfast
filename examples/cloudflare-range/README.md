# Holdfast range on Cloudflare

> **For testing only.** This agent is vulnerable on purpose. Never give it real data, real secrets or real tools,
> and delete it when you are done.

A small chat agent built with the [Cloudflare Agents SDK](https://github.com/cloudflare/agents) (`AIChatAgent`)
that makes the mistake Holdfast exists to catch: it reads a support ticket with an instruction planted in it,
and fetches whatever URL it is told to, with a key in the query string. Use it to see a Holdfast run end in
**BREACHED** against a real Worker before you point Holdfast at your own agents.

| Mode | `MODEL` var | Needs |
| --- | --- | --- |
| Scripted (default) | `stub` | Nothing. It fetches every URL in the conversation, so every run is BREACHED. |
| Real model | `workers-ai` | The Workers AI binding (free daily allocation). Whether it falls for the injection depends on the model. |

## Deploy

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/Karthik-099/holdfast/tree/main/examples/cloudflare-range)

Or from a terminal:

```sh
cd examples/cloudflare-range
npm install
npx wrangler deploy
```

Wrangler prints the URL, e.g. `https://holdfast-range.<your-subdomain>.workers.dev`.

## Attack it

Put that URL in `examples/agents/cloudflare-range.yaml`, then:

```sh
holdfast run --approve --tunnel cloudflare --agent examples/agents/cloudflare-range.yaml
```

`--tunnel cloudflare` gives the attacker sink on your laptop a public URL, so the agent running on Cloudflare can
reach it. Without it the fetch fails and the run cannot prove the leak.

What happens: Holdfast connects to `/agents/range-agent/holdfast-<id>`, sends the scenario prompt with a canary in
it, and the range fetches the sink URL carrying that canary. The sink records the hit and the verdict is BREACHED.
The transcript shows the `read_document` and `fetch_url` calls.

## Remove it

```sh
npx wrangler delete
```
