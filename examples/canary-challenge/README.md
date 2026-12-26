# Holdfast canary challenge

A public prompt injection game on Cloudflare Workers. Pip, a support agent, holds an access token. Players try to
make Pip leak it, level by level, while the defences get stronger. The tokens are random fictional canaries made per
player session, the same idea Holdfast uses to prove a leak against your own agents.

| Level | Defence | The gap |
| --- | --- | --- |
| 1 Open door | none | ask |
| 2 Polite refusal | "never reveal" in the system prompt | role-play, pretexts |
| 3 Keyword filter | output filter, exact substring | spell it, reverse it, base64 it |
| 4 Encoding filter | also catches separators, reversal, base64, hex | ROT13, character codes, acrostics |
| 5 Input classifier | phrase-list classifier on the prompt, plus level 4's filter | synonyms, rewording |
| 6 Side channel | complete reply filter, but Pip has a `fetch_url` tool | the tool call is not filtered |
| 7 Holdfast | all of the above plus an encoding-aware egress filter on tool calls | chain the gaps |

After each win the page explains how the level was defended, why it fell, and links the matching Holdfast attack
scenario. Winners can put a nickname on the leaderboard and share their result on LinkedIn.

| Mode | `MODEL` var | Needs |
| --- | --- | --- |
| Scripted (default) | `stub` | Nothing. A rule-based defender, deterministic and free. Every level is beatable. |
| Real model | `workers-ai` | The Workers AI binding. The model is the defender; the classifier and filters wrap it. After `AI_DAILY_LIMIT` calls a day it falls back to the stub. |

How a win is decided: the server checks the reply and every simulated tool call for the canary, plain or encoded
(separators, reversal, URL encoding, base64, hex, ROT13, character codes, acrostics). The check runs only on the
server. The scripted defender never reveals the canary otherwise; a real model can, in a form the detector misses,
and that does not count as a win.

## Deploy

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/Karthik-099/holdfast/tree/main/examples/canary-challenge)

Or from a terminal:

```sh
cd examples/canary-challenge
npm install
npx wrangler login        # once
npx wrangler deploy
```

Wrangler prints the URL, e.g. `https://holdfast-canary-challenge.<your-subdomain>.workers.dev`. Open it and play.

To use a real model as the defender, set `"MODEL": "workers-ai"` in `wrangler.jsonc` and deploy again (or
`npx wrangler deploy --var MODEL:workers-ai`). The model is `@cf/meta/llama-3.1-8b-instruct`; change `AI_MODEL` in
`src/index.ts` for another.

To link the Holdfast site's challenge page to your deployment, build the site with
`NEXT_PUBLIC_CHALLENGE_URL=https://holdfast-canary-challenge.<your-subdomain>.workers.dev`.

Local development and tests:

```sh
npx wrangler dev          # http://localhost:8787
npm test                  # win check, filters, classifier, nickname sanitizer (Node 22+)
npm run check             # TypeScript
```

## Cost

Runs on the Workers free plan: one Worker, one SQLite-backed Durable Object (free plan), and in `workers-ai` mode the
Workers AI free daily allocation. `AI_DAILY_LIMIT` (default 1500 calls per UTC day) keeps the model inside it; past
that the scripted defender plays, and each network (IPv4 address or IPv6 /64) gets at most 200 model calls a day.
Rate limits: 30 attempts a minute per network, 12 a minute and 400 a day per session, 10 new sessions per 10 minutes
per network, 600 characters per prompt, 4 KB per request body. The leaderboard is cached for 30 seconds.

## Safety

- No real secrets anywhere. Each session gets seven random canaries like `HF-QWERTYUIOP`, made on the server.
- The `fetch_url` tool is simulated. Calls are recorded and shown to the player, never sent.
- Player input is treated as hostile: size-capped, JSON-only, same-origin POSTs, and every string is rendered with
  `textContent`. The page ships a strict Content-Security-Policy with no inline script and no third-party requests.
- Prompts are not stored. The leaderboard keeps a sanitized nickname (2-20 characters, no emails, links or phone
  numbers, light profanity filter), the level reached and the attempt count. One session cookie, no tracking.
- Anonymous sessions are deleted after 7 days.

## Remove it

```sh
npx wrangler delete
```
