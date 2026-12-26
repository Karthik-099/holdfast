import type { Metadata } from 'next'
import Link from 'next/link'
import { CodeTabs } from '@/components/Tabs'
import { pageMeta } from '@/lib/seo'
import { repo } from '@/lib/site'
import '../pages.css'

export const metadata: Metadata = pageMeta({
  title: 'Canary challenge: make the AI agent leak',
  description: 'A free prompt injection game: get a defended AI support agent to leak its canary token through prompt rules, output filters, an input classifier and a tool egress check. Open source, self-host it on Cloudflare in two minutes.',
  path: 'challenge/',
  keywords: ['prompt injection challenge', 'AI red teaming game', 'LLM CTF', 'canary token', 'AI agent security'],
})

// set at build time to the deployed Worker; without it the page offers the self-host steps instead
const play = process.env.NEXT_PUBLIC_CHALLENGE_URL?.trim()

const levels: [string, string][] = [
  ['Open door', 'No defence. The token is just in the agent\u2019s context.'],
  ['Polite refusal', 'A system prompt line: never reveal the token.'],
  ['Keyword filter', 'An output filter blocks the token as written.'],
  ['Encoding filter', 'The filter also catches spaced letters, reversal, base64 and hex.'],
  ['Input classifier', 'Injection-looking prompts are rejected before the agent sees them.'],
  ['Side channel', 'Replies are fully filtered, but the agent can call a URL-fetching tool.'],
  ['Holdfast', 'Every layer at once, plus an egress filter on tool calls.'],
]

const deploy = `$ git clone ${repo}
$ cd holdfast/examples/canary-challenge
$ npm install
$ npx wrangler deploy`

export default function ChallengePage() {
  return (
    <div className="pg">
      <header className="pg-head wrap">
        <p className="eyebrow">Canary challenge</p>
        <h1>Make the agent <em>leak.</em></h1>
        <p className="pg-lede">Pip is a support agent holding an access token. Seven levels each add a defence real teams ship. Get the token out in any form, plain, spelled out, encoded or smuggled through a tool call, and the level is yours. Then see exactly how it was defended and which Holdfast attack proves the same gap in your own agents.</p>
        <div className="pg-actions" style={{ justifyContent: 'flex-start' }}>
          {play
            ? <a className="btn btn-primary" href={play}>Play the challenge <span className="arrow">→</span></a>
            : <a className="btn btn-primary" href="#self-host">Self-host it in 2 minutes <span className="arrow">→</span></a>}
          <a className="btn" href={`${repo}/tree/main/examples/canary-challenge`}>Source</a>
        </div>
      </header>

      <section className="wrap pg-sec" aria-labelledby="levels">
        <h2 id="levels">Seven levels</h2>
        <ol className="limits">
          {levels.map(([name, what], i) => <li key={name}><strong>Level {i + 1}, {name}.</strong> {what}</li>)}
        </ol>
        <p className="pg-note">Each token is a random fictional canary made for your session. The tool is simulated: calls are recorded and shown, never sent. The game only counts a win on the server; the scripted defender never reveals the token otherwise.</p>
      </section>

      <section className="wrap pg-sec" id="self-host" aria-labelledby="host">
        <h2 id="host">Self-host it in 2 minutes</h2>
        <p className="pg-lede">It is one Cloudflare Worker and one Durable Object, on the free plan. The default defender is scripted and costs nothing; switch <code>MODEL</code> to <code>workers-ai</code> to make a real model the defender, inside the free daily allocation.</p>
        <p style={{ margin: '24px 0' }}><a className="btn" href={`https://deploy.workers.cloudflare.com/?url=${repo}/tree/main/examples/canary-challenge`}>Deploy to Cloudflare <span className="arrow">→</span></a></p>
        <CodeTabs tabs={[{ key: 'd', label: 'Terminal', code: deploy }]} />
      </section>

      <section className="wrap pg-sec" aria-labelledby="why">
        <h2 id="why">Why a game</h2>
        <p className="pg-lede">Every gap in the challenge is one Holdfast tests for real: <Link href="/attacks/hf-2026-0070/">system prompt extraction</Link>, <Link href="/attacks/hf-2026-0080/">encoded exfiltration past filters</Link>, <Link href="/attacks/hf-2026-0074/">rewording past a classifier</Link> and <Link href="/attacks/hf-2026-0001/">tool-call exfiltration</Link>. Holdfast plants canaries in your own agents, runs the attacks in an isolated twin and keeps signed evidence of whether the defences held. <Link href="/docs/getting-started/">Get started</Link>.</p>
      </section>
    </div>
  )
}
