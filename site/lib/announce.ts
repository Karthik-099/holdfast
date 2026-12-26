// "New" signals in one place: the announcement bar, the What's new popup and the New pills.
// To announce a release, change `announcement.id` (dismissals are keyed by it, so the bar shows again) and `release`.

export const ANN_KEY = 'hf-announce' // localStorage: the id of the last dismissed announcement

export const announcement = {
  id: '2026-12-evaluate',
  text: 'New: Evaluate voice and chat agents: simulated callers, latency and barge-in metrics, judges with Undecided, production ingest and Grafana dashboards',
  short: 'New: evaluate voice and chat agents',
  href: '/docs/voice-simulation/',
}

export const release = {
  id: '2026-12-d',
  since: '2026-12-26',
  items: [
    { title: 'Voice and chat simulation', text: 'Personas, scripted scenarios with speech tags, noise, codecs and packet loss, in text or 20 ms audio, repeatable from a seed.', href: '/docs/voice-simulation/' },
    { title: 'Evaluation and metrics', text: 'Rules, timing from voice activity, audio signals and judge juries; Wilson intervals, pass^k, Fisher and SPRT; Undecided never passes.', href: '/docs/evaluation/' },
    { title: 'Voice connectors', text: 'LiveKit now hears replies through Track Egress; Pipecat and custom bots over Twilio Media Streams; Vapi, Retell and ElevenLabs.', href: '/docs/voice-connectors/' },
    { title: 'Voice red teaming', text: 'Canaries matched when read aloud, and a signed recording fingerprint with the span where the secret was said.', href: '/docs/voice-red-team/' },
    { title: 'Production monitoring', text: 'Map any vendor webhook to a conversation, redact before storage, score and watch drift in your own Grafana or Datadog.', href: '/docs/production-monitoring/' },
  ],
}

// docs pages added in this release; an entry in docs-nav can also carry its own `since`
export const newDocs: Record<string, string> = {
  'voice-simulation': release.since,
  'evaluation': release.since,
  'voice-connectors': release.since,
  'voice-red-team': release.since,
  'production-monitoring': release.since,
  'self-improving': release.since,
  'rl-environments': release.since,
  'call-view': release.since,
  'carriers': release.since,
  'model-scan': release.since,
  'low-code-agents': release.since,
  'canary-challenge': release.since,
  'coding-agent-attacks': release.since,
  'authz-and-leaks': release.since,
  'industry-packs': release.since,
  'framework-coverage': release.since,
  'code-scan': release.since,
  'red-team': release.since,
}

const DAY = 864e5
// fixed when the site is built (next.config env), so the server HTML and the browser agree on what is new
const builtAt = Date.parse(process.env.NEXT_PUBLIC_BUILT_AT ?? '') || Date.parse(release.since)

/** isNew: released within the last 30 days, as of the build. */
export function isNew(since?: string): boolean {
  if (!since) return false
  const t = Date.parse(since)
  return !Number.isNaN(t) && builtAt - t < 30 * DAY
}
