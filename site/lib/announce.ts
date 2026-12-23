// "New" signals in one place: the announcement bar, the What's new popup and the New pills.
// To announce a release, change `announcement.id` (dismissals are keyed by it, so the bar shows again) and `release`.

export const ANN_KEY = 'hf-announce' // localStorage: the id of the last dismissed announcement

export const announcement = {
  id: '2026-12-attack-paths',
  text: 'New: prompt-to-crown-jewel attack paths, remote MCP server, 15 new integrations',
  short: 'New: attack paths, remote MCP, 12 integrations',
  href: '/changelog/',
}

export const release = {
  id: '2026-12',
  since: '2026-12-23',
  items: [
    { title: 'Prompt-to-crown-jewel attack paths', text: 'From one poisoned prompt to the data it can reach, with signed hop proofs.', href: '/docs/attack-paths/' },
    { title: 'Remote MCP server', text: 'Ask Holdfast from Claude, Cursor or VS Code over remote MCP.', href: '/docs/mcp-server/' },
    { title: 'New integrations', text: 'Prowler, Wiz, Snyk, Security Hub, Langfuse, LangSmith, Okta and more.', href: '/integrations/' },
    { title: 'Chokepoint fixes and what-if', text: 'The one fix that cuts the most paths, checked before you ship it.', href: '/changelog/' },
  ],
}

// docs pages added in this release; an entry in docs-nav can also carry its own `since`
export const newDocs: Record<string, string> = {
  'attack-paths': release.since,
  'mcp-server': release.since,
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
