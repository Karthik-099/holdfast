// Every value that differs between forks, custom domains and local builds comes from the environment.
const env = (v: string | undefined, d: string) => (v && v.trim() ? v.trim().replace(/\/$/, '') : d)

export const repo = env(process.env.NEXT_PUBLIC_REPO_URL, 'https://github.com/Karthik-099/holdfast')
// the production origin: set NEXT_PUBLIC_SITE_URL in the Cloudflare project when a custom domain is added
// a bare host ("holdfast.example.dev") is a common slip in the dashboard; treat it as https rather than fail the build
const origin = (u: string) => (/^https?:\/\//i.test(u) ? u : 'https://' + u)
export const siteUrl = origin(env(process.env.NEXT_PUBLIC_SITE_URL, 'https://holdfast.karthikkpoojar.workers.dev'))
export const basePath = process.env.NEXT_PUBLIC_BASE_PATH ?? ''
export const image = env(process.env.NEXT_PUBLIC_IMAGE, 'ghcr.io/karthik-099/holdfast')
export const repoSlug = repo.replace(/^https:\/\/github\.com\//, '')
export const chart = `oci://${image.split('/').slice(0, 2).join('/')}/charts`

/** asset prefixes a public/ path with the base path (plain <img>/<use> do not get it automatically). */
export const asset = (p: string) => `${basePath}${p}`

export const tagline = 'Guardrails are a promise. Holdfast is the proof.'
export const description =
  'Holdfast attacks your own AI agents in an isolated twin, plants canary secrets, and proves with signed evidence whether your guardrails held. Open source (Apache-2.0), self-hosted, runs in any cloud.'
