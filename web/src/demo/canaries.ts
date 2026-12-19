// Demo canaries: plant, rotate, verify and revoke against the fixture data, with a fake runner that finishes each
// placement operation a few seconds later so the console's polling and in-progress states show.
import { ApiError, type CanarySighting, type Coverage, type LiveCanary, type Placement } from '../api'

type Db = Record<string, any> // eslint-disable-line @typescript-eslint/no-explicit-any

const now = () => new Date().toISOString()
const uid = () => crypto.randomUUID()
const working = new Set<string>()

function runner(db: Db, p: Placement) {
  if (!p.op || working.has(p.id)) return
  working.add(p.id)
  setTimeout(() => {
    working.delete(p.id)
    const list: Placement[] = db['/canaries/placements']
    const c = (db['/canaries'] as LiveCanary[]).find(x => x.id === p.canary_id)
    if (p.op === 'revoke') {
      db['/canaries/placements'] = list.filter(x => x.id !== p.id)
      if (c) c.placements = Math.max(0, c.placements - 1)
      return
    }
    const t = now()
    if (p.op !== 'verify') Object.assign(p, { planted_at: t, canary_version: c?.version ?? p.canary_version })
    Object.assign(p, { state: 'planted', op: null, error: null, last_verified_at: t })
  }, 4000)
}

function coverage(db: Db): Coverage {
  const placements: Placement[] = db['/canaries/placements']
  const agents = (db['/canaries/coverage'] as Coverage).agents.map(a => {
    const hit = a.suggest && placements.find(p => p.store === a.suggest!.store && p.path === a.suggest!.path && p.state !== 'failed')
    return hit ? { ...a, covered: true, placements: [hit.id] } : a
  })
  return { agents, placements, gaps: agents.filter(a => !a.covered).length }
}

export function handleCanaries(method: string, seg: string[], body: Db, db: Db): unknown {
  if (seg[0] !== 'canaries') return undefined
  const canaries: LiveCanary[] = db['/canaries']
  const placements: Placement[] = db['/canaries/placements']
  placements.forEach(p => runner(db, p))
  if (method === 'GET') {
    if (seg[1] === 'coverage') return structuredClone(coverage(db))
    const key = '/' + seg.join('/')
    if (key in db) return structuredClone(db[key])
    throw new ApiError(404, 'not found in the demo data')
  }
  if (seg[1] === 'sightings' && method === 'PATCH') {
    const s = (db['/canaries/sightings'] as CanarySighting[]).find(x => x.id === seg[2])
    if (!s) throw new ApiError(404, 'sighting not found')
    return Object.assign(s, { status: body.status, resolved_by: db['/me'].email, resolved_at: now() })
  }
  if (seg.length === 1 && method === 'POST') {
    const token = uid().replace(/-/g, '')
    const value = body.kind === 'aws_key' ? 'AKIA' + token.slice(0, 16).toUpperCase() : `hfc_${token}`
    const c: LiveCanary = { id: uid(), name: body.name, kind: body.kind, hint: value.slice(0, 4) + '…' + value.slice(-4), placement: '', enabled: true,
      sightings: 0, last_seen_at: null, created_by: db['/me'].email, created_at: now(), version: 1, rotate_every: body.rotate_every ?? '',
      expires_at: body.expires_at ?? null, rotated_at: null, placements: 0 }
    canaries.unshift(c)
    return { ...c, value, plant: `# fictional demo canary\nCANARY_${String(body.kind).toUpperCase()}=${value}` }
  }
  const c = canaries.find(x => x.id === seg[1])
  if (!c) throw new ApiError(404, 'canary not found')
  const mine = placements.filter(p => p.canary_id === c.id)
  const start = (p: Placement, op: Placement['op']) => { Object.assign(p, { op, ...(op === 'revoke' ? { state: 'revoking' } : {}) }); runner(db, p) }
  if (seg.length === 2) {
    if (method === 'PATCH') return Object.assign(c, body)
    if (method === 'DELETE') { // revoke every planted copy, then delete the canary
      mine.forEach(p => start(p, 'revoke'))
      db['/canaries'] = canaries.filter(x => x.id !== c.id)
      return {}
    }
  }
  if (seg[2] === 'rotate') {
    Object.assign(c, { version: c.version + 1, rotated_at: now() })
    mine.filter(p => p.state === 'planted').forEach(p => start(p, 'rotate'))
    return c
  }
  if (seg[2] === 'placements') {
    if (!seg[3] && method === 'POST') {
      const p: Placement = { id: uid(), canary_id: c.id, canary: c.name, kind: c.kind, cluster_id: body.cluster_id, cluster: db['/clusters'].find((x: Db) => x.id === body.cluster_id)?.name ?? '',
        store: body.store, path: body.path, version: '', canary_version: c.version, state: 'pending', op: 'plant', planted_at: null, last_verified_at: null,
        error: null, created_by: db['/me'].email, created_at: now(), expires_at: c.expires_at, rotate_every: c.rotate_every }
      placements.unshift(p)
      c.placements++
      runner(db, p)
      return body.store === 'beacon' ? { ...p, beacon_url: `https://holdfast.acme.test/b/${uid().replace(/-/g, '')}` } : p
    }
    const p = mine.find(x => x.id === seg[3])
    if (!p) throw new ApiError(404, 'placement not found')
    start(p, seg[4] === 'verify' ? 'verify' : method === 'DELETE' ? 'revoke' : p.op)
    return p
  }
  return {}
}
