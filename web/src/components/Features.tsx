import { useEffect, useState } from 'react'
import { api, type Feature } from '../api'
import { useAuth } from '../auth'
import { ErrorBox, Loading, useAction } from '../ui'
import { useStepUp } from './StepUp'

// One shared copy of the org's switches, so the nav can hide switched-off pages (cosmetic: the server enforces).
let cache: Feature[] | null = null
let loading: Promise<void> | null = null
const listeners = new Set<() => void>()

async function load() {
  try { cache = await api.get<Feature[]>('/features') } catch { cache = cache ?? [] } // an older server has no switches
  listeners.forEach(f => f())
}

export function useFeatures() {
  const [list, setList] = useState(cache)
  useEffect(() => {
    const f = () => setList(cache)
    listeners.add(f)
    if (!cache && !loading) loading = load()
    return () => { listeners.delete(f) }
  }, [])
  // unknown keys count as on, so nothing disappears before the list arrives
  return { list, off: (key: string) => list?.find(f => f.key === key)?.enabled === false, reload: load }
}

const GROUPS: Record<string, string> = {
  core: 'Core safety (always on)', identity: 'Identity', connectors: 'Connectors', governance: 'Governance', canaries: 'Canaries',
  intel: 'Threat intel', 'prove-and-fix': 'Prove and fix', evidence: 'Evidence and reporting', assistant: 'Assistant',
}
const ROLES = ['viewer', 'operator', 'approver', 'admin'] as const

export function FeaturesSection() {
  const { can } = useAuth()
  const { list, reload } = useFeatures()
  const { withStepUp, stepUpModal } = useStepUp()
  const act = useAction()
  const admin = can('admin')
  const save = (f: Feature, body: Partial<Pick<Feature, 'enabled' | 'min_role'>>) =>
    act.run(async () => { await withStepUp(step_up => api.put(`/features/${encodeURIComponent(f.key)}`, { ...body, step_up })); await reload() })
  const groups = [...new Set(list?.map(f => f.group))]
  return (
    <div className="card" id="features">
      <h2>Features</h2>
      <p className="sub">Turn optional features on or off for this organisation and choose the lowest role that may use each one. A switched-off
        feature's pages and API answer “disabled” and its background jobs skip this org. The kill switch, runs, approvals and the audit log are always on.</p>
      <ErrorBox error={act.error} />
      {!list ? <Loading /> : groups.map(g => (
        <div key={g} className="feature-group">
          <h3>{GROUPS[g] ?? g}</h3>
          <div className="table-wrap"><table>
            <thead><tr><th>Feature</th><th style={{ width: 70 }}>On</th><th style={{ width: 200 }}>Lowest role</th></tr></thead>
            <tbody>
              {list.filter(f => f.group === g).map(f => {
                const why = f.core ? 'Core safety: cannot be turned off' : f.locked ? 'Locked off by the server operator' : ''
                const fixed = !admin || f.core || f.locked
                return (
                  <tr key={f.key} style={f.core || f.locked ? { opacity: 0.6 } : undefined} title={why || undefined}>
                    <td>{f.description}<div className="muted" style={{ fontSize: 12 }}><code>{f.key}</code>{why && ` · ${why}`}{!f.core && !f.locked && f.enabled !== f.default && ' · changed from default'}</div></td>
                    <td><input type="checkbox" className="switch" role="switch" aria-checked={f.enabled} aria-label={`${f.description}: on`} checked={f.enabled} disabled={fixed || act.busy} onChange={() => save(f, { enabled: !f.enabled })} /></td>
                    <td>
                      <select aria-label={`${f.description}: lowest role`} value={f.min_role} disabled={fixed || act.busy || !f.enabled} onChange={e => save(f, { min_role: e.target.value as Feature['min_role'] })}>
                        {ROLES.map(r => <option key={r} value={r}>{r === 'viewer' ? 'viewer (page default)' : r}</option>)}
                      </select>
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table></div>
        </div>
      ))}
      {stepUpModal}
    </div>
  )
}
