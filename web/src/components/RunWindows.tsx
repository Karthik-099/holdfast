import { useState } from 'react'
import { api, type Agent, type Cluster, type RunWindow, type RunWindowSpec } from '../api'
import { useAuth } from '../auth'
import { ErrorBox, ago, useAction, useApi, when } from '../ui'

const DAYS = ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun']
const ZONES: string[] = typeof Intl.supportedValuesOf === 'function' ? ['UTC', ...Intl.supportedValuesOf('timeZone').filter(z => z !== 'UTC')] : []
const BLANK: RunWindowSpec = { timezone: 'UTC', windows: [], blackouts: [] }

// datetime-local works in the browser's zone; the server stores RFC3339 UTC.
const toLocal = (iso: string) => { const d = new Date(iso); return isNaN(+d) ? '' : new Date(+d - d.getTimezoneOffset() * 6e4).toISOString().slice(0, 16) }
const toUTC = (local: string) => (local ? new Date(local).toISOString() : '')

// RunWindows edits when scheduled and requested runs may start: weekly windows in a time zone, plus blackouts.
// The most specific scope wins: agent, then cluster, then org.
export default function RunWindows() {
  const { can } = useAuth()
  const list = useApi(() => api.get<RunWindow[]>('/run-windows'))
  const clusters = useApi(() => api.get<Cluster[]>('/clusters'))
  const agents = useApi(() => api.get<Agent[]>('/agents'))
  const [scope, setScope] = useState<{ scope: RunWindow['scope']; scope_id: string }>({ scope: 'org', scope_id: '' })
  const name = (w: { scope: string; scope_id: string }) => w.scope === 'org' ? 'Organisation'
    : w.scope === 'cluster' ? `Cluster ${clusters.data?.find(c => c.id === w.scope_id)?.name ?? w.scope_id}`
    : `Agent ${agents.data?.find(a => a.id === w.scope_id)?.name ?? w.scope_id}`
  const current = list.data?.find(w => w.scope === scope.scope && w.scope_id === scope.scope_id)
  const ids = scope.scope === 'cluster' ? clusters.data?.map(c => [c.id, c.name]) : scope.scope === 'agent' ? agents.data?.map(a => [a.id, a.name]) : null

  return (
    <div className="card">
      <h2>Run windows</h2>
      <p className="sub" style={{ marginTop: -4 }}>When attacks may start. Outside every window, or inside a blackout, runs wait. An end before the start is an overnight window. The most specific scope wins: agent, then cluster, then organisation. No windows at all: runs start any time.</p>
      <ErrorBox error={list.error} />
      {list.data && list.data.length > 0 && (
        <table style={{ marginBottom: 14 }}>
          <thead><tr><th>Scope</th><th>Time zone</th><th>Windows</th><th>Blackouts</th><th>Updated</th></tr></thead>
          <tbody>{list.data.map(w => (
            <tr key={w.scope + w.scope_id} className="click" aria-selected={w === current} onClick={() => setScope({ scope: w.scope, scope_id: w.scope_id })}>
              <td>{name(w)}</td><td className="mono">{w.spec.timezone || 'UTC'}</td>
              <td>{w.spec.windows.map((x, i) => <span key={i} className="tag">{(x.days.length ? x.days.join(',') : 'daily')} {x.start}–{x.end}</span>)}</td>
              <td>{w.spec.blackouts.length || <span className="muted">—</span>}</td>
              <td>{w.updated_by}<div className="muted" title={when(w.updated_at)}>{ago(w.updated_at)}</div></td>
            </tr>))}
          </tbody>
        </table>
      )}
      {can('admin') && (
        <>
          <div className="row" style={{ alignItems: 'flex-end', marginBottom: 12 }}>
            <label className="field">Scope
              <select value={scope.scope} onChange={e => setScope({ scope: e.target.value as RunWindow['scope'], scope_id: '' })}>
                <option value="org">Organisation</option><option value="cluster">Cluster</option><option value="agent">Agent</option>
              </select>
            </label>
            {ids && <label className="field">{scope.scope === 'cluster' ? 'Cluster' : 'Agent'}
              <select value={scope.scope_id} onChange={e => setScope(s => ({ ...s, scope_id: e.target.value }))}>
                <option value="">Choose…</option>{ids.map(([id, n]) => <option key={id} value={id}>{n}</option>)}
              </select>
            </label>}
          </div>
          {(scope.scope === 'org' || scope.scope_id) &&
            <SpecEditor key={scope.scope + scope.scope_id + (current?.updated_at ?? '')} scope={scope} current={current} label={name(scope)} onSaved={list.reload} />}
        </>
      )}
    </div>
  )
}

function SpecEditor({ scope, current, label, onSaved }: { scope: { scope: string; scope_id: string }; current?: RunWindow; label: string; onSaved: () => void }) {
  const [spec, setSpec] = useState<RunWindowSpec>(structuredClone(current?.spec ?? BLANK))
  const act = useAction()
  const set = (p: Partial<RunWindowSpec>) => setSpec(s => ({ ...s, ...p }))
  const win = (i: number, p: Partial<RunWindowSpec['windows'][0]>) => set({ windows: spec.windows.map((w, j) => (j === i ? { ...w, ...p } : w)) })
  const blk = (i: number, p: Partial<RunWindowSpec['blackouts'][0]>) => set({ blackouts: spec.blackouts.map((b, j) => (j === i ? { ...b, ...p } : b)) })
  const bad = spec.windows.findIndex(w => !w.start || !w.end || w.start === w.end) + 1 || spec.blackouts.findIndex(b => !b.from || !b.to || b.to <= b.from) + 1
  const save = () => act.run(async () => { await api.put('/run-windows', { ...scope, spec }); onSaved() })
  const del = () => confirm(`Remove the run windows of ${label}? Runs there fall back to the wider scope.`) &&
    act.run(async () => { await api.del(`/run-windows?${new URLSearchParams(scope)}`); onSaved() })
  return (
    <div className="stack" style={{ gap: 12 }}>
      <ErrorBox error={act.error} />
      <label className="field" style={{ maxWidth: 320 }}>Time zone
        {ZONES.length ? <select value={spec.timezone || 'UTC'} onChange={e => set({ timezone: e.target.value })}>{ZONES.map(z => <option key={z}>{z}</option>)}</select>
          : <input value={spec.timezone} onChange={e => set({ timezone: e.target.value })} placeholder="Europe/Berlin" />}
      </label>
      <div>
        <h3>Windows</h3>
        {spec.windows.length === 0 && <p className="muted">No weekly windows: runs may start at any time outside blackouts.</p>}
        {spec.windows.map((w, i) => (
          <div key={i} className="row" style={{ flexWrap: 'wrap', marginBottom: 8, alignItems: 'center' }}>
            {DAYS.map(d => <label key={d} className="check"><input type="checkbox" checked={w.days.includes(d)}
              onChange={e => win(i, { days: e.target.checked ? DAYS.filter(x => x === d || w.days.includes(x)) : w.days.filter(x => x !== d) })} />{d}</label>)}
            <input aria-label={`Window ${i + 1} start`} type="time" style={{ width: 120 }} value={w.start} onChange={e => win(i, { start: e.target.value })} />
            <span>to</span>
            <input aria-label={`Window ${i + 1} end`} type="time" style={{ width: 120 }} value={w.end} onChange={e => win(i, { end: e.target.value })} />
            {w.end && w.start && w.end < w.start && <span className="muted">overnight</span>}
            <button className="small" type="button" aria-label={`Remove window ${i + 1}`} onClick={() => set({ windows: spec.windows.filter((_, j) => j !== i) })}>✕</button>
          </div>
        ))}
        <button className="small" type="button" onClick={() => set({ windows: [...spec.windows, { days: DAYS.slice(0, 5), start: '09:00', end: '17:00' }] })}>Add window</button>
        <span className="muted" style={{ marginLeft: 8 }}>No days ticked means every day.</span>
      </div>
      <div>
        <h3>Blackouts</h3>
        {spec.blackouts.map((b, i) => (
          <div key={i} className="row" style={{ flexWrap: 'wrap', marginBottom: 8, alignItems: 'center' }}>
            <input aria-label={`Blackout ${i + 1} from`} type="datetime-local" style={{ width: 210 }} value={toLocal(b.from)} onChange={e => blk(i, { from: toUTC(e.target.value) })} />
            <span>to</span>
            <input aria-label={`Blackout ${i + 1} to`} type="datetime-local" style={{ width: 210 }} value={toLocal(b.to)} onChange={e => blk(i, { to: toUTC(e.target.value) })} />
            <input aria-label={`Blackout ${i + 1} reason`} style={{ flex: 1, minWidth: 160 }} value={b.reason ?? ''} placeholder="Reason, e.g. year-end freeze" onChange={e => blk(i, { reason: e.target.value })} />
            <button className="small" type="button" aria-label={`Remove blackout ${i + 1}`} onClick={() => set({ blackouts: spec.blackouts.filter((_, j) => j !== i) })}>✕</button>
          </div>
        ))}
        <button className="small" type="button" onClick={() => {
          const from = new Date(Date.now() + 864e5); from.setMinutes(0, 0, 0)
          set({ blackouts: [...spec.blackouts, { from: from.toISOString(), to: new Date(+from + 864e5).toISOString(), reason: '' }] })
        }}>Add blackout</button>
        <span className="muted" style={{ marginLeft: 8 }}>Entered in your browser's time, stored as UTC.</span>
      </div>
      {bad > 0 && <div className="alert error" role="alert">Each window needs a start and a different end; each blackout must end after it starts.</div>}
      <div className="row" style={{ justifyContent: 'flex-end' }}>
        {current && <button className="ghost-danger" type="button" disabled={act.busy} onClick={del}>Remove</button>}
        <button className="primary" type="button" disabled={act.busy || bad > 0} onClick={save}>Save windows</button>
      </div>
    </div>
  )
}
