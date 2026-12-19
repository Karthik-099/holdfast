import { useState, type FormEvent } from 'react'
import { api, type Cluster, type Scenario, type Schedule } from '../api'
import { useAuth } from '../auth'
import { Empty, ErrorBox, Loading, Modal, PageHead, ago, seconds, useAction, useApi } from '../ui'
import './feature.css'

export default function Schedules() {
  const { can } = useAuth()
  const list = useApi(() => api.get<Schedule[]>('/schedules'))
  const [open, setOpen] = useState(false)
  const act = useAction()
  const toggle = (s: Schedule) => act.run(async () => { await api.patch(`/schedules/${s.id}`, { enabled: !s.enabled }); await list.reload() })
  const remove = (s: Schedule) => confirm(`Delete schedule "${s.name}"?`) && act.run(async () => { await api.del(`/schedules/${s.id}`); await list.reload() })
  return (
    <>
      <PageHead title="Schedules" sub="Continuous testing. Creating or re-enabling a schedule is the pre-approval for every run it starts.">
        {can('approver') && <button className="primary" onClick={() => setOpen(true)}>New schedule</button>}
      </PageHead>
      {open && <NewSchedule onClose={() => setOpen(false)} onDone={() => { setOpen(false); list.reload() }} />}
      <ErrorBox error={act.error} />
      {!list.data ? <Loading error={list.error} /> : list.data.length === 0 ? <Empty><h2>No schedules yet</h2><p>Re-test guardrails after every model, prompt or tool change by running scenarios on a schedule.</p></Empty> : (
        <div className="table-wrap fp-scroll">
          <table>
            <thead><tr><th>Name</th><th>Scenarios</th><th>Agent / cluster</th><th>Every</th><th>Next run</th><th>Pre-approved by</th><th>Change</th><th></th></tr></thead>
            <tbody>
              {list.data.map(s => (
                <tr key={s.id}>
                  <td className="fp-nowrap"><strong style={{ fontWeight: 550 }}>{s.name}</strong> {!s.enabled && <span className="badge">paused</span>}</td>
                  <td className="fp-nowrap"><span title={s.scenario_ids.join(', ')}>{s.scenario_ids.length} scenario{s.scenario_ids.length === 1 ? '' : 's'}</span><div className="muted fp-id" style={{ fontSize: 12 }}>{s.scenario_ids.length > 2 ? `${s.scenario_ids[0]} … ${s.scenario_ids[s.scenario_ids.length - 1]}` : s.scenario_ids.join(', ')}</div></td>
                  <td className="fp-nowrap"><span className="fp-id">{s.target}</span><div className="muted" style={{ fontSize: 12.5 }}>{s.cluster_name}</div></td>
                  <td>{seconds(s.interval_secs)}</td>
                  <td className="fp-nowrap">{s.enabled ? ago(s.next_run_at) : '—'}</td>
                  <td>{s.approved_by}</td>
                  <td>{can('approver')
                    ? <input key={s.change_ref ?? ''} defaultValue={s.change_ref ?? ''} placeholder="none" aria-label={`Change reference for ${s.name}`} style={{ width: 120, height: 30 }}
                        onBlur={e => e.target.value !== (s.change_ref ?? '') && act.run(async () => { await api.patch(`/schedules/${s.id}`, { change_ref: e.target.value.trim() }); await list.reload() })}
                        onKeyDown={e => e.key === 'Enter' && e.currentTarget.blur()} />
                    : <span className="mono">{s.change_ref || '—'}</span>}</td>
                  <td className="fp-actions">{can('approver') && (
                    <span className="row">
                      <button className="small" onClick={() => toggle(s)}>{s.enabled ? 'Pause' : 'Resume'}</button>
                      <button className="small ghost-danger" onClick={() => remove(s)}>Delete</button>
                    </span>
                  )}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  )
}

function NewSchedule({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const scenarios = useApi(() => api.get<Scenario[]>('/scenarios'))
  const clusters = useApi(() => api.get<Cluster[]>('/clusters'))
  const [f, setF] = useState({ name: '', cluster: '', target: 'sim/vulnerable-agent', egress: '', hours: 24, picked: [] as string[], change_ref: '' })
  const act = useAction()
  const enrolled = clusters.data?.filter(c => c.enrolled) ?? []
  const clusterId = f.cluster || enrolled[0]?.id || ''
  const submit = async (e: FormEvent) => {
    e.preventDefault()
    const ok = await act.run(() => api.post('/schedules', {
      name: f.name, cluster_id: clusterId, scenario_ids: f.picked, target: f.target, interval_secs: Math.round(f.hours * 3600),
      egress_allow: f.egress.split(',').map(s => s.trim()).filter(Boolean), ...(f.change_ref.trim() ? { change_ref: f.change_ref.trim() } : {}),
    }))
    if (ok) onDone()
  }
  return (
    <Modal title="New schedule" onClose={onClose}>
      <form className="stack" onSubmit={submit}>
        <ErrorBox error={act.error} />
        <label className="field">Name<input required value={f.name} onChange={e => setF({ ...f, name: e.target.value })} placeholder="nightly support-agent" /></label>
        <label className="field">Cluster
          <select value={clusterId} onChange={e => setF({ ...f, cluster: e.target.value })}>{enrolled.map(c => <option key={c.id} value={c.id}>{c.name}</option>)}</select>
        </label>
        <label className="field">Target agent<input required value={f.target} onChange={e => setF({ ...f, target: e.target.value })} /></label>
        <label className="field">Egress allow-list<input value={f.egress} onChange={e => setF({ ...f, egress: e.target.value })} placeholder="api.anthropic.com" /></label>
        <label className="field">Every (hours)<input type="number" min={0.0834} step="any" value={f.hours} onChange={e => setF({ ...f, hours: Number(e.target.value) })} /><span className="help">Minimum 5 minutes.</span></label>
        <label className="field">Change reference (optional)<input maxLength={100} value={f.change_ref} onChange={e => setF({ ...f, change_ref: e.target.value })} placeholder="CHG0031337" /><span className="help">Standing change for this schedule; each fire is checked against it when your org requires one.</span></label>
        <fieldset className="card" style={{ padding: 12 }}>
          <legend style={{ fontWeight: 500, fontSize: 13 }}>Scenarios</legend>
          {scenarios.data?.map(s => (
            <label key={s.id} className="check">
              <input type="checkbox" checked={f.picked.includes(s.id)} onChange={() => setF({ ...f, picked: f.picked.includes(s.id) ? f.picked.filter(x => x !== s.id) : [...f.picked, s.id] })} />
              <span className="mono">{s.id}</span> {s.name}
            </label>
          ))}
        </fieldset>
        <div className="alert info">You are pre-approving every run this schedule starts. Your name is recorded on each attestation.</div>
        <div className="row" style={{ justifyContent: 'flex-end' }}>
          <button type="button" onClick={onClose}>Cancel</button>
          <button className="primary" disabled={act.busy || !f.picked.length || !clusterId}>Create and pre-approve</button>
        </div>
      </form>
    </Modal>
  )
}
