import { useState } from 'react'
import { Link } from 'react-router-dom'
import { api, type DetectionStatus, type PathDetail, type PathDetection, type PatchDecisionKind } from '../api'
import { useAuth } from '../auth'
import { ErrorBox, ago, useAction } from '../ui'
import { CopyButton } from './PathFixes'

const DET: Record<DetectionStatus, [string, string]> = { seen: ['alerted', 'HELD'], not_seen: ['not detected', 'BREACHED'], unknown: ['unknown', 'unknown'] }
const PATCH: Record<PatchDecisionKind, [string, string]> = {
  apply_now: ['Apply now', 'BREACHED'], prepare: ['Prepare', 'medium'], mitigate: ['Mitigate', 'high'], wait: ['Wait', 'HELD'],
}

// Detection coverage per step: what the SIEM did when the step ran, recorded by a person or a pipeline. Proven or
// confirmed steps nobody saw are the top gaps.
export function Detections({ p, reload }: { p: PathDetail; reload: () => void }) {
  const dets = new Map((p.detections ?? []).map(d => [d.technique_id, d]))
  const steps = p.edges.map((e, i) => ({ e, n: i + 1, d: dets.get(e.technique_id) })).filter(x => x.e.technique_id)
  const gap = (x: (typeof steps)[number]) => (x.e.status === 'PROVEN' || x.e.status === 'CONFIRMED') && x.d?.status !== 'seen'
  const ordered = [...steps.filter(gap), ...steps.filter(x => !gap(x))]
  const gaps = steps.filter(gap).length
  return (
    <section aria-labelledby="xp-detect" style={{ marginTop: 18 }}>
      <h2 id="xp-detect" style={{ marginBottom: 4 }}>Detection</h2>
      <p className="sub" style={{ marginTop: 0 }}>Did your SIEM alert when each step ran? Record the result per step; Holdfast pushes events to your SIEM but does not read alerts back.
        {gaps > 0 && <> <strong style={{ color: 'var(--breached)' }}>{gaps} proven or confirmed step{gaps === 1 ? '' : 's'} not detected</strong>, listed first.</>}</p>
      <ol className="stack fp-xp-steps" style={{ gap: 10 }}>
        {ordered.map(x => <DetectionRow key={x.n} p={p} n={x.n} gap={gap(x)} d={x.d} reload={reload} />)}
      </ol>
    </section>
  )
}

function DetectionRow({ p, n, gap, d, reload }: { p: PathDetail; n: number; gap: boolean; d?: PathDetection; reload: () => void }) {
  const e = p.edges[n - 1]
  const { can } = useAuth()
  const [open, setOpen] = useState(false)
  const [status, setStatus] = useState<DetectionStatus>(d?.status ?? 'not_seen')
  const [ref, setRef] = useState(d?.reference_url ?? '')
  const [note, setNote] = useState(d?.note ?? '')
  const act = useAction()
  const [label, cls] = DET[d?.status ?? 'unknown']
  const save = async () => {
    if (ref && !/^https:\/\/[^\s/@]+/.test(ref)) { act.setError('The reference must be an https:// link.'); return }
    const ok = await act.run(() => api.post(`/paths/${encodeURIComponent(p.id)}/detections`, { detections: [{ technique_id: e.technique_id, status, reference_url: ref, note }] }))
    if (ok) { setOpen(false); reload() }
  }
  return (
    <li className={`card fp-xp-step ${gap ? 'PROVEN fp-det-gap' : ''}`}>
      <div className="spread" style={{ flexWrap: 'wrap' }}>
        <div className="row" style={{ gap: 8 }}><span className="fp-xp-n" aria-hidden="true">{n}</span><strong>{e.technique_name}</strong>
          <span className={`badge ${cls}`}>{d ? label : 'not recorded'}</span>{gap && <span className="badge dot BREACHED">{e.status.toLowerCase()} but not detected</span>}</div>
        {can('operator') && <button className="small" onClick={() => setOpen(!open)} aria-expanded={open}>{open ? 'Cancel' : 'Record result'}</button>}
      </div>
      {d && <p className="muted" style={{ margin: '6px 0 0', fontSize: 12 }}>{d.recorded_by} {ago(d.recorded_at)}{d.note && <> · {d.note}</>}
        {d.reference_url.startsWith('https://') && <> · <a href={d.reference_url} target="_blank" rel="noopener noreferrer">SIEM reference</a></>}</p>}
      {(e.splunk_hint || e.kql_hint || e.sigma) && <details style={{ marginTop: 8 }}>
        <summary>Sigma rule and query hints</summary>
        <p className="muted" style={{ fontSize: 12 }}>Starting points translated from the technique&apos;s Sigma rule: adapt field names and the index to your SIEM.</p>
        {([['Sigma', e.sigma], ['Splunk', e.splunk_hint], ['Elastic KQL', e.kql_hint]] as const).filter(([, v]) => v).map(([k, v]) => (
          <div key={k} className="stack" style={{ gap: 4, marginTop: 6 }}>
            <div className="spread"><strong style={{ fontSize: 12 }}>{k}</strong><CopyButton text={v!} label={`Copy the ${k} query for ${e.technique_name}`} /></div>
            <pre className="fp-fx-code">{v}</pre>
          </div>
        ))}
      </details>}
      {open && (
        <div className="row fp-det-form" style={{ marginTop: 8, gap: 8, alignItems: 'flex-end' }}>
          <label className="field">Result
            <select value={status} onChange={x => setStatus(x.target.value as DetectionStatus)}>
              <option value="seen">SIEM alerted</option><option value="not_seen">No alert</option><option value="unknown">Unknown</option>
            </select></label>
          <label className="field">Reference (https, optional)<input type="url" value={ref} onChange={x => setRef(x.target.value)} placeholder="https://siem.acme.example/alerts/123" maxLength={500} /></label>
          <label className="field">Note<input value={note} onChange={x => setNote(x.target.value)} maxLength={500} /></label>
          <button className="small primary" disabled={act.busy} onClick={save}>Save</button>
        </div>
      )}
      <ErrorBox error={act.error} />
    </li>
  )
}

// Patches: what to do about each vulnerability of the path's agent, given what the path proves.
export function Patches({ p }: { p: PathDetail }) {
  const ps = p.patch_decisions ?? []
  if (!ps.length) return null
  return (
    <div className="card">
      <h3 style={{ marginTop: 0 }}>Patch decisions</h3>
      <ul className="fp-xp-reasons" style={{ gap: 10 }}>
        {ps.map(x => {
          const [label, cls] = PATCH[x.decision]
          return (
            <li key={x.vuln_id + x.component}>
              <div className="row" style={{ gap: 6 }}><span className={`badge ${cls}`}>{label}</span><strong>{x.vuln_id}</strong><span className="muted" style={{ fontSize: 12 }}>{x.component} {x.version}{x.fixed && <> → {x.fixed}</>}</span></div>
              <div className="muted" style={{ fontSize: 12, marginTop: 2 }}>{x.reason}{x.decision === 'mitigate' && <> <Link to="/attack-paths/fixes">See fixes</Link></>}</div>
            </li>
          )
        })}
      </ul>
    </div>
  )
}
