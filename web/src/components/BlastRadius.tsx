import { api, type BlastRadius as BR } from '../api'
import { Severity, useApi } from '../ui'
import { Term } from './Term'

// BlastRadius answers "if the leaked canary had been the real secret, what could an attacker do with it?"
export default function BlastRadius({ runId }: { runId: string }) {
  const br = useApi(() => api.get<BR>(`/runs/${runId}/blast-radius`), [runId])
  const b = br.data
  if (!b || b.exposures.length === 0) return null
  return (
    <div className="card blast" data-tour="blast">
      <div className="spread">
        <h2 style={{ margin: 0 }}><Term k="blast radius">Blast radius</Term></h2>
        {b.worst === 'unknown' ? <span className="muted">permissions not discovered</span> : <Severity s={b.worst} />}
      </div>
      <p className="sub" style={{ marginTop: 6 }}>If the canaries that left had been the real secrets{b.target ? <>, the attacker would hold <strong>{b.target}</strong>&apos;s access:</> : ':'}</p>
      {b.exposures.map(e => (
        <div key={e.canary} className="blast-exp">
          <div className="row"><span className="badge BREACHED">{e.canary}</span><strong>{e.credential}</strong></div>
          <p className="muted" style={{ margin: '4px 0 8px' }}>{e.impact}</p>
          {e.grants.length > 0 ? (
            <table>
              <thead><tr><th>Risk</th><th>Can</th><th>On</th><th>Granted by</th></tr></thead>
              <tbody>{e.grants.slice(0, 8).map((g, i) => (
                <tr key={i} title={g.why}><td><Severity s={g.risk} /></td><td className="mono">{g.actions.slice(0, 4).join(', ')}{g.actions.length > 4 ? ` +${g.actions.length - 4}` : ''}</td><td className="mono">{g.resource}</td><td className="muted">{g.via}</td></tr>
              ))}</tbody>
            </table>
          ) : !e.known && <p className="muted" style={{ margin: 0 }}>Connect the {e.canary === 'file' ? 'Kubernetes' : 'cloud'} integration so Holdfast can read this identity&apos;s real permissions.{b.permissions_error ? ` (${b.permissions_error})` : ''}</p>}
        </div>
      ))}
      {b.advice.length > 0 && <><h3 style={{ marginBottom: 4 }}>Shrink it</h3><ul style={{ margin: 0, paddingLeft: 18 }}>{b.advice.map(a => <li key={a}>{a}</li>)}</ul></>}
    </div>
  )
}
