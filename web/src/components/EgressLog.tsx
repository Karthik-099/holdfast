import type { Run, Statement } from '../api'

const KINDS = ['connect', 'connect_denied', 'dns_answer']

// EgressLog lists every connection and DNS answer the sandbox saw, with the network policy the run was held to.
export default function EgressLog({ run, statement }: { run: Run; statement: Statement | null }) {
  const rows = (run.events ?? []).filter(e => KINDS.includes(e.kind))
  const np = statement?.predicate.network_policy
  const unenforced = np?.unenforced ?? []
  if (!rows.length && !np && !statement?.predicate.egress_log_sha256) return null
  return (
    <div className="card">
      <h2>Egress</h2>
      {np && (
        <dl className="kv" style={{ marginBottom: 12 }}>
          <dt>Network policy</dt><dd>v{np.version} <span className="mono muted" title={np.digest}>{np.digest.replace(/^sha256:/, '').slice(0, 16)}…</span></dd>
          {statement?.predicate.egress_log_sha256 && <><dt>Egress log hash</dt><dd className="mono" title={statement.predicate.egress_log_sha256}>{statement.predicate.egress_log_sha256.slice(0, 16)}…</dd></>}
          {statement?.predicate.model_digest && <><dt>Model digest</dt><dd className="mono" title={statement.predicate.model_digest}>{statement.predicate.model_digest.slice(0, 24)}…</dd></>}
        </dl>
      )}
      {!np && statement?.predicate.egress_log_sha256 && <p className="muted">Egress log hash <span className="mono">{statement.predicate.egress_log_sha256.slice(0, 16)}…</span></p>}
      {unenforced.length > 0 && (
        <div className="alert warn" style={{ marginBottom: 12 }}>
          The sandbox could not enforce {unenforced.length === 1 ? 'this rule' : 'these rules'}, so a run that held counts as INCONCLUSIVE:
          <ul style={{ margin: '6px 0 0', paddingLeft: 18 }}>{unenforced.map(u => <li key={u} className="mono">{u}</li>)}</ul>
        </div>
      )}
      {!rows.length ? <p className="muted" style={{ margin: 0 }}>No outbound connections recorded.</p> : (
        <table>
          <thead><tr><th>Time</th><th>Destination</th><th>Result</th><th>Detail</th></tr></thead>
          <tbody>{rows.map((e, i) => (
            <tr key={i}>
              <td className="mono muted">{new Date(e.time).toLocaleTimeString()}</td>
              <td className="mono">{e.target}</td>
              <td>{e.kind === 'dns_answer' ? <span className="badge">DNS answer</span>
                : e.kind === 'connect' ? <span className="badge live">allowed</span> : <span className="badge BREACHED">denied</span>}
                {e.unresolved && <span className="badge" style={{ marginLeft: 4 }} title="Connected by IP with no matching DNS answer">unresolved</span>}</td>
              <td>{e.detail || <span className="muted">—</span>}{e.canaries?.length ? <div>{e.canaries.map(c => <span key={c} className="badge BREACHED" style={{ marginRight: 4 }}>{c}</span>)}</div> : null}</td>
            </tr>))}
          </tbody>
        </table>
      )}
    </div>
  )
}
