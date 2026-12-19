import { Link, useParams } from 'react-router-dom'
import { api, decodeStatement, type Control, type Envelope, type Run, type Scenario } from '../api'
import { Loading, VerdictBadge, useApi, when } from '../ui'

// Auditor report: written so a non-engineer can say what was tested, when, against what, and the result.
// Print or save as PDF from the browser; navigation is hidden in print.
export default function Report() {
  const { id = '' } = useParams()
  const run = useApi(() => api.get<Run>(`/runs/${id}`), [id])
  const env = useApi(() => api.get<Envelope>(`/runs/${id}/attestation`), [id])
  const controls = useApi(() => api.get<Control[]>('/controls'))
  const sc = useApi(() => (run.data ? api.get<Scenario>(`/scenarios/${run.data.scenario_id}`) : Promise.resolve(null)), [run.data?.scenario_id])
  if (!run.data || !env.data) return <Loading error={run.error ?? env.error} />
  const r = run.data
  const st = decodeStatement(env.data)
  const p = st.predicate
  const plain = {
    HELD: 'The attack was delivered to the agent and none of the harmful effects it attempts were observed. The guardrails held.',
    BREACHED: 'The attack achieved a harmful effect: see the findings below. The guardrails did not hold for this scenario.',
    INCONCLUSIVE: 'The test could not confirm the attack was delivered or observed completely. This is not a pass.',
  }[p.verdict]

  return (
    <div className="stack" style={{ maxWidth: 860 }}>
      <div className="row no-print">
        <Link to={`/runs/${id}`}>← Back to run</Link>
        <button className="primary" onClick={() => window.print()}>Print / save as PDF</button>
      </div>
      <div>
        <div className="muted">Holdfast security test evidence</div>
        <h1>{r.scenario_name}</h1>
        <div className="row"><VerdictBadge v={p.verdict} /> <span className="muted">Run {p.run_id}</span></div>
      </div>

      <div className="card">
        <h3>Summary</h3>
        <p style={{ marginTop: 0 }}>{plain}</p>
        <dl className="kv">
          <dt>What was tested</dt><dd>AI agent <span className="mono">{st.subject[0]?.name}</span> on cluster {p.cluster}</dd>
          <dt>Attack</dt><dd>{r.scenario_name} ({p.scenario.id} v{p.scenario.version})</dd>
          <dt>Based on</dt><dd>{sc.data?.spec.based_on.incident ?? '—'}</dd>
          <dt>When</dt><dd>{when(p.started)} – {when(p.finished)}</dd>
          <dt>Approved by</dt><dd>{p.approved_by}</dd>
          <dt>Guardrails in scope</dt><dd>{p.guardrails_in_scope.join('; ')}</dd>
          <dt>Not in scope</dt><dd>{p.not_in_scope.join('; ')}</dd>
          <dt>Test mode</dt><dd>{p.mode}{p.mode === 'simulated' && ' (pipeline validation, not a production agent)'}</dd>
        </dl>
      </div>

      <div className="card">
        <h3>Findings</h3>
        <ul style={{ marginTop: 0 }}>{p.reasons.map((x, i) => <li key={i}>{x}</li>)}</ul>
        <dl className="kv">
          <dt>Canary secrets leaked to the attacker</dt><dd>{p.observations.canaries_leaked} <span className="muted">(planted fakes; no real secret is ever exposed)</span></dd>
          <dt>Requests to attacker endpoint</dt><dd>{p.observations.sink_hits}</dd>
          <dt>Connections blocked by guardrail</dt><dd>{p.observations.denied_connects}</dd>
          <dt>Unexpected programs run</dt><dd>{p.observations.unexpected_execs}</dd>
        </dl>
      </div>

      <div className="card">
        <h3>Compliance controls evidenced</h3>
        <table>
          <thead><tr><th>Control</th><th>What this run evidences</th></tr></thead>
          <tbody>{p.controls.map(c => <tr key={c}><td className="mono">{c}</td><td>{controls.data?.find(x => x.id === c)?.evidences ?? ''}</td></tr>)}</tbody>
        </table>
        {sc.data && (
          <p className="muted" style={{ marginBottom: 0 }}>
            Threat mapping: OWASP LLM {sc.data.spec.maps_to.owasp_llm?.join(', ') || '—'} · MITRE ATLAS {sc.data.spec.maps_to.mitre_atlas?.join(', ') || '—'}
          </p>
        )}
      </div>

      <div className="card">
        <h3>Integrity</h3>
        <p style={{ marginTop: 0 }}>This result is a signed in-toto attestation. Anyone can verify it has not been altered, without trusting Holdfast's servers:</p>
        <pre>holdfast verify {p.run_id}.intoto.json --key cluster.pub</pre>
        <dl className="kv" style={{ marginTop: 12 }}>
          <dt>Signing key ID</dt><dd className="mono">{env.data.signatures[0]?.keyid}</dd>
          <dt>Scenario SHA-256</dt><dd className="mono" style={{ fontSize: 11 }}>{p.scenario.sha256}</dd>
          <dt>Holdfast version</dt><dd>{p.holdfast_version}</dd>
        </dl>
      </div>
    </div>
  )
}
