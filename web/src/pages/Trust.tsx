import { useParams } from 'react-router-dom'
import { api } from '../api'
import { Loading, Shield, useApi, when } from '../ui'

interface TrustData {
  org: string; score: number; trend: { at: string; score: number }[]; verdicts_90d: Record<string, number>
  scenarios_exercised_90d: number; signed_attestations: number; frameworks: string[]; last_assessed: string | null
}

const fw: Record<string, string> = { SOC2: 'SOC 2', ISO27001: 'ISO 27001', ISO42001: 'ISO 42001', EUAIA: 'EU AI Act', NISTAIRMF: 'NIST AI RMF' }

// Public, unauthenticated: an org's opt-in assurance page. Shows aggregates only.
export default function Trust() {
  const { slug = '' } = useParams()
  const { data, error } = useApi(() => api.get<TrustData>(`/public/trust/${encodeURIComponent(slug)}`), [slug])
  if (!data) return <div className="trust"><Loading error={error && 'This trust page does not exist or is not published.'} /></div>
  const v = data.verdicts_90d
  return (
    <div className="trust">
      <header><Shield size={28} /><div><h1>{data.org} · AI agent assurance</h1><p className="muted">Continuously attack-tested with Holdfast. Last assessed {when(data.last_assessed)}.</p></div></header>
      <div className="grid k4">
        <div className="card kpi"><div className="label">Posture score</div><div className="value">{data.score}<span className="muted" style={{ fontSize: 14 }}> / 100</span></div></div>
        <div className="card kpi"><div className="label">Attack runs held (90 days)</div><div className="value">{v.HELD ?? 0}</div><div className="hint">{v.BREACHED ?? 0} breached · {v.INCONCLUSIVE ?? 0} inconclusive</div></div>
        <div className="card kpi"><div className="label">Attack scenarios exercised</div><div className="value">{data.scenarios_exercised_90d}</div></div>
        <div className="card kpi"><div className="label">Signed attestations</div><div className="value">{data.signed_attestations}</div><div className="hint">in-toto / DSSE</div></div>
      </div>
      {data.frameworks.length > 0 && (
        <div className="card" style={{ marginTop: 16 }}><h2>Evidence maps to</h2>{data.frameworks.map(f => <span key={f} className="tag">{fw[f] ?? f}</span>)}</div>
      )}
      <p className="muted" style={{ marginTop: 24 }}>Verdicts come from a deterministic judge watching canary secrets during controlled attacks in an isolated twin. Each result is signed; auditors can verify it with <code>holdfast verify</code>.</p>
    </div>
  )
}
