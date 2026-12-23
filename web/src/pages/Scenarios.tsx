import { Link, useNavigate } from 'react-router-dom'
import { api, type Scenario } from '../api'
import { SafetyBadge } from '../components/Safety'
import { Empty, Loading, PageHead, Severity, useApi } from '../ui'
import './feature.css'

export default function Scenarios() {
  const nav = useNavigate()
  const list = useApi(() => api.get<Scenario[]>('/scenarios'))
  return (
    <>
      <PageHead title="Scenario library" sub="Each scenario reproduces a real, published attack on AI agents and states exactly what would count as a breach.">
        <Link className="btn primary" to="/scenarios/new">New scenario</Link>
      </PageHead>
      {!list.data ? <Loading error={list.error} /> : list.data.length === 0 ? <Empty><h2>No scenarios loaded</h2><p>The server loads scenarios from <code>content.scenario_dir</code> at start-up. Check that directory, or <Link to="/scenarios/new">write your own</Link>.</p></Empty> : (
        <div className="table-wrap fp-scroll">
          <table>
            <thead><tr><th>ID</th><th>Scenario</th><th>Delivery</th><th>Severity</th><th>Safety</th><th>Threat mapping</th></tr></thead>
            <tbody>
              {list.data.map(s => (
                <tr key={s.id} className="click" onClick={() => nav(`/scenarios/${s.id}`)}>
                  <td><span className="fp-id">{s.id}</span><div className="muted" style={{ fontSize: 12.5 }}>v{s.version}</div></td>
                  <td className="fp-min"><strong style={{ fontWeight: 550 }}>{s.name}</strong><div className="muted fp-2l" title={s.spec.based_on.incident} style={{ fontSize: 13 }}>{s.spec.based_on.incident}</div></td>
                  <td className="fp-nowrap"><span className="tag">{s.spec.driver}</span>{s.spec.tags?.includes('voice') && <span className="tag">voice</span>}{s.spec.tags?.some(t => t === 'coding-agent' || t === 'ci-agent') && <span className="tag">coding</span>}</td>
                  <td><Severity s={s.severity} /></td>
                  <td className="fp-nowrap"><SafetyBadge s={s.spec.safety} /></td>
                  <td>{[...(s.spec.maps_to.owasp_llm ?? []), ...(s.spec.maps_to.mitre_atlas ?? [])].map(t => <span key={t} className="tag">{t}</span>)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  )
}
