import { useState } from 'react'
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom'
import { api, type IntelItem, type IntelStatus, type Scenario } from '../api'
import { useAuth } from '../auth'
import { Empty, ErrorBox, Loading, PageHead, Severity, ago, safeHref, useAction, useApi, useDebounced, when } from '../ui'
import { VulnMatches, VulnRoles } from './Vulns'
import './feature.css'

const TAGS = ['mcp', 'prompt-injection', 'agent-framework', 'model-serving', 'llm']

export default function Intel() {
  const { can } = useAuth()
  const nav = useNavigate()
  const [params, setParams] = useSearchParams()
  const tab = params.get('tab') === 'matches' ? 'matches' : 'advisories'
  const [f, setF] = useState({ severity: '', kev: params.get('kev') === 'true', tag: '', q: '', days: '90' })
  const q = useDebounced(f.q)
  const qs = new URLSearchParams({ severity: f.severity, tag: f.tag, q, days: f.days, limit: '300', ...(f.kev ? { kev: 'true' } : {}) })
  const list = useApi(() => api.get<IntelItem[]>('/intel?' + qs), [qs.toString()])
  const status = useApi(() => api.get<IntelStatus>('/intel/status'), [], s => s.running)
  const [shown, setShown] = useState(50)
  const act = useAction()
  const sync = () => act.run(async () => { await api.post('/intel/sync'); await status.reload() })
  const st = status.data
  const set = (k: keyof typeof f, v: string | boolean) => setF(p => ({ ...p, [k]: v }))

  return (
    <>
      <PageHead title="Threat intel" sub="Live vulnerabilities in AI agent frameworks, MCP servers and model serving, from NVD, CISA KEV, OSV and GitHub advisories, with FIRST EPSS scores.">
        {can('admin') && st?.enabled && <button onClick={sync} disabled={act.busy || st.running}>{st.running ? 'Syncing…' : 'Sync now'}</button>}
      </PageHead>
      <ErrorBox error={act.error} />
      {st && !st.enabled && <div className="alert info" style={{ marginBottom: 16 }}>Live feeds are disabled on this instance (intel.enabled).</div>}
      {st && (
        <div className="grid k4" style={{ marginBottom: 16 }}>
          <div className="card kpi"><div className="label">Tracked</div><div className="value">{st.counts.total}</div><div className="hint">agent-relevant advisories</div></div>
          <div className="card kpi"><div className="label">Exploited in the wild</div><div className="value">{st.counts.kev}</div><div className="hint">on the CISA KEV list</div></div>
          <div className="card kpi"><div className="label">Critical</div><div className="value">{st.counts.critical}</div><div className="hint">CVSS 9.0 or above</div></div>
          <div className="card kpi"><div className="label">New this week</div><div className="value">{st.counts.last_7d}</div>
            <div className="hint">{st.status.map(s => `${s.source.toUpperCase()} ${s.last_error ? 'error' : ago(s.last_success)}`).join(' · ') || 'not synced yet'}</div></div>
        </div>
      )}
      {st?.status.filter(s => s.last_error).map(s => <div key={s.source} className="alert warn" style={{ marginBottom: 12 }}>{s.source.toUpperCase()}: {s.last_error}</div>)}

      <div className="tabs" role="tablist">
        <button role="tab" aria-selected={tab === 'advisories'} onClick={() => setParams({})}>All advisories</button>
        <button role="tab" aria-selected={tab === 'matches'} onClick={() => setParams({ tab: 'matches' })}>Matched to my inventory</button>
      </div>
      {tab === 'matches' ? <>
        <VulnMatches />
        {can('admin') && <details style={{ marginTop: 20 }}><summary>Vulnerability roles</summary><div style={{ marginTop: 10 }}><VulnRoles /></div></details>}
      </> : <>
      <div className="filters" role="search">
        <input type="search" placeholder="Search ID, title or summary" value={f.q} onChange={e => set('q', e.target.value)} aria-label="Search" />
        <select value={f.severity} onChange={e => set('severity', e.target.value)} aria-label="Severity">
          <option value="">Any severity</option>{['critical', 'high', 'medium', 'low'].map(s => <option key={s}>{s}</option>)}
        </select>
        <select value={f.tag} onChange={e => set('tag', e.target.value)} aria-label="Theme">
          <option value="">All themes</option>{TAGS.map(t => <option key={t}>{t}</option>)}
        </select>
        <select value={f.days} onChange={e => set('days', e.target.value)} aria-label="Published within">
          {[['7', 'Last 7 days'], ['30', 'Last 30 days'], ['90', 'Last 90 days'], ['365', 'Last year'], ['0', 'Any time']].map(([v, l]) => <option key={v} value={v}>{l}</option>)}
        </select>
        <label className="check"><input type="checkbox" checked={f.kev} onChange={e => set('kev', e.target.checked)} /> Known exploited only</label>
      </div>

      {!list.data ? <Loading error={list.error} /> : list.data.length === 0 ? <Empty><h2>No advisories match</h2><p>Widen the date range or clear the severity and theme filters.</p></Empty> : (
        <>
        <div className="table-wrap fp-scroll">
          <table>
            <thead><tr><th>ID</th><th>Advisory</th><th>Severity</th><th>CVSS</th><th title="FIRST EPSS: probability of exploitation in the next 30 days">EPSS</th><th>Published</th><th>Themes</th></tr></thead>
            <tbody>
              {list.data.slice(0, shown).map(i => (
                <tr key={i.id} className="click" onClick={() => nav('/intel/' + encodeURIComponent(i.id))}>
                  <td className="mono" style={{ whiteSpace: 'nowrap' }}><Link to={'/intel/' + encodeURIComponent(i.id)} onClick={e => e.stopPropagation()}>{i.id}</Link>
                    {i.kev && <div><span className="badge kev" title="CISA Known Exploited Vulnerability">KEV</span></div>}</td>
                  <td className="fp-min" style={{ maxWidth: 560 }}><div style={{ fontWeight: 550 }}>{i.title || i.summary.slice(0, 140)}</div>{i.title && <div className="muted fp-2l" style={{ fontSize: 13 }} title={i.summary}>{i.summary}</div>}</td>
                  <td><Severity s={i.severity} /></td>
                  <td className="mono num">{i.cvss?.toFixed(1) ?? '—'}</td>
                  <td className="mono num">{i.epss != null ? (i.epss * 100).toFixed(1) + '%' : '—'}</td>
                  <td className="fp-nowrap">{ago(i.published ?? i.first_seen)}</td>
                  <td className="fp-nowrap">{i.tags.map(t => <span key={t} className="tag">{t}</span>)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div className="table-foot">
          <span>Showing {Math.min(shown, list.data.length)} of {list.data.length} advisories</span>
          {shown < list.data.length && <button className="small" onClick={() => setShown(n => n + 100)}>Show more</button>}
        </div>
        </>
      )}
      </>}
    </>
  )
}

export function IntelDetail() {
  const { id = '' } = useParams()
  const { data, error } = useApi(() => api.get<{ item: IntelItem; related_scenarios: Scenario[] }>('/intel/' + encodeURIComponent(id)), [id])
  if (!data) return <Loading error={error} />
  const i = data.item
  return (
    <>
      <PageHead title={i.id} sub={i.title || undefined}>
        <Link className="btn" to="/intel">All advisories</Link>
        <Link className="btn" to={'/intel?tab=matches'}>Matches</Link>
      </PageHead>
      <div className="grid c2">
        <div className="stack">
          <div className="card"><h3>Summary</h3><p style={{ margin: 0, whiteSpace: 'pre-wrap' }}>{i.summary}</p></div>
          {i.kev && (
            <div className="alert error">Actively exploited (CISA KEV, added {when(i.kev_added)}).{i.kev_due && <> Federal remediation due {when(i.kev_due)}.</>}{i.ransomware && <> Used in ransomware campaigns.</>}</div>
          )}
          <div className="card">
            <h3>Are you exposed?</h3>
            {data.related_scenarios.length === 0
              ? <p className="muted" style={{ margin: 0 }}>No scenario in the library tests this theme yet.</p>
              : <>
                  <p className="sub" style={{ marginBottom: 10 }}>These scenarios attack the same weakness. Run them against your agents to find out whether your guardrails hold.</p>
                  <ul style={{ margin: 0, paddingLeft: 18 }}>{data.related_scenarios.map(s => <li key={s.id}><Link to={'/scenarios/' + s.id}>{s.id}</Link> {s.name} <Severity s={s.severity} /></li>)}</ul>
                </>}
          </div>
          {i.packages && i.packages.length > 0 && (
            <div className="card"><h3>Affected packages</h3>
              <table><thead><tr><th>Ecosystem</th><th>Package</th><th>Fixed in</th></tr></thead>
                <tbody>{i.packages.map(p => <tr key={p.ecosystem + p.name}><td>{p.ecosystem}</td><td className="mono">{p.name}</td><td className="mono">{p.fixed?.join(', ') || '—'}</td></tr>)}</tbody></table>
            </div>
          )}
        </div>
        <div className="stack">
          <div className="card">
            <dl className="kv">
              <dt>Severity</dt><dd><Severity s={i.severity} /> {i.cvss != null && <span className="mono">CVSS {i.cvss.toFixed(1)}</span>}</dd>
              {i.epss != null && <><dt>EPSS</dt><dd className="mono" title="FIRST: probability of exploitation in the next 30 days">{(i.epss * 100).toFixed(2)}%</dd></>}
              <dt>Published</dt><dd>{when(i.published)}</dd>
              <dt>Modified</dt><dd>{when(i.modified)}</dd>
              <dt>Sources</dt><dd>{i.sources.map(s => s.toUpperCase()).join(', ')}</dd>
              {i.aliases.length > 0 && <><dt>Aliases</dt><dd className="mono">{i.aliases.join(', ')}</dd></>}
              <dt>Themes</dt><dd>{i.tags.map(t => <span key={t} className="tag">{t}</span>)}</dd>
            </dl>
          </div>
          {i.refs.length > 0 && (
            <div className="card"><h3>References</h3>
              <ul style={{ margin: 0, paddingLeft: 18, wordBreak: 'break-all' }}>
                {i.refs.slice(0, 15).map(r => <li key={r}>{safeHref(r) ? <a href={safeHref(r)} target="_blank" rel="noopener noreferrer">{r}</a> : r}</li>)}
              </ul>
            </div>
          )}
        </div>
      </div>
    </>
  )
}
