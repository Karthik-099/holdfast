import { Fragment, useEffect, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { api, type Target } from '../api'
import { Empty, Loading, PageHead, Severity, ago, useApi, useDebounced, useSort } from '../ui'
import './feature.css'

export default function Inventory() {
  const [params, setParams] = useSearchParams()
  const [open, setOpen] = useState<string | null>(null)
  const get = (k: string) => params.get(k) ?? ''
  const set = (k: string, v: string) => { const p = new URLSearchParams(params); if (v) p.set(k, v); else p.delete(k); setParams(p, { replace: true }) }
  // the search box is local state; it reaches the URL (and the API) once typing pauses
  const [search, setSearch] = useState(get('q'))
  const debounced = useDebounced(search)
  useEffect(() => { if (debounced !== get('q')) set('q', debounced) }, [debounced]) // eslint-disable-line react-hooks/exhaustive-deps
  const list = useApi(() => api.get<Target[]>('/targets?' + params), [params.toString()])
  const { sorted, Th } = useSort(list.data, {
    name: t => t.name, kind: t => t.kind, source: t => t.integration_name,
    findings: t => t.findings.length ? 10 * (4 - order.indexOf(worst(t))) + t.findings.length : 0, seen: t => t.last_seen,
  }, '-findings')
  const providers = [...new Set(list.data?.map(t => t.provider) ?? [])]

  return (
    <>
      <PageHead title="Inventory" sub="AI agents, MCP servers and model endpoints found by discovery, with the risks visible from configuration alone. Attack runs then prove whether guardrails hold." />
      <div className="filters" role="search">
        <input type="search" placeholder="Search name or reference" value={search} onChange={e => setSearch(e.target.value)} aria-label="Search" />
        <select value={get('provider')} onChange={e => set('provider', e.target.value)} aria-label="Platform">
          <option value="">All platforms</option>{providers.map(p => <option key={p}>{p}</option>)}
        </select>
        <label className="check"><input type="checkbox" checked={get('findings') === 'true'} onChange={e => set('findings', e.target.checked ? 'true' : '')} /> With findings only</label>
        {get('integration') && <button className="small" onClick={() => set('integration', '')}>Clear integration filter</button>}
      </div>
      {!list.data ? <Loading error={list.error} /> : list.data.length === 0 ? <Empty><h2>Nothing discovered yet</h2><p>Connect Kubernetes, a cloud account, Docker hosts or MCP servers and Holdfast finds the agents, model endpoints and tools on them.</p><Link className="btn primary" to="/integrations">Connect a platform</Link></Empty> : (
        <div className="table-wrap fp-scroll" data-tour="inventory-table">
          <table>
            <thead><tr><Th k="name">Name</Th><Th k="kind">Kind</Th><Th k="source">Source</Th><th>Why it looks like an agent</th><Th k="findings">Findings</Th><Th k="seen">Last seen</Th></tr></thead>
            <tbody>
              {sorted.map(t => (
                <Fragment key={t.id}>
                  <tr className="click" onClick={() => setOpen(open === t.id ? null : t.id)} aria-expanded={open === t.id}>
                    <td><strong>{t.name}</strong><div className="muted fp-id fp-clip w32" title={t.ref}>{t.ref}</div></td>
                    <td className="fp-nowrap"><span className="tag">{t.kind}</span></td>
                    <td className="fp-nowrap">{t.integration_name}<div className="muted" style={{ fontSize: 12.5 }}>via {t.cluster_name}</div></td>
                    <td>{t.signals.slice(0, 3).map(s => <span key={s} className="tag">{s}</span>)}{t.signals.length > 3 && <span className="muted">+{t.signals.length - 3}</span>}</td>
                    <td className="fp-nowrap">{t.findings.length === 0 ? <span className="muted">none</span> : <Severity s={worst(t)} />} {t.findings.length > 0 && <span className="muted">{t.findings.length}</span>}</td>
                    <td className="fp-nowrap">{ago(t.last_seen)}</td>
                  </tr>
                  {open === t.id && (
                    <tr className="detail"><td colSpan={6}>
                      <div className="grid h2">
                        <div><h3>Findings</h3>{t.findings.length === 0 ? <p className="muted">No configuration risks spotted.</p> : (
                          <ul className="findings">{t.findings.map((f, i) => <li key={i}><Severity s={f.severity} /><div><strong>{f.title}</strong><div className="muted mono">{f.rule}</div>{f.detail && <div>{f.detail}</div>}</div></li>)}</ul>)}</div>
                        <div><h3>Attributes</h3>{Object.keys(t.attributes ?? {}).length === 0 ? <p className="muted">None recorded.</p> : (
                          <dl className="kv">{Object.entries(t.attributes).map(([k, v]) => <div key={k} style={{ display: 'contents' }}><dt>{k}</dt><dd className="mono" style={{ fontSize: 12.5 }}>{typeof v === 'object' && v !== null ? (Array.isArray(v) ? v.join(', ') : JSON.stringify(v)) : String(v)}</dd></div>)}</dl>)}
                          <p className="muted" style={{ fontSize: 13 }}>Full reference <span className="fp-id" style={{ wordBreak: 'break-all', whiteSpace: 'normal' }}>{t.ref}</span> · first seen {ago(t.first_seen)}</p></div>
                      </div>
                    </td></tr>
                  )}
                </Fragment>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  )
}

const order = ['critical', 'high', 'medium', 'low']
const worst = (t: Target) => t.findings.map(f => f.severity).sort((a, b) => order.indexOf(a) - order.indexOf(b))[0]
