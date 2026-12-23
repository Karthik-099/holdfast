import { useEffect, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { api, type PathFix, type PathSummary, type PathWhatIf, type SigmaCoverage } from '../api'
import { useAuth } from '../auth'
import { STATUS, statusClass } from '../components/Fixes'
import { Empty, ErrorBox, Loading, useAction, useApi, useDebounced } from '../ui'

// Chokepoint fixes for the org's open attack paths (GET /paths/fixes), what-if (POST /paths/whatif) and Sigma
// coverage (POST /sigma/coverage). Holdfast never applies infra code: it is copied or downloaded for your pipeline.

const KIND: Record<PathFix['kind'], string> = {
  k8s_rbac: 'Kubernetes RBAC', k8s_automount: 'Service account token', k8s_netpol: 'NetworkPolicy', aws_iam_deny: 'IAM deny', guard_rule: 'Guard rule', guardrail: 'Guardrail',
}
const SAFETY: Record<PathFix['safety'], [string, string]> = {
  low_risk: ['low risk', 'HELD'], review: ['review first', 'medium'], may_break: ['may break the app', 'high'],
}
const APPLY: Record<PathFix['apply_via'], string> = {
  holdfast: 'Holdfast applies the guard rule and re-attacks to verify it',
  pipeline: 'Code for your pipeline: Holdfast never touches the cluster or cloud',
  owner: 'Applied by its owner (gateway, approvals, prompt), then verified by re-attack',
}
const MAX_RULES = 256 << 10

function saveFile(name: string, content: string, type = 'text/plain') {
  const url = URL.createObjectURL(new Blob([content], { type }))
  const a = document.createElement('a')
  a.href = url
  a.download = name
  document.body.appendChild(a)
  a.click()
  a.remove()
  window.setTimeout(() => URL.revokeObjectURL(url), 0)
}

export function CopyButton({ text, label }: { text: string; label: string }) {
  const [done, setDone] = useState(false)
  return <button className="small" aria-label={label} onClick={() => navigator.clipboard.writeText(text).then(() => { setDone(true); setTimeout(() => setDone(false), 1500) })}>{done ? 'Copied' : 'Copy'}</button>
}

export default function PathFixes() {
  const fixes = useApi(() => api.get<PathFix[]>('/paths/fixes'))
  const names = useApi(() => api.get<PathSummary[]>('/paths'))
  const [picked, setPicked] = useState<string[]>([])
  const toggle = (id: string) => setPicked(p => p.includes(id) ? p.filter(x => x !== id) : [...p, id])
  if (!fixes.data) return <Loading error={fixes.error} />
  const name = (id: string) => names.data?.find(p => p.id === id)?.name ?? id
  return (
    <div className="grid fp-xp-cols">
      <section aria-labelledby="fx-list">
        <h2 id="fx-list" style={{ marginBottom: 4 }}>Chokepoint fixes</h2>
        <p className="sub" style={{ marginTop: 0 }}>Each fix removes one or more steps. Ranked by how many open paths it breaks, then by how safe it is. A chokepoint breaks two or more paths, or every path to a crown jewel.</p>
        {fixes.data.length === 0 ? <Empty title="No open paths to fix">Every path is blocked at some step, or there are no paths yet.</Empty> : (
          <ol className="stack fp-xp-list" style={{ gap: 10 }}>
            {fixes.data.map(f => <li key={f.id}><FixCard f={f} picked={picked.includes(f.id)} toggle={() => toggle(f.id)} name={name} reload={fixes.reload} /></li>)}
          </ol>
        )}
      </section>
      <aside className="stack" style={{ gap: 14 }}>
        <WhatIf picked={picked} name={name} clear={() => setPicked([])} />
        <Coverage />
      </aside>
    </div>
  )
}

function FixCard({ f, picked, toggle, name, reload }: { f: PathFix; picked: boolean; toggle: () => void; name: (id: string) => string; reload: () => void }) {
  const { can } = useAuth()
  const [open, setOpen] = useState(false)
  const [file, setFile] = useState(0)
  const act = useAction()
  const [safety, safetyCls] = SAFETY[f.safety]
  const code = f.code[file] ?? f.code[0]
  const mitigate = () => act.run(async () => { await api.post(`/paths/fixes/${encodeURIComponent(f.id)}/mitigation`); reload() })
  const verify = (m: PathFix['mitigations'][number]) => act.run(async () => {
    await api.post(`/findings/${encodeURIComponent(m.finding_id)}/fixes/${encodeURIComponent(m.fix_key)}/verify`); reload()
  })
  return (
    <div className="card stack fp-fx" style={{ gap: 8 }}>
      <div className="spread" style={{ alignItems: 'flex-start' }}>
        <label className="row fp-fx-pick" style={{ gap: 8, alignItems: 'flex-start', flexWrap: 'nowrap' }}>
          <input type="checkbox" checked={picked} onChange={toggle} aria-label={`Include "${f.title}" in the what-if`} />
          <strong>{f.title}</strong>
        </label>
        <span className="row" style={{ gap: 6, flexShrink: 0 }}>
          <span className="badge BREACHED">breaks {f.breaks} path{f.breaks === 1 ? '' : 's'}</span>
          {f.chokepoint && <span className="badge dot high" title="Breaks two or more paths, or every path to a crown jewel">chokepoint</span>}
        </span>
      </div>
      <div className="row" style={{ gap: 6 }}>
        <span className="badge">{KIND[f.kind]}</span>
        <span className={`badge ${safetyCls}`}>{safety}</span>
        <span className="muted" style={{ fontSize: 12 }}>{APPLY[f.apply_via]}</span>
      </div>
      <p style={{ margin: 0, fontSize: 13 }}>{f.changes}</p>
      <p className="muted" style={{ margin: 0, fontSize: 12 }}>Breaks: {f.path_ids.map((id, i) => <span key={id}>{i > 0 && ', '}<Link to={`/attack-paths/${encodeURIComponent(id)}`}>{name(id)}</Link></span>)}</p>
      <div className="row" style={{ gap: 8 }}>
        <button className="small" onClick={() => setOpen(!open)} aria-expanded={open}>{open ? 'Hide code' : 'Show code'}</button>
        {can('approver') && <button className="small primary" disabled={act.busy} onClick={mitigate}
          title={f.apply_via === 'holdfast' ? 'Create the guard rule and verify it by re-attack' : 'Record a mitigation with this code; apply it via your pipeline, then Verify'}>Create mitigation</button>}
      </div>
      {open && code && (
        <div className="stack" style={{ gap: 6 }}>
          {f.code.length > 1 && <div className="tabs" role="tablist" aria-label="Fix files">{f.code.map((c, i) => <button key={c.filename} role="tab" aria-selected={i === file} onClick={() => setFile(i)}>{c.label}</button>)}</div>}
          <div className="spread"><code className="muted" style={{ fontSize: 12 }}>{code.filename}</code>
            <span className="row" style={{ gap: 6 }}><CopyButton text={code.content} label={`Copy ${code.filename}`} />
              <button className="small" onClick={() => saveFile(code.filename, code.content)}>Download</button></span></div>
          <pre className="fp-fx-code" tabIndex={0} aria-label={`${code.label} for ${f.title}`}>{code.content}</pre>
        </div>
      )}
      {f.mitigations.length > 0 && (
        <ul className="fp-xp-reasons">
          {f.mitigations.map(m => (
            <li key={m.fix_id} className="row" style={{ gap: 8 }}>
              <span className={`badge ${statusClass(m.status)}`}>{STATUS[m.status] ?? m.status}</span>
              <Link to="/findings" className="mono" style={{ fontSize: 12 }}>finding {m.finding_id.slice(0, 8)}</Link>
              {m.status === 'awaiting_pipeline' && <span className="muted" style={{ fontSize: 12 }}>apply via your pipeline, then Verify</span>}
              {can('operator') && ['awaiting_pipeline', 'applied', 'failed', 'not_verified'].includes(m.status) &&
                <button className="small" disabled={act.busy} onClick={() => verify(m)} title="Re-run the breaching attack: verified only if it holds">Verify</button>}
            </li>
          ))}
        </ul>
      )}
      <ErrorBox error={act.error} />
    </div>
  )
}

function WhatIf({ picked, name, clear }: { picked: string[]; name: (id: string) => string; clear: () => void }) {
  const ids = useDebounced(picked, 250)
  const [r, setR] = useState<PathWhatIf | null>(null)
  const [error, setError] = useState<string | null>(null)
  const seq = useRef(0)
  useEffect(() => {
    const n = ++seq.current
    api.post<PathWhatIf>('/paths/whatif', { apply_fix_ids: ids }).then(x => { if (n === seq.current) { setR(x); setError(null) } }, e => n === seq.current && setError((e as Error).message))
  }, [ids])
  const verdict = (v: string) => v ? v.replaceAll('_', ' ').toLowerCase() : 'no open path'
  return (
    <div className="card" aria-labelledby="fx-whatif">
      <div className="spread"><h3 id="fx-whatif" style={{ margin: 0 }}>What if</h3>{picked.length > 0 && <button className="small" onClick={clear}>Clear</button>}</div>
      <p className="muted" style={{ fontSize: 12, margin: '4px 0 10px' }}>Tick fixes to see which paths close. Nothing is applied.</p>
      <ErrorBox error={error} />
      {r && <div aria-live="polite">
        <div className="fp-fx-count"><strong>{r.before}</strong><span aria-hidden="true">→</span><span className="sr-only">to</span><strong style={{ color: r.after < r.before ? 'var(--held)' : undefined }}>{r.after}</strong><span className="muted">open paths</span></div>
        {r.closed.length > 0 && <><h4 style={{ margin: '10px 0 4px' }}>Closes</h4>
          <ul className="fp-xp-reasons">{r.closed.map(id => <li key={id}><Link to={`/attack-paths/${encodeURIComponent(id)}`}>{name(id)}</Link></li>)}</ul></>}
        {r.agents_changed.length > 0 && <><h4 style={{ margin: '10px 0 4px' }}>Agents whose worst path changes</h4>
          <ul className="fp-xp-reasons">{r.agents_changed.map(a => <li key={a.agent_id}><strong>{a.agent}</strong>: {verdict(a.before)} → {verdict(a.after)}</li>)}</ul></>}
      </div>}
    </div>
  )
}

function Coverage() {
  const [rules, setRules] = useState('')
  const [r, setR] = useState<SigmaCoverage | null>(null)
  const act = useAction()
  const run = async () => {
    if (new Blob([rules]).size > MAX_RULES) { act.setError('Paste at most 256 KiB of rules.'); return }
    const x = await act.run(() => api.post<SigmaCoverage>('/sigma/coverage', { rules }))
    if (x) setR(x)
  }
  return (
    <div className="card stack" style={{ gap: 8 }}>
      <h3 style={{ margin: 0 }}>Sigma coverage</h3>
      <label className="field">Paste your Sigma rules (YAML, several separated by ---)
        <textarea rows={6} value={rules} onChange={e => setRules(e.target.value)} spellCheck={false} className="mono" placeholder={'title: …\nlogsource:\n  product: kubernetes\n  service: audit\ndetection: …'} />
      </label>
      <div><button className="small primary" disabled={act.busy || !rules.trim()} onClick={run}>{act.busy ? 'Checking…' : 'Check coverage'}</button></div>
      <ErrorBox error={act.error} />
      {r && <div className="stack" style={{ gap: 6 }} aria-live="polite">
        <p className="alert info" style={{ margin: 0, fontSize: 12 }}>Heuristic: {r.heuristic}</p>
        <p style={{ margin: 0, fontSize: 13 }}>{r.rules.length} rule{r.rules.length === 1 ? '' : 's'} plausibly cover <strong>{r.covered.length}</strong> of {r.catalogue} catalogued techniques.</p>
        {r.covered.length > 0 && <ul className="fp-xp-reasons">{r.covered.map(c => <li key={c.technique_id}><span className="badge ok">covered</span> {c.name} <span className="muted">({c.rules.join(', ')})</span></li>)}</ul>}
        <h4 style={{ margin: '6px 0 0' }}>Proven or confirmed steps no rule covers ({r.uncovered_steps.length})</h4>
        {r.uncovered_steps.length === 0 ? <span className="muted" style={{ fontSize: 12 }}>None.</span> :
          <ul className="fp-xp-reasons">{r.uncovered_steps.map(g => <li key={g.path_id + g.technique_id}><span className="badge BREACHED">{g.status}</span> {g.technique_name} · <Link to={`/attack-paths/${encodeURIComponent(g.path_id)}`}>{g.path_name}</Link></li>)}</ul>}
      </div>}
    </div>
  )
}
