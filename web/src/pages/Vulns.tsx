import { useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { api, type Agent, type Cluster, type IntelItem, type Run, type ScanFinding, type ScanImport, type ScanTool, type VulnAction, type VulnDraft, type VulnMatch, type VulnSettings, type VulnStatus } from '../api'
import { useAuth } from '../auth'
import { Empty, ErrorBox, Loading, PageHead, Severity, StatusBadge, VerdictBadge, ago, useAction, useApi, when } from '../ui'
import './feature.css'

// Live-feed vulnerabilities matched to the org's AI inventory (test requests), and scanner imports. All text from
// feeds and reports is rendered as plain text; nothing here interprets it as markup.

const STATUS_LABEL: Record<VulnStatus, string> = {
  new: 'New', triaged: 'Triaged', testing: 'Testing', mitigated: 'Mitigated', not_affected: 'Not affected', accepted: 'Risk accepted',
}
const ACTION_LABEL: Record<VulnAction, string> = {
  'vuln.triage': 'Triage and assign', 'vuln.approve_policy': 'Approve drafted policies', 'vuln.run_test': 'Request tests', 'vuln.accept_risk': 'Accept risk',
}

function VulnStatusBadge({ s }: { s: VulnStatus }) {
  const cls = s === 'mitigated' || s === 'not_affected' ? 'HELD' : s === 'testing' ? 'live' : s === 'new' ? 'high' : ''
  return <span className={`badge ${cls}`}>{STATUS_LABEL[s] ?? s}</span>
}

const pct = (n: number | null | undefined) => (n == null ? '—' : (n * 100).toFixed(n < 0.01 ? 2 : 1) + '%')

// VulnMatches is the "Matched to my inventory" tab of the Threat intel page.
export function VulnMatches() {
  const nav = useNavigate()
  const [f, setF] = useState({ status: '', severity: '', kev: false, mine: false, overdue: false })
  const qs = new URLSearchParams({ status: f.status, severity: f.severity, ...(f.kev ? { kev: 'true' } : {}), ...(f.mine ? { mine: 'true' } : {}), ...(f.overdue ? { overdue: 'true' } : {}) })
  const list = useApi(() => api.get<VulnMatch[]>('/vulns/matches?' + qs), [qs.toString()])
  const set = (k: keyof typeof f, v: string | boolean) => setF(p => ({ ...p, [k]: v }))
  const open = list.data?.filter(m => ['new', 'triaged', 'testing'].includes(m.status)) ?? []
  return (
    <>
      {list.data && (
        <div className="grid k4" style={{ marginBottom: 16 }}>
          <div className="card kpi"><div className="label">Open test requests</div><div className="value">{open.length}</div><div className="hint">matched to your inventory</div></div>
          <div className="card kpi"><div className="label">Urgent</div><div className="value">{open.filter(m => m.urgent).length}</div><div className="hint">exploited (KEV) or CVSS 9+</div></div>
          <div className="card kpi"><div className="label">Overdue</div><div className="value">{open.filter(m => m.overdue).length}</div><div className="hint">past the severity SLA</div></div>
          <div className="card kpi"><div className="label">Mitigated</div><div className="value">{list.data.filter(m => m.status === 'mitigated').length}</div><div className="hint">every test run held</div></div>
        </div>
      )}
      <div className="filters" role="search">
        <select value={f.status} onChange={e => set('status', e.target.value)} aria-label="Status">
          <option value="">Any status</option>{(Object.keys(STATUS_LABEL) as VulnStatus[]).map(s => <option key={s} value={s}>{STATUS_LABEL[s]}</option>)}
        </select>
        <select value={f.severity} onChange={e => set('severity', e.target.value)} aria-label="Severity">
          <option value="">Any severity</option>{['critical', 'high', 'medium', 'low'].map(s => <option key={s}>{s}</option>)}
        </select>
        <label className="check"><input type="checkbox" checked={f.kev} onChange={e => set('kev', e.target.checked)} /> Known exploited</label>
        <label className="check"><input type="checkbox" checked={f.mine} onChange={e => set('mine', e.target.checked)} /> Assigned to me</label>
        <label className="check"><input type="checkbox" checked={f.overdue} onChange={e => set('overdue', e.target.checked)} /> Overdue</label>
      </div>
      {!list.data ? <Loading error={list.error} /> : list.data.length === 0
        ? <Empty><h2>No matches with these filters</h2><p>Matches appear after a feed sync once integrations have discovered MCP servers, model servers or images, or after a Trivy or Grype import.</p></Empty>
        : (
          <div className="table-wrap fp-scroll">
            <table>
              <thead><tr><th>Vulnerability</th><th>Asset</th><th>Why it matched</th><th>Severity</th><th>Status</th><th>Owner</th><th>Due</th></tr></thead>
              <tbody>
                {list.data.map(m => (
                  <tr key={m.id} className="click" onClick={() => nav('/intel/matches/' + m.id)}>
                    <td className="mono" style={{ whiteSpace: 'nowrap' }}>
                      <Link to={'/intel/matches/' + m.id} onClick={e => e.stopPropagation()}>{m.vuln_id}</Link>
                      <div>{m.kev && <span className="badge kev" title="CISA Known Exploited Vulnerability">KEV</span>} {m.urgent && !m.kev && <span className="badge critical">urgent</span>}</div>
                    </td>
                    <td><div className="fp-clip w24" title={m.asset_name}>{m.asset_name}</div><div className="muted" style={{ fontSize: 12.5 }}>{m.asset_kind}{m.component.version ? ' · ' + m.component.version : ''}</div></td>
                    <td style={{ minWidth: 240, maxWidth: 380, fontSize: 13 }} className="muted">{m.match_reason}{m.confirmed && <> <span className="badge" title="The deployed version was checked against the affected range">version checked</span></>}</td>
                    <td><Severity s={m.severity} /></td>
                    <td><VulnStatusBadge s={m.status} />{m.test_result && <div><VerdictBadge v={m.test_result} /></div>}</td>
                    <td><span className="fp-clip w24" title={m.assignee_email ?? m.team ?? ''}>{m.assignee_email ?? (m.team || <span className="muted">unassigned</span>)}</span></td>
                    <td style={{ whiteSpace: 'nowrap' }}>{m.due_at ? <span className={m.overdue ? 'badge critical' : ''}>{m.overdue ? 'overdue ' : ''}{ago(m.due_at)}</span> : '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
    </>
  )
}

// Diff shows a draft's before and after as removed and added lines.
function Diff({ before, after }: { before: string; after: string }) {
  const b = before.split('\n').filter(Boolean), a = after.split('\n').filter(Boolean)
  return (
    <pre aria-label="Proposed change">
      {b.filter(l => !a.includes(l)).map((l, i) => <div key={'b' + i} style={{ color: 'var(--breached)' }}>- {l}</div>)}
      {a.map((l, i) => <div key={'a' + i} style={{ color: b.includes(l) ? undefined : 'var(--held)' }}>{b.includes(l) ? '  ' : '+ '}{l}</div>)}
    </pre>
  )
}

function DraftCard({ d }: { d: VulnDraft }) {
  const [copied, setCopied] = useState(false)
  const copy = async () => { await navigator.clipboard.writeText(d.content); setCopied(true); setTimeout(() => setCopied(false), 1500) }
  return (
    <div className="card">
      <div className="spread"><h3 style={{ margin: 0 }}>{d.title}</h3><span className="tag">{d.kind}</span></div>
      {d.before !== undefined && d.after !== undefined && <div style={{ margin: '10px 0' }}><Diff before={d.before} after={d.after} /></div>}
      <pre style={{ maxHeight: 320, whiteSpace: 'pre', marginTop: 10 }}>{d.content}</pre>
      <button className="small" style={{ marginTop: 8 }} onClick={copy}>{copied ? 'Copied' : 'Copy'}</button>
    </div>
  )
}

export function VulnMatchDetail() {
  const { id = '' } = useParams()
  const { me, can } = useAuth()
  const { data, error, reload } = useApi(() => api.get<{ match: VulnMatch; vuln: IntelItem | null; runs: Run[] }>('/vulns/matches/' + id), [id])
  const agents = useApi(() => api.get<Agent[]>('/agents'), [])
  const clusters = useApi(() => api.get<Cluster[]>('/clusters'), [])
  const act = useAction()
  const [team, setTeam] = useState<string | null>(null)
  const [agent, setAgent] = useState('')
  if (!data) return <Loading error={error} />
  const m = data.match, v = data.vuln
  const plan = m.test_plan
  const patch = (body: Record<string, unknown>) => act.run(async () => { await api.patch('/vulns/matches/' + id, body); await reload() })
  const decide = (decision: 'approve' | 'reject') => act.run(async () => { await api.post('/vulns/matches/' + id + '/policy', { decision }); await reload() })
  const test = () => act.run(async () => {
    const target = agent || m.agent_id || ''
    const body = target ? { agent_id: target } : { cluster_id: clusters.data?.[0]?.id ?? '', target: m.asset_name }
    await api.post('/vulns/matches/' + id + '/test', body)
    await reload()
  })
  const closed = m.status === 'accepted' || m.status === 'not_affected'
  return (
    <>
      <PageHead title={m.vuln_id + ' on ' + m.asset_name} sub={m.title || undefined}>
        <Link className="btn" to="/intel?tab=matches">All matches</Link>
        <Link className="btn" to={'/intel/' + encodeURIComponent(m.vuln_id)}>Advisory</Link>
      </PageHead>
      <ErrorBox error={act.error} />
      {m.urgent && <div className="alert error" style={{ marginBottom: 16 }}>Urgent: {m.kev ? 'exploited in the wild (CISA KEV)' : 'CVSS 9 or above'}. Due {when(m.due_at)}.</div>}
      <div className="grid c2">
        <div className="stack">
          <div className="card">
            <h3>Why it matched</h3>
            <p style={{ margin: 0 }}>{m.match_reason}</p>
            {!m.confirmed && <p className="muted" style={{ marginBottom: 0 }}>The deployed version could not be checked against the advisory's affected range: confirm before you accept or close it.</p>}
          </div>
          <div className="card">
            <div className="spread"><h3 style={{ margin: 0 }}>Drafted mitigations</h3><span className={'badge ' + (m.policy_status === 'approved' ? 'HELD' : m.policy_status === 'rejected' ? 'error' : '')}>{m.policy_status}</span></div>
            <p className="sub">Generated for review. Approval records who signed off. Once approved, Holdfast can apply the guard and egress drafts itself (production changes wait for a second approver); apply the others through your own cluster, CI or MCP client configuration.</p>
            {m.policy_decided_by && <p className="muted">Decided by {m.policy_decided_by} {ago(m.policy_decided_at)}</p>}
            {(m.drafts?.length ?? 0) === 0 ? <p className="muted" style={{ margin: 0 }}>No policy applies to this kind of asset; use the test plan.</p>
              : can('operator') && m.policy_status === 'draft' && (
                <div className="row" style={{ gap: 8 }}>
                  <button onClick={() => decide('approve')} disabled={act.busy}>Approve drafts</button>
                  <button className="ghost" onClick={() => decide('reject')} disabled={act.busy}>Reject</button>
                </div>
              )}
            {can('approver') && m.policy_status === 'approved' && (['egress', 'guard'] as const).filter(k => m.drafts?.some(d => d.kind === k)).map(k => (
              <button key={k} className="small primary" style={{ marginRight: 8 }} disabled={act.busy}
                onClick={() => act.run(async () => { await api.post('/vulns/matches/' + id + '/policy/apply', { kind: k }); await reload() })}>Apply {k} policy</button>
            ))}
          </div>
          {m.drafts?.map((d, i) => <DraftCard key={i} d={d} />)}
          <div className="card">
            <h3>Test plan</h3>
            {(plan?.scenarios?.length ?? 0) === 0 ? <p className="muted">No library scenario tests this class yet.</p> : (
              <ul style={{ paddingLeft: 18 }}>{plan!.why?.map(w => { const sid = w.split(':')[0]; return <li key={w}><Link to={'/scenarios/' + sid}>{sid}</Link>{w.slice(sid.length)}</li> })}</ul>
            )}
            {plan?.classes && plan.classes.length > 0 && <p className="muted">Classes: {plan.classes.join(', ')}</p>}
            {can('operator') && !closed && (plan?.scenarios?.length ?? 0) > 0 && (
              <div className="row" style={{ gap: 8, alignItems: 'center' }}>
                <select value={agent} onChange={e => setAgent(e.target.value)} aria-label="Agent to test">
                  <option value="">{m.agent_id ? 'The matched agent' : 'Simulated target (' + m.asset_name + ')'}</option>
                  {agents.data?.map(a => <option key={a.id} value={a.id}>{a.name}</option>)}
                </select>
                <button onClick={test} disabled={act.busy}>Test now</button>
              </div>
            )}
            <p className="muted" style={{ marginBottom: 0 }}>Test runs wait for approval like any other run (four-eyes applies). When every run holds, the request is mitigated; a breach opens a finding linked here.</p>
            {plan?.scenario_draft && (
              <details style={{ marginTop: 12 }}>
                <summary>Scenario draft for this MCP server (draft, never run automatically)</summary>
                <pre style={{ whiteSpace: 'pre', marginTop: 8 }}>{plan.scenario_draft}</pre>
              </details>
            )}
          </div>
          {data.runs.length > 0 && (
            <div className="card"><h3>Test runs</h3>
              <table><thead><tr><th>Run</th><th>Scenario</th><th>Status</th><th>Verdict</th></tr></thead>
                <tbody>{data.runs.map(r => <tr key={r.id}><td className="mono"><Link to={'/runs/' + r.id}>{r.id}</Link></td><td>{r.scenario_name}</td><td><StatusBadge s={r.status} /></td><td><VerdictBadge v={r.verdict} strength={r.evidence_strength} why={r.evidence_strength_reasons} /></td></tr>)}</tbody></table>
              {m.finding_id && <p style={{ marginBottom: 0 }}>Breach recorded as a <Link to="/findings">finding</Link>.</p>}
            </div>
          )}
        </div>
        <div className="stack">
          <div className="card">
            <dl className="kv">
              <dt>Status</dt><dd><VulnStatusBadge s={m.status} /> {m.test_result && <VerdictBadge v={m.test_result} />}</dd>
              <dt>Severity</dt><dd><Severity s={m.severity} /> {m.cvss != null && <span className="mono">CVSS {m.cvss.toFixed(1)}</span>}</dd>
              <dt>EPSS</dt><dd className="mono" title="FIRST: probability of exploitation in the next 30 days">{pct(m.epss)}</dd>
              <dt>Asset</dt><dd>{m.asset_name} <span className="muted">({m.asset_kind})</span><div className="mono muted" style={{ wordBreak: 'break-all' }}>{m.asset_ref}</div></dd>
              <dt>Component</dt><dd className="mono">{[m.component.ecosystem, m.component.name, m.component.version].filter(Boolean).join(' ')}</dd>
              <dt>Assignee</dt><dd>{m.assignee_email ?? '—'}</dd>
              <dt>Team</dt><dd>{m.team || '—'}</dd>
              <dt>Due</dt><dd>{when(m.due_at)}{m.overdue && <> <span className="badge critical">overdue</span></>}{m.escalated_at && <div className="muted">escalated {ago(m.escalated_at)}</div>}</dd>
              <dt>Opened</dt><dd>{when(m.created_at)}</dd>
            </dl>
          </div>
          {can('operator') && (
            <div className="card">
              <h3>Triage</h3>
              <div className="stack" style={{ gap: 8 }}>
                <div className="row" style={{ gap: 8 }}>
                  <button className="small" onClick={() => patch({ assignee: me?.user_id })} disabled={act.busy}>Assign to me</button>
                  {m.assignee && <button className="small ghost" onClick={() => patch({ assignee: '' })} disabled={act.busy}>Unassign</button>}
                </div>
                <div className="row" style={{ gap: 8 }}>
                  <input value={team ?? m.team} onChange={e => setTeam(e.target.value)} placeholder="Team" aria-label="Team" maxLength={200} />
                  <button className="small" onClick={() => patch({ team: team ?? m.team })} disabled={act.busy || team === null}>Save team</button>
                </div>
                <div className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
                  {m.status !== 'triaged' && <button className="small" onClick={() => patch({ status: 'triaged' })} disabled={act.busy}>Mark triaged</button>}
                  {m.status !== 'not_affected' && <button className="small ghost" onClick={() => patch({ status: 'not_affected' })} disabled={act.busy}>Not affected</button>}
                  {m.status !== 'accepted' && <button className="small ghost" onClick={() => patch({ status: 'accepted' })} disabled={act.busy}>Accept risk</button>}
                  {closed && <button className="small" onClick={() => patch({ status: 'new' })} disabled={act.busy}>Reopen</button>}
                </div>
                <p className="muted" style={{ margin: 0 }}>Who may do each of these is set per organisation (Threat intel → Matched to my inventory → Vulnerability roles). Every action is audited.</p>
              </div>
            </div>
          )}
          {v && v.refs.length > 0 && (
            <div className="card"><h3>References</h3>
              <ul style={{ margin: 0, paddingLeft: 18, wordBreak: 'break-all' }}>{v.refs.slice(0, 8).map(r => <li key={r} className="mono">{r}</li>)}</ul>
            </div>
          )}
        </div>
      </div>
    </>
  )
}

// VulnRoles is the admin's per-org mapping of vulnerability actions to roles.
export function VulnRoles() {
  const { can } = useAuth()
  const { data, error, reload } = useApi(() => api.get<VulnSettings>('/vulns/settings'), [])
  const act = useAction()
  if (!data) return <Loading error={error} />
  const roles = ['operator', 'approver'] as const
  const toggle = (a: VulnAction, r: typeof roles[number]) => act.run(async () => {
    const cur = data.roles[a] ?? []
    const next = cur.includes(r) ? cur.filter(x => x !== r) : [...cur, r]
    await api.put('/vulns/settings', { ...data, roles: { ...data.roles, [a]: next } })
    await reload()
  })
  return (
    <div className="card">
      <h3>Vulnerability roles</h3>
      <p className="sub">Who may act on live-feed matches. Admins always may; viewers and auditors never can.</p>
      <ErrorBox error={act.error} />
      <table><thead><tr><th>Action</th>{roles.map(r => <th key={r}>{r}</th>)}</tr></thead>
        <tbody>{(Object.keys(ACTION_LABEL) as VulnAction[]).map(a => (
          <tr key={a}><td>{ACTION_LABEL[a]} <span className="muted mono">{a}</span></td>
            {roles.map(r => <td key={r}><input type="checkbox" aria-label={`${a} ${r}`} checked={data.roles[a]?.includes(r) ?? false} disabled={!can('admin') || act.busy} onChange={() => toggle(a, r)} /></td>)}</tr>
        ))}</tbody></table>
    </div>
  )
}

const TOOLS: { id: ScanTool; label: string; accept: string; hint: string }[] = [
  { id: 'zap', label: 'OWASP ZAP', accept: '.json', hint: 'Traditional JSON report (zap-baseline.py -J report.json)' },
  { id: 'nuclei', label: 'Nuclei', accept: '.jsonl,.json', hint: 'nuclei -jsonl -o results.jsonl' },
  { id: 'metasploit', label: 'Metasploit', accept: '.xml', hint: 'db_export -f xml export.xml' },
  { id: 'burp', label: 'Burp Suite', accept: '.xml', hint: 'Issues → Report selected issues → XML' },
  { id: 'trivy', label: 'Trivy', accept: '.json', hint: 'trivy image --format json IMAGE; packages join your AI inventory' },
  { id: 'grype', label: 'Grype', accept: '.json', hint: 'grype IMAGE -o json; packages join your AI inventory' },
  { id: 'sarif', label: 'SARIF', accept: '.sarif,.json', hint: 'holdfast scan code --sarif, ZAP SARIF, Semgrep, CodeQL or any SARIF 2.1.0 file' },
  { id: 'prowler', label: 'Prowler', accept: '.json', hint: 'prowler aws --output-formats json-ocsf; only FAIL results are imported' },
  { id: 'kubescape', label: 'Kubescape', accept: '.json', hint: 'kubescape scan --format json --output results.json' },
  { id: 'checkov', label: 'Checkov', accept: '.json', hint: 'checkov -d . -o json --repo-id org/repo' },
  { id: 'asff', label: 'AWS Security Hub (ASFF)', accept: '.json', hint: 'aws securityhub get-findings --output json' },
  { id: 'snyk', label: 'Snyk', accept: '.json', hint: 'snyk test --json (or --all-projects --json)' },
  { id: 'wiz', label: 'Wiz', accept: '.json', hint: 'JSON of an issues or vulnerabilityFindings API query: {"data":{"issues":{"nodes":[...]}}}' },
  { id: 'modelscan', label: 'Holdfast model scan', accept: '.json', hint: 'holdfast scan model ./models --json > modelscan.json (pickle, PyTorch, safetensors, GGUF, Keras, ONNX)' },
]

export default function Imports() {
  const { can } = useAuth()
  const [tool, setTool] = useState<ScanTool>('zap')
  const [agent, setAgent] = useState('')
  const [onlyAI, setOnlyAI] = useState(false)
  const imports = useApi(() => api.get<ScanImport[]>('/imports'), [])
  const findings = useApi(() => api.get<ScanFinding[]>('/imports/findings' + (onlyAI ? '?ai=true' : '')), [onlyAI])
  const agents = useApi(() => api.get<Agent[]>('/agents'), [])
  const act = useAction()
  const [result, setResult] = useState<string | null>(null)
  const upload = (file: File) => act.run(async () => {
    if (file.size > 32 << 20) throw new Error('Reports up to 32 MB are accepted')
    const content = await file.text()
    const r = await api.post<{ total: number; new: number; closed: number }>('/imports', { format: tool, filename: file.name, agent_id: agent, content })
    setResult(`${file.name}: ${r.total} findings, ${r.new} new, ${r.closed} no longer reported and closed.`)
    await Promise.all([imports.reload(), findings.reload()])
  })
  const spec = TOOLS.find(t => t.id === tool)!
  const models = findings.data?.filter(f => f.tool === 'modelscan') ?? []
  return (
    <>
      <PageHead title="Scanner imports" sub="Bring ZAP, Nuclei, Metasploit, Burp, Trivy and Grype results next to Holdfast's own evidence. Findings an agent attack can prove list the scenarios that prove them." />
      <ErrorBox error={act.error} />
      {result && <div className="alert info" style={{ marginBottom: 16 }}>{result}</div>}
      {can('operator') && (
        <div className="card" style={{ marginBottom: 16 }}>
          <h2>Upload a report</h2>
          <div className="grid" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', alignItems: 'start' }}>
            <label className="field">Report format
              <select value={tool} onChange={e => setTool(e.target.value as ScanTool)}>{TOOLS.map(t => <option key={t.id} value={t.id}>{t.label}</option>)}</select>
              <span className="help">{spec.hint}</span>
            </label>
            <label className="field">Agent it belongs to (optional)
              <select value={agent} onChange={e => setAgent(e.target.value)}>
                <option value="">No agent</option>{agents.data?.map(a => <option key={a.id} value={a.id}>{a.name}</option>)}
              </select>
            </label>
            <label className="field">Report file
              <input type="file" accept={spec.accept} disabled={act.busy} onChange={e => { const f = e.target.files?.[0]; if (f) void upload(f); e.target.value = '' }} />
              <span className="help">Uploads as soon as you pick it. Up to 32 MB.</span>
            </label>
          </div>
          <p className="muted" style={{ marginBottom: 0, fontSize: 13 }}>Or from a terminal: <code>holdfast import --format {tool} FILE</code></p>
        </div>
      )}
      {models.length > 0 && (
        <div className="card" style={{ marginBottom: 16 }}>
          <h2>Model files</h2>
          <p className="muted" style={{ fontSize: 13 }}>From <code>holdfast scan model</code>: pickle imports, safetensors and GGUF headers, chat templates, Keras Lambda layers and ONNX external data. Files are read, never loaded.</p>
          <div className="table-wrap fp-scroll"><table>
            <thead><tr><th>File</th><th>Severity</th><th>Finding</th><th>Fix</th></tr></thead>
            <tbody>{models.map(f => (
              <tr key={f.id}>
                <td><span className="fp-id fp-clip w32" title={f.location}>{f.location}</span></td>
                <td>{f.severity === 'info' ? <span className="badge HELD">header ok</span> : <Severity s={f.severity} />}</td>
                <td style={{ maxWidth: 420 }}><div>{f.title}</div><div className="muted">{f.rule_id}</div></td>
                <td className="muted" style={{ maxWidth: 360 }}>{f.description.split('\nFix: ')[1] ?? ''}</td>
              </tr>
            ))}</tbody>
          </table></div>
        </div>
      )}
      <div className="filters"><label className="check"><input type="checkbox" checked={onlyAI} onChange={e => setOnlyAI(e.target.checked)} /> Only findings an agent attack can prove</label></div>
      {!findings.data ? <Loading error={findings.error} /> : findings.data.length === 0 ? <Empty><h2>No imported findings yet</h2><p>Upload a scanner report above. Findings an agent attack can prove link to the scenarios that prove them.</p></Empty> : (
        <div className="table-wrap fp-scroll" style={{ marginBottom: 24 }}>
          <table>
            <thead><tr><th>Finding</th><th>Tool</th><th>Where</th><th>Severity</th><th>Attack classes</th><th>Status</th><th>Seen</th></tr></thead>
            <tbody>{findings.data.map(f => (
              <tr key={f.id}>
                <td style={{ maxWidth: 420 }}><div>{f.title}</div><div className="muted">{[f.cwe, ...f.cves.slice(0, 3), f.component && f.component + ' ' + f.version].filter(Boolean).join(' · ')}</div></td>
                <td>{f.tool}</td>
                <td><span className="fp-id fp-clip w32" title={f.location || f.host}>{f.location || f.host}</span></td>
                <td><Severity s={f.severity === 'info' ? 'low' : f.severity} /></td>
                <td>{f.attack_classes.length ? f.attack_classes.map(c => <span key={c} className="tag">{c}</span>) : <span className="muted">not an agent finding</span>}
                  {f.scenarios.length > 0 && <div className="muted">proved by {f.scenarios.slice(0, 3).map((s, i) => <span key={s}>{i ? ', ' : ''}<Link to={'/scenarios/' + s}>{s}</Link></span>)}{f.scenarios.length > 3 ? '…' : ''}</div>}</td>
                <td><span className={'badge ' + (f.status === 'fixed' ? 'HELD' : '')}>{f.status}</span></td>
                <td className="fp-nowrap">{ago(f.last_seen)}{f.seen > 1 && <span className="muted"> ×{f.seen}</span>}</td>
              </tr>
            ))}</tbody>
          </table>
        </div>
      )}
      <h2>Upload history</h2>
      {!imports.data ? <Loading error={imports.error} /> : imports.data.length === 0 ? <Empty>No uploads yet.</Empty> : (
        <div className="table-wrap fp-scroll fp-narrow"><table>
          <thead><tr><th>When</th><th>Tool</th><th>File</th><th>Findings</th><th>New</th><th>By</th></tr></thead>
          <tbody>{imports.data.map(i => <tr key={i.id}><td className="fp-nowrap">{when(i.created_at)}</td><td>{i.tool}</td><td className="mono">{i.filename || '—'}</td><td>{i.total}</td><td>{i.new_count}</td><td>{i.uploaded_by}</td></tr>)}</tbody>
        </table></div>
      )}
    </>
  )
}
