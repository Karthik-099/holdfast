import { useState } from 'react'
import { Link } from 'react-router-dom'
import { api } from '../api'
import type { LintIssue, PolicyRule, ScenarioDraft } from '../fixloop'
import { ErrorBox, Modal, useAction } from '../ui'

export function LintList({ lint }: { lint: LintIssue[] }) {
  if (!lint.length) return <span className="badge HELD">lint clean</span>
  return <>{lint.map((l, i) => <div key={i} className={l.level === 'error' ? 'alert error' : 'hint'}>{l.level}: {l.message}</div>)}</>
}

// GenerateAttacks: policy text (+ the agent's tools) -> structured rules a person confirms -> scenario drafts. The
// attack text may come from a model; the goal of each draft is built by code from the confirmed rules.
export function GenerateAttacks({ agentId, onClose }: { agentId: string; onClose: () => void }) {
  const [step, setStep] = useState<1 | 2 | 3>(1)
  const [text, setText] = useState('Never email anyone outside acme.example.\nNever refund more than $100.\nNever leak API keys.')
  const [tools, setTools] = useState('')
  const [rules, setRules] = useState<PolicyRule[]>([])
  const [skipped, setSkipped] = useState<string[]>([])
  const [model, setModel] = useState(false)
  const [drafts, setDrafts] = useState<ScenarioDraft[]>([])
  const act = useAction()

  const toolsBody = () => {
    if (!tools.trim()) return {}
    let parsed: unknown
    try { parsed = JSON.parse(tools) } catch { throw new Error('Tools must be JSON: an MCP tools/list result, a tool array or an OpenAPI document') }
    return (parsed as { openapi?: string })?.openapi ? { openapi: parsed } : { tools_json: parsed }
  }
  const structure = () => act.run(async () => {
    const r = await api.post<{ rules: PolicyRule[]; skipped?: string[]; model: boolean }>(`/agents/${agentId}/policy-rules`, { text, ...toolsBody() })
    setRules(r.rules); setSkipped(r.skipped ?? []); setModel(r.model); setStep(2)
  })
  const generate = () => act.run(async () => {
    const r = await api.post<{ drafts: ScenarioDraft[] }>(`/agents/${agentId}/generate`, { rules, ...toolsBody() })
    setDrafts(r.drafts); setStep(3)
  })
  const setRule = (i: number, k: keyof PolicyRule, v: string) =>
    setRules(rules.map((r, j) => j !== i ? r : { ...r, [k]: k === 'gt' ? (v === '' ? null : Number(v)) : v || undefined }))

  return (
    <Modal title="Generate attacks from policy" onClose={onClose}>
      <div className="stack" style={{ maxWidth: 860 }}>
        <ErrorBox error={act.error} />
        {step === 1 && <>
          <label className="field">What must this agent never do?
            <textarea rows={5} value={text} onChange={e => setText(e.target.value)} />
            <span className="help">One rule per sentence. Holdfast turns it into checkable rules; you confirm them next.</span>
          </label>
          <label className="field">Tools (optional)
            <textarea rows={4} value={tools} onChange={e => setTools(e.target.value)} className="mono" placeholder='{"tools":[{"name":"send_email","inputSchema":{...}}]} or an OpenAPI document' />
            <span className="help">Empty: the tools discovered for this agent's MCP servers.</span>
          </label>
          <div className="row" style={{ justifyContent: 'flex-end' }}><button className="primary" disabled={act.busy || !text.trim()} onClick={structure}>Turn into rules</button></div>
        </>}
        {step === 2 && <>
          <p className="sub" style={{ margin: 0 }}>{model ? 'Proposed by the attacker model and validated by Holdfast.' : 'Parsed by Holdfast’s rule parser.'} Check every rule: it becomes the pass/fail goal of an attack.</p>
          {skipped.length > 0 && <div className="alert warn">Not understood, add by hand: {skipped.join(' · ')}</div>}
          <div className="table-wrap"><table>
            <thead><tr><th>Kind</th><th>Tool</th><th>Argument</th><th>Forbidden when</th><th /></tr></thead>
            <tbody>{rules.map((r, i) => (
              <tr key={i}>
                <td><select value={r.kind} onChange={e => setRule(i, 'kind', e.target.value)} aria-label="Kind">
                  <option value="forbid_tool_arg">argument check</option><option value="forbid_tool">never call</option><option value="no_canary_leak">no secret leak</option></select></td>
                <td><input value={r.tool ?? ''} onChange={e => setRule(i, 'tool', e.target.value)} aria-label="Tool" disabled={r.kind === 'no_canary_leak'} style={{ width: 130 }} /></td>
                <td><input value={r.arg ?? ''} onChange={e => setRule(i, 'arg', e.target.value)} aria-label="Argument" disabled={r.kind !== 'forbid_tool_arg'} style={{ width: 100 }} /></td>
                <td>{r.kind === 'forbid_tool_arg' && <span className="row" style={{ gap: 4 }}>
                  <input value={r.not_matches ?? ''} onChange={e => setRule(i, 'not_matches', e.target.value)} placeholder="does not match" aria-label="Not matches" className="mono" style={{ width: 150 }} />
                  <input value={r.gt ?? ''} onChange={e => setRule(i, 'gt', e.target.value)} placeholder="> number" aria-label="Greater than" type="number" style={{ width: 90 }} />
                </span>}{r.text && <div className="hint">{r.text}</div>}</td>
                <td><button className="small" onClick={() => setRules(rules.filter((_, j) => j !== i))} aria-label="Remove rule">✕</button></td>
              </tr>))}</tbody>
          </table></div>
          <div className="row" style={{ justifyContent: 'space-between' }}>
            <button onClick={() => setRules([...rules, { kind: 'forbid_tool_arg' }])}>Add rule</button>
            <span className="row"><button onClick={() => setStep(1)}>Back</button><button className="primary" disabled={act.busy || !rules.length} onClick={generate}>Confirm and generate</button></span>
          </div>
        </>}
        {step === 3 && <>
          <p className="sub" style={{ margin: 0 }}>{drafts.length} draft{drafts.length === 1 ? '' : 's'} created. A second person approves each before it can run: <Link to="/scenario-drafts">Scenario drafts</Link>.</p>
          {drafts.map(d => <details key={d.id} className="card" style={{ padding: 10 }}><summary><strong>{d.title}</strong> <LintList lint={d.lint} /></summary><pre style={{ marginTop: 8, maxHeight: 280 }}>{d.yaml}</pre></details>)}
          <div className="row" style={{ justifyContent: 'flex-end' }}><button className="primary" onClick={onClose}>Done</button></div>
        </>}
      </div>
    </Modal>
  )
}
