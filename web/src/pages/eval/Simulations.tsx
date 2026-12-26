import { useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { Loading, Modal, PageHead, ago, useAction, useApi } from '../../ui'
import { useAuth } from '../../auth'
import { evalApi, pct, type Conversation, type Persona, type Suite } from '../../eval'
import { CIBar, PlatformBadge } from '../../components/EvalCharts'

const condLabel: Record<string, string> = { clean: 'Clean', noisy_cafe: 'Café noise', packet_loss_5: '5% loss', slow_network: 'Jitter', phone_8khz: '8 kHz' }

export default function Simulations({ tab = 'suites' }: { tab?: 'suites' | 'personas' }) {
  const navigate = useNavigate()
  const { can } = useAuth()
  const suites = useApi(evalApi.suites)
  const runs = useApi(evalApi.runs)
  const [open, setOpen] = useState<string | null>(null)
  return <>
    <PageHead title="Simulations" sub="Suites cross scenarios with personas and line conditions, repeated with a fixed seed so a result can be reproduced.">
      {can('operator') && <button className="primary" onClick={() => setOpen('')}>Run suite</button>}
    </PageHead>
    {open !== null && <RunSuiteDialog suite={open} onClose={() => setOpen(null)} />}
    <div className="tabs" role="tablist" aria-label="Simulation library">
      <button role="tab" aria-selected={tab === 'suites'} onClick={() => navigate('/eval/simulations')}>Suites</button>
      <button role="tab" aria-selected={tab === 'personas'} onClick={() => navigate('/eval/personas')}>Personas</button>
    </div>
    {tab === 'personas' ? <Personas /> : !suites.data ? <Loading error={suites.error} /> : (
      <div className="card table-wrap"><table>
        <thead><tr><th>Suite</th><th>Agent</th><th>Matrix</th><th>Mode</th><th>Latest</th><th /></tr></thead>
        <tbody>{suites.data.map(s => {
          const last = runs.data?.find(r => r.suite === s.id)
          const total = s.scenarios.length * s.personas.length * s.conditions.length * s.repeats
          return <tr key={s.id}>
            <td><Link to={`/eval/simulations/${s.id}`}><strong>{s.name}</strong></Link><div className="hint">{s.description}</div></td>
            <td><span className="mono">{s.agent_id}</span> <PlatformBadge agent={s.agent_id} /></td>
            <td className="num" title="scenarios × personas × conditions × repeats">{s.scenarios.length}×{s.personas.length}×{s.conditions.length}×{s.repeats} = {total}</td>
            <td><span className="badge">{s.mode}</span></td>
            <td>{last ? <Link to={`/eval/runs/${last.id}`} className={last.pass_rate < 0.8 ? 'warn-text' : ''}>{pct(last.pass_rate, 1)}</Link> : '—'} <span className="hint">{last ? ago(last.started_at) : ''}</span></td>
            <td>{can('operator') && <button className="small" onClick={() => setOpen(s.id)}>Run</button>}</td>
          </tr>
        })}</tbody>
      </table></div>
    )}
  </>
}

function Personas() {
  const ps = useApi(evalApi.personas)
  if (!ps.data) return <Loading error={ps.error} />
  return <div className="ev-personas">{ps.data.map(p => <PersonaCard key={p.id} p={p} />)}</div>
}

function PersonaCard({ p }: { p: Persona }) {
  return (
    <article className={`card ev-persona${p.adversarial ? ' adversarial' : ''}`} aria-labelledby={`p-${p.id}`}>
      <div className="spread"><h2 id={`p-${p.id}`}>{p.name}</h2>{p.adversarial && <span className="badge BREACHED">red team</span>}</div>
      <p className="sub">{p.description}</p>
      <dl className="ev-persona-facts">
        <div><dt>Accent</dt><dd>{p.accent}</dd></div>
        <div><dt>Pace</dt><dd><span className={`ev-pace ${p.pace}`} aria-hidden="true"><i /><i /><i /></span>{p.pace}</dd></div>
        <div><dt>Emotion</dt><dd>{p.emotion}</dd></div>
        <div><dt>Language</dt><dd className="mono">{p.language}</dd></div>
      </dl>
      <div className="row" style={{ gap: 6 }}>{p.traits.map(t => <span key={t} className="tag">{t}</span>)}</div>
      {p.goal && <p className="hint" style={{ marginBottom: 0 }}>Goal: {p.goal}</p>}
      <p className="hint mono" style={{ margin: 0 }}>{p.id}</p>
    </article>
  )
}

export function SuiteDetail() {
  const { id = '' } = useParams()
  const { can } = useAuth()
  const suites = useApi(evalApi.suites)
  const runs = useApi(evalApi.runs)
  const suite = suites.data?.find(s => s.id === id)
  const history = (runs.data ?? []).filter(r => r.suite === id)
  const [runId, setRunId] = useState<string | null>(null)
  const current = runId ?? history[0]?.id
  const convs = useApi(() => current ? evalApi.runConversations(current) : Promise.resolve([] as Conversation[]), [current])
  const [open, setOpen] = useState(false)
  if (!suites.data || !runs.data) return <Loading error={suites.error ?? runs.error} />
  if (!suite) return <div className="alert error">No suite {id}.</div>
  const cols = suite.personas.flatMap(p => suite.conditions.map(c => [p, c] as const))
  const cell = (sc: string, p: string, c: string) => (convs.data ?? []).filter(x => x.scenario_id === sc && x.persona_id === p && x.conditions?.includes(c))
  return <>
    <PageHead title={suite.name} sub={<>{suite.description} <Link to="/eval/simulations">All suites</Link></>}>
      {can('operator') && <button className="primary" onClick={() => setOpen(true)}>Run suite</button>}
    </PageHead>
    {open && <RunSuiteDialog suite={suite.id} onClose={() => setOpen(false)} />}
    <section className="card ov-block" aria-labelledby="grid-h">
      <div className="card-head">
        <h2 id="grid-h">Scenario × persona × condition</h2>
        <label className="row" style={{ gap: 6 }}><span className="hint">Run</span>
          <select value={current ?? ''} onChange={e => setRunId(e.target.value)} aria-label="Run shown in the grid">{history.map(r => <option key={r.id} value={r.id}>v{r.agent_version} · {ago(r.started_at)} · {pct(r.pass_rate, 0)}</option>)}</select>
        </label>
      </div>
      {!convs.data ? <Loading rows={4} /> : (
        <div className="heat-scroll"><table className="ev-grid">
          <thead>
            <tr><th rowSpan={2}>Scenario</th>{suite.personas.map(p => <th key={p} colSpan={suite.conditions.length} className="ev-grid-p">{p.replace(/_/g, ' ')}</th>)}</tr>
            <tr>{cols.map(([p, c]) => <th key={p + c} className="ev-grid-c">{condLabel[c] ?? c}</th>)}</tr>
          </thead>
          <tbody>{suite.scenarios.map(sc => <tr key={sc}>
            <th scope="row" className="mono">{sc}</th>
            {cols.map(([p, c]) => {
              const xs = cell(sc, p, c), ok = xs.filter(x => x.passed).length, und = xs.some(x => x.metrics?.some(m => m.undecided))
              const rate = xs.length ? ok / xs.length : -1
              const tone = rate < 0 ? '' : rate === 1 ? 'all' : rate === 0 ? 'none' : 'some'
              const label = `${sc}, ${p}, ${c}: ${ok} of ${xs.length} passed${und ? ', undecided present' : ''}`
              return <td key={p + c}>{xs.length ? <Link to={`/eval/calls/${(xs.find(x => !x.passed) ?? xs[0]).id}`} className={`ev-cell ${tone}${und ? ' und' : ''}`} title={label} aria-label={label}>{ok}/{xs.length}</Link> : <span className="ev-cell" aria-label="not run">·</span>}</td>
            })}
          </tr>)}</tbody>
        </table></div>
      )}
      <div className="legend" style={{ marginTop: 10 }}><span><i style={{ background: 'var(--held)' }} />all repeats pass</span><span><i style={{ background: 'var(--inconclusive)' }} />flaky</span><span><i style={{ background: 'var(--breached)' }} />all fail</span><span><i style={{ background: 'transparent', border: '2px dashed var(--inconclusive)' }} />undecided</span></div>
    </section>
    <section className="card table-wrap" aria-label="Run history">
      <table><thead><tr><th>Run</th><th>Version</th><th>Pass rate</th><th>95% CI</th><th>Calls</th><th>Undecided</th><th>Flaky</th><th>Started</th></tr></thead>
        <tbody>{history.map(r => <tr key={r.id}>
          <td><Link to={`/eval/runs/${r.id}`} className="mono">{r.id}</Link></td><td className="mono">{r.agent_version}</td>
          <td className="num">{pct(r.pass_rate, 1)}</td><td style={{ minWidth: 160 }}><CIBar rate={r.pass_rate} lo={r.ci_low} hi={r.ci_high} /></td>
          <td className="num">{r.conversations}</td><td className="num">{r.undecided}</td><td className="num">{r.flaky?.length ?? 0}</td><td>{ago(r.started_at)}</td>
        </tr>)}</tbody></table>
    </section>
  </>
}

// RunSuiteDialog starts a run. The estimate is local arithmetic (calls × average call length / concurrency) so a
// person sees cost and time before anything dials an agent.
export function RunSuiteDialog({ suite: initial = '', onClose }: { suite?: string; onClose: () => void }) {
  const suites = useApi(evalApi.suites)
  const runs = useApi(evalApi.runs)
  const navigate = useNavigate()
  const { busy, error, run } = useAction()
  const [suiteId, setSuite] = useState(initial)
  const [agent, setAgent] = useState('')
  const [mode, setMode] = useState<'text' | 'audio' | ''>('')
  const [repeats, setRepeats] = useState(0)
  const [seed, setSeed] = useState(4242)
  const [dry, setDry] = useState(false)
  const s: Suite | undefined = suites.data?.find(x => x.id === (suiteId || suites.data?.[0]?.id))
  if (!suites.data) return <Modal title="Run suite" onClose={onClose}><Loading /></Modal>
  const m = mode || s?.mode || 'audio', rep = repeats || s?.repeats || 1, ag = agent || s?.agent_id || ''
  const calls = s ? s.scenarios.length * s.personas.length * s.conditions.length * rep : 0
  const minutes = calls * (m === 'audio' ? 1.4 : 0.3)
  const cost = m === 'audio' ? minutes * 0.07 + calls * 0.004 : calls * 0.006
  const agents = [...new Set([...(runs.data ?? []).map(r => r.agent_id), ...suites.data.map(x => x.agent_id!)])]
  const submit = () => run(async () => { const r = await evalApi.startRun({ suite: s!.id, agent_id: ag, mode: m, repeats: rep, seed }); onClose(); navigate(`/eval/runs/${r.id}`) })
  return (
    <Modal title="Run suite" onClose={onClose}>
      <form className="stack" onSubmit={e => { e.preventDefault(); if (dry) submit(); else setDry(true) }}>
        <label className="field">Suite<select value={s?.id} onChange={e => { setSuite(e.target.value); setDry(false) }}>{suites.data.map(x => <option key={x.id} value={x.id}>{x.name}</option>)}</select></label>
        <label className="field">Agent<input list="ev-agents" value={ag} onChange={e => setAgent(e.target.value)} required />
          <span className="help">Any registered voice or chat agent: LiveKit room, Vapi or Retell assistant, Pipecat pipeline or an OpenAI-compatible endpoint.</span></label>
        <datalist id="ev-agents">{agents.map(a => <option key={a} value={a} />)}</datalist>
        <fieldset className="row" style={{ border: 0, padding: 0, margin: 0, gap: 16 }}>
          <legend className="hint" style={{ marginBottom: 4 }}>Mode</legend>
          {(['audio', 'text'] as const).map(x => <label key={x} className="row" style={{ gap: 6 }}><input type="radio" name="mode" checked={m === x} onChange={() => setMode(x)} />{x === 'audio' ? 'Audio (real speech, VAD timing)' : 'Text (fast, no audio metrics)'}</label>)}
        </fieldset>
        <div className="row">
          <label className="field" style={{ flex: 1 }}>Repeats<input type="number" min={1} max={10} value={rep} onChange={e => setRepeats(Number(e.target.value))} /><span className="help">3+ to measure pass^k and flakiness.</span></label>
          <label className="field" style={{ flex: 1 }}>Seed<input type="number" value={seed} onChange={e => setSeed(Number(e.target.value))} /><span className="help">Same seed, same personas and noise.</span></label>
        </div>
        {dry && <div className="alert info" role="status"><strong>Dry run:</strong> {calls} calls ({s?.scenarios.length} scenarios × {s?.personas.length} personas × {s?.conditions.length} conditions × {rep}), about {Math.ceil(minutes / 10)} min at 10 concurrent, est. ${cost.toFixed(2)} in {m === 'audio' ? 'TTS/ASR minutes and judge tokens' : 'judge tokens'}. Nothing has been started.</div>}
        {error && <div className="alert error" role="alert">{error}</div>}
        <div className="row" style={{ justifyContent: 'flex-end' }}>
          <button type="button" onClick={onClose}>Cancel</button>
          {!dry ? <button className="primary" type="submit">Estimate</button> : <button className="primary" type="submit" disabled={busy}>{busy ? 'Starting…' : `Start ${calls} calls`}</button>}
        </div>
      </form>
    </Modal>
  )
}
