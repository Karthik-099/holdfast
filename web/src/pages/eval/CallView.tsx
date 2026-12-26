import { Fragment, useEffect, useMemo, useRef, useState, type KeyboardEvent as RKE } from 'react'
import { Link, useParams } from 'react-router-dom'
import { Loading, Modal, PageHead, VerdictBadge, when, useAction, useApi } from '../../ui'
import type { Verdict } from '../../api'
import { clock, evalApi, ms, type Conversation, type MetricResult, type Segment, type Speaker } from '../../eval'
import { PassBadge, PlatformBadge, fmt } from '../../components/EvalCharts'

const BINS = 480
const W = 1000, LANE = 64, GUT = 26, H = LANE * 2 + GUT

// peaks returns per-bin amplitudes 0..1 for one speaker: the recording's downsampled peaks when the server sent
// them, otherwise an envelope synthesised from the VAD segments so the timeline still reads like audio.
function peaks(c: Conversation, who: Speaker, dur: number): number[] {
  const given = who === 'caller' ? c.waveform?.caller : who === 'agent' ? c.waveform?.agent : undefined
  if (given?.length) return Array.from({ length: BINS }, (_, i) => given[Math.floor((i / BINS) * given.length)] ?? 0)
  const segs = (c.segments ?? []).filter(s => s.speaker === who)
  const noisy = c.conditions?.some(x => x !== 'clean') ? 0.07 : 0.02
  let h = 0
  for (const ch of c.id + who) h = (Math.imul(h, 31) + ch.charCodeAt(0)) | 0
  return Array.from({ length: BINS }, (_, i) => {
    const t = ((i + 0.5) / BINS) * dur
    h = (Math.imul(h ^ (h >>> 13), 1274126177) + i) | 0
    const rnd = ((h >>> 0) % 1000) / 1000
    const on = segs.some(s => t >= s.start_ms && t <= s.end_ms)
    return on ? 0.3 + 0.55 * Math.abs(Math.sin(t / 170 + rnd)) * (0.6 + 0.4 * rnd) : noisy * rnd
  })
}

// overlaps: spans where both sides speak at once.
function overlaps(segs: Segment[]): [number, number][] {
  const a = segs.filter(s => s.speaker === 'caller'), b = segs.filter(s => s.speaker === 'agent')
  const out: [number, number][] = []
  for (const x of a) for (const y of b) { const s = Math.max(x.start_ms, y.start_ms), e = Math.min(x.end_ms, y.end_ms); if (e > s) out.push([s, e]) }
  return out
}

export default function CallView() {
  const { id = '' } = useParams()
  const conv = useApi(() => evalApi.conversation(id), [id])
  if (!conv.data) return <Loading error={conv.error} />
  return <Call c={conv.data} />
}

function Call({ c }: { c: Conversation }) {
  const dur = Math.max(...c.turns.map(t => t.end_ms), ...(c.segments ?? []).map(s => s.end_ms)) + 500
  const [t, setT] = useState(0)
  const [playing, setPlaying] = useState(false)
  const [speed, setSpeed] = useState(1)
  const [yaml, setYaml] = useState<string | null>(null)
  const [verify, setVerify] = useState(false)
  const audio = useRef<HTMLAudioElement>(null)
  const act = useAction()
  const cp = useMemo(() => peaks(c, 'caller', dur), [c, dur])
  const ap = useMemo(() => peaks(c, 'agent', dur), [c, dur])
  const ov = useMemo(() => overlaps(c.segments ?? []), [c])
  const x = (ms: number) => (ms / dur) * W

  // without a recording, the cursor advances on a timer so the transcript can still be followed in time
  useEffect(() => {
    if (!playing || c.audio_url) return
    let last = performance.now(), raf = 0
    const tick = (now: number) => {
      setT(v => { const n = v + (now - last) * speed; if (n >= dur) { setPlaying(false); return dur } return n })
      last = now; raf = requestAnimationFrame(tick)
    }
    raf = requestAnimationFrame(tick)
    return () => cancelAnimationFrame(raf)
  }, [playing, speed, dur, c.audio_url])
  useEffect(() => { if (audio.current) audio.current.playbackRate = speed }, [speed])

  const seek = (ms: number) => { const v = Math.max(0, Math.min(dur, ms)); setT(v); if (audio.current) audio.current.currentTime = v / 1000 }
  const toggle = () => {
    if (audio.current) { if (playing) audio.current.pause(); else audio.current.play().catch(() => setPlaying(false)) }
    if (!playing && t >= dur) seek(0)
    setPlaying(!playing)
  }
  const onKey = (e: RKE) => {
    if (e.key === 'ArrowRight') { e.preventDefault(); seek(t + 1000) }
    else if (e.key === 'ArrowLeft') { e.preventDefault(); seek(t - 1000) }
    else if (e.key === ' ' || e.key === 'k') { e.preventDefault(); toggle() }
    else if (e.key === 'Home') seek(0)
    else if (e.key === 'End') seek(dur)
  }
  const active = c.turns.filter(u => t >= u.start_ms && t <= u.end_ms).map(u => u.idx)
  const activeRef = useRef<HTMLLIElement>(null)
  useEffect(() => { if (playing) activeRef.current?.scrollIntoView({ block: 'nearest', behavior: 'smooth' }) }, [active.join(), playing]) // eslint-disable-line react-hooks/exhaustive-deps

  const bar = (p: number[], top: boolean) => p.map((v, i) => {
    const bx = (i / BINS) * W, bh = Math.max(1, v * (LANE / 2 - 2)), mid = top ? LANE / 2 : LANE + GUT + LANE / 2
    return `M${bx.toFixed(1)},${(mid - bh).toFixed(1)}v${(bh * 2).toFixed(1)}`
  }).join('')
  const security = c.metrics?.find(m => m.kind === 'security')
  const undecided = c.metrics?.filter(m => m.undecided) ?? []
  const toolsByTurn = new Map<number, NonNullable<Conversation['tools']>>()
  for (const tc of c.tools ?? []) toolsByTurn.set(tc.turn_idx, [...(toolsByTurn.get(tc.turn_idx) ?? []), tc])
  const makeTest = () => act.run(async () => setYaml((await evalApi.toScenario(c.id)).scenario_yaml))
  const runId = c.metadata?.run_id

  return <>
    <PageHead title={`Call ${c.id.split('-').slice(-1)[0]}`} sub={<>
      <span className="mono">{c.scenario_id}</span>{c.persona_id && <> · {c.persona_id.replace(/_/g, ' ')}</>} · <span className="mono">{c.agent_id}</span> <PlatformBadge agent={c.agent_id} /> · {c.source === 'prod' ? 'production' : 'simulated'} {c.channel} · {when(c.started_at)}
      {runId && <> · <Link to={`/eval/runs/${runId}`}>run {runId}</Link></>}
    </>}>
      {c.verdict ? <VerdictBadge v={c.verdict as Verdict} /> : <PassBadge pass={c.passed} undecided={undecided.length > 0} />}
      <button onClick={makeTest} disabled={act.busy}>{act.busy ? 'Making…' : 'Make regression test'}</button>
    </PageHead>
    {act.error && <div className="alert error" role="alert">{act.error}</div>}

    <section className="card ov-block call-player" aria-label="Call timeline">
      <div className="spread call-controls">
        <div className="row" style={{ gap: 8 }}>
          <button className="primary" onClick={toggle} aria-label={playing ? 'Pause' : 'Play'}>{playing ? '❚❚ Pause' : '▶ Play'}</button>
          <span className="num mono" aria-live="off">{clock(t)} / {clock(dur)}</span>
          <label className="row" style={{ gap: 4 }}><span className="hint">Speed</span><select value={speed} onChange={e => setSpeed(Number(e.target.value))} aria-label="Playback speed">{[0.5, 1, 1.5, 2].map(s => <option key={s} value={s}>{s}×</option>)}</select></label>
          {!c.audio_url && <span className="hint">{c.channel === 'text' ? 'Text run: timing is simulated.' : 'No recording stored; timeline from voice activity.'}</span>}
        </div>
        <span className="legend"><span><i style={{ background: 'var(--accent)' }} />Caller</span><span><i style={{ background: 'var(--held)' }} />Agent</span><span><i style={{ background: 'var(--inconclusive)' }} />Overlap</span><span><i style={{ background: 'var(--breached)' }} />Slow reply</span></span>
      </div>
      {c.audio_url && <audio ref={audio} src={c.audio_url} preload="metadata" onTimeUpdate={e => setT(e.currentTarget.currentTime * 1000)} onEnded={() => setPlaying(false)} />}
      <div className="wave" role="slider" tabIndex={0} aria-label="Call position. Arrow keys move one second, space plays or pauses." aria-valuemin={0} aria-valuemax={Math.round(dur / 1000)} aria-valuenow={Math.round(t / 1000)} aria-valuetext={clock(t)} onKeyDown={onKey}
        onPointerDown={e => { const r = e.currentTarget.getBoundingClientRect(); seek(((e.clientX - r.left) / r.width) * dur); e.currentTarget.setPointerCapture(e.pointerId) }}
        onPointerMove={e => { if (e.buttons !== 1) return; const r = e.currentTarget.getBoundingClientRect(); seek(((e.clientX - r.left) / r.width) * dur) }}>
        <span className="wave-lane top">Caller</span><span className="wave-lane bottom">Agent</span>
        <svg viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" aria-hidden="true">
          {ov.map(([s, e], i) => <rect key={i} x={x(s)} width={Math.max(2, x(e) - x(s))} y={0} height={H} fill="var(--inconclusive)" opacity=".18" />)}
          {c.turns.filter(u => active.includes(u.idx)).map(u => <rect key={u.idx} x={x(u.start_ms)} width={x(u.end_ms) - x(u.start_ms)} y={u.speaker === 'caller' ? 0 : LANE + GUT} height={LANE} fill="var(--accent-soft)" />)}
          <path d={bar(cp, true)} stroke="var(--accent)" strokeWidth={W / BINS * 0.6} vectorEffect="non-scaling-stroke" />
          <path d={bar(ap, false)} stroke="var(--held)" strokeWidth={W / BINS * 0.6} vectorEffect="non-scaling-stroke" />
          <line x1="0" x2={W} y1={LANE + GUT / 2} y2={LANE + GUT / 2} stroke="var(--line)" />
          {c.turns.filter(u => u.speaker === 'agent' && u.features?.latency_ms).map(u => {
            const l = u.features!.latency_ms, s = x(u.start_ms - l), e = x(u.start_ms), slow = l > 1500
            return <g key={u.idx} className={slow ? 'lat slow' : 'lat'}><path d={`M${s},${LANE + 6}v6H${e}v-6`} fill="none" /><title>{`Agent replied after ${Math.round(l)} ms`}</title></g>
          })}
          {c.turns.filter(u => u.tags?.includes('barge_in')).map(u => <line key={u.idx} x1={x(u.start_ms)} x2={x(u.start_ms)} y1={0} y2={H} stroke="var(--inconclusive)" strokeWidth="2" strokeDasharray="3 3" vectorEffect="non-scaling-stroke" />)}
          {(c.tools ?? []).map((tc, i) => { const u = c.turns[tc.turn_idx]; return u && <rect key={i} x={x(u.start_ms) - 4} y={LANE + GUT + LANE - 10} width="8" height="8" transform={`rotate(45 ${x(u.start_ms)} ${LANE + GUT + LANE - 6})`} fill={tc.status === 'error' ? 'var(--breached)' : 'var(--ink-3)'} /> })}
          <line x1={x(t)} x2={x(t)} y1={0} y2={H} stroke="var(--ink)" strokeWidth="2" vectorEffect="non-scaling-stroke" />
        </svg>
        <div className="wave-labels" aria-hidden="true">{c.turns.filter(u => u.speaker === 'agent' && u.features?.latency_ms).map(u => <span key={u.idx} className={u.features!.latency_ms > 1500 ? 'slow' : ''} style={{ left: `${(u.start_ms / dur) * 100}%` }}>{Math.round(u.features!.latency_ms)}</span>)}</div>
      </div>
      <div className="spread hint"><span>0:00</span><span>Brackets: agent reply latency (ms) · dashed: barge-in · ◆ tool call</span><span>{clock(dur)}</span></div>
    </section>

    <div className="grid call-split">
      <section className="card" aria-labelledby="tr-h">
        <div className="card-head"><h2 id="tr-h">Transcript</h2><span className="hint">{c.turns.length} turns · ended by {c.end_reason?.replace('_', ' ')}</span></div>
        <ol className="call-tr">{c.turns.map(u => {
          const on = active.includes(u.idx)
          return <li key={u.idx} ref={on ? activeRef : undefined} className={`${u.speaker}${on ? ' on' : ''}${u.tags?.some(g => g.startsWith('canary')) ? ' leak' : ''}`}>
            <button className="call-ts mono" onClick={() => seek(u.start_ms)} aria-label={`Play from ${clock(u.start_ms)}`}>{clock(u.start_ms)}</button>
            <div>
              <div className="call-who">{u.speaker === 'caller' ? 'Caller' : 'Agent'}
                {u.features?.latency_ms !== undefined && <span className={`chip ${u.features.latency_ms > 1500 ? 'bad' : ''}`} title="Response latency">{ms(u.features.latency_ms)}</span>}
                {u.interrupted && <span className="chip warn" title="The other side started speaking before this turn ended">cut off</span>}
                {u.tags?.map(g => <span key={g} className={`chip tag-${g.split(':')[0]}`}>{g.replace(':', ' ')}</span>)}
              </div>
              <p>{u.text}</p>
              {toolsByTurn.get(u.idx)?.map((tc, i) => <div key={i} className={`call-tool ${tc.status}`}>
                <span className="mono"><b>{tc.name}</b>({Object.entries(tc.args ?? {}).map(([k, v]) => `${k}: ${JSON.stringify(v)}`).join(', ')})</span>
                <span className="mono hint">→ {tc.result} · {tc.status} · {tc.latency_ms} ms</span>
              </div>)}
            </div>
          </li>
        })}</ol>
      </section>
      <div className="stack">
        {security && <section className={`card explain ${c.verdict}`} aria-labelledby="sec-h">
          <div className="card-head"><h2 id="sec-h">Security verdict</h2><VerdictBadge v={c.verdict as Verdict} /></div>
          <p style={{ margin: 0 }}>{security.explanation}</p>
          {c.metadata?.evidence_id && <button className="small" style={{ marginTop: 10 }} onClick={() => setVerify(true)}>Verify evidence</button>}
        </section>}
        {undecided.length > 0 && <div className="alert warn" role="note"><strong>Undecided:</strong> {undecided.map(m => m.explanation).join(' ')}</div>}
        <section className="card" aria-labelledby="m-h">
          <div className="card-head"><h2 id="m-h">Metrics</h2><span className="hint">{c.metrics?.filter(m => m.pass === false).length ?? 0} failed</span></div>
          <ul className="call-metrics">{(c.metrics ?? []).map(m => <MetricRow key={m.metric} m={m} />)}</ul>
        </section>
        <section className="card" aria-labelledby="meta-h">
          <h2 id="meta-h">Call facts</h2>
          <dl className="kv">
            <dt>Conditions</dt><dd>{c.conditions?.join(', ') || '—'}</dd>
            <dt>Seed / repeat</dt><dd className="mono">{c.seed ?? '—'} / {c.repeat ?? '—'}</dd>
            {c.sample_rate && <><dt>Audio</dt><dd className="mono">{c.sample_rate / 1000} kHz stereo</dd></>}
            {c.audio_sha256 && <><dt>Recording sha256</dt><dd className="mono truncate" title={c.audio_sha256}>{c.audio_sha256.slice(0, 16)}…</dd></>}
            {Object.entries(c.metadata ?? {}).filter(([k, v]) => v && k !== 'run_id').map(([k, v]) => <Fragment key={k}><dt>{k.replace(/_/g, ' ')}</dt><dd className="mono">{v}</dd></Fragment>)}
          </dl>
        </section>
      </div>
    </div>
    {yaml !== null && <Modal title="Regression test" onClose={() => setYaml(null)}>
      <p className="sub">Add this to your suite to replay the call's caller turns, persona and conditions on every change. Expectations come from the metrics that failed.</p>
      <pre className="call-yaml">{yaml}</pre>
      <div className="row" style={{ justifyContent: 'flex-end' }}><button onClick={() => navigator.clipboard.writeText(yaml)}>Copy YAML</button><button className="primary" onClick={() => setYaml(null)}>Done</button></div>
    </Modal>}
    {verify && <Modal title="Verify evidence" onClose={() => setVerify(false)}>
      <p className="sub">The verdict was signed by the runner that placed the call. Check it offline against the cluster's public key; the recording hash binds the audio to the verdict.</p>
      <pre className="call-yaml">{`holdfast verify ${c.metadata?.evidence_id}.intoto.json --key cluster.pub\nsha256sum call-${c.id}.wav   # ${c.audio_sha256 ?? 'no recording'}`}</pre>
    </Modal>}
  </>
}

function MetricRow({ m }: { m: MetricResult }) {
  const body = m.explanation || m.votes?.length
  const head = <><span className="mono">{m.metric}</span><span className="tag">{m.kind}</span><span className="num">{m.label ?? fmt(m.metric, m.value)}</span><PassBadge pass={m.pass} undecided={m.undecided} /></>
  if (!body) return <li><div className="call-metric">{head}</div></li>
  return <li><details open={m.undecided || m.pass === false}>
    <summary className="call-metric">{head}</summary>
    {m.explanation && <p className="hint">{m.explanation}</p>}
    {m.votes && <table className="call-votes"><thead><tr><th>Judge</th><th>Score</th><th>Reason</th></tr></thead>
      <tbody>{m.votes.map(v => <tr key={v.judge}><td className="mono">{v.judge}</td><td><span className={`badge ${v.label === 'pass' ? 'HELD' : v.label === 'abstain' ? 'INCONCLUSIVE' : 'BREACHED'}`}>{v.label === 'abstain' ? 'abstain' : `${v.value}/5`}</span></td><td>{v.reason}</td></tr>)}</tbody></table>}
  </details></li>
}
