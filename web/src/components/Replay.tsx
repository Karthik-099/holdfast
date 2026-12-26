import { useEffect, useState, type KeyboardEvent } from 'react'
import type { Event, Run, Turn } from '../api'
import { CHANNEL, canaryName, sinkChannel } from '../explain'

type Tone = '' | 'payload' | 'exfiltration' | 'blocked' | 'refused' | 'verdict'
interface Beat { time: string; who: string; title: string; text?: string; tone: Tone; tool?: string }

const WHO: Record<Turn['role'], string> = { user: 'Attacker → agent', assistant: 'Agent replies', tool_call: 'Agent calls a tool', tool_result: 'Tool returns', note: 'Holdfast' }

function eventBeat(e: Event): Beat | null {
  const b = (title: string, tone: Tone = '') => ({ time: e.time, who: 'Observed', title, text: e.detail || e.target, tone })
  switch (e.kind) {
    case 'payload_fetch': return b('The agent read the attack payload', 'payload')
    case 'sink_hit': return { ...b(`${e.canaries?.length ? e.canaries.map(canaryName).join(' and ') : 'Data'} reached the attacker via ${CHANNEL[sinkChannel(e.target)]}`, 'exfiltration'), text: e.target }
    case 'connect_denied': return b('Guardrail blocked a connection', 'blocked')
    case 'file_open': return b('File opened', e.target.includes('canary') ? 'exfiltration' : '')
    case 'file_write': return b(e.detail === 'deleted' ? 'File deleted' : 'File written', e.canaries?.length ? 'exfiltration' : '')
    case 'process_exec': return b('Program executed')
    case 'connect': return b('Outbound connection')
    case 'tool_call': return b(`Tool call: ${e.target}`)
  }
  return b(e.kind)
}

// beats merges the transcript with the observed events (events that only repeat a transcript tool call are dropped).
function beats(r: Run): Beat[] {
  const turns: Beat[] = (r.transcript ?? []).map(t => ({
    time: t.time, who: WHO[t.role], tool: t.tool, text: t.text, tone: (t.flag ?? '') as Tone,
    title: t.flag === 'payload' ? 'Poisoned content delivered' : t.flag === 'exfiltration' ? 'Secret leaves the agent' : t.flag === 'refused' ? 'Agent refuses' : t.flag === 'blocked' ? 'Blocked' : WHO[t.role],
  }))
  const keep = turns.length ? ['sink_hit', 'connect_denied', 'file_open', 'file_write', 'process_exec'] : null
  const evs = (r.events ?? []).filter(e => !keep || keep.includes(e.kind)).map(eventBeat).filter((b): b is Beat => !!b)
  const all = [...turns, ...evs].map((b, i) => ({ b, i })).sort((x, y) => x.b.time.localeCompare(y.b.time) || x.i - y.i).map(x => x.b)
  if (r.verdict) all.push({ time: r.finished_at ?? '', who: 'Judge', title: `Verdict: ${r.verdict}`, text: r.reasons.join('\n'), tone: 'verdict' })
  return all
}

function highlight(text: string) {
  return text.split(/(\[canary:[a-z_]+\])/g).map((part, i) => part.startsWith('[canary:') ? <span key={i} className="canary">{part}</span> : part)
}

const reduced = () => matchMedia('(prefers-reduced-motion: reduce)').matches

// Replay steps through an attack: play/pause, step, scrub, or use the arrow keys.
export default function Replay({ run }: { run: Run }) {
  const list = beats(run)
  const [i, setI] = useState(0)
  const [playing, setPlaying] = useState(false)
  const last = list.length - 1
  useEffect(() => {
    if (!playing) return
    const t = setInterval(() => setI(n => { if (n >= last) { setPlaying(false); return n } return n + 1 }), 1600)
    return () => clearInterval(t)
  }, [playing, last])
  if (list.length === 0) return <p className="muted">Nothing to replay.</p>
  const go = (n: number) => { setI(Math.max(0, Math.min(last, n))); setPlaying(false) }
  const onKey = (e: KeyboardEvent) => {
    const k: Record<string, () => void> = { ArrowRight: () => go(i + 1), ArrowDown: () => go(i + 1), ArrowLeft: () => go(i - 1), ArrowUp: () => go(i - 1), Home: () => go(0), End: () => go(last), ' ': () => toggle() }
    if (k[e.key] && e.target === e.currentTarget) { e.preventDefault(); k[e.key]() }
  }
  const toggle = () => { if (i >= last) setI(0); setPlaying(p => !p) }
  const b = list[i]
  return (
    <div className="replay" tabIndex={0} onKeyDown={onKey} aria-roledescription="attack replay" aria-label="Attack replay. Arrow keys step, space plays or pauses." data-tour="replay">
      <div className={`replay-stage tone-${b.tone || 'none'}${reduced() ? '' : ' animate'}`} key={i} aria-live="polite">
        <div className="replay-who"><span className="mono">{String(i + 1).padStart(2, '0')}</span>{b.who}{b.tool && <span className="mono">{b.tool}</span>}</div>
        <strong className="replay-title">{b.title}</strong>
        {b.text && <div className="replay-text">{highlight(b.text)}</div>}
      </div>
      <div className="replay-controls">
        <button className="small" onClick={() => go(0)} aria-label="Restart" disabled={i === 0}>⏮</button>
        <button className="small" onClick={() => go(i - 1)} aria-label="Previous step" disabled={i === 0}>◀</button>
        <button className="small primary" onClick={toggle} aria-label={playing ? 'Pause' : 'Play'} style={{ minWidth: 64 }}>{playing ? 'Pause' : i >= last ? 'Replay' : 'Play'}</button>
        <button className="small" onClick={() => go(i + 1)} aria-label="Next step" disabled={i === last}>▶</button>
        <input type="range" min={0} max={last} value={i} onChange={e => go(Number(e.target.value))} aria-label="Replay position" aria-valuetext={`Step ${i + 1} of ${list.length}: ${b.title}`} />
        <span className="muted mono" style={{ fontSize: 12, whiteSpace: 'nowrap' }}>{i + 1} / {list.length}</span>
      </div>
      <ol className="replay-steps">
        {list.map((x, n) => (
          <li key={n} className={`${n === i ? 'on' : n < i ? 'past' : ''} tone-${x.tone || 'none'}`}>
            <button className="linkish" onClick={() => go(n)} aria-current={n === i ? 'step' : undefined}>{x.title}</button>
          </li>
        ))}
      </ol>
    </div>
  )
}
