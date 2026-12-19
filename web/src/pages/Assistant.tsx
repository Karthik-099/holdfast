import { useEffect, useRef, useState, type FormEvent } from 'react'
import { useSearchParams } from 'react-router-dom'
import { api, getMeta, type AssistantAnswer } from '../api'
import { ErrorBox, PageHead, useAction } from '../ui'

interface Turn { q: string; a?: AssistantAnswer }

const starters = [
  'Which of my agents is most at risk right now, and why?',
  'Explain the last BREACHED run and how to fix it.',
  'Which open findings should I fix first this week?',
  'Write a Kubernetes NetworkPolicy that would make the egress scenarios hold.',
]

export default function Assistant() {
  const [params] = useSearchParams()
  const [enabled, setEnabled] = useState<boolean | null>(null)
  const [turns, setTurns] = useState<Turn[]>([])
  const [q, setQ] = useState(params.get('q') ?? '')
  const act = useAction()
  const end = useRef<HTMLDivElement>(null)
  useEffect(() => { getMeta().then(m => setEnabled(m.assistant_enabled)).catch(() => setEnabled(false)) }, [])
  useEffect(() => { end.current?.scrollIntoView({ behavior: 'smooth' }) }, [turns]) // braces: scrollIntoView may return a Promise, which React would call as a cleanup

  const ask = async (e?: FormEvent, text = q) => {
    e?.preventDefault()
    const question = text.trim()
    if (!question || act.busy) return
    setQ('')
    setTurns(t => [...t, { q: question }])
    const a = await act.run(() => api.post<AssistantAnswer>('/assistant', { question, run_id: params.get('run') ?? '', target_id: params.get('target') ?? '' }))
    setTurns(t => t.map((x, i) => (i === t.length - 1 ? { ...x, a } : x)))
  }

  return (
    <>
      <PageHead title="Ask Holdfast" sub="Explanations and fixes grounded in your runs, inventory and live intel. The assistant never decides a verdict: verdicts come only from the judge and signed evidence." />
      {enabled === false && <div className="alert warn">The assistant is off on this server. An admin can enable it with <code>assistant.enabled: true</code> and an API key in <code>HOLDFAST_ASSISTANT_API_KEY</code>.</div>}
      <div className="card chat" aria-live="polite">
        {turns.length === 0 && (
          <div className="starters">{starters.map(s => <button key={s} className="small" onClick={() => ask(undefined, s)} disabled={!enabled}>{s}</button>)}</div>
        )}
        {turns.map((t, i) => (
          <div key={i} className="turn">
            <div className="q">{t.q}</div>
            {t.a ? <div className="a"><div className="answer">{t.a.answer}</div><div className="muted" style={{ marginTop: 8 }}>{t.a.note} · {t.a.model}</div></div>
              : i === turns.length - 1 && act.busy ? <div className="a muted">Thinking…</div> : null}
          </div>
        ))}
        <ErrorBox error={act.error} />
        <div ref={end} />
      </div>
      <form className="row" style={{ marginTop: 12 }} onSubmit={ask}>
        <label className="field" style={{ flex: 1 }}><span className="sr-only">Question</span>
          <textarea rows={2} value={q} maxLength={4000} placeholder="Ask about a run, an asset, a CVE or a fix…" onChange={e => setQ(e.target.value)}
            onKeyDown={e => { if (e.key === 'Enter' && !e.shiftKey) ask(e) }} disabled={!enabled} /></label>
        <button className="primary" disabled={act.busy || !enabled || !q.trim()}>Ask</button>
      </form>
    </>
  )
}
