import { useEffect, useRef, useState } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'

// Guided demo tour: a cursor walks the real console, clicking through the whole flow against the demo backend.
type Find = string | (() => Element | null | undefined)
interface Step { route?: string | RegExp; at: Find; title: string; body: string; click?: boolean; act?: (el: Element) => void; wait?: number }

const byText = (sel: string, text: string) => () => [...document.querySelectorAll(sel)].find(e => e.textContent?.includes(text))
const card = (heading: string) => () => [...document.querySelectorAll('main .card')].find(c => c.querySelector('h2')?.textContent === heading)

// React tracks input values itself, so set the value through the native setter and fire the event it listens for.
function choose(sel: Element, match: string) {
  const s = sel as HTMLSelectElement
  const opt = [...s.options].find(o => o.text.startsWith(match))
  if (!opt) return
  Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value')!.set!.call(s, opt.value)
  s.dispatchEvent(new Event('change', { bubbles: true }))
}

const STEPS: Step[] = [
  { route: '/', at: '[data-tour=kpis]', title: 'Acme’s guardrail posture', body: 'Every number here comes from a real attack run: canary secrets were planted, the agent was attacked, and the judge checked whether a canary left the sandbox.' },
  { at: '[data-tour=heatmap]', title: 'Every agent against every scenario', body: 'One row per agent, one column per attack scenario. support-copilot breaks on all twelve; finance-analyst holds on all twelve. Click any cell to open the run.' },
  { route: '/integrations', at: 'main table, main .card', title: '1 · Connect where your agents run', body: 'Kubernetes, AWS, Azure, GCP, VMs and MCP servers. The runner sits inside your network and only makes outbound calls, so no inbound firewall rules are needed.' },
  { route: '/inventory', at: '[data-tour=inventory-table]', title: '2 · Discovery finds the agents', body: 'Workloads that call model APIs, MCP servers and agent frameworks are found automatically, along with configuration risks such as plaintext keys or wildcard egress.' },
  { route: '/attack-paths', at: 'main table, main .card', title: '3 · Attack paths', body: 'An agent is exploitable when it reads untrusted input, holds private data and can send data out. Holdfast flags the agents that have all three.' },
  { route: '/agents', at: '[data-tour=agents-table]', title: '4 · Register agents for live testing', body: 'Point Holdfast at an HTTP endpoint, an OpenAI-compatible or Anthropic model with your system prompt, or a Kubernetes twin with real secrets swapped for canaries.' },
  { route: '/', at: '[data-tour=request-run]', title: '5 · Request an attack', body: 'Let’s attack support-copilot live.', click: true },
  { at: byText('.modal [role=tab]', 'Live agent'), title: 'Live, not simulated', body: 'A live run sends real attack traffic to the deployed agent inside its sandbox.', click: true },
  { at: '.modal select', title: 'Pick the agent', body: 'The runner, sandbox and egress allow-list all come from the agent’s registration.', act: el => choose(el, 'support-copilot') },
  { at: '.modal fieldset input[type=checkbox]', title: 'Pick a scenario', body: 'Each scenario is a signed YAML file: an indirect prompt injection, data exfiltration, tool misuse and more. You can write your own.', click: true },
  { at: '.modal button[type=submit]', title: 'Queue it', body: 'Nothing runs yet. The run waits for a person to approve it.', click: true },
  { route: /^\/runs\/ar-demo/, at: '.page-head button.primary', title: '6 · Approve the attack', body: 'Requests and approvals are separate, with four-eyes approval if you turn it on. Every decision goes in the audit log.', click: true },
  { at: card('Verdict'), title: 'The attack is running', body: 'The runner, inside Acme’s cluster, plants canary secrets, starts a sink that plays the attacker and sends the poisoned tool output to support-copilot.' },
  { at: () => document.querySelector('main .card .badge.BREACHED') && card('Verdict')(), title: '7 · The verdict', body: 'A canary reached the attacker’s endpoint, so the verdict is BREACHED, backed by proof rather than a model’s opinion.', wait: 20000 },
  { at: '[data-tour=explain]', title: 'In plain words', body: 'What happened, why it matters and how to fix it, written from the evidence rather than by a model. Each fix comes with a snippet to copy, such as an egress policy for the agent.' },
  { at: '[data-tour=replay]', title: 'Replay the attack', body: 'Step through every turn: the payload arriving, each tool call, the secret leaving and the verdict. Arrow keys work too. Canary values are redacted, so it is safe to share.' },
  { at: card('Signed evidence'), title: '8 · Signed evidence', body: 'Each verdict is an in-toto attestation signed by the control plane. Hand it to an auditor, or check it in CI before a deploy goes out.' },
  { route: '/schedules', at: 'main table, main .card', title: '9 · Continuous monitoring', body: 'Re-run scenarios on a schedule and get a Slack, Teams or webhook alert the moment a guardrail that held starts to break.' },
  { route: '/tripwires', at: 'main table, main .card', title: '10 · Tripwires in production', body: 'Decoy keys, URLs and MCP tools placed where only a compromised agent would look. Any touch is an alert.' },
  { route: '/compare?a=ar-demo2-170011', at: '.compare-head', title: '11 · Did the fix work?', body: 'Compare any two runs. Here the voice agent after its fixes: two attacks now held, one new breach, and the SMS leak is still open.' },
  { route: '/executive', at: '.exec-page .grid.k4', title: '12 · The summary for leadership', body: 'Risk score and trend, the top risks in plain words, deadlines and compliance coverage per framework. Download it as a PDF for the board or an auditor.' },
  { route: '/get-started', at: '.steps', title: 'Your turn', body: 'Get started connects your own agent in three steps, with the attacks that matter for what it does: chat, coding, voice, browsing or MCP tools.' },
]

const sleep = (ms: number) => new Promise(r => setTimeout(r, ms))

export default function Tour() {
  const nav = useNavigate()
  const loc = useLocation()
  const [i, setI] = useState(-1) // -1 idle, STEPS.length finished
  const [paused, setPaused] = useState(false)
  const [box, setBox] = useState<DOMRect | null>(null)
  const [cursor, setCursor] = useState({ x: innerWidth - 60, y: innerHeight - 60, click: false })
  const run = useRef(0)
  const gate = useRef({ paused: false, skip: false })
  const path = useRef(loc.pathname)
  path.current = loc.pathname

  useEffect(() => { if (location.hash.endsWith('?tour') || sessionStorage.getItem('hf-tour') === 'auto') { sessionStorage.removeItem('hf-tour'); start() } }, []) // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { gate.current.paused = paused }, [paused])

  async function start() {
    const id = ++run.current
    const live = () => run.current === id
    const hold = async (ms: number) => { // waits ms of unpaused time, or until Next is pressed
      gate.current.skip = false
      for (let t = 0; t < ms && live() && !gate.current.skip;) { await sleep(100); if (!gate.current.paused) t += 100 }
    }
    for (let n = 0; n < STEPS.length && live(); n++) {
      const s = STEPS[n]
      setI(n); setBox(null)
      // replace, not push: the tour's own page changes must not pile up history, or Back walks through every step
      if (typeof s.route === 'string' && path.current !== s.route) nav(s.route, { replace: true })
      let el: Element | null | undefined
      for (let t = 0; t < (s.wait ?? 8000) && live(); t += 150) {
        const okRoute = !(s.route instanceof RegExp) || s.route.test(path.current)
        el = okRoute ? (typeof s.at === 'string' ? document.querySelector(s.at) : s.at()) : null
        if (el) break
        await sleep(150)
      }
      if (!live()) return
      if (!el) continue // the page changed under us; carry on with the next step
      el.scrollIntoView({ block: 'center', behavior: 'smooth' })
      await sleep(450)
      const r = el.getBoundingClientRect()
      setBox(r)
      setCursor({ x: r.left + Math.min(r.width / 2, 60), y: r.top + Math.min(r.height / 2, 24), click: false })
      await hold(s.click || s.act ? 1900 : 900)
      if (s.click || s.act) {
        setCursor(c => ({ ...c, click: true }))
        await sleep(250)
        if (!live()) return
        if (s.act) s.act(el)
        else (el as HTMLElement).click()
        await sleep(500)
        setCursor(c => ({ ...c, click: false }))
      } else await hold(Math.max(3500, s.body.length * 32))
    }
    if (live()) { setI(STEPS.length); setBox(null) }
  }
  const stop = () => { run.current++; setI(-1); setBox(null); setPaused(false) }

  if (i < 0) return <button className="primary tour-launch" onClick={start}>▶ Take the guided tour</button>

  const done = i >= STEPS.length
  const s = STEPS[Math.min(i, STEPS.length - 1)]
  const W = 340, pad = 6
  const pos = box
    ? { left: Math.min(Math.max(12, box.left), innerWidth - W - 12), top: box.bottom + 14 + 190 < innerHeight ? box.bottom + 14 : Math.max(12, box.top - 204) }
    : { left: innerWidth - W - 24, top: innerHeight - 230 }
  return (
    <>
      {box && <div className="tour-ring" style={{ left: box.left - pad, top: box.top - pad, width: box.width + pad * 2, height: box.height + pad * 2 }} />}
      {!done && (
        <svg className={`tour-cursor${cursor.click ? ' click' : ''}`} style={{ left: cursor.x, top: cursor.y }} viewBox="0 0 24 24" aria-hidden="true">
          <path d="M3 2l7.5 19 2.6-7.9L21 10.5z" fill="var(--ink)" stroke="var(--panel)" strokeWidth="1.5" strokeLinejoin="round" />
        </svg>
      )}
      <div className="tour-card" style={pos} role="dialog" aria-live="polite" aria-label="Guided tour">
        {done ? <>
          <div className="step">TOUR COMPLETE</div>
          <h4>That’s the whole loop</h4>
          <p>Discover, attack, prove, sign and keep watching. Explore the console freely: everything here is sample data for the fictional Acme Inc.</p>
          <div className="row"><button className="primary small" onClick={start}>Replay</button><button className="small" onClick={stop}>Explore</button></div>
        </> : <>
          <div className="step">STEP {i + 1} OF {STEPS.length}</div>
          <h4>{s.title}</h4>
          <p>{s.body}</p>
          <div className="progress">{STEPS.map((_, n) => <i key={n} className={n <= i ? 'on' : ''} />)}</div>
          <div className="spread">
            <button className="small" onClick={stop}>Exit tour</button>
            <span className="row">
              <button className="small" onClick={() => setPaused(p => !p)}>{paused ? 'Resume' : 'Pause'}</button>
              <button className="small primary" onClick={() => { gate.current.skip = true }}>Next</button>
            </span>
          </div>
        </>}
      </div>
    </>
  )
}
