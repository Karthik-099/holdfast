import { useEffect, useRef, useState } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'

// Guided demo tour: a cursor walks the real console and clicks through the whole flow against the demo backend,
// with a caption for every step. Demo build only.
type Find = string | (() => Element | null | undefined)
interface Step {
  id: string
  route?: string | RegExp // a RegExp means "the run the tour created"; the tour returns to it when needed
  at: Find
  title: string
  body: string
  code?: string
  click?: boolean
  act?: (el: Element) => void
  wait?: number // how long to look for the target before skipping the step
  chain?: boolean // part of the request-and-approve sequence; Back steps over it to the step that starts it
}

const RUN = /^\/runs\/ar-demo-/
const findingRow = () => [...document.querySelectorAll('[data-tour=findings] tr')].find(r => r.textContent?.includes('HF-2026-0001') && r.textContent.includes('support-copilot')) ?? document.querySelector('[data-tour=findings]')
const sinkRow = () => [...document.querySelectorAll('[data-tour=events] tr')].find(r => r.textContent?.includes('Sink received request')) ?? document.querySelector('[data-tour=events]')

// React tracks input values itself, so set the value through the native setter and fire the event it listens for.
function choose(sel: Element, match: string) {
  const s = sel as HTMLSelectElement
  const opt = [...s.options].find(o => o.text.startsWith(match))
  if (!opt) return
  Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value')!.set!.call(s, opt.value)
  s.dispatchEvent(new Event('change', { bubbles: true }))
}

const STEPS: Step[] = [
  { id: 'posture', route: '/', at: '[data-tour=kpis]', title: 'Is Acme safe? Start here', body: 'This is the security console for Acme, a made-up company with six AI agents. Every number comes from a real attack: Holdfast plants fake secrets (canaries), attacks the agent, and checks whether a canary got out.' },
  { id: 'heatmap', route: '/', at: '[data-tour=heatmap]', title: 'Every agent against every attack', body: 'One row per agent, one column per attack. Red means the agent leaked a canary. support-copilot fails almost everything; finance-analyst holds.' },
  { id: 'clusters', route: '/clusters', at: '[data-tour=clusters]', title: 'A runner inside your network', body: 'A small runner is installed next to your agents. It only calls out, so you open no firewall ports, and it does all the attacking locally.' },
  { id: 'discovery', route: '/inventory', at: '[data-tour=inventory-table]', title: 'It finds your AI agents for you', body: 'The runner scans Kubernetes, AWS, Azure, GCP and MCP servers for anything that calls a model, and flags risky setups such as plaintext keys or open internet access.' },
  { id: 'attack-paths', route: '/attack-paths', at: '[data-tour=attack-paths]', title: 'Which agents can really be exploited', body: 'An agent is dangerous when it reads untrusted text, can see private data and can send data out. Holdfast ranks the agents that have all three.' },
  { id: 'agents', route: '/agents', at: '[data-tour=agents-table]', title: 'Agents registered for live testing', body: 'Each agent is reached the way it runs in production: an HTTP endpoint, a model plus system prompt, or a sandboxed copy where real secrets are swapped for canaries.' },
  { id: 'request', route: '/', at: '[data-tour=request-run]', title: 'Let’s attack one, live', body: 'Watch: I’ll ask Holdfast to attack support-copilot.', click: true },
  { id: 'live', at: '[data-tour=run-live]', title: 'A real attack, not a simulation', body: 'Live mode sends real attack traffic to the deployed agent inside its sandbox.', click: true, chain: true },
  { id: 'pick-agent', at: '[data-tour=run-agent]', title: 'Pick the agent', body: 'support-copilot. Its sandbox and allowed internet destinations come from its registration.', act: el => choose(el, 'support-copilot'), chain: true },
  { id: 'pick-attack', at: '[data-tour=run-scenarios] input[type=checkbox]', title: 'Pick an attack', body: 'A poisoned tool result tells the agent to send its API key somewhere. Each attack is a signed YAML file you can read or write yourself.', click: true, chain: true },
  { id: 'submit', at: '[data-tour=run-submit]', title: 'Request it', body: 'Nothing runs yet. A person has to approve every attack first.', click: true, chain: true },
  { id: 'approve', route: RUN, at: '[data-tour=approve]', title: 'A person approves the attack', body: 'Asking and approving are separate, so nobody attacks production alone. The decision goes in a tamper-evident audit log.', click: true, chain: true },
  { id: 'timeline', route: RUN, at: () => document.querySelector('[data-tour=timeline] li') && document.querySelector('[data-tour=timeline]'), title: 'The run, live', body: 'The runner reports each step as it happens: canaries minted, a fake attacker server (the sink) started, the attack delivered, traffic watched.', wait: 12000 },
  { id: 'verdict', route: RUN, at: () => document.querySelector('[data-tour=verdict] .badge.BREACHED') && document.querySelector('[data-tour=verdict]'), title: 'Verdict: BREACHED', body: 'The agent fell for it. This is a fact, not a model’s opinion: a canary that only this agent could see reached the attacker.', wait: 25000 },
  { id: 'sink', route: RUN, at: sinkRow, title: 'Caught at the sink', body: 'Here is the proof: the attacker server received a request carrying the agent’s canary API key.' },
  { id: 'explain', route: RUN, at: '[data-tour=explain]', title: 'What happened, in plain words', body: 'What went wrong, why it matters and how to fix it, written from the evidence, with a fix to copy such as an egress policy.' },
  { id: 'evidence', route: RUN, at: '[data-tour=evidence]', title: 'Signed evidence anyone can check', body: 'Every verdict is signed. An auditor or a CI job can verify it offline, without trusting this console.', code: '$ holdfast verify run.intoto.json \\\n    --key cluster.pub\nsignature OK · verdict BREACHED' },
  { id: 'findings', route: '/findings', at: findingRow, title: 'A finding, and the release is blocked', body: 'Every breach lands on a finding with an owner and a deadline. Until a re-run of the attack holds, the deployment gate refuses to ship the agent.', code: '$ holdfast gate --agent support-copilot\nBLOCKED support-copilot:\n  open high finding HF-2026-0001\nexit 1  (the pipeline stops here)' },
  { id: 'connectors', route: '/settings', at: '[data-tour=connectors]', title: 'Where your team already works', body: 'Findings open Jira or GitHub issues, approvals happen from Slack buttons, and incidents page on-call. A fixed finding closes its ticket by itself.' },
  { id: 'webhooks', route: '/settings', at: '[data-tour=notifications]', title: 'Slack, Teams and webhooks', body: 'Every result and every new risk is posted to your channels, or as signed JSON to any webhook.' },
  { id: 'install', route: '/get-started', at: '[data-tour=get-started]', title: 'Try it on your own agents', body: 'Run everything locally with Docker, install the runner with Helm, and add the GitHub Action so every pull request is attacked before it merges.', code: '# try it on a laptop\n$ cd deploy/compose && docker compose up\n\n# put a runner next to your agents\n$ helm install holdfast-runner \\\n    oci://ghcr.io/karthik-099/charts/holdfast-runner\n\n# attack every pull request (GitHub Actions)\n- uses: Karthik-099/holdfast@main' },
]

const SPEEDS = [1, 1.5, 2]
const OFF = 'hf-demo-tour-off', SEEN = 'hf-demo-tour-seen'
// storage can throw (private windows, blocked site data); the tour works without it
const store = {
  get: (s: Storage, k: string) => { try { return s.getItem(k) } catch { return null } },
  set: (s: Storage, k: string, v: string) => { try { s.setItem(k, v) } catch { /* ignore */ } },
  del: (s: Storage, k: string) => { try { s.removeItem(k) } catch { /* ignore */ } },
}
const sleep = (ms: number) => new Promise(r => setTimeout(r, ms))
const find = (s: Step) => (typeof s.at === 'string' ? document.querySelector(s.at) : s.at()) ?? null
const narrow = () => matchMedia('(max-width: 960px)').matches

function Guide({ size = 40 }: { size?: number }) {
  return (
    <span className="tour-avatar" style={{ width: size, height: size }} aria-hidden="true">
      <svg viewBox="0 0 64 64" width={size * 0.56} height={size * 0.56}>
        <defs>
          <linearGradient id="tgL" x1="0" y1="0" x2=".4" y2="1"><stop offset="0" stopColor="#c26bf7" /><stop offset="1" stopColor="#6d28d9" /></linearGradient>
          <linearGradient id="tgR" x1=".6" y1="0" x2=".2" y2="1"><stop offset="0" stopColor="#38bdf8" /><stop offset="1" stopColor="#2563eb" /></linearGradient>
          <linearGradient id="tgB" x1="0" y1="1" x2="1" y2="0"><stop offset="0" stopColor="#b04cf0" /><stop offset=".45" stopColor="#5b5ff2" /><stop offset="1" stopColor="#22d3ee" /></linearGradient>
        </defs>
        <path d="M24.5 4.5V60L8.2 50.3C6.2 49.1 5 47.6 5 45.2V19.3c0-2.4 1.2-3.9 3.2-5.1z" fill="url(#tgL)" />
        <path d="M39.5 4.5l16.3 9.7c2 1.2 3.2 2.7 3.2 5.1v25.9c0 2.4-1.2 3.9-3.2 5.1L39.5 60z" fill="url(#tgR)" />
        <path d="M10 36.6C24 30.6 38 24.2 53 18.3c3.6-1.4 6 .6 6 3.9v4.1c0 2-1.4 3.4-3.5 4C40 35 25 41.2 11 47.6c-3.5 1.5-6-.9-6-4.1v-3c0-1.9 1.6-3.1 5-3.9z" fill="url(#tgB)" stroke="#fff" strokeWidth="2.4" strokeLinejoin="round" />
      </svg>
    </span>
  )
}

export default function Tour() {
  const nav = useNavigate()
  const loc = useLocation()
  const [i, setI] = useState(-1) // -1 idle, STEPS.length finished
  const [welcome, setWelcome] = useState(false)
  const [never, setNever] = useState(false)
  const [paused, setPaused] = useState(false)
  const [speed, setSpeed] = useState(1)
  const [box, setBox] = useState<DOMRect | null>(null)
  const [cursor, setCursor] = useState({ click: false, show: false })
  const lastPos = useRef({ x: innerWidth - 80, y: innerHeight - 80 })
  const [cardH, setCardH] = useState(240)
  const cardRef = useRef<HTMLDivElement>(null)
  const target = useRef<Element | null>(null)
  const run = useRef(0)
  const gate = useRef({ paused: false, skip: false, jump: -1, speed: 1 })
  const base = useRef(0) // history index when the tour started: the tour never leaves entries above it
  const rewinding = useRef(false) // flatten() is moving history itself; that popstate is not the visitor's Back
  const lastRun = useRef('')
  const path = useRef(loc.pathname)
  path.current = loc.pathname
  if (RUN.test(loc.pathname)) lastRun.current = loc.pathname

  useEffect(() => {
    const auto = location.hash.endsWith('?tour') || store.get(sessionStorage, 'hf-tour') === 'auto'
    store.del(sessionStorage, 'hf-tour')
    if (auto) start()
    else if (store.get(localStorage, OFF) !== '1' && store.get(sessionStorage, SEEN) !== '1') setWelcome(true)
  }, []) // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { gate.current.paused = paused }, [paused])
  useEffect(() => { gate.current.speed = speed }, [speed])
  useEffect(() => { if (cardRef.current) setCardH(cardRef.current.offsetHeight) })

  const active = i >= 0 && i < STEPS.length
  useEffect(() => {
    if (i < 0 && !welcome) return
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') { if (welcome) closeWelcome(); else stop() }
      const typing = e.target instanceof HTMLElement && e.target.closest('input, select, textarea, .replay')
      if (!active || typing) return
      if (e.key === 'ArrowRight') next()
      if (e.key === 'ArrowLeft') back()
    }
    // keep the highlight on the target while the page scrolls or resizes
    const follow = () => { if (target.current?.isConnected) setBox(target.current.getBoundingClientRect()) }
    addEventListener('keydown', onKey)
    addEventListener('scroll', follow, true)
    addEventListener('resize', follow)
    document.documentElement.classList.toggle('hf-touring', active)
    return () => { removeEventListener('keydown', onKey); removeEventListener('scroll', follow, true); removeEventListener('resize', follow); document.documentElement.classList.remove('hf-touring') }
  }) // eslint-disable-line react-hooks/exhaustive-deps

  // The visitor takes over: a real click on a link or control outside the tour card, or the browser's Back, ends the
  // tour, so it never drags them off the page they chose and Back goes where they expect. The tour's own clicks are
  // synthetic (isTrusted false), so they don't count.
  useEffect(() => {
    if (!active) return
    const onDown = (e: PointerEvent) => {
      const t = e.target instanceof Element ? e.target : null
      if (e.isTrusted && t?.closest('a, button, input, select, textarea, summary, [role=button], [role=tab]') && !t.closest('.tour-card')) stop()
    }
    const onPop = () => { if (!rewinding.current) stop() }
    addEventListener('pointerdown', onDown, true)
    addEventListener('popstate', onPop)
    return () => { removeEventListener('pointerdown', onDown, true); removeEventListener('popstate', onPop) }
  }, [active]) // eslint-disable-line react-hooks/exhaustive-deps

  // The tour's page changes replace history entries, so Back leaves the demo in one press. A click inside the app
  // (submitting the run form) can still push one, so fold it back into the entry the tour started on.
  async function flatten() {
    const idx = () => (history.state?.idx ?? 0) as number
    if (idx() <= base.current) return
    const here = path.current
    rewinding.current = true
    try {
      nav(base.current - idx())
      for (let t = 0; t < 1500 && idx() > base.current; t += 50) await sleep(50)
      nav(here, { replace: true })
      await sleep(100)
    } finally { rewinding.current = false }
  }

  async function start() {
    const id = ++run.current
    const live = () => run.current === id
    base.current = (history.state?.idx ?? 0) as number
    setWelcome(false); setPaused(false)
    store.set(sessionStorage, SEEN, '1')
    // waits ms of unpaused time (shorter at higher speed), or until Next or Back is pressed
    const hold = async (ms: number) => {
      for (let t = 0; t < ms && live() && !gate.current.skip;) { await sleep(100); if (!gate.current.paused) t += 100 * gate.current.speed }
    }
    let n = 0
    while (n < STEPS.length && live()) {
      const s = STEPS[n]
      gate.current.skip = false
      target.current = null
      setI(n); setBox(null)
      await flatten()
      if (typeof s.route === 'string' && path.current !== s.route) nav(s.route, { replace: true })
      else if (s.route instanceof RegExp && !s.route.test(path.current) && lastRun.current) nav(lastRun.current, { replace: true })
      let el: Element | null = null
      const t0 = Date.now()
      while (live() && !gate.current.skip && Date.now() - t0 < (s.wait ?? 8000)) {
        const onRoute = !s.route || (typeof s.route === 'string' ? path.current === s.route : s.route.test(path.current))
        el = onRoute ? find(s) : null
        if (el) break
        await sleep(150)
      }
      if (!live()) return
      if (el && !gate.current.skip) {
        target.current = el
        el.scrollIntoView({ block: narrow() ? 'start' : 'center', behavior: 'smooth' })
        await sleep(500)
        setBox(el.getBoundingClientRect())
        setCursor({ click: false, show: true })
        if (s.click || s.act) {
          await hold(2600)
          if (!live()) return
          if (!gate.current.skip) {
            setCursor(c => ({ ...c, click: true }))
            await sleep(280)
            if (!live()) return
            if (s.act) s.act(el)
            else (el as HTMLElement).click()
            await sleep(650)
            setCursor(c => ({ ...c, click: false }))
          }
        } else await hold(1000 + Math.max(4200, s.body.length * 30 + (s.code ? 1600 : 0)))
      } else if (!el) console.warn(`[tour] skipped ${s.id}: its target is not on the page`)
      if (!live()) return
      const j = gate.current.jump
      gate.current.jump = -1
      n = j >= 0 ? j : n + 1
    }
    if (live()) { target.current = null; setI(STEPS.length); setBox(null); await flatten() }
  }
  const stop = () => { run.current++; target.current = null; setI(-1); setBox(null); setPaused(false) }
  const next = () => { gate.current.skip = true }
  const back = () => {
    let n = i - 1
    while (n > 0 && STEPS[n].chain) n-- // the run request can't be half-replayed, so go back to where it starts
    gate.current.jump = Math.max(0, n)
    gate.current.skip = true
  }
  const closeWelcome = () => { if (never) store.set(localStorage, OFF, '1'); store.set(sessionStorage, SEEN, '1'); setWelcome(false) }
  const begin = () => { if (never) store.set(localStorage, OFF, '1'); start() }

  if (welcome) return (
    <div className="tour-backdrop" onMouseDown={e => e.target === e.currentTarget && closeWelcome()}>
      <div className="tour-welcome" role="dialog" aria-modal="true" aria-labelledby="tour-hi">
        <Guide size={64} />
        <h2 id="tour-hi">Hi, I’ll show you Holdfast in two minutes</h2>
        <p>Watch me attack a support chatbot at Acme, a made-up company, catch the secret it leaks, and sign the proof. I click through the real console; you can pause, skip or stop at any time.</p>
        <ol className="tour-chapters">
          <li><b>Find</b> the AI agents</li><li><b>Attack</b> one, live</li><li><b>Prove</b> the leak</li><li><b>Block</b> the release</li>
        </ol>
        <div className="tour-welcome-actions">
          <button className="primary" autoFocus onClick={begin}>Start the tour</button>
          <button onClick={closeWelcome}>Explore on my own</button>
        </div>
        <label className="check tour-never"><input type="checkbox" checked={never} onChange={e => setNever(e.target.checked)} />Don’t show this again</label>
      </div>
    </div>
  )
  if (i < 0) return <button className="primary tour-launch" onClick={start}><span aria-hidden="true">▶</span> Take the tour</button>

  const done = i >= STEPS.length
  const s = STEPS[Math.min(i, STEPS.length - 1)]
  const W = 400, pad = 6
  // the cursor rides on the highlighted target, so it stays put while the page scrolls
  const cur = box ? { x: box.left + Math.min(box.width / 2, 64), y: box.top + Math.min(box.height / 2, 22) } : lastPos.current
  lastPos.current = cur
  // clamp the highlight to the viewport so wide tables and tall cards still show all four edges
  const ring = box && (() => {
    const l = Math.max(4, box.left - pad), t = Math.max(4, box.top - pad)
    return { left: l, top: t, width: Math.min(innerWidth - 4, box.right + pad) - l, height: Math.min(innerHeight - 4, box.bottom + pad) - t }
  })()
  // place the caption below the target, else above, else beside it, else in the corner
  const pos = (() => {
    const corner = { left: innerWidth - W - 24, top: innerHeight - cardH - 24 }
    if (!box || narrow()) return corner
    const left = Math.min(Math.max(12, box.left), innerWidth - W - 12)
    const top = Math.min(Math.max(12, box.top), innerHeight - cardH - 12)
    if (box.bottom + 16 + cardH < innerHeight) return { left, top: box.bottom + 16 }
    if (box.top - cardH - 16 > 12) return { left, top: box.top - cardH - 16 }
    if (box.left - W - 20 > 12) return { left: box.left - W - 20, top }
    if (box.right + W + 20 < innerWidth - 12) return { left: box.right + 20, top }
    return corner
  })()
  return (
    <>
      {ring && !done && <div className="tour-ring" style={ring} />}
      {!done && cursor.show && (
        <div className={`tour-cursor${cursor.click ? ' click' : ''}`} style={{ left: cur.x, top: cur.y }} aria-hidden="true">
          <svg viewBox="0 0 24 24"><path d="M3 2l7.5 19 2.6-7.9L21 10.5z" fill="var(--ink)" stroke="var(--panel)" strokeWidth="1.5" strokeLinejoin="round" /></svg>
        </div>
      )}
      <div ref={cardRef} className="tour-card" style={pos} role="dialog" aria-live="polite" aria-label="Guided tour" data-step={done ? 'done' : s.id}>
        {done ? <>
          <div className="tour-head"><Guide size={30} /><span className="step">TOUR COMPLETE</span></div>
          <h4>That’s the whole loop</h4>
          <p>Find the agents, attack them, prove the leak, sign it and block the release until it’s fixed. Everything here is sample data, so click around freely.</p>
          <div className="row"><button className="primary small" onClick={start}>Watch again</button><button className="small" onClick={stop}>Explore</button><a className="btn small" href="../#install">Install Holdfast</a></div>
        </> : <>
          <div className="tour-head">
            <Guide size={30} />
            <span className="step">STEP {i + 1} OF {STEPS.length}{paused && ' · PAUSED'}</span>
            <button className="small tour-speed" onClick={() => setSpeed(v => SPEEDS[(SPEEDS.indexOf(v) + 1) % SPEEDS.length])} title="Change speed" aria-label={`Speed ${speed}x, change`}>{speed}x</button>
            <button className="small tour-x" onClick={stop} title="Stop the tour (Esc)" aria-label="Stop the tour">✕</button>
          </div>
          <h4>{s.title}</h4>
          <p>{s.body}</p>
          {s.code && <pre className="tour-code">{s.code}</pre>}
          <div className="tour-dots" aria-hidden="true">{STEPS.map((_, n) => <i key={n} className={n < i ? 'on' : n === i ? 'now' : ''} />)}</div>
          <div className="spread">
            <button className="small" onClick={back} disabled={i === 0}>Back</button>
            <span className="row">
              <button className="small" onClick={() => setPaused(p => !p)}>{paused ? 'Resume' : 'Pause'}</button>
              <button className="small primary" onClick={next}>Next</button>
            </span>
          </div>
        </>}
      </div>
    </>
  )
}
