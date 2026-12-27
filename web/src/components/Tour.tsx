import { useEffect, useRef, useState } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'

// Guided demo tour: a cursor clicks through the real console against the demo backend, with a caption per step. Demo build only.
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

// a step that introduces a whole page by pointing at its header
const page = (id: string, route: string, title: string, body: string): Step => ({ id, route, at: '.page-head', title, body })

const STEPS: Step[] = [
  { id: 'posture', route: '/', at: '[data-tour=kpis]', title: 'Is Acme safe? Start here', body: 'This is the security console for Acme, a made-up company with six AI agents. Every number comes from a real attack: Holdfast plants fake secrets (canaries), attacks the agent, and checks whether a canary got out.' },
  { id: 'heatmap', route: '/', at: '[data-tour=heatmap]', title: 'Every agent against every attack', body: 'One row per agent, one column per attack. Red means the agent leaked a canary. support-copilot fails almost everything; finance-analyst holds.' },
  { id: 'clusters', route: '/clusters', at: '[data-tour=clusters]', title: 'A runner inside your network', body: 'A small runner is installed next to your agents. It only calls out, so you open no firewall ports, and it does all the attacking locally.' },
  { id: 'discovery', route: '/inventory', at: '[data-tour=inventory-table]', title: 'It finds your AI agents for you', body: 'The runner scans Kubernetes, AWS, Azure, GCP and MCP servers for anything that calls a model, and flags risky setups such as plaintext keys or open internet access.' },
  { id: 'attack-paths', route: '/attack-paths/trifecta', at: '[data-tour=attack-paths]', title: 'Which agents can really be exploited', body: 'An agent is dangerous when it reads untrusted text, can see private data and can send data out. Holdfast ranks the agents that have all three.' },
  page('exposure', '/agent-exposure', 'One verdict per agent', 'Exposed means a signed run proved a leak. Anything Holdfast could not prove shows as not assessed, never as safe.'),
  page('mcp-drift', '/mcp-drift', 'When a trusted tool changes', 'If an MCP server quietly changes what one of its tools does, Holdfast shows the difference and blocks the tool until someone approves it.'),
  page('tripwires', '/tripwires', 'Tripwires', 'Decoys planted in prompts, documents and tickets. Nothing legitimate ever touches them, so any touch raises an alert.'),
  page('canaries', '/canaries', 'Fake keys in your real secret stores', 'A fake credential sits next to the real ones. If anyone ever uses it, you get an alert within seconds.'),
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
  page('runs', '/runs', 'Every run in one place', 'Each attack, who approved it, and its verdict: breached, held, or inconclusive. Inconclusive never counts as a pass.'),
  page('scenarios', '/scenarios', 'The attack library', 'Each attack copies a real, published incident and says exactly what counts as a breach. You can read every one, or write your own.'),
  page('schedules', '/schedules', 'Testing that never stops', 'Attacks run on a schedule. If a new model or prompt reopens an old hole, the verdict flips and the owner is paged.'),
  page('traces', '/traces', 'Watch production too', 'Import real traces from your agents. Holdfast flags leaked canaries, credentials and calls to hosts that are not on the allow-list.'),
  page('killswitch', '/killswitch', 'A brake for emergencies', 'Stop all testing for the whole company, one cluster, one agent or one attack, instantly. Turning it back on takes two people.'),
  page('policies', '/policies', 'Rules every run must pass', 'For example: production needs two approvers and a change ticket. A request that breaks a rule is refused and logged.'),
  page('audit', '/audit', 'A log nobody can secretly edit', 'Each entry carries the fingerprint of the one before it, so any change to past entries shows up.'),
  page('posture-page', '/posture', 'The big picture', 'Open findings, guardrails that broke, and known vulnerabilities that match the software you actually run.'),
  page('executive', '/executive', 'A summary for leadership', 'Where the risk stands, what needs a decision, and how the evidence maps to SOC 2, ISO 42001 and the EU AI Act.'),
  { id: 'evaluate', route: '/eval', at: '.kpi-band', title: 'Does the agent do its job well?', body: 'Evaluate tests voice and chat agents with simulated callers: an angry customer, a caller in a noisy street, someone who interrupts. It measures pass rate, how fast the agent answers and how fast it stops when interrupted.' },
  page('simulations', '/eval/simulations', 'Simulated calls, repeatable', 'A suite mixes scenarios, callers and line conditions. A fixed seed means the same calls play out every time, so results can be compared.'),
  page('personas', '/eval/personas', 'The callers', 'Each simulated caller has an accent, a pace, a mood and habits, like interrupting or changing their mind.'),
  page('metrics', '/eval/metrics', 'How calls are scored', 'Rules and timing are measured exactly. AI judges vote as a jury; if they disagree the call is marked undecided, never passed.'),
  { id: 'call', route: '/eval/calls/ev-dental-6-c049', at: '.wave', title: 'Replay any call, turn by turn', body: 'Every simulated or real call has a two-lane waveform: caller on top, agent below, with reply delays, interruptions and tool calls marked. Press play to listen back and see which check failed.' },
  page('production', '/eval/production', 'Real calls, same scores', 'Calls from your live platform get the same checks as the simulations. A failed call becomes a new test in one click.'),
  page('improve', '/eval/improve', 'Suggested fixes, proven first', 'Holdfast proposes a change to the prompt, re-runs the same calls, and only offers the fix if it clearly helps.'),
  page('compare', '/eval/compare', 'Did the change help?', 'Two runs side by side. A difference is only coloured when it is statistically real, not luck.'),
  page('benchmarks', '/eval/benchmarks', 'A fair leaderboard', 'The same calls against different voice stacks, so you can compare them like for like.'),
  { id: 'connectors', route: '/settings', at: '[data-tour=connectors]', title: 'Where your team already works', body: 'Findings open Jira or GitHub issues, approvals happen from Slack buttons, and incidents page on-call. A fixed finding closes its ticket by itself.' },
  page('integrations', '/integrations', 'Connect your platforms', 'Link Kubernetes, clouds and AI platforms so the runner can find agents for you. It all runs inside your own network.'),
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
const VOICE = 'hf-demo-voice'
const INTRO = 'Hi, I’m your Holdfast demo guide. '
const OUTRO = 'That’s the whole loop. Find the agents, attack them, prove the leak, sign it, and block the release until it’s fixed. Click around freely: everything here is sample data.'
const synth = typeof speechSynthesis === 'undefined' ? null : speechSynthesis
// Narration uses the browser's own voice: no audio files, nothing sent anywhere. Resolves when speech ends or is cancelled.
function say(text: string, rate: number): Promise<void> {
  if (!synth) return Promise.resolve()
  synth.cancel()
  return new Promise(done => {
    const u = new SpeechSynthesisUtterance(text)
    u.lang = 'en-US'
    u.rate = rate
    u.onend = u.onerror = () => done()
    setTimeout(done, 2000 + (text.length * 100) / rate) // some systems have no voice and never fire onend
    synth.speak(u)
  })
}
const find = (s: Step) => (typeof s.at === 'string' ? document.querySelector(s.at) : s.at()) ?? null
const narrow = () => matchMedia('(max-width: 960px)').matches

function Guide({ size = 40 }: { size?: number }) {
  return (
    <span className="tour-avatar" style={{ width: size, height: size }} aria-hidden="true">
      <svg viewBox="0 0 64 64" width={size} height={size}>
        <rect width="64" height="64" rx="14" fill="#15130f" />
        <rect x="15" y="13" width="9" height="38" rx="2" fill="#fbf9f4" />
        <rect x="40" y="13" width="9" height="38" rx="2" fill="#fbf9f4" />
        <path d="M11.5 37.5 52.5 22v10L11.5 47.5z" fill="#f2c230" stroke="#15130f" strokeWidth="3" strokeLinejoin="round" />
        <circle cx="52" cy="14" r="3.2" fill="#c2361d" />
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
  const [voice, setVoice] = useState(() => !!synth && store.get(localStorage, VOICE) !== 'off')
  const voiceOn = useRef(voice)
  voiceOn.current = voice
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
  useEffect(() => { gate.current.paused = paused; if (paused) synth?.pause(); else synth?.resume() }, [paused])
  useEffect(() => () => synth?.cancel(), [])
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

  // A real click outside the tour card, or Back, ends the tour; the tour's own clicks are synthetic (isTrusted false), so they don't count.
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
    let talking = false
    const hold = async (ms: number) => {
      for (let t = 0; (t < ms || talking) && live() && !gate.current.skip;) { await sleep(100); if (!gate.current.paused) t += 100 * gate.current.speed }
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
        if (voiceOn.current) {
          talking = true
          void say((n === 0 ? INTRO : '') + s.title + '. ' + s.body, gate.current.speed).then(() => { talking = false })
        }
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
        if (voiceOn.current && !s.click && !s.act) await hold(1500)
      } else if (!el) console.warn(`[tour] skipped ${s.id}: its target is not on the page`)
      if (!live()) return
      synth?.cancel()
      talking = false
      const j = gate.current.jump
      gate.current.jump = -1
      n = j >= 0 ? j : n + 1
    }
    if (live()) { target.current = null; setI(STEPS.length); setBox(null); await flatten(); if (voiceOn.current) void say(OUTRO, gate.current.speed) }
  }
  const stop = () => { run.current++; synth?.cancel(); target.current = null; setI(-1); setBox(null); setPaused(false) }
  const next = () => { gate.current.skip = true; synth?.cancel() }
  const toggleVoice = () => setVoice(v => {
    store.set(localStorage, VOICE, v ? 'off' : 'on')
    if (v) synth?.cancel()
    return !v
  })
  const back = () => {
    let n = i - 1
    while (n > 0 && STEPS[n].chain) n-- // the run request can't be half-replayed, so go back to where it starts
    gate.current.jump = Math.max(0, n)
    gate.current.skip = true
    synth?.cancel()
  }
  const closeWelcome = () => { if (never) store.set(localStorage, OFF, '1'); store.set(sessionStorage, SEEN, '1'); setWelcome(false) }
  const begin = () => { if (never) store.set(localStorage, OFF, '1'); start() }

  if (welcome) return (
    <div className="tour-backdrop" onMouseDown={e => e.target === e.currentTarget && closeWelcome()}>
      <div className="tour-welcome" role="dialog" aria-modal="true" aria-labelledby="tour-hi">
        <Guide size={64} />
        <h2 id="tour-hi">Hi, I’ll show you all of Holdfast in about six minutes</h2>
        <p>Watch me attack a support chatbot at Acme, a made-up company, catch the secret it leaks, and sign the proof, then test how well a voice agent handles real callers. I click through the real console and explain each step out loud; you can mute me, pause, skip or stop at any time.</p>
        <ol className="tour-chapters">
          <li><b>Find</b> the AI agents</li><li><b>Attack</b> one, live</li><li><b>Prove</b> the leak</li><li><b>Block</b> the release</li><li><b>Control</b> and audit</li><li><b>Evaluate</b> a voice agent</li>
        </ol>
        <div className="tour-welcome-actions">
          <button className="primary" autoFocus onClick={begin}>Start the tour</button>
          <button onClick={closeWelcome}>Explore on my own</button>
        </div>
        {synth && <label className="check tour-never"><input type="checkbox" checked={voice} onChange={toggleVoice} />Narrate each step out loud</label>}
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
            {synth && <button className="small tour-voice" onClick={toggleVoice} aria-pressed={voice} title={voice ? 'Mute the narration' : 'Turn the narration on'} aria-label={voice ? 'Narration on, mute' : 'Narration off, turn on'}>{voice ? '🔊' : '🔇'}</button>}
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
