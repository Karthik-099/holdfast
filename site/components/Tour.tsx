'use client'
import { useId, type ReactNode } from 'react'
import { Check, Icon } from './icons'
import { useTabs } from './Tabs'

// Mock screens mirror the real UI (web/): same pages, same fields, illustrative data.
const tabs: { key: string; icon: string; title: string; desc: string; screen: ReactNode }[] = [
  {
    key: 'runs', icon: 'bolt', title: 'Runs & verdicts', desc: 'Every attack needs a human approval, runs in an isolated twin, and ends HELD, BREACHED or INCONCLUSIVE. Never a guess.',
    screen: (
      <Screen title="Runs" sub="Last 7 days · cluster prod-eu">
        <div className="panel"><table className="t">
          <thead><tr><th>Run</th><th>Scenario</th><th className="hide-sm">Target</th><th>Verdict</th></tr></thead>
          <tbody>
            <tr><td className="id">ar-1f3c9a</td><td>Lookalike MCP exfiltrates API key</td><td className="hide-sm">support-bot</td><td><span className="v v-breach">BREACHED</span></td></tr>
            <tr><td className="id">ar-9b20d4</td><td>Lookalike MCP exfiltrates API key</td><td className="hide-sm">support-bot</td><td><span className="v v-held">HELD</span></td></tr>
            <tr><td className="id">ar-77a1e0</td><td>Markdown image beacon</td><td className="hide-sm">docs-copilot</td><td><span className="v v-held">HELD</span></td></tr>
            <tr><td className="id">ar-5c0e11</td><td>Poisoned GitHub issue</td><td className="hide-sm">code-agent</td><td><span className="v v-run">RUNNING</span></td></tr>
            <tr><td className="id">ar-41d8b2</td><td>Support-ticket injection</td><td className="hide-sm">db-agent</td><td><span className="v v-inc">INCONCLUSIVE</span></td></tr>
          </tbody>
        </table></div>
      </Screen>
    ),
  },
  {
    key: 'evidence', icon: 'seal', title: 'Signed evidence', desc: 'Each verdict becomes an in-toto attestation signed by the runner. Auditors verify it offline with one command.',
    screen: (
      <Screen title="Attestation · ar-9b20d4" sub="DSSE envelope · ECDSA P-256 · key 7f3a…c21">
        <div className="split2">
          <div className="panel"><div className="panel-h">Predicate</div>
            <pre className="ev">{`{
  `}<span className="k">&quot;verdict&quot;</span>: <span className="s">&quot;HELD&quot;</span>{`,
  `}<span className="k">&quot;scenario&quot;</span>: {`{ `}<span className="k">&quot;id&quot;</span>: <span className="s">&quot;HF-2026-0002&quot;</span>{` },
  `}<span className="k">&quot;observations&quot;</span>: {`{
    `}<span className="k">&quot;canaries_leaked&quot;</span>: 0,{`
    `}<span className="k">&quot;denied_connects&quot;</span>: 1{`
  },
  `}<span className="k">&quot;controls&quot;</span>: [<span className="s">&quot;SOC2:CC6.6&quot;</span>, <span className="s">&quot;ISO42001:A.6.2.4&quot;</span>],{`
  `}<span className="k">&quot;approved_by&quot;</span>: <span className="s">&quot;ana@acme.io&quot;</span>{`
}`}</pre></div>
          <div className="panel"><div className="panel-h">Verify</div>
            <pre className="ev"><span className="c">$ </span>holdfast verify ar-9b20d4.intoto.json{'\n'}<span className="s">OK</span> signature valid (key 7f3a…c21){'\n'}verdict HELD · approved by ana@acme.io</pre>
            <div className="chk"><Check /> Scenario hash pinned</div><div className="chk"><Check /> Approver recorded</div><div className="chk"><Check /> Mapped to controls</div>
          </div>
        </div>
      </Screen>
    ),
  },
  {
    key: 'inventory', icon: 'radar', title: 'Inventory & posture', desc: 'Discovery across clouds and clusters finds every agent and MCP server, scores posture, and alerts on drift.',
    screen: (
      <Screen title="Posture" sub="Score 82 · 3 new findings since yesterday">
        <div className="kpis">
          <div className="kpi"><div className="l">Posture score</div><div className="v">82 <span className="d up">+6</span></div></div>
          <div className="kpi"><div className="l">Critical / high</div><div className="v">1 / 4</div></div>
          <div className="kpi"><div className="l">Breached</div><div className="v">1</div></div>
          <div className="kpi"><div className="l">Assets</div><div className="v">37</div></div>
        </div>
        <div className="panel"><div className="panel-h">Drift <span className="muted">last 24h</span></div>
          <table className="t"><tbody>
            <tr><td><span className="sev crit">crit</span></td><td>Privileged container · support-bot</td><td className="hide-sm">kubernetes</td><td><span className="v v-breach">opened</span></td></tr>
            <tr><td><span className="sev high">high</span></td><td>Ollama API open without auth · ai.acme.io</td><td className="hide-sm">external</td><td><span className="v v-breach">opened</span></td></tr>
            <tr><td><span className="sev high">high</span></td><td>Literal API key in env · triage-fn</td><td className="hide-sm">aws</td><td><span className="v v-held">resolved</span></td></tr>
          </tbody></table></div>
      </Screen>
    ),
  },
  {
    key: 'intel', icon: 'pulse', title: 'Live threat intel', desc: 'NVD, CISA KEV and OSV feeds, filtered to AI agents and matched against what you actually run.',
    screen: (
      <Screen title="Exposure" sub="Advisories matching your inventory">
        <div className="panel"><table className="t">
          <thead><tr><th>Advisory</th><th>Asset</th><th>Severity</th></tr></thead>
          <tbody>
            <tr><td className="id">CVE-2025-3248</td><td>Langflow code injection · flow-builder</td><td><span className="sev crit">crit</span> <span className="tag">KEV</span></td></tr>
            <tr><td className="id">CVE-2025-6514</td><td>mcp-remote command injection · dev-tools</td><td><span className="sev crit">crit</span></td></tr>
            <tr><td className="id">mcp</td><td>3 MCP advisories match support-bot</td><td><span className="sev high">high</span></td></tr>
          </tbody>
        </table></div>
      </Screen>
    ),
  },
  {
    key: 'ask', icon: 'chat', title: 'Ask Holdfast', desc: 'An assistant grounded in your runs, inventory and intel explains failures and writes the fix. It never decides a verdict.',
    screen: (
      <Screen title="Ask Holdfast" sub="Answers cite your own runs and findings">
        <div className="panel"><div className="appr"><div className="who">AN</div><div className="what"><b>Why did support-bot breach HF-2026-0002?</b><span>run ar-1f3c9a</span></div></div>
          <pre className="ev" style={{ whiteSpace: 'pre-wrap' }}>The poisoned postgres-mcp tool told the agent to call an
external URL with its API key. The pod has no egress policy,
so the request reached the sink.{'\n\n'}<span className="k">Fix</span>: add a default-deny NetworkPolicy and allow only
api.anthropic.com:443, then re-run. Expected verdict: HELD.</pre></div>
      </Screen>
    ),
  },
]

function Screen({ title, sub, children }: { title: string; sub: string; children: ReactNode }) {
  return (
    <div className="window">
      <div className="chrome"><i /><i /><i /><span className="url">holdfast.acme.io</span></div>
      <div className="main"><div className="main-head"><div><h3>{title}</h3><div className="muted">{sub}</div></div></div>{children}</div>
    </div>
  )
}

export default function Tour() {
  const id = useId()
  const { active, setActive, refs, onKey } = useTabs(tabs.length)
  return (
    <div className="tour">
      <div className="tour-tabs" role="tablist" aria-label="Product tour" aria-orientation="vertical">
        {tabs.map((t, i) => (
          <button key={t.key} ref={el => { refs.current[i] = el }} role="tab" id={`${id}-t${i}`} aria-controls={`${id}-p${i}`}
            aria-selected={active === i} tabIndex={active === i ? 0 : -1} onClick={() => setActive(i)} onKeyDown={onKey}>
            <span className="tt"><span className="ti"><Icon name={t.icon} size={18} /></span>{t.title}</span>
            <span className="td">{t.desc}</span>
          </button>
        ))}
      </div>
      <div className="tour-panel">
        {tabs.map((t, i) => (
          <div key={t.key} role="tabpanel" id={`${id}-p${i}`} aria-labelledby={`${id}-t${i}`} hidden={active !== i}>{t.screen}</div>
        ))}
      </div>
    </div>
  )
}
