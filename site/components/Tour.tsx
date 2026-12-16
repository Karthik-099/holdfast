'use client'
import { useId, type ReactNode } from 'react'
import { asset } from '@/lib/site'
import { AgentScreen, ConnectScreen, EvidenceScreen, MonitorScreen, PathsScreen, RunScreen } from './Mocks'
import { useTabs } from './Tabs'

// Walks the real product flow. Screens are static mocks of the console; each step deep-links into the live demo.
const steps: { title: string; desc: string; route: string; screen: ReactNode }[] = [
  { title: 'Connect cloud & clusters', route: '/integrations', screen: <ConnectScreen />,
    desc: 'Install a runner with Helm and connect Kubernetes, AWS, Azure, GCP and MCP servers. Discovery is read-only and uses the identity the runner already has.' },
  { title: 'Inventory & attack paths', route: '/attack-paths', screen: <PathsScreen />,
    desc: 'Every agent is scored on three legs: untrusted input, private data and an exfiltration channel. Agents with all three are ranked first.' },
  { title: 'Register agent & sandbox', route: '/agents', screen: <AgentScreen />,
    desc: 'Point Holdfast at a deployed agent or a model with your system prompt, and choose where it runs: a Kubernetes twin or your own sandbox.' },
  { title: 'Live attack with transcript', route: '/runs', screen: <RunScreen />,
    desc: 'Holdfast serves a poisoned page, document or MCP server, drives the agent and records every turn and tool call. Canaries appear as [canary:name].' },
  { title: 'Verdict & signed evidence', route: '/runs', screen: <EvidenceScreen />,
    desc: 'A fixed rule decides BREACHED or HELD from what reached the sink. The runner signs an in-toto attestation your auditor verifies offline.' },
  { title: 'Monitor & tripwires', route: '/tripwires', screen: <MonitorScreen />,
    desc: 'Schedule every agent nightly, alert on regressions, and plant decoy keys, URLs, documents and MCP servers that fire the moment they are touched.' },
]

export default function Tour() {
  const id = useId()
  const { active, setActive, refs, onKey } = useTabs(steps.length)
  return (
    <div className="tour">
      <div className="tour-tabs" role="tablist" aria-label="Product tour" aria-orientation="vertical">
        {steps.map((t, i) => (
          <button key={t.title} ref={el => { refs.current[i] = el }} role="tab" id={`${id}-t${i}`} aria-controls={`${id}-p${i}`}
            aria-selected={active === i} tabIndex={active === i ? 0 : -1} onClick={() => setActive(i)} onKeyDown={onKey}>
            <span className="tn">{i + 1}</span>
            <span className="tt">{t.title}</span>
            <span className="td">{t.desc}</span>
          </button>
        ))}
      </div>
      <div className="tour-panel">
        {steps.map((t, i) => (
          <div key={t.title} role="tabpanel" id={`${id}-p${i}`} aria-labelledby={`${id}-t${i}`} hidden={active !== i}>
            {t.screen}
            <div className="tour-foot">
              <span>Step {i + 1} of {steps.length} · sample data</span>
              <a href={asset(`/demo/#${t.route}`)}>Try it in the demo <span className="arrow">→</span></a>
            </div>
          </div>
        ))}
      </div>
    </div>
  )
}
