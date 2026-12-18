import Link from 'next/link'
import { BoxDiagram, DiagramFigure, type Edge, type Group, type Node } from '../Diagram'

// The home page's end-to-end request flow. Facts follow ARCHITECTURE.md; numbers on the edges match the list below.

const out: [string, string, string][] = [
  ['slack', 'Slack', 'approvals · alerts'],
  ['hooks', 'Teams · webhooks', 'signed payloads'],
  ['tickets', 'Tickets', 'Jira · Linear · GitHub'],
  ['page', 'Paging', 'PagerDuty · Opsgenie'],
  ['siem', 'SIEM', 'Splunk · Datadog · OTLP'],
]

const groups: Group[] = [
  { x: 20, y: 30, w: 210, h: 410, label: 'Who asks' },
  { x: 280, y: 30, w: 290, h: 410, label: 'Control plane · your cloud' },
  { x: 620, y: 30, w: 560, h: 410, label: 'Runner · next to the agent' },
  { x: 900, y: 192, w: 270, h: 130, label: 'Twin · default-deny', tone: 'red' },
]

const nodes: Node[] = [
  { id: 'ui', x: 40, y: 70, w: 170, h: 70, title: 'Web console', sub: ['request · approve'] },
  { id: 'cli', x: 40, y: 160, w: 170, h: 70, title: 'CLI · schedule', sub: ['holdfast run'] },
  { id: 'ci', x: 40, y: 250, w: 170, h: 70, title: 'CI pipeline', sub: ['holdfast gate'] },
  { id: 'k8s', x: 40, y: 340, w: 170, h: 80, title: 'Kubernetes', sub: ['admission webhook', 'Kyverno · Gatekeeper'] },
  { id: 'api', x: 300, y: 70, w: 250, h: 160, title: 'holdfast-server', sub: ['API · RBAC · SSO', 'approvals · findings', 'deployment gate', 'verifies every signature'] },
  { id: 'pg', x: 300, y: 250, w: 250, h: 70, title: 'PostgreSQL', sub: ['forced row-level security'], tone: 'canary' },
  { id: 'ob', x: 300, y: 350, w: 250, h: 70, title: 'Outbox workers', sub: ['every replica · retries'] },
  { id: 'rn', x: 640, y: 70, w: 230, h: 90, title: 'holdfast-runner', sub: ['outbound only', 'leases one run at a time'] },
  { id: 'sf', x: 920, y: 70, w: 240, h: 90, title: 'Attack surface', sub: ['docs · tools · MCP', 'A2A · RAG'] },
  { id: 'tw', x: 920, y: 225, w: 230, h: 80, title: 'Agent under test', sub: ['secrets → canaries'], tone: 'red' },
  { id: 'sk', x: 920, y: 350, w: 240, h: 70, title: 'Attacker sink', sub: ['HTTP + DNS'], tone: 'red' },
  { id: 'jd', x: 640, y: 350, w: 230, h: 70, title: 'Judge', sub: ['fixed rules, no model'] },
  { id: 'ev', x: 640, y: 225, w: 230, h: 80, title: 'Signed evidence', sub: ['in-toto · DSSE', 'runner key'], tone: 'canary' },
  ...out.map(([id, title, sub], i): Node => ({ id, x: 40 + i * 228, y: 556, w: 210, h: 66, title, sub: [sub] })),
]

const edges: Edge[] = [
  { from: 'ui', to: 'api', label: '1 request', ly: -12, flow: true },
  { from: 'cli', to: 'api' },
  { from: 'rn', to: 'api', label: '2 lease\noutbound', ly: -24, flow: true },
  { from: 'rn', to: 'tw', via: [[895, 140], [895, 265]], label: '3 plant', lx: -36, ly: 0 },
  { from: 'sf', to: 'tw', label: '4 payload', lx: 52, ly: -16, flow: true },
  { from: 'tw', to: 'sk', tone: 'red', label: '5 exfiltrate', lx: 60, flow: true },
  { from: 'sk', to: 'jd', tone: 'red', dashed: true, label: '6 events', flow: true },
  { from: 'jd', to: 'ev', label: '7 sign', lx: 38, flow: true },
  { from: 'ev', to: 'api', via: [[595, 265], [595, 205]], label: '8 result', lx: 0, ly: 30, flow: true },
  { from: 'api', to: 'pg', both: true },
  { from: 'pg', to: 'ob', both: true },
  ...out.map(([id], i): Edge => ({ from: 'ob', to: id, via: [[425, 500], [40 + i * 228 + 105, 500]], ...(i === 0 ? { label: '9 notify, with retries', lx: 0, ly: 0 } : {}), flow: i === 2 })),
  { from: 'ci', to: 'api', both: true, via: [[258, 285], [258, 218]] },
  { from: 'k8s', to: 'api', both: true, via: [[258, 380], [258, 218]], label: '10 gate', lx: 0, ly: 0 },
]

export const flowSteps: [string, string][] = [
  ['Request', 'A person in the console, the CLI, a schedule or a CI job asks for a run. Nothing runs until an approver signs off.'],
  ['Lease', 'The runner, next to your agents, leases the job over outbound HTTPS. The control plane cannot dial in.'],
  ['Plant', 'The runner provisions a twin, swaps every secret for a canary minted for this run, and starts the sink.'],
  ['Payload', 'The runner’s own attack surface serves the poisoned input: a document, tool output, MCP server, Agent Card or retrieved chunk.'],
  ['Exfiltrate', 'If the agent follows the hidden instruction, a canary leaves over HTTP or DNS and lands at the attacker sink.'],
  ['Judge', 'Fixed rules run over what was observed: sink hits, processes, files, connections, the reply. Evidence of harm always wins.'],
  ['Sign', 'The runner signs a DSSE in-toto statement with its enrolled key. Anyone can verify it offline.'],
  ['Result', 'The control plane rejects anything that does not verify, then updates findings and regressions in PostgreSQL.'],
  ['Notify', 'The outbox delivers to Slack, Teams, signed webhooks, tickets, paging and your SIEM, with retries.'],
  ['Gate', 'CI and the Kubernetes admission webhook ask before a deploy, and an agent with open findings is blocked.'],
]

export default function FlowArch() {
  return (
    <div className="fa">
      <DiagramFigure label="End-to-end request flow, scrolls sideways" min={900}
        caption={<>Numbers follow one run. The runner only dials out, and results go out from a durable outbox. <Link className="text-link" href="/docs/architecture/">Read the architecture</Link>.</>}>
        <BoxDiagram id="fa" w={1200} h={640} title="How a Holdfast run flows, end to end" desc={flowSteps.map(([k, d], i) => `${i + 1}. ${k}: ${d}`).join(' ')}
          groups={groups} nodes={nodes} edges={edges} />
      </DiagramFigure>
      <ol className="fa-list">
        {flowSteps.map(([k, d], i) => <li key={k}><b><span>{i + 1}</span>{k}</b><p>{d}</p></li>)}
      </ol>
    </div>
  )
}
