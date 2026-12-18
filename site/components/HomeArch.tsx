import type { ReactNode } from 'react'
import { BoxDiagram, type Edge, type Group, type Node } from './Diagram'

// The home page's architecture diagram: a wide layout for desktop, a tall one for phones. Pulses travel along the edges.
const title = 'How Holdfast is deployed'
const desc = 'The runner connects outbound to the control plane, which cannot connect in. The runner plants canaries and poisoned input in the agent or sandboxed twin; the agent\'s exfiltration attempt reaches the attacker sink (HTTP and DNS); the judge and runner produce a signed in-toto statement that goes back to the control plane.'

const node = {
  cp: { title: 'Control plane', sub: ['findings · schedules · gate', 'PostgreSQL, row-level security'] },
  rn: { title: 'Runner', sub: ['outbound only', 'canaries · surface · judge'] },
  tw: { title: 'Agent or sandboxed twin', sub: ['same image and config', 'secrets swapped for canaries'], tone: 'red' as const },
  sk: { title: 'Attacker sink', sub: ['HTTP + DNS, on the runner', 'catches any canary'], tone: 'red' as const },
  st: { title: 'Signed statement', sub: ['in-toto, DSSE, runner key', 'holdfast verify, offline'], tone: 'canary' as const },
}
const at = (id: keyof typeof node, x: number, y: number, w: number, h: number): Node => ({ id, x, y, w, h, ...node[id] })

const wide: { groups: Group[]; nodes: Node[]; edges: Edge[] } = {
  groups: [
    { x: 16, y: 40, w: 270, h: 220, label: 'Your cloud' },
    { x: 380, y: 40, w: 680, h: 380, label: 'Your cluster · next to the agent' },
    { x: 770, y: 70, w: 275, h: 170, label: 'Twin · default-deny', tone: 'red' },
  ],
  nodes: [at('cp', 28, 100, 248, 110), at('rn', 420, 100, 230, 110), at('tw', 790, 110, 240, 104), at('sk', 790, 300, 240, 96), at('st', 420, 300, 230, 96)],
  edges: [
    { from: 'rn', to: 'cp', via: [[340, 130]], label: 'outbound HTTPS', ly: -16, flow: true },
    { from: 'cp', to: 'rn', via: [[340, 182]], blocked: true, tone: 'red', dashed: true, label: 'no inbound', ly: 22 },
    { from: 'rn', to: 'tw', via: [[720, 140]], label: 'canaries +\npoisoned input', ly: -22, flow: true },
    { from: 'tw', to: 'sk', tone: 'red', label: 'exfiltration attempt', flow: true },
    { from: 'sk', to: 'rn', via: [[720, 348], [720, 190]], tone: 'red', dashed: true, label: 'evidence', ly: 0, flow: true },
    { from: 'rn', to: 'st', label: 'judge + sign', flow: true },
    { from: 'st', to: 'cp', via: [[150, 348]], label: 'result + attestation', ly: 0, flow: true },
  ],
}

const tall: typeof wide = {
  groups: [{ x: 30, y: 510, w: 340, h: 150, label: 'Twin · default-deny', tone: 'red' }],
  nodes: [at('cp', 50, 20, 300, 96), at('st', 50, 180, 300, 92), at('rn', 50, 340, 300, 100), at('tw', 50, 545, 300, 96), at('sk', 50, 725, 300, 92)],
  edges: [
    { from: 'st', to: 'cp', label: 'result, outbound HTTPS', flow: true },
    { from: 'rn', to: 'st', label: 'judge + sign', flow: true },
    { from: 'rn', to: 'tw', label: 'canaries + poisoned input', flow: true },
    { from: 'tw', to: 'sk', tone: 'red', label: 'exfiltration attempt', flow: true },
    { from: 'sk', to: 'rn', via: [[382, 771], [382, 390]], tone: 'red', dashed: true, flow: true },
  ],
}

export default function HomeArch({ caption }: { caption: ReactNode }) {
  return (
    <figure className="arch-home">
      <div className="arch-wide"><BoxDiagram id="ha-w" w={1076} h={436} title={title} desc={desc} {...wide} /></div>
      <div className="arch-tall"><BoxDiagram id="ha-t" w={400} h={835} title={title} desc={desc} {...tall} /></div>
      <figcaption>{caption}</figcaption>
    </figure>
  )
}
