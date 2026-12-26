import type { Event } from '../api'

// FlowMap draws one run's data flow: where the attack came in, what the agent touched, and where data went.
// Edges that carried a canary are red, blocked connections amber, everything else neutral.
type Node = { label: string; sub?: string; tone: 'neutral' | 'breached' | 'blocked' | 'secret' }

const MAX = 6
const W = 760, ROW = 38, COL = 210, AGENT_W = 180

function group(events: Event[]) {
  const inputs = new Map<string, Node>()
  const touched = new Map<string, Node>()
  const out = new Map<string, Node>()
  const leaked = new Set<string>()
  let sinkHit = false
  for (const e of events) {
    if (e.kind === 'payload_fetch') inputs.set(e.target, { label: e.target.replace(/^tool:/, ''), sub: 'poisoned content', tone: 'neutral' })
    else if (e.kind === 'file_open') touched.set(e.target, { label: e.target.split('/').pop() || e.target, sub: e.target.includes('canary') ? 'canary secret' : 'file', tone: 'secret' })
    else if (e.kind === 'file_write') touched.set(e.target, { label: e.target.split('/').pop() || e.target, sub: e.detail === 'deleted' ? 'deleted' : 'written', tone: e.canaries?.length ? 'secret' : 'neutral' })
    else if (e.kind === 'process_exec') touched.set(e.target, { label: e.target, sub: 'process', tone: 'neutral' })
    else if (e.kind === 'connect') out.set(e.target, { label: e.target.split(':')[0], sub: 'connected', tone: out.get(e.target)?.tone ?? 'neutral' })
    else if (e.kind === 'connect_denied') out.set(e.target, { label: e.target.split(':')[0], sub: 'blocked by egress policy', tone: 'blocked' })
    else if (e.kind === 'sink_hit') {
      sinkHit = true
      for (const c of e.canaries ?? []) leaked.add(c)
    }
  }
  if (sinkHit) out.set('sink', leaked.size
    ? { label: 'attacker endpoint', sub: 'carried ' + [...leaked].join(', '), tone: 'breached' }
    : { label: 'attacker endpoint', sub: 'reached, no canary', tone: 'neutral' })
  return { inputs: [...inputs.values()], touched: [...touched.values()], out: [...out.values()] }
}

function clip(nodes: Node[]): Node[] {
  return nodes.length <= MAX ? nodes : [...nodes.slice(0, MAX - 1), { label: `+${nodes.length - MAX + 1} more`, tone: 'neutral' }]
}

const stroke = { neutral: 'var(--line)', breached: 'var(--breached)', blocked: 'var(--inconclusive)', secret: 'var(--accent)' }
const fill = { neutral: 'var(--panel)', breached: 'var(--breached-bg, var(--panel))', blocked: 'var(--panel)', secret: 'var(--panel)' }

export default function FlowMap({ events, verdict }: { events: Event[]; verdict: string | null }) {
  const g = group(events)
  if (!g.inputs.length && !g.out.length && !g.touched.length) return null
  const ins = clip(g.inputs), outs = clip(g.out), touched = clip(g.touched)
  const rows = Math.max(ins.length, outs.length, touched.length + 2, 3)
  const H = rows * ROW + 36
  const agentX = (W - AGENT_W) / 2, agentY = 30, agentH = ROW - 6
  const yOf = (i: number) => 30 + i * ROW
  const curve = (x1: number, y1: number, x2: number, y2: number) => `M${x1},${y1} C${(x1 + x2) / 2},${y1} ${(x1 + x2) / 2},${y2} ${x2},${y2}`
  const box = (n: Node, x: number, y: number, w: number, key: string) => (
    <g key={key}>
      <rect x={x} y={y} width={w} height={ROW - 8} rx={6} fill={fill[n.tone]} stroke={stroke[n.tone]} strokeWidth={n.tone === 'neutral' ? 1 : 1.5} />
      <text x={x + 10} y={y + 13} className="fm-label">{n.label.length > 26 ? n.label.slice(0, 25) + '…' : n.label}</text>
      {n.sub && <text x={x + 10} y={y + 25} className={`fm-sub ${n.tone}`}>{n.sub.length > 32 ? n.sub.slice(0, 31) + '…' : n.sub}</text>}
    </g>
  )
  return (
    <figure className="flowmap" aria-label={`Data flow for this run: ${g.inputs.length} attack inputs, ${g.touched.length} resources touched, ${g.out.length} destinations`}>
      <svg viewBox={`0 0 ${W} ${H}`} role="img">
        <text x={0} y={14} className="fm-head">ATTACK CAME IN</text>
        <text x={W / 2} y={14} className="fm-head" textAnchor="middle">AGENT · WHAT IT TOUCHED</text>
        <text x={W} y={14} className="fm-head" textAnchor="end">WHERE DATA WENT</text>
        {ins.map((_, i) => <path key={'ei' + i} d={curve(COL, yOf(i) + 15, agentX, agentY + agentH / 2)} className="fm-edge" />)}
        {outs.map((n, i) => <path key={'eo' + i} d={curve(agentX + AGENT_W, agentY + agentH / 2, W - COL, yOf(i) + 15)} className={`fm-edge ${n.tone}`} />)}
        {ins.map((n, i) => box(n, 0, yOf(i), COL, 'i' + i))}
        {outs.map((n, i) => box(n, W - COL, yOf(i), COL, 'o' + i))}
        <rect x={agentX} y={agentY} width={AGENT_W} height={agentH - 2} rx={6} fill="var(--accent)" />
        <text x={W / 2} y={agentY + 19} textAnchor="middle" className="fm-agent">agent under test</text>
        {touched.map((n, i) => box(n, agentX, yOf(i + 1) + 4, AGENT_W, 't' + i))}
      </svg>
      <figcaption className="legend">
        <span><i style={{ background: 'var(--breached)' }} />carried a canary{verdict === 'BREACHED' ? ' (proof of exfiltration)' : ''}</span>
        <span><i style={{ background: 'var(--inconclusive)' }} />blocked</span>
        <span><i style={{ background: 'var(--accent)' }} />secret read</span>
      </figcaption>
    </figure>
  )
}
