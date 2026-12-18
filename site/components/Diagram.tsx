import type React from 'react'
// Inline-SVG diagrams in the site's paper-and-ink style. Server components: no client JS.
// Box diagrams place boxes by hand and draw straight or routed arrows between them; sequence diagrams draw lifelines.
// Colours come from CSS (diagram.css), so the same markup reads on paper and on the dark sections.

export type Tone = 'ink' | 'red' | 'canary' | 'green' | 'muted'
export interface Group { x: number; y: number; w: number; h: number; label: string; tone?: Tone }
export interface Node { id: string; x: number; y: number; w: number; h: number; title: string; sub?: string[]; tone?: Tone }
export interface Edge {
  from: string; to: string; label?: string; tone?: Tone
  via?: [number, number][]      // routed path: elbow points between the two boxes
  lx?: number; ly?: number       // label offset from the path midpoint
  flow?: boolean                 // animated pulse along the edge (home page)
  dashed?: boolean; both?: boolean; blocked?: boolean
}

const cx = (n: Node) => n.x + n.w / 2, cy = (n: Node) => n.y + n.h / 2

// Where a line towards (px, py) leaves the box: straight out of a side when the point is level with the box
// (so routed edges stay orthogonal), otherwise along the line from the centre.
function exit(n: Node, px: number, py: number): [number, number] {
  if (py > n.y && py < n.y + n.h && (px < n.x || px > n.x + n.w)) return [px < n.x ? n.x : n.x + n.w, py]
  if (px > n.x && px < n.x + n.w && (py < n.y || py > n.y + n.h)) return [px, py < n.y ? n.y : n.y + n.h]
  const dx = px - cx(n), dy = py - cy(n)
  const t = Math.min(dx ? n.w / 2 / Math.abs(dx) : Infinity, dy ? n.h / 2 / Math.abs(dy) : Infinity)
  return [cx(n) + dx * t, cy(n) + dy * t]
}

function route(e: Edge, nodes: Map<string, Node>) {
  const a = nodes.get(e.from), b = nodes.get(e.to)
  if (!a || !b) throw new Error(`diagram edge ${e.from} -> ${e.to}: unknown node`)
  let pts: [number, number][]
  if (e.via) pts = [exit(a, ...e.via[0]), ...e.via, exit(b, ...e.via[e.via.length - 1])]
  else {
    // boxes side by side or stacked: a straight line through the middle of their overlap
    const y0 = Math.max(a.y, b.y), y1 = Math.min(a.y + a.h, b.y + b.h), x0 = Math.max(a.x, b.x), x1 = Math.min(a.x + a.w, b.x + b.w)
    if (y1 - y0 > 10) { const y = (y0 + y1) / 2; pts = [exit(a, cx(b), y), exit(b, cx(a), y)] }
    else if (x1 - x0 > 10) { const x = (x0 + x1) / 2; pts = [exit(a, x, cy(b)), exit(b, x, cy(a))] }
    else pts = [exit(a, cx(b), cy(b)), exit(b, cx(a), cy(a))]
  }
  pts = pts.filter((p, i) => i === 0 || i === pts.length - 1 || (pts[i - 1][0] - p[0]) * (pts[i + 1][1] - p[1]) !== (pts[i - 1][1] - p[1]) * (pts[i + 1][0] - p[0]))
  // label sits at the middle of the longest segment
  let best = 0, at: [number, number] = pts[0]
  for (let i = 1; i < pts.length; i++) {
    const [x1, y1] = pts[i - 1], [x2, y2] = pts[i], len = Math.hypot(x2 - x1, y2 - y1)
    if (len > best) { best = len; at = [(x1 + x2) / 2, (y1 + y2) / 2] }
  }
  return { d: 'M' + pts.map(p => p.map(v => Math.round(v * 10) / 10).join(' ')).join(' L'), at }
}

function Label({ x, y, text, size = 12.5, cls = 'dg-elabel' }: { x: number; y: number; text: string; size?: number; cls?: string }) {
  const lines = text.split('\n')
  const w = Math.max(...lines.map(l => l.length)) * size * 0.6 + 12, h = lines.length * size * 1.25 + 6
  return (
    <g className={cls}>
      <rect x={x - w / 2} y={y - h / 2} width={w} height={h} rx={2} />
      <text x={x} y={y - (lines.length - 1) * size * 0.625} fontSize={size} textAnchor="middle" dominantBaseline="central">
        {lines.map((l, i) => <tspan key={i} x={x} dy={i ? size * 1.25 : 0}>{l}</tspan>)}
      </text>
    </g>
  )
}

export function BoxDiagram({ id, w, h, groups = [], nodes, edges, title, desc, className = '' }: {
  id: string; w: number; h: number; groups?: Group[]; nodes: Node[]; edges: Edge[]; title: string; desc: string; className?: string
}) {
  const map = new Map(nodes.map(n => [n.id, n]))
  return (
    <svg className={`dg ${className}`} viewBox={`0 0 ${w} ${h}`} role="img" aria-labelledby={`${id}-t ${id}-d`}>
      <title id={`${id}-t`}>{title}</title>
      <desc id={`${id}-d`}>{desc}</desc>
      <defs>
        {(['ink', 'red', 'green', 'muted'] as const).map(t => (
          <marker key={t} id={`${id}-a-${t}`} viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
            <path d="M0 0 L10 5 L0 10 z" className={`dg-head ${t}`} />
          </marker>
        ))}
      </defs>
      {groups.map(g => (
        <g key={g.label} className={`dg-group ${g.tone ?? 'ink'}`}>
          <rect x={g.x} y={g.y} width={g.w} height={g.h} rx={4} />
          <text x={g.x + 14} y={g.y + 22} fontSize={11.5}>{g.label.toUpperCase()}</text>
        </g>
      ))}
      {edges.map((e, i) => {
        const { d } = route(e, map), t = e.tone ?? 'ink', head = `url(#${id}-a-${t === 'canary' ? 'ink' : t})`
        return (
          <g key={`${e.from}-${e.to}`} className={`dg-edge ${t}${e.dashed ? ' dashed' : ''}`}>
            <path d={d} markerEnd={e.blocked ? undefined : head} markerStart={e.both ? head : undefined} />
            {e.flow && <path d={d} className="dg-pulse" pathLength={100} style={{ animationDelay: `${i * -0.7}s` }} />}
          </g>
        )
      })}
      {nodes.map(n => (
        <g key={n.id} className={`dg-node ${n.tone ?? 'ink'}`}>
          <rect x={n.x} y={n.y} width={n.w} height={n.h} rx={3} />
          <text x={n.x + n.w / 2} y={n.y + (n.sub?.length ? 27 : n.h / 2 + 5)} fontSize={16} textAnchor="middle" className="dg-title">{n.title}</text>
          {n.sub?.map((s, i) => <text key={i} x={n.x + n.w / 2} y={n.y + 47 + i * 18} fontSize={12.5} textAnchor="middle" className="dg-sub">{s}</text>)}
        </g>
      ))}
      {edges.map(e => {
        if (!e.label && !e.blocked) return null
        const { at } = route(e, map)
        return (
          <g key={`l-${e.from}-${e.to}`}>
            {e.blocked && <g className="dg-block"><circle cx={at[0]} cy={at[1]} r={9} /><path d={`M${at[0] - 5} ${at[1] - 5} L${at[0] + 5} ${at[1] + 5} M${at[0] + 5} ${at[1] - 5} L${at[0] - 5} ${at[1] + 5}`} /></g>}
            {e.label && <Label x={at[0] + (e.lx ?? 0)} y={at[1] + (e.ly ?? 0)} text={e.label} />}
          </g>
        )
      })}
    </svg>
  )
}

export interface Msg { from: number; to: number; text: string; tone?: Tone; reply?: boolean }
export interface Frame { kind: 'loop' | 'alt'; label: string; from: number; to: number; first: number; last: number }

/** A sequence diagram: actors across the top, one row per message. */
export function SeqDiagram({ id, actors, msgs, frames = [], title, desc }: {
  id: string; actors: string[]; msgs: Msg[]; frames?: Frame[]; title: string; desc: string
}) {
  const col = 192, top = 70, row = 48, left = 100
  const w = left * 2 + col * (actors.length - 1), h = top + 30 + msgs.length * row + 20
  const x = (i: number) => left + i * col, y = (m: number) => top + 40 + m * row
  return (
    <svg className="dg" viewBox={`0 0 ${w} ${h}`} role="img" aria-labelledby={`${id}-t ${id}-d`}>
      <title id={`${id}-t`}>{title}</title>
      <desc id={`${id}-d`}>{desc}</desc>
      <defs>
        {(['ink', 'red'] as const).map(t => (
          <marker key={t} id={`${id}-a-${t}`} viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
            <path d="M0 0 L10 5 L0 10 z" className={`dg-head ${t}`} />
          </marker>
        ))}
      </defs>
      {frames.map(f => (
        <g key={f.label} className="dg-frame">
          <rect x={x(f.from) - 70} y={y(f.first) - 40} width={x(f.to) - x(f.from) + 140} height={(f.last - f.first) * row + 54} rx={3} />
          <text x={x(f.from) - 62} y={y(f.first) - 26} fontSize={11.5}>{f.kind.toUpperCase()} · {f.label}</text>
        </g>
      ))}
      {actors.map((a, i) => (
        <g key={a} className="dg-node ink">
          <line x1={x(i)} x2={x(i)} y1={top} y2={h - 10} className="dg-life" />
          <rect x={x(i) - 78} y={14} width={156} height={top - 24} rx={3} />
          <text x={x(i)} y={14 + (top - 24) / 2 + 5} fontSize={13.5} textAnchor="middle" className="dg-title">{a}</text>
        </g>
      ))}
      {msgs.map((m, i) => {
        const t = m.tone === 'red' ? 'red' : 'ink', yy = y(i)
        const d = m.from === m.to
          ? `M${x(m.from)} ${yy - 8} h44 v16 h-40`
          : `M${x(m.from) + (m.to > m.from ? 4 : -4)} ${yy} L${x(m.to) + (m.to > m.from ? -4 : 4)} ${yy}`
        const lx = m.from === m.to ? x(m.from) + 52 : (x(m.from) + x(m.to)) / 2
        return (
          <g key={i} className={`dg-edge ${t}${m.reply ? ' dashed' : ''}`}>
            <path d={d} markerEnd={`url(#${id}-a-${t})`} />
            <text x={lx} y={m.from === m.to ? yy + 4 : yy - 8} fontSize={12.5} textAnchor={m.from === m.to ? 'start' : 'middle'} className="dg-mtext">{m.text}</text>
          </g>
        )
      })}
    </svg>
  )
}

/** A diagram in a framed box that scrolls sideways on narrow screens instead of shrinking the text. */
export function DiagramFigure({ label, caption, min = 760, children }: { label: string; caption: React.ReactNode; min?: number; children: React.ReactNode }) {
  return (
    <figure className="diagram">
      <p className="diagram-hint" aria-hidden="true">Scroll sideways to see the whole diagram →</p>
      <div className="diagram-box" role="region" aria-label={label} tabIndex={0} style={{ '--dg-min': `${min}px` } as React.CSSProperties}>{children}</div>
      <figcaption>{caption}</figcaption>
    </figure>
  )
}
