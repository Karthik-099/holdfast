// Small SVG charts and badges shared by the Evaluate pages. No chart library: plain SVG with theme tokens.
import type { ReactNode } from 'react'
import { ms, pct, platform } from '../eval'
import '../pages/eval/eval.css'

// fmt shows a metric value in its unit: milliseconds, a share, a 1 to 5 judge score or a count.
export function fmt(metric: string, v: number | undefined): string {
  if (v === undefined || Number.isNaN(v)) return '—'
  if (/_ms$|^latency/.test(metric)) return ms(v)
  if (metric === 'pass_rate' || metric === 'wer' || metric === 'talk_ratio' || metric === 'hesitation_rate' || metric === 'task_success' || metric === 'redteam_held_rate') return pct(v, 1)
  if (metric.startsWith('judge:')) return v.toFixed(2) + ' / 5'
  return Number.isInteger(v) ? String(v) : v.toFixed(2)
}
// lower is better for timing, error and hesitation metrics; used to colour deltas
export const lowerBetter = (metric: string) => /_ms$|^latency|^wer$|hesitation|interruptions|dead_air|talk_over/.test(metric)

export function PlatformBadge({ agent }: { agent?: string }) {
  const p = platform(agent)
  return <span className={`badge pf pf-${p}`} title={`Voice platform: ${p}`}>{p}</span>
}

export function PassBadge({ pass, undecided }: { pass?: boolean; undecided?: boolean }) {
  if (undecided) return <span className="badge dot INCONCLUSIVE" title="Judges disagreed or abstained. Never counted as a pass.">Undecided</span>
  if (pass === undefined) return <span className="badge">info</span>
  return <span className={`badge dot ${pass ? 'HELD' : 'BREACHED'}`}>{pass ? 'Pass' : 'Fail'}</span>
}

// CIBar draws a pass rate with its Wilson 95% interval on a 0 to 100% track.
export function CIBar({ rate, lo, hi, label }: { rate: number; lo: number; hi: number; label?: string }) {
  return (
    <div className="ci" role="img" aria-label={`${label ?? 'Pass rate'} ${pct(rate, 1)}, 95% interval ${pct(lo, 1)} to ${pct(hi, 1)}`}>
      <div className="ci-track"><span className="ci-band" style={{ left: lo * 100 + '%', width: (hi - lo) * 100 + '%' }} /><span className="ci-mark" style={{ left: rate * 100 + '%' }} /></div>
      <div className="ci-axis"><span>0</span><span>{pct(lo, 1)} – {pct(hi, 1)}</span><span>100%</span></div>
    </div>
  )
}

export interface Series { label: string; color: string; points: (number | null)[]; band?: [number, number][]; dashed?: boolean }
// LineChart: a few series over shared x labels, optional confidence band, y axis with 3 ticks.
export function LineChart({ series, labels, format = String, height = 160, min, max, threshold, title }: { series: Series[]; labels: string[]; format?: (v: number) => string; height?: number; min?: number; max?: number; threshold?: { value: number; label: string }; title: string }) {
  const w = 600, h = height, pl = 52, pr = 12, pt = 10, pb = 22
  const vals = series.flatMap(s => [...s.points.filter((p): p is number => p !== null), ...(s.band?.flat() ?? [])]).concat(threshold ? [threshold.value] : [])
  const lo = min ?? Math.min(...vals), hi = max ?? Math.max(...vals)
  const span = hi - lo || 1
  const x = (i: number) => pl + (labels.length < 2 ? 0 : (i / (labels.length - 1)) * (w - pl - pr))
  const y = (v: number) => pt + (1 - (v - lo) / span) * (h - pt - pb)
  const ticks = [lo, lo + span / 2, hi]
  return (
    <svg className="lc" viewBox={`0 0 ${w} ${h}`} role="img" aria-label={title}>
      {ticks.map(t => <g key={t}><line x1={pl} x2={w - pr} y1={y(t)} y2={y(t)} className="lc-grid" /><text x={pl - 6} y={y(t) + 4} textAnchor="end" className="lc-tick">{format(t)}</text></g>)}
      {threshold && <g><line x1={pl} x2={w - pr} y1={y(threshold.value)} y2={y(threshold.value)} className="lc-threshold" /><text x={w - pr} y={y(threshold.value) - 4} textAnchor="end" className="lc-tick">{threshold.label}</text></g>}
      {series.map(s => <g key={s.label}>
        {s.band && <path d={s.band.map(([, b], i) => `${i ? 'L' : 'M'}${x(i)},${y(b)}`).join('') + [...s.band].reverse().map(([a], j) => `L${x(s.band!.length - 1 - j)},${y(a)}`).join('') + 'Z'} fill={s.color} opacity=".12" />}
        <path d={s.points.map((p, i) => p === null ? '' : `${i && s.points[i - 1] !== null ? 'L' : 'M'}${x(i)},${y(p)}`).join('')} fill="none" stroke={s.color} strokeWidth="2" strokeDasharray={s.dashed ? '5 4' : undefined} vectorEffect="non-scaling-stroke" />
        {s.points.map((p, i) => p !== null && <circle key={i} cx={x(i)} cy={y(p)} r="3" fill={s.color}><title>{`${s.label} · ${labels[i]}: ${format(p)}`}</title></circle>)}
      </g>)}
      {labels.map((l, i) => (i === 0 || i === labels.length - 1 || labels.length <= 8) && <text key={i} x={x(i)} y={h - 6} textAnchor={i === 0 ? 'start' : i === labels.length - 1 ? 'end' : 'middle'} className="lc-tick">{l}</text>)}
    </svg>
  )
}

export function Legend({ items }: { items: [string, string, boolean?][] }) {
  return <span className="legend">{items.map(([l, c, dashed]) => <span key={l}><i style={{ background: dashed ? 'transparent' : c, border: dashed ? `2px dashed ${c}` : undefined }} />{l}</span>)}</span>
}

// HBars: horizontal bars for one value per row (benchmarks, failing scenarios).
export function HBars({ rows, format, max, tone }: { rows: { label: ReactNode; value: number; key: string }[]; format: (v: number) => string; max?: number; tone?: (v: number) => string }) {
  const top = max ?? Math.max(1e-9, ...rows.map(r => r.value))
  return (
    <ul className="hbars">{rows.map(r => (
      <li key={r.key}><span className="hbars-label">{r.label}</span><span className="hbars-track" aria-hidden="true"><span className={tone?.(r.value) ?? ''} style={{ width: Math.max(1, (r.value / top) * 100) + '%' }} /></span><span className="num">{format(r.value)}</span></li>
    ))}</ul>
  )
}

// HistCompare overlays baseline and current histograms on the same bins.
export function HistCompare({ bins, a, b, format, title }: { bins: number[]; a: number[]; b: number[]; format: (v: number) => string; title: string }) {
  const w = 600, h = 170, pb = 22, pt = 8, n = a.length, bw = (w - 20) / n
  const fa = a.map(v => v / Math.max(1, a.reduce((s, x) => s + x, 0))), fb = b.map(v => v / Math.max(1, b.reduce((s, x) => s + x, 0)))
  const top = Math.max(...fa, ...fb) || 1
  const y = (v: number) => (v / top) * (h - pb - pt)
  return (
    <svg className="lc" viewBox={`0 0 ${w} ${h}`} role="img" aria-label={title}>
      {fa.map((v, i) => <rect key={'a' + i} x={10 + i * bw + 2} y={h - pb - y(v)} width={bw * 0.45} height={y(v)} rx="2" fill="var(--untested)" opacity=".7"><title>{`Baseline ${format(bins[i])}–${format(bins[i + 1])}: ${a[i]}`}</title></rect>)}
      {fb.map((v, i) => <rect key={'b' + i} x={10 + i * bw + bw * 0.5} y={h - pb - y(v)} width={bw * 0.45} height={y(v)} rx="2" fill="var(--accent)"><title>{`Current ${format(bins[i])}–${format(bins[i + 1])}: ${b[i]}`}</title></rect>)}
      <line x1="10" x2={w - 10} y1={h - pb} y2={h - pb} className="lc-grid" />
      {[0, Math.floor(n / 2), n].map(i => <text key={i} x={10 + i * bw} y={h - 6} textAnchor={i === 0 ? 'start' : i === n ? 'end' : 'middle'} className="lc-tick">{format(bins[i])}</text>)}
    </svg>
  )
}
