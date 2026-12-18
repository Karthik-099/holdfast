'use client'
import { useEffect, useRef } from 'react'
import { Icon } from '@/components/icons'
import './ribbons.css'

export interface Feature { t: string; hook: string; d: string; href: string; where: string; icon: string }

// Three threads run through the feature list: the canary, the attack and the evidence. Each is drawn down the
// gutter as you scroll (and retracts on the way back up), and card i is lit by thread i % 3 when the thread reaches
// its edge. Paths are built from the real card boxes, so the threads stay in the gutter and never cross text.
const threads = [
  { name: 'canary', tension: .42, lag: 0 },
  { name: 'attack', tension: .6, lag: 70 },
  { name: 'evidence', tension: .5, lag: 140 },
]

type Track = { line: SVGPathElement[]; tip: HTMLElement; len: number; xs: Float32Array; ys: Float32Array; step: number; hits: { card: HTMLElement; at: number }[] }

export default function Ribbons({ items }: { items: Feature[] }) {
  const root = useRef<HTMLDivElement>(null)

  useEffect(() => {
    const box = root.current
    if (!box) return
    const cards = [...box.querySelectorAll<HTMLElement>('.rb-card')]
    const groups = [...box.querySelectorAll('svg g')]
    const tips = [...box.querySelectorAll<HTMLElement>('.rb-tip')]
    const still = matchMedia('(prefers-reduced-motion: reduce)')
    const narrow = matchMedia('(max-width: 599px)')
    let tracks: Track[] = [], top = 0, raf = 0

    const build = () => {
      top = 0
      for (let e: HTMLElement | null = box; e; e = e.offsetParent as HTMLElement | null) top += e.offsetTop
      const h = box.offsetHeight
      // offset* ignore transforms, so the dimmed (translated) state of a card does not skew the geometry
      const boxes = cards.map(c => ({ c, x: c.offsetLeft, y: c.offsetTop, w: c.offsetWidth, h: c.offsetHeight }))
      const one = narrow.matches || boxes.length < 2
      const left = one ? 0 : boxes[0].x + boxes[0].w, right = one ? boxes[0].x : boxes[1].x
      const gap = right - left
      tracks = threads.map((t, j) => {
        const lane = one ? gap * (.3 + .2 * j) : left + gap * (.3 + .2 * j)
        // all three leave one source at the top of the gutter and meet again at the bottom
        const mid = (one ? 0 : left) + gap / 2
        const pts: [number, number][] = [[mid, 0]]
        const touches: { card: HTMLElement; y: number }[] = []
        boxes.forEach((b, i) => {
          if (i % 3 !== j) return
          const x = one || b.x > left ? b.x : b.x + b.w, y = b.y + Math.min(64, b.h / 3)
          if (touches.length) pts.push([lane, (pts[pts.length - 1][1] + y) / 2])
          pts.push([x, y])
          touches.push({ card: b.c, y })
        })
        pts.push([mid, h])
        // vertical tangents at every point keep y monotonic, so length can be looked up by height
        let d = `M${pts[0][0]} ${pts[0][1]}`
        for (let i = 1; i < pts.length; i++) {
          const [px, py] = pts[i - 1], [qx, qy] = pts[i], k = (qy - py) * t.tension
          d += ` C${px} ${py + k} ${qx} ${qy - k} ${qx} ${qy}`
        }
        const line = [...groups[j].querySelectorAll('path')]
        line.forEach(p => p.setAttribute('d', d))
        const len = line[0].getTotalLength(), n = Math.max(2, Math.ceil(len / 6)), step = len / n
        const xs = new Float32Array(n + 1), ys = new Float32Array(n + 1)
        for (let i = 0; i <= n; i++) { const p = line[0].getPointAtLength(i * step); xs[i] = p.x; ys[i] = p.y }
        line.forEach(p => { p.style.strokeDasharray = `${len} ${len}` })
        const hits = touches.map(({ card, y }) => ({ card, at: seek(ys, y) * step }))
        return { line, tip: tips[j], len, xs, ys, step, hits }
      })
      box.classList.toggle('live', !still.matches)
    }

    const draw = () => {
      raf = 0
      const head = scrollY + innerHeight * .62 - top
      for (const [j, t] of tracks.entries()) {
        let L = t.len, i = t.ys.length - 1
        if (!still.matches) {
          const y = head - threads[j].lag
          i = seek(t.ys, y)
          const f = i > 0 ? Math.min(1, Math.max(0, (y - t.ys[i - 1]) / (t.ys[i] - t.ys[i - 1] || 1))) : 0
          L = Math.min(t.len, Math.max(0, (i - 1 + f) * t.step))
          if (i === 0) L = 0
        }
        t.line.forEach(p => { p.style.strokeDashoffset = `${t.len - L}` })
        t.tip.classList.toggle('run', L > 0 && L < t.len && !still.matches)
        t.tip.style.transform = `translate(${t.xs[i]}px, ${t.ys[i]}px)`
        t.hits.forEach(h => h.card.classList.toggle('on', L >= h.at))
      }
    }

    const schedule = () => { if (!raf) raf = requestAnimationFrame(draw) }
    const rebuild = () => { build(); schedule() }
    const ro = new ResizeObserver(rebuild)
    ro.observe(box)
    addEventListener('scroll', schedule, { passive: true })
    addEventListener('resize', schedule, { passive: true })
    still.addEventListener('change', rebuild)
    narrow.addEventListener('change', rebuild)
    return () => {
      ro.disconnect(); cancelAnimationFrame(raf)
      removeEventListener('scroll', schedule); removeEventListener('resize', schedule)
      still.removeEventListener('change', rebuild); narrow.removeEventListener('change', rebuild)
    }
  }, [])

  return (
    <div className="rb" ref={root}>
      <svg className="rb-svg" aria-hidden="true">
        {threads.map((t, j) => <g key={t.name} className={`rb-l${j}`}><path className="rb-glow" /><path className="rb-line" /></g>)}
      </svg>
      {threads.map((t, j) => <span key={t.name} className={`rb-tip rb-l${j}`} aria-hidden="true" />)}
      <ol className="rb-grid">
        {items.map((f, i) => (
          <li key={f.t} className={`rb-card rb-l${i % 3}`} style={{ ['--r' as string]: i + 1 }}>
            <div className="rb-top"><span className="rb-ic"><Icon name={f.icon} /></span><span className="rb-n">{String(i + 1).padStart(2, '0')}</span></div>
            <h3>{f.t}</h3>
            <p className="rb-hook">{f.hook}</p>
            <p>{f.d}</p>
            <a href={f.href} className="rb-go">{f.where} <span aria-hidden="true">→</span></a>
          </li>
        ))}
      </ol>
    </div>
  )
}

// index of the first sample at or below height y (ys is ascending)
function seek(ys: Float32Array, y: number) {
  let lo = 0, hi = ys.length - 1
  if (y >= ys[hi]) return hi
  while (lo < hi) { const m = (lo + hi) >> 1; if (ys[m] < y) lo = m + 1; else hi = m }
  return lo
}
