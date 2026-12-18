'use client'
import { useEffect, useRef } from 'react'

const WORD = 'HOLDFAST'
const MAX_DOTS = 16000

/** The footer wordmark: HOLDFAST sampled into a field of dots. Dots near the pointer are pushed away and spring
 *  back; a soft light sweeps across them while idle. Runs only while on screen and in a visible tab; with
 *  prefers-reduced-motion it draws one static frame. The box's height comes from CSS (aspect-ratio), so nothing shifts. */
export default function FooterParticles() {
  const box = useRef<HTMLDivElement>(null)
  const cv = useRef<HTMLCanvasElement>(null)

  useEffect(() => {
    const el = box.current, canvas = cv.current
    const ctx = canvas?.getContext('2d')
    if (!el || !canvas || !ctx) return
    const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches

    let w = 0, h = 0, n = 0, size = 1, gap = 4
    let hx = new Float32Array(0), hy = hx, px = hx, py = hx, vx = hx, vy = hx
    let tone = new Uint8Array(0), twinkle = new Uint32Array(0)
    let base: HTMLCanvasElement | null = null
    const ptr = { x: -1e4, y: -1e4, on: false }
    let raf = 0, visible = false, moving = false, frame = 0
    const t0 = performance.now()
    const dpr = () => Math.min(2, window.devicePixelRatio || 1)
    // dot colours come from the CSS variables, so the wordmark follows the palette
    let ink = '21, 19, 15', fills: string[] = []

    const build = () => {
      const r = el.getBoundingClientRect()
      w = Math.round(r.width); h = Math.round(r.height)
      if (!w || !h) return
      const d = dpr()
      canvas.width = Math.round(w * d); canvas.height = Math.round(h * d)
      ctx.setTransform(d, 0, 0, d, 0, 0)

      const cs = getComputedStyle(el)
      ink = cs.getPropertyValue('--ink-rgb').trim() || ink
      // fills: faint, base, disturbed (red); the idle sweep is drawn on top by light()
      fills = [`rgba(${ink}, .24)`, `rgba(${ink}, .5)`, cs.getPropertyValue('--red').trim() || '#c2361d']

      // sample the word on a 1x offscreen canvas, then keep one dot per gap x gap cell that lands on a glyph
      const family = cs.fontFamily
      const off = document.createElement('canvas')
      off.width = w; off.height = h
      const o = off.getContext('2d', { willReadFrequently: true })!
      o.font = `700 100px ${family}`
      const m = o.measureText(WORD)
      const cap = (m.actualBoundingBoxAscent || 72) / 100
      const fs = Math.min((w * 0.98) / (m.width / 100), (h * 0.9) / cap)
      o.font = `700 ${fs}px ${family}`
      o.textAlign = 'center'; o.textBaseline = 'alphabetic'
      o.fillText(WORD, w / 2, h / 2 + (fs * cap) / 2)
      const img = o.getImageData(0, 0, w, h).data
      const count = () => {
        let c = 0
        for (let x = 0; x < w; x += gap) for (let y = 0; y < h; y += gap) if (img[(y * w + x) * 4 + 3] > 128) c++
        return c
      }
      gap = Math.max(2, Math.round(w / 400))
      let c = count()
      while (c > MAX_DOTS) { gap++; c = count() } // cap the count by area: widen the grid until the dots fit the budget
      n = c
      hx = new Float32Array(n); hy = new Float32Array(n); px = new Float32Array(n); py = new Float32Array(n)
      vx = new Float32Array(n); vy = new Float32Array(n); tone = new Uint8Array(n)
      const tw: number[] = []
      let i = 0
      // column by column, so hx is sorted and the idle sweep can find its slice of dots by binary search
      for (let x = 0; x < w; x += gap) for (let y = 0; y < h; y += gap) {
        if (img[(y * w + x) * 4 + 3] <= 128) continue
        hx[i] = px[i] = x + gap / 2; hy[i] = py[i] = y + gap / 2
        const q = Math.random()
        tone[i] = q < 0.3 ? 0 : 1
        if (q > 0.94) tw.push(i)
        i++
      }
      twinkle = Uint32Array.from(tw)
      size = Math.max(1.2, gap * 0.46)

      // every dot at rest, drawn once; idle frames start from this image
      base = document.createElement('canvas')
      base.width = canvas.width; base.height = canvas.height
      const bc = base.getContext('2d')!
      bc.setTransform(d, 0, 0, d, 0, 0)
      paint(bc)
      el.dataset.dots = String(n)
      frame = 0
      draw(performance.now())
    }

    const paths: Path2D[] = []
    const paint = (c: CanvasRenderingContext2D) => {
      for (let b = 0; b < 3; b++) paths[b] = new Path2D()
      const s = size, hs = s / 2
      for (let i = 0; i < n; i++) {
        const dx = px[i] - hx[i], dy = py[i] - hy[i]
        paths[dx * dx + dy * dy > 4 ? 2 : tone[i]].rect(px[i] - hs, py[i] - hs, s, s)
      }
      for (let b = 0; b < 3; b++) { c.fillStyle = fills[b]; c.fill(paths[b]) }
    }
    const lower = (x: number) => { let lo = 0, hi = n; while (lo < hi) { const mid = (lo + hi) >> 1; if (hx[mid] < x) lo = mid + 1; else hi = mid } return lo }

    // a soft band of light: one fill per column of dots, alpha falling off smoothly from the band's centre
    const light = (sweep: number, t: number) => {
      const band = w * 0.09, s = size, hs = s / 2
      ctx.fillStyle = `rgb(${ink})`
      let i = lower(sweep - band)
      const end = lower(sweep + band)
      while (i < end) {
        const col = hx[i], p = new Path2D()
        for (; i < end && hx[i] === col; i++) {
          const dx = px[i] - hx[i], dy = py[i] - hy[i]
          if (dx * dx + dy * dy <= 4) p.rect(px[i] - hs, py[i] - hs, s, s)
        }
        const k = 1 - Math.abs(col - sweep) / band
        ctx.globalAlpha = 0.5 * k * k * (3 - 2 * k)
        ctx.fill(p)
      }
      const tw = new Path2D()
      for (let k = 0; k < twinkle.length; k++) {
        const j = twinkle[k]
        if (Math.sin(t * 1.7 + j) > 0.6) tw.rect(px[j] - hs, py[j] - hs, s, s)
      }
      ctx.globalAlpha = 0.55; ctx.fill(tw)
      ctx.globalAlpha = 1
    }

    const draw = (now: number) => {
      const t = (now - t0) / 1000
      ctx.clearRect(0, 0, w, h)
      // idle frames blit the resting dots; only a disturbed field is repainted dot by dot
      if (moving || ptr.on || !base) paint(ctx)
      else ctx.drawImage(base, 0, 0, w, h)
      if (!reduce) light(((t * 0.16) % 1.5 - 0.25) * w, t) // the band crosses every ~9s
    }

    const step = (now: number) => {
      raf = 0
      frame++
      if (moving || ptr.on) {
        const R = Math.max(50, w * 0.06), R2 = R * R
        let any = false
        for (let i = 0; i < n; i++) {
          if (ptr.on) {
            const dx = px[i] - ptr.x, dy = py[i] - ptr.y, d2 = dx * dx + dy * dy
            if (d2 < R2 && d2 > 0.01) {
              const d = Math.sqrt(d2), f = (1 - d / R) * 2.4
              vx[i] += (dx / d) * f; vy[i] += (dy / d) * f
            }
          }
          vx[i] = (vx[i] + (hx[i] - px[i]) * 0.06) * 0.84
          vy[i] = (vy[i] + (hy[i] - py[i]) * 0.06) * 0.84
          px[i] += vx[i]; py[i] += vy[i]
          if (!any && (vx[i] * vx[i] + vy[i] * vy[i] > 1e-4 || Math.abs(px[i] - hx[i]) > 0.05 || Math.abs(py[i] - hy[i]) > 0.05)) any = true
        }
        moving = any
        if (!any) { px.set(hx); py.set(hy) }
        draw(now)
      } else if (frame % 2 === 0) draw(now) // idle shimmer at 30fps is plenty
      if (visible && !document.hidden) raf = requestAnimationFrame(step)
    }
    const start = () => { if (!reduce && !raf && visible && !document.hidden) raf = requestAnimationFrame(step) }
    const stop = () => { cancelAnimationFrame(raf); raf = 0 }

    const io = new IntersectionObserver(([e]) => { visible = e.isIntersecting; if (visible) start(); else stop() })
    let resizeRaf = 0
    const ro = new ResizeObserver(() => { cancelAnimationFrame(resizeRaf); resizeRaf = requestAnimationFrame(build) })
    const onVis = () => { if (document.hidden) stop(); else start() }
    const move = (e: PointerEvent) => {
      const r = canvas.getBoundingClientRect()
      ptr.x = e.clientX - r.left; ptr.y = e.clientY - r.top; ptr.on = moving = true
      start()
    }
    const leave = () => { ptr.on = false; ptr.x = ptr.y = -1e4 }
    const up = (e: PointerEvent) => { if (e.pointerType !== 'mouse') leave() }

    let alive = true
    document.fonts.ready.then(() => {
      if (!alive) return
      ro.observe(el)
      if (reduce) return
      io.observe(el)
      document.addEventListener('visibilitychange', onVis)
      el.addEventListener('pointermove', move)
      el.addEventListener('pointerdown', move)
      el.addEventListener('pointerleave', leave)
      el.addEventListener('pointercancel', leave)
      el.addEventListener('pointerup', up)
    })
    return () => {
      alive = false
      stop(); cancelAnimationFrame(resizeRaf)
      io.disconnect(); ro.disconnect()
      document.removeEventListener('visibilitychange', onVis)
      el.removeEventListener('pointermove', move)
      el.removeEventListener('pointerdown', move)
      el.removeEventListener('pointerleave', leave)
      el.removeEventListener('pointercancel', leave)
      el.removeEventListener('pointerup', up)
    }
  }, [])

  return (
    <div className="foot-mark" ref={box} aria-hidden="true">
      <canvas ref={cv} />
    </div>
  )
}
