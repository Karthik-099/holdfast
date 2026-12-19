'use client'
import { useEffect, useRef, type CSSProperties } from 'react'
import { asset, repo } from '@/lib/site'
import './pipeline.css'

import data from '@/lib/pipeline.json'

// lib/pipeline.json mirrors .github/workflows (each stage names its job and the tools that job really uses);
// scripts/gen-pipeline-svg.py draws the README copy from the same file.
type Tool = string[] // [name, logo file in /logos]; no logo: shown as a name chip rather than an invented mark
type Stage = { t: string; d: string; tools: Tool[]; job: string } // job: "<workflow file> › <job id>"
type Gate = { gate: string; job: string }
type Lane = { t: string; when: string; items: (Stage | Gate)[]; start: number }
const lanes = data as Lane[]

const STEP = .55 // seconds per stage; must match --s in pipeline.css
const total = Math.max(...lanes.map(l => l.start + l.items.length))

export default function Pipeline() {
  const root = useRef<HTMLDivElement>(null)

  useEffect(() => {
    const el = root.current
    if (!el || matchMedia('(prefers-reduced-motion: reduce)').matches) return
    let timer = 0
    // restart: drop the class, force a style flush, add it back, so every delayed animation replays from zero
    const run = () => { el.classList.remove('run'); void el.offsetWidth; el.classList.add('run'); timer = window.setTimeout(run, (total * STEP + 5) * 1000) }
    const io = new IntersectionObserver(([e]) => {
      clearTimeout(timer)
      if (e.isIntersecting) run()
    }, { threshold: .25 })
    io.observe(el)
    return () => { io.disconnect(); clearTimeout(timer) }
  }, [])

  return (
    <div className="pl" ref={root} role="group" aria-label="Holdfast's CI/CD pipeline, as defined in .github/workflows">
      {lanes.map(lane => (
        <section className="pl-lane" key={lane.t} aria-label={lane.t}>
          <header className="pl-head"><h3>{lane.t}</h3><span>on {lane.when}</span></header>
          <ol className="pl-row" style={{ gridTemplateColumns: lane.items.map(i => 'gate' in i ? 'minmax(0, .8fr)' : 'minmax(0, 1fr)').join(' ') }}>
            {lane.items.map((item, i) => {
              const k = { '--k': lane.start + i } as CSSProperties
              const href = `${repo}/blob/main/.github/workflows/${item.job.split(' ')[0]}`
              if ('gate' in item) return (
                <li className="pl-item pl-gate" style={k} key={item.gate}>
                  {i > 0 && <i className="pl-wire" aria-hidden><span /><span /></i>}
                  <a href={href}><b className="pl-st" aria-hidden><i className="pl-run" /><i className="pl-ok" /></b>{item.gate}</a>
                  <code className="pl-job">{item.job}</code>
                </li>
              )
              return (
                <li className="pl-item" style={k} key={item.t}>
                  {i > 0 && <i className="pl-wire" aria-hidden><span /><span /></i>}
                  <a className="pl-card" href={href}>
                    <span className="pl-logos">
                      {item.tools.map(([n, logo]) => logo
                        ? <img key={n} src={asset(`/logos/${logo}`)} alt={n} title={n} width={24} height={24} loading="lazy" decoding="async" />
                        : <span key={n} className="pl-chip">{n}</span>)}
                    </span>
                    <strong><b className="pl-st" aria-hidden><i className="pl-run" /><i className="pl-ok" /></b>{item.t}</strong>
                    <span className="pl-tools">{item.tools.map(t => t[0]).join(' · ')}</span>
                    <span className="pl-d">{item.d}</span>
                  </a>
                  <code className="pl-job">{item.job}</code>
                </li>
              )
            })}
          </ol>
        </section>
      ))}
    </div>
  )
}
